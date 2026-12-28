// Copyright 2026 ggrt Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The task that owns the `service krib` block of `ggrt.conf`: checks changes,
//! saves them and tells krib. Separate from krib's task, so that a slow disk
//! doesn't hold up routes.

use std::fmt;
use std::path::PathBuf;

use tokio::sync::{mpsc, oneshot};
use tokio::task::spawn_blocking;
use tracing::{error, info};

use super::{KribClient, SourceAddrs};
use crate::conf::fs::{write_service_block, ConfigChange, ConfigSnapshot, WRITE_LOCK_TIMEOUT};
use crate::conf::lang::parse;
use crate::conf::lang_krib::KribServiceBody;

/// Why a config wasn't applied. Nothing changed then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// It doesn't parse, or changes something that needs a restart.
    Invalid(String),
    /// The running config has another hash than expected.
    Conflict(String),
    /// `ggrt.conf` can't be written.
    Write(String),
    /// The config task has stopped.
    Stopped,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Invalid(reason) | ConfigError::Conflict(reason) => write!(f, "{}", reason),
            ConfigError::Write(reason) => write!(f, "failed to write ggrt.conf: {}", reason),
            ConfigError::Stopped => write!(f, "krib's config task has stopped"),
        }
    }
}

enum ConfigOp {
    GetConfig(oneshot::Sender<ConfigSnapshot>),
    ApplyConfig(ConfigChange, oneshot::Sender<Result<String, ConfigError>>),
}

/// Handle to the config task. Cheap to clone.
#[derive(Clone)]
pub struct ConfigClient {
    tx: mpsc::UnboundedSender<ConfigOp>,
}

impl ConfigClient {
    /// Starts the config task. `body` is the block krib runs with, from the
    /// file at `path`.
    pub fn start(path: PathBuf, body: Option<KribServiceBody>, krib: KribClient) -> Self {
        let (tx, ops) = mpsc::unbounded_channel();
        let task = ConfigTask { path, body, krib };
        tokio::spawn(task.run(ops));
        ConfigClient { tx }
    }

    /// The running `service krib` block. Its text is empty if there is none.
    pub async fn get_config(&self) -> Result<ConfigSnapshot, ConfigError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(ConfigOp::GetConfig(reply_tx))
            .map_err(|_| ConfigError::Stopped)?;
        reply_rx.await.map_err(|_| ConfigError::Stopped)
    }

    /// Checks, saves and applies a new block. Returns the running config's
    /// hash.
    pub async fn apply_config(&self, change: ConfigChange) -> Result<String, ConfigError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(ConfigOp::ApplyConfig(change, reply_tx))
            .map_err(|_| ConfigError::Stopped)?;
        reply_rx.await.map_err(|_| ConfigError::Stopped)?
    }
}

struct ConfigTask {
    path: PathBuf,
    /// The running block. None without `service krib`.
    body: Option<KribServiceBody>,
    krib: KribClient,
}

impl ConfigTask {
    async fn run(mut self, mut ops: mpsc::UnboundedReceiver<ConfigOp>) {
        while let Some(op) = ops.recv().await {
            match op {
                ConfigOp::GetConfig(reply) => {
                    let _ = reply.send(snapshot(self.body.as_ref()));
                }
                ConfigOp::ApplyConfig(change, reply) => {
                    let _ = reply.send(self.apply_config(change).await);
                }
            }
        }
    }

    async fn apply_config(&mut self, change: ConfigChange) -> Result<String, ConfigError> {
        let current = snapshot(self.body.as_ref());
        if let Some(expected) = change.expected_hash {
            if expected != current.hash {
                return Err(ConfigError::Conflict(format!(
                    "expected hash {}, running config has {}",
                    expected, current.hash
                )));
            }
        }
        let root = parse(&change.text)
            .map_err(|err| ConfigError::Invalid(format!("failed to parse config: {}", err)))?;
        let new = root.krib();
        validate_changes(self.body.as_ref(), new).map_err(ConfigError::Invalid)?;
        let (Some(new), false) = (new, change.check_only || new == self.body.as_ref()) else {
            return Ok(current.hash);
        };
        let saved = snapshot(Some(new));
        self.write(saved.text).await?;
        info!(
            retain_fib = new.retain_fib(),
            fib_sync_interval = ?new.fib_sync_interval(),
            source_ipv4 = ?new.source_ipv4(),
            source_ipv6 = ?new.source_ipv6(),
            "krib config changed"
        );
        self.krib.set_retain_fib(new.retain_fib());
        self.krib.set_fib_sync_interval(new.fib_sync_interval());
        self.krib.set_source_addrs(new.into());
        self.body = Some(new.clone());
        Ok(saved.hash)
    }

    async fn write(&self, text: String) -> Result<(), ConfigError> {
        let path = self.path.clone();
        let write =
            spawn_blocking(move || write_service_block(&path, "krib", &text, WRITE_LOCK_TIMEOUT));
        let result = match write.await {
            Ok(written) => written.map_err(|err| err.to_string()),
            Err(err) => Err(err.to_string()),
        };
        result.map_err(|err| {
            error!(error = %err, "failed to write ggrt.conf");
            ConfigError::Write(err)
        })
    }
}

fn snapshot(body: Option<&KribServiceBody>) -> ConfigSnapshot {
    ConfigSnapshot::new(body.map_or_else(String::new, |body| format!("{}\n", body)))
}

impl From<&KribServiceBody> for SourceAddrs {
    fn from(body: &KribServiceBody) -> Self {
        SourceAddrs {
            ipv4: body.source_ipv4(),
            ipv6: body.source_ipv6(),
        }
    }
}

/// Rejects changes that need a daemon restart: `metric`, and whether there is a
/// block.
fn validate_changes(
    old: Option<&KribServiceBody>,
    new: Option<&KribServiceBody>,
) -> Result<(), String> {
    let change = match (old, new) {
        (None, Some(_)) => "adding 'service krib'",
        (Some(_), None) => "removing 'service krib'",
        (Some(old), Some(new)) if old.metric() != new.metric() => "changing 'metric'",
        (Some(_), Some(_)) | (None, None) => return Ok(()),
    };
    Err(format!("{} requires daemon restart", change))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::Duration;

    use tokio::time::sleep;

    use crate::conf::testutil::TempDir;
    use crate::krib::task::new_task;
    use crate::krib::{self, MemoryKernel, RouteInstall};
    use crate::telemetry::Telemetry;

    const BGP: &str = "service bgp {\n  asn 1\n}\n";

    /// A new `fib-sync-interval` counts from the last read.
    #[tokio::test(start_paused = true)]
    async fn test_apply_fib_sync_interval() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ggrt.conf");
        let body = |interval| format!("service krib {{\n  fib-sync-interval {}\n}}\n", interval);
        fs::write(&path, body(0)).unwrap();
        let running = parse(&body(0)).unwrap().krib().unwrap().clone();
        let route_install = RouteInstall::On {
            metric: running.metric(),
            retain_fib: running.retain_fib(),
            fib_sync_interval: running.fib_sync_interval(),
            source_addrs: (&running).into(),
        };
        let (task, krib) = new_task(MemoryKernel::new(), route_install, Telemetry::default())
            .await
            .unwrap();
        tokio::spawn(task.run());
        let config = ConfigClient::start(path, Some(running), krib.clone());
        let mut reads = Vec::new();
        for interval in [None, Some(60), Some(0)] {
            if let Some(interval) = interval {
                let change = ConfigChange {
                    text: body(interval),
                    expected_hash: None,
                    check_only: false,
                };
                config.apply_config(change).await.unwrap();
            }
            sleep(Duration::from_secs(150)).await;
            reads.push(krib.stats().await.unwrap().route_reads);
        }
        // At the start, then at once and every 60 s.
        assert_eq!(reads, [1, 4, 4].map(|count| vec![("Complete", count)]));
    }

    #[tokio::test]
    async fn test_apply_config() {
        // (running block, new block, only check it, retain-fib after or the
        // error)
        let cases = [
            (
                "service krib {\n}\n",
                "service krib {\n  retain-fib false\n}\n",
                false,
                Ok(false),
            ),
            (
                "service krib {\n  retain-fib false # ours\n}\n",
                "service krib {\n}\n",
                false,
                Ok(true),
            ),
            (
                "service krib {\n}\n",
                "service krib {\n  retain-fib false\n}\n",
                true,
                Ok(true),
            ),
            (
                "service krib {\n}\n",
                "service krib {\n  metric 20\n}\n",
                false,
                Ok(true),
            ),
            ("", "", false, Ok(false)),
            (
                "service krib {\n  source-ipv4 192.0.2.10\n}\n",
                "service krib {\n  source-ipv4 192.0.2.11\n  source-ipv6 2001:db8::1\n}\n",
                false,
                Ok(true),
            ),
            (
                "service krib {\n}\n",
                "service krib {\n  retain-fib false\n  metric 30\n}\n",
                false,
                Err("changing 'metric' requires daemon restart"),
            ),
            (
                "service krib {\n}\n",
                "service krib {\n  metric 30\n}\n",
                true,
                Err("changing 'metric' requires daemon restart"),
            ),
            (
                "",
                "service krib {\n}\n",
                false,
                Err("adding 'service krib' requires daemon restart"),
            ),
            (
                "service krib {\n}\n",
                "",
                false,
                Err("removing 'service krib' requires daemon restart"),
            ),
            (
                "service krib {\n}\n",
                "service krib {\n  metric x\n}\n",
                false,
                Err("failed to parse config"),
            ),
        ];
        for (running, new, check_only, expected) in cases {
            let context = format!("{:?} -> {:?}, check {}", running, new, check_only);
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("ggrt.conf");
            let file = |block: &str| format!("{}{}", block, BGP);
            fs::write(&path, file(running)).unwrap();
            let body = parse(running).unwrap().krib().cloned();
            let route_install = match &body {
                Some(body) => RouteInstall::On {
                    metric: body.metric(),
                    retain_fib: body.retain_fib(),
                    fib_sync_interval: body.fib_sync_interval(),
                    source_addrs: body.into(),
                },
                None => RouteInstall::Off,
            };
            let krib = krib::start(MemoryKernel::new(), route_install, Telemetry::default())
                .await
                .unwrap();
            let config = ConfigClient::start(path.clone(), body, krib.clone());
            let before = config.get_config().await.unwrap();
            assert_eq!(before.text, running, "{}", context);

            let change = ConfigChange {
                text: new.to_string(),
                expected_hash: Some(before.hash.clone()),
                check_only,
            };
            let result = config.apply_config(change).await;
            let after = config.get_config().await.unwrap();
            let in_use = match expected {
                Ok(retain_fib) => {
                    assert_eq!(result, Ok(after.hash), "{}", context);
                    assert_eq!(krib.retains_fib().await, Some(retain_fib), "{}", context);
                    if check_only {
                        running
                    } else {
                        new
                    }
                }
                Err(message) => {
                    let err = result.unwrap_err().to_string();
                    assert!(err.contains(message), "{}: {}", context, err);
                    running
                }
            };
            assert_eq!(after.text, in_use, "{}", context);
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                file(in_use),
                "{}",
                context
            );

            let change = ConfigChange {
                text: new.to_string(),
                expected_hash: Some("other".to_string()),
                check_only,
            };
            let result = config.apply_config(change).await;
            assert!(
                matches!(result, Err(ConfigError::Conflict(_))),
                "{}",
                context
            );
        }
    }
}
