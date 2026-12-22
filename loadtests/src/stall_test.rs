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

//! Stalls under a full table: policy commits and large resends while a
//! receiver echoes every route back, as FRR does.

use crate::sender::{establish_connection, SenderConnection};
use crate::utils::{
    announce, create_load_test_policies, env_usize, establish_upstream_peers, rss_mb,
    wait_for_routes, BgpClient, BgpdProcess,
};
use crate::{create_update_message, generate_test_routes};
use ggrt::bgp::grpc::proto::{
    ActionsConfig, AddPeerRequest, AddPolicyRequest, ApplyConfigRequest, ConfigChunk,
    GetConfigRequest, GetServerInfoRequest, ResetPeerRequest, ResetType, SessionConfig,
    SetPolicyAssignmentRequest, StatementConfig,
};
use ggrt::bgp::wire::msg::{read_bgp_message, AfiSafiMask, BgpMessage, MessageFormat};
use ggrt::bgp::wire::msg_update_types::Origin;
use ggrt::conf::bgp::{
    ActionsConfig as PolicyActions, BgpConfig, CommunityActionConfig, MedActionConfig,
};
use ggrt::net::IpNetwork;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::mpsc;
use tokio::time::sleep;
use tokio_stream::StreamExt;

const SOURCE_ADDR: &str = "127.0.0.1";
const ECHO: usize = 0;
const QUIET: usize = 1;
/// FRR drops a peer that reads nothing for two hold times of 3 s.
const SEND_HOLD: Duration = Duration::from_secs(6);
/// How long counters must stay still for the run to count as settled.
const SETTLED: Duration = Duration::from_secs(3);
const PROBE_INTERVAL: Duration = Duration::from_millis(50);
const ECHO_WRITE_BYTES: usize = 64 * 1024;
/// Keeps an echoed UPDATE under 4096 bytes.
const ECHO_PREFIXES_PER_UPDATE: usize = 500;

#[derive(Clone, Copy, Debug)]
enum Scenario {
    /// Commit: the source's import policy adds a community.
    ImportCommit,
    /// Commit: the echo receiver's export policy sets MED.
    ExportCommit,
    /// No commit: SOFT_OUT to both receivers, then a HARD reset of the source.
    ResendAndReset,
}

/// What one receiver got from us, and for the echo receiver, its longest
/// blocked write.
#[derive(Default)]
struct ReceiverStats {
    announced: AtomicU64,
    withdrawn: AtomicU64,
    max_write_ms: AtomicU64,
    /// When the last UPDATE came, in ms since the test's epoch.
    last_update_ms: AtomicU64,
}

impl ReceiverStats {
    fn total(&self) -> u64 {
        self.announced.load(Ordering::Relaxed) + self.withdrawn.load(Ordering::Relaxed)
    }
}

fn receiver_addr(index: usize) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, 40 + index as u8)
}

fn receiver_asn(index: usize) -> u16 {
    65100 + index as u16
}

fn export_policy(index: usize) -> String {
    format!("out-{index}")
}

async fn add_accept_policy(client: &mut BgpClient, name: &str) {
    client
        .add_policy(AddPolicyRequest {
            name: name.to_string(),
            statements: vec![StatementConfig {
                conditions: None,
                actions: Some(ActionsConfig {
                    accept: Some(true),
                    ..Default::default()
                }),
            }],
        })
        .await
        .unwrap();
}

async fn assign(client: &mut BgpClient, addr: &str, direction: &str, policy: &str) {
    client
        .set_policy_assignment(SetPolicyAssignmentRequest {
            peer_addr: addr.to_string(),
            afi: 1,
            safi: 1,
            direction: direction.to_string(),
            policy_names: vec![policy.to_string()],
        })
        .await
        .unwrap();
}

/// Connect receiver `index`. It counts what it gets and, if `echo`, sends
/// every announced prefix back with our AS in the path.
async fn connect_receiver(
    client: &mut BgpClient,
    target: SocketAddr,
    index: usize,
    echo: bool,
    epoch: Instant,
) -> Arc<ReceiverStats> {
    let addr = receiver_addr(index);
    client
        .add_peer(AddPeerRequest {
            addr: addr.to_string(),
            config: Some(SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    add_accept_policy(client, &export_policy(index)).await;
    assign(client, &addr.to_string(), "import", "accept-all").await;
    assign(client, &addr.to_string(), "export", &export_policy(index)).await;

    let conn = establish_connection(
        target,
        receiver_asn(index),
        addr,
        65000,
        addr,
        Some(SocketAddr::new(addr.into(), 0)),
    )
    .await
    .unwrap();
    let (mut read, write) = conn.stream.into_split();
    let stats = Arc::new(ReceiverStats::default());
    let (echo_tx, echo_rx) = mpsc::unbounded_channel();
    tokio::spawn(echo_writer(write, echo_rx, index, stats.clone()));
    let format = MessageFormat {
        use_4byte_asn: true,
        add_path: AfiSafiMask::NONE,
        afi_safis: AfiSafiMask::ALL,
        is_ebgp: true,
        enhanced_rr: false,
        extended_next_hop: AfiSafiMask::NONE,
    };
    let reader_stats = stats.clone();
    tokio::spawn(async move {
        loop {
            let msg = match read_bgp_message(&mut read, format).await {
                Ok(msg) => msg,
                Err(err) => {
                    tracing::warn!("receiver {index} read: {err:?}");
                    return;
                }
            };
            if let BgpMessage::Notification(notif) = &msg {
                tracing::warn!("receiver {index} got {notif:?}");
            }
            if let BgpMessage::Update(update) = msg {
                reader_stats
                    .last_update_ms
                    .store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                let prefixes = update.nlri_prefixes();
                reader_stats
                    .announced
                    .fetch_add(prefixes.len() as u64, Ordering::Relaxed);
                reader_stats
                    .withdrawn
                    .fetch_add(update.withdrawn_routes().len() as u64, Ordering::Relaxed);
                if echo && !prefixes.is_empty() {
                    let _ = echo_tx.send(prefixes);
                }
            }
        }
    });
    stats
}

/// Send echoed prefixes in writes of up to ECHO_WRITE_BYTES and record the
/// longest one.
async fn echo_writer(
    mut write: OwnedWriteHalf,
    mut rx: mpsc::UnboundedReceiver<Vec<IpNetwork>>,
    index: usize,
    stats: Arc<ReceiverStats>,
) {
    let next_hop = receiver_addr(index);
    let as_path = vec![receiver_asn(index), 65000, 65001];
    while let Some(first) = rx.recv().await {
        let mut buf = Vec::new();
        let mut batch = Some(first);
        while let Some(prefixes) = batch.take() {
            for chunk in prefixes.chunks(ECHO_PREFIXES_PER_UPDATE) {
                buf.extend(create_update_message(
                    chunk.to_vec(),
                    next_hop,
                    as_path.clone(),
                    Origin::IGP,
                    None,
                    None,
                    vec![],
                ));
            }
            if buf.len() < ECHO_WRITE_BYTES {
                batch = rx.try_recv().ok();
            }
        }
        let start = Instant::now();
        if write.write_all(&buf).await.is_err() {
            return;
        }
        stats
            .max_write_ms
            .fetch_max(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

/// Call GetServerInfo every PROBE_INTERVAL until `stop` and keep the
/// slowest reply in `max_ms`.
async fn probe(mut client: BgpClient, stop: Arc<AtomicBool>, max_ms: Arc<AtomicU64>) {
    while !stop.load(Ordering::Relaxed) {
        let start = Instant::now();
        client
            .get_server_info(GetServerInfoRequest {})
            .await
            .unwrap();
        max_ms.fetch_max(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        sleep(PROBE_INTERVAL).await;
    }
}

async fn get_config(client: &mut BgpClient) -> BgpConfig {
    let mut stream = client
        .get_config(GetConfigRequest {})
        .await
        .unwrap()
        .into_inner();
    let mut text = String::new();
    while let Some(chunk) = stream.next().await {
        let ConfigChunk { text: part, .. } = chunk.unwrap();
        text.push_str(&part);
    }
    BgpConfig::from_conf_str(&text).unwrap()
}

async fn apply_config(client: &mut BgpClient, config: &BgpConfig) {
    let request = ApplyConfigRequest {
        expected_hash: None,
        text: config.to_conf_str().unwrap(),
    };
    client
        .apply_config(tokio_stream::iter(vec![request]))
        .await
        .unwrap();
}

/// Change policy `name`'s only statement with `change` and commit.
async fn commit_policy_change(
    client: &mut BgpClient,
    name: &str,
    change: impl FnOnce(&mut PolicyActions),
) {
    let mut config = get_config(client).await;
    let policy = config
        .policy_definitions
        .iter_mut()
        .find(|def| def.name == name)
        .unwrap();
    change(&mut policy.statements[0].actions);
    apply_config(client, &config).await;
}

/// Reconnect the source after a HARD reset and announce `table` again.
async fn reconnect_source(target: SocketAddr, table: &[IpNetwork]) -> SenderConnection {
    let addr: Ipv4Addr = SOURCE_ADDR.parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match establish_connection(
            target,
            65001,
            Ipv4Addr::new(2, 0, 0, 1),
            65000,
            Ipv4Addr::new(2, 0, 0, 1),
            Some(SocketAddr::new(addr.into(), 0)),
        )
        .await
        {
            Ok(mut conn) => {
                announce(&mut conn, table).await;
                return conn;
            }
            Err(err) => {
                assert!(Instant::now() < deadline, "source reconnect: {err}");
                sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// Wait until neither receiver's counters change for SETTLED. Returns when
/// the last UPDATE came, as time since the epoch.
async fn wait_settled(receivers: &[Arc<ReceiverStats>]) -> Duration {
    let totals = || {
        receivers
            .iter()
            .map(|stats| stats.total())
            .collect::<Vec<_>>()
    };
    let mut last = totals();
    let mut last_change = Instant::now();
    loop {
        sleep(Duration::from_millis(100)).await;
        let now = totals();
        if now != last {
            last = now;
            last_change = Instant::now();
        } else if last_change.elapsed() >= SETTLED {
            let last_update = receivers
                .iter()
                .map(|stats| stats.last_update_ms.load(Ordering::Relaxed))
                .max()
                .unwrap_or(0);
            return Duration::from_millis(last_update);
        }
    }
}

/// Pin every thread of `pid` to the first `cpus` CPUs.
fn pin_cpus(pid: u32, cpus: usize) {
    let status = Command::new("taskset")
        .args([
            "-a",
            "-p",
            "-c",
            &format!("0-{}", cpus - 1),
            &pid.to_string(),
        ])
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "taskset failed");
}

/// Load the table, run `scenario` and print what it cost.
/// STALL_ROUTES sets the table size, STALL_CPUS pins ggbgpd to
/// that many CPUs.
async fn run(scenario: Scenario) {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();
    let routes = env_usize("STALL_ROUTES", 1_000_000);

    let mut bgpd = BgpdProcess::spawn_with_limit(65000, Ipv4Addr::new(1, 1, 1, 1), None)
        .await
        .unwrap();
    let cpus = env_usize("STALL_CPUS", 0);
    if cpus > 0 {
        pin_cpus(bgpd.pid(), cpus);
    }
    let mut client = bgpd.connect_grpc().await.unwrap();
    let target: SocketAddr = format!("127.0.0.1:{}", bgpd.bgp_port).parse().unwrap();
    create_load_test_policies(&mut client).await;
    add_accept_policy(&mut client, "source-in").await;

    let mut source = establish_upstream_peers(&target.to_string(), &mut client, 1)
        .await
        .pop()
        .unwrap();
    assign(&mut client, SOURCE_ADDR, "import", "source-in").await;
    let epoch = Instant::now();
    let receivers = vec![
        connect_receiver(&mut client, target, ECHO, true, epoch).await,
        connect_receiver(&mut client, target, QUIET, false, epoch).await,
    ];

    let table = generate_test_routes(Ipv4Addr::new(10, 0, 0, 0), routes, 24);
    let load_start = Instant::now();
    announce(&mut source, &table).await;
    wait_for_routes(&mut client, routes).await;
    let load = wait_settled(&receivers)
        .await
        .saturating_sub(load_start - epoch);
    let before: Vec<(u64, u64)> = receivers
        .iter()
        .map(|stats| {
            stats.max_write_ms.store(0, Ordering::Relaxed);
            (
                stats.announced.load(Ordering::Relaxed),
                stats.withdrawn.load(Ordering::Relaxed),
            )
        })
        .collect();

    let stop = Arc::new(AtomicBool::new(false));
    let probe_max_ms = Arc::new(AtomicU64::new(0));
    let prober = tokio::spawn(probe(client.clone(), stop.clone(), probe_max_ms.clone()));

    let start = Instant::now();
    let _source = match scenario {
        Scenario::ImportCommit => {
            commit_policy_change(&mut client, "source-in", |actions| {
                actions.community = vec![CommunityActionConfig {
                    operation: "add".to_string(),
                    communities: vec!["65000:3".to_string()],
                }];
            })
            .await;
            Some(source)
        }
        Scenario::ExportCommit => {
            commit_policy_change(&mut client, &export_policy(ECHO), |actions| {
                actions.med = Some(MedActionConfig::Set(50));
            })
            .await;
            Some(source)
        }
        Scenario::ResendAndReset => {
            for index in [ECHO, QUIET] {
                client
                    .reset_peer(ResetPeerRequest {
                        addr: receiver_addr(index).to_string(),
                        reset_type: ResetType::SoftOut as i32,
                        afi: None,
                        safi: None,
                    })
                    .await
                    .unwrap();
            }
            sleep(Duration::from_millis(300)).await;
            client
                .reset_peer(ResetPeerRequest {
                    addr: SOURCE_ADDR.to_string(),
                    reset_type: ResetType::Hard as i32,
                    afi: None,
                    safi: None,
                })
                .await
                .unwrap();
            drop(source);
            Some(reconnect_source(target, &table).await)
        }
    };
    let action = start.elapsed();
    let settled = wait_settled(&receivers).await.saturating_sub(start - epoch);
    stop.store(true, Ordering::Relaxed);
    prober.await.unwrap();

    let delta = |index: usize| {
        let stats = &receivers[index];
        (
            stats.announced.load(Ordering::Relaxed) - before[index].0,
            stats.withdrawn.load(Ordering::Relaxed) - before[index].1,
        )
    };
    let (echo_ann, echo_wd) = delta(ECHO);
    let (quiet_ann, quiet_wd) = delta(QUIET);
    let echo_stall = Duration::from_millis(receivers[ECHO].max_write_ms.load(Ordering::Relaxed));
    let probe_max = Duration::from_millis(probe_max_ms.load(Ordering::Relaxed));
    let (_, hwm) = rss_mb(bgpd.pid());
    println!(
        "RESULT stall scenario={scenario:?} routes={routes} cpus={cpus} load_ms={} action_ms={} \
         settled_ms={} probe_max_ms={} echo_write_max_ms={} send_hold_drop={} \
         echo_announced={echo_ann} echo_withdrawn={echo_wd} \
         quiet_announced={quiet_ann} quiet_withdrawn={quiet_wd} hwm_mb={hwm}",
        load.as_millis(),
        action.as_millis(),
        settled.as_millis(),
        probe_max.as_millis(),
        echo_stall.as_millis(),
        echo_stall >= SEND_HOLD,
    );
    bgpd.kill();
}

#[tokio::test]
async fn test_stall_import_commit() {
    run(Scenario::ImportCommit).await;
}

#[tokio::test]
async fn test_stall_export_commit() {
    run(Scenario::ExportCommit).await;
}

#[tokio::test]
async fn test_stall_resend_and_reset() {
    run(Scenario::ResendAndReset).await;
}
