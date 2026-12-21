// Copyright 2026 bgpgg Authors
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

use crate::cmd_configure_edit::apply_edit;
use crate::parser::Command;
use crate::shell::{Candidate, RunningConfig, Shell, ShellLevel};
use ggrt::conf::fs::{ConfigChange, ConfigSnapshot};
use ggrt::conf::grpc::proto::GetConfigRequest;
use ggrt::conf::grpc::{change_to_stream, config_from_stream};
use ggrt::conf::lang::{parse, stmts, Root};
use ggrt::conf::lang_bgp::{BgpStmt, PeerStmt, TelemetryStmt};
use std::collections::BTreeSet;
use tonic::{Code, Status};

pub async fn enter_configure(shell: &mut Shell) -> Result<(), String> {
    if shell.levels.last() != Some(&ShellLevel::Root) {
        return Err("already in configure mode".into());
    }
    let config = fetch_config(shell).await?;
    start_candidate(shell, config)?;
    shell.enter_level(ShellLevel::Configure)
}

/// Start a candidate from the daemon's config.
pub fn start_candidate(shell: &mut Shell, running: RunningConfig) -> Result<(), String> {
    shell.candidate = Some(Candidate {
        config: parse_config(&running)?,
        running,
        edits: Vec::new(),
    });
    Ok(())
}

async fn fetch_config(shell: &mut Shell) -> Result<RunningConfig, String> {
    let failed = |status: Status| format!("failed to fetch config: {}", status.message());
    let bgp = match shell.bgp().await?.get_config().await {
        Ok(config) => Some(config),
        Err(status) if status.code() == Code::Unimplemented => None,
        Err(status) => return Err(failed(status)),
    };
    let krib = shell.krib().await?.get_config(GetConfigRequest {}).await;
    let krib = config_from_stream(krib.map_err(failed)?.into_inner()).await;
    let krib = krib.map_err(failed)?;
    Ok(RunningConfig { bgp, krib })
}

/// The blocks as in `ggrt.conf`, with a blank line between them.
fn config_text(running: &RunningConfig) -> String {
    let bgp = running.bgp.as_ref().map_or("", |config| &config.text);
    let blocks = [bgp, &running.krib.text];
    let blocks: Vec<&str> = blocks.into_iter().filter(|text| !text.is_empty()).collect();
    blocks.join("\n")
}

fn parse_config(running: &RunningConfig) -> Result<Root, String> {
    parse(&config_text(running)).map_err(|e| format!("failed to parse config: {}", e))
}

/// Apply the candidate with ApplyConfig. If the config changed since
/// `configure`, start over from the new config, replay the typed commands
/// and show the diff, so the operator can review and commit again.
pub async fn commit_configure(shell: &mut Shell) -> Result<(), String> {
    if !matches!(
        shell.levels.last(),
        Some(ShellLevel::Configure | ShellLevel::BgpService | ShellLevel::KribService)
    ) {
        return Err("not in configure mode".into());
    }
    match apply_candidate(shell).await {
        Ok(()) => {
            // Pop everything above Root and drop the candidate.
            while !matches!(shell.levels.last(), Some(ShellLevel::Root) | None) {
                shell.levels.pop();
            }
            shell.exit_configure_mode();
            Ok(())
        }
        Err(CommitError::Conflict) => {
            rebase_candidate(shell).await?;
            show_diff(shell).await?;
            Err(
                "config changed since configure: your commands were applied to the new \
                 config, review the diff and commit again"
                    .into(),
            )
        }
        Err(CommitError::Failed(reason)) => Err(format!("commit failed: {}", reason)),
    }
}

/// Why a commit failed.
enum CommitError {
    /// The running config changed since `configure`.
    Conflict,
    Failed(String),
}

impl From<Status> for CommitError {
    fn from(status: Status) -> Self {
        match status.code() {
            Code::Aborted => CommitError::Conflict,
            _ => CommitError::Failed(status.message().to_string()),
        }
    }
}

/// Send the blocks that changed. krib's is checked before BGP's is applied, so
/// that a change that krib refuses leaves BGP alone too.
async fn apply_candidate(shell: &mut Shell) -> Result<(), CommitError> {
    let candidate = shell
        .candidate
        .as_ref()
        .ok_or_else(|| CommitError::Failed("no candidate config".to_string()))?;
    let running = candidate.running.clone();
    let config = &candidate.config;
    let bgp = config.bgp().map(|body| format!("{}\n", body));
    let bgp = bgp.filter(|text| running.bgp.as_ref().map(|config| &config.text) != Some(text));
    let krib = config.krib().map(|body| format!("{}\n", body));
    let krib = krib.filter(|text| *text != running.krib.text);

    if let (Some(_), Some(krib)) = (&bgp, &krib) {
        apply_krib(shell, krib, &running.krib.hash, true).await?;
    }
    if let Some(text) = bgp {
        let Some(running) = running.bgp else {
            return Err(CommitError::Failed(
                "adding 'service bgp' requires daemon restart".to_string(),
            ));
        };
        let client = shell.bgp().await.map_err(CommitError::Failed)?;
        let change = ConfigChange {
            text: text.clone(),
            expected_hash: Some(running.hash),
            check_only: false,
        };
        let hash = client.apply_config(change).await?;
        // If krib's fails after this, the next commit sends only krib's.
        if let Some(candidate) = shell.candidate.as_mut() {
            candidate.running.bgp = Some(ConfigSnapshot { hash, text });
        }
    }
    if let Some(krib) = krib {
        apply_krib(shell, &krib, &running.krib.hash, false).await?;
    }
    Ok(())
}

async fn apply_krib(
    shell: &mut Shell,
    text: &str,
    expected_hash: &str,
    check_only: bool,
) -> Result<(), CommitError> {
    let change = ConfigChange {
        text: text.to_string(),
        expected_hash: Some(expected_hash.to_string()),
        check_only,
    };
    let client = shell.krib().await.map_err(CommitError::Failed)?;
    client.apply_config(change_to_stream(change)).await?;
    Ok(())
}

/// Fetch the current config and replay the typed commands on it.
async fn rebase_candidate(shell: &mut Shell) -> Result<(), String> {
    let config = fetch_config(shell).await?;
    rebase_onto(shell, config)
}

/// Replay the typed commands on `config`. If a command fails, the
/// candidate stays as it was.
fn rebase_onto(shell: &mut Shell, config: RunningConfig) -> Result<(), String> {
    let old = shell.candidate.take();
    let edits = old
        .as_ref()
        .map(|candidate| candidate.edits.clone())
        .unwrap_or_default();
    let replayed = replay_edits(shell, config, edits);
    if replayed.is_err() {
        shell.candidate = old;
    }
    replayed
}

fn replay_edits(
    shell: &mut Shell,
    config: RunningConfig,
    edits: Vec<(Command, Vec<String>)>,
) -> Result<(), String> {
    start_candidate(shell, config)?;
    for (cmd, args) in &edits {
        apply_edit(shell, *cmd, args).map_err(|e| {
            format!(
                "config changed since configure and a command failed on the new config: {}",
                e
            )
        })?;
    }
    if let Some(candidate) = shell.candidate.as_mut() {
        candidate.edits = edits;
    }
    Ok(())
}

pub async fn show_running_config(shell: &mut Shell) -> Result<(), String> {
    let config = fetch_config(shell).await?;
    out!("{}", config_text(&config));
    Ok(())
}

pub fn show_candidate(shell: &mut Shell) -> Result<(), String> {
    let candidate = shell
        .candidate
        .as_ref()
        .ok_or_else(|| "no candidate config".to_string())?;
    out!("{}", candidate.config);
    Ok(())
}

pub async fn show_diff(shell: &mut Shell) -> Result<(), String> {
    let candidate = shell
        .candidate
        .as_ref()
        .map(|candidate| candidate.config.clone())
        .ok_or_else(|| "no candidate config".to_string())?;
    let running = parse_config(&fetch_config(shell).await?)?;

    let candidate_lines: BTreeSet<String> = flatten(&candidate).into_iter().collect();
    let running_lines: BTreeSet<String> = flatten(&running).into_iter().collect();

    for line in running_lines.difference(&candidate_lines) {
        outln!("- {}", line);
    }
    for line in candidate_lines.difference(&running_lines) {
        outln!("+ {}", line);
    }
    Ok(())
}

/// Flat one-line-per-leaf serialization, for `show diff`. BGP's lines are in
/// the shape the operator types at the `(config-bgp)` prompt, krib's start with
/// `service krib`.
fn flatten(root: &Root) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(body) = root.krib() {
        lines.push("service krib".to_string());
        lines.extend(stmts(&body.items).map(|stmt| format!("service krib {}", stmt)));
    }
    let Some(body) = root.bgp() else {
        return lines;
    };
    for stmt in stmts(&body.items) {
        match stmt {
            BgpStmt::Setting(setting) => lines.push(setting.to_string()),
            BgpStmt::Peer(peer) => {
                for stmt in stmts(&peer.items) {
                    match stmt {
                        PeerStmt::Family(family) => {
                            for directive in family.directives() {
                                lines.push(format!(
                                    "peer {} family {} {} {}",
                                    peer.name,
                                    family.afi.as_config_str(),
                                    family.safi.as_config_str(),
                                    directive
                                ));
                            }
                        }
                        PeerStmt::GracefulRestart(block) => {
                            for stmt in stmts(&block.items) {
                                lines.push(format!("peer {} graceful-restart {}", peer.name, stmt));
                            }
                        }
                        PeerStmt::Llgr(block) => {
                            for stmt in stmts(&block.items) {
                                lines.push(format!("peer {} llgr {}", peer.name, stmt));
                            }
                        }
                        PeerStmt::Setting(_)
                        | PeerStmt::MaxPrefix { .. }
                        | PeerStmt::AddPathSend(_) => {
                            lines.push(format!("peer {} {}", peer.name, stmt))
                        }
                    }
                }
            }
            BgpStmt::Policy(policy) => {
                for rule in policy.rules() {
                    lines.push(format!("policy {} {}", policy.name, rule));
                }
            }
            BgpStmt::PrefixList(plist) => {
                for prefix in plist.prefixes() {
                    lines.push(format!("prefix-list {} {}", plist.name, prefix));
                }
            }
            BgpStmt::BmpServer(bmp) => {
                for stmt in stmts(&bmp.items) {
                    lines.push(format!("bmp-server {} {}", bmp.addr, stmt));
                }
            }
            BgpStmt::RpkiCache(rpki) => {
                for stmt in stmts(&rpki.items) {
                    lines.push(format!("rpki-cache {} {}", rpki.addr, stmt));
                }
            }
            BgpStmt::BgpLs(bgp_ls) => {
                for stmt in stmts(&bgp_ls.items) {
                    lines.push(format!("bgp-ls {}", stmt));
                }
            }
            BgpStmt::GracefulRestart(block) => {
                for stmt in stmts(&block.items) {
                    lines.push(format!("graceful-restart {}", stmt));
                }
            }
            BgpStmt::Llgr(llgr) => {
                for stmt in stmts(&llgr.items) {
                    lines.push(format!("llgr {}", stmt));
                }
            }
            BgpStmt::Telemetry(telemetry) => {
                for stmt in stmts(&telemetry.items) {
                    match stmt {
                        TelemetryStmt::Json(_) => lines.push("telemetry json".to_string()),
                        TelemetryStmt::CloudwatchEmf(emf) => {
                            for stmt in stmts(&emf.items) {
                                lines.push(format!("telemetry cloudwatch-emf {}", stmt));
                            }
                        }
                        TelemetryStmt::Prometheus(prometheus) => match prometheus.listen() {
                            Some(addr) => {
                                lines.push(format!("telemetry prometheus listen {}", addr))
                            }
                            None => lines.push("telemetry prometheus".to_string()),
                        },
                    }
                }
            }
            BgpStmt::NeighborSet(_)
            | BgpStmt::AsPathSet(_)
            | BgpStmt::CommunitySet(_)
            | BgpStmt::ExtCommunitySet(_)
            | BgpStmt::LargeCommunitySet(_)
            | BgpStmt::TunnelSet(_)
            | BgpStmt::OriginateLs(_) => {}
        }
    }
    lines
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cmd_configure_edit::{
        apply_set_peer, apply_set_telemetry_json, apply_set_telemetry_prometheus,
        apply_set_telemetry_prometheus_listen, apply_set_top,
    };
    use ggrt::conf::bgp::Asn;
    use ggrt::conf::lang_bgp::Setting;
    use ggrt::conf::lang_bgp::{BgpKey, PeerKey};
    use std::collections::HashMap;

    fn test_shell() -> Shell {
        Shell::new(HashMap::new(), None)
    }

    fn running_bgp(hash: &str, text: &str) -> RunningConfig {
        RunningConfig {
            bgp: Some(ConfigSnapshot {
                hash: hash.to_string(),
                text: text.to_string(),
            }),
            krib: ConfigSnapshot::default(),
        }
    }

    /// A shell in `(config-bgp)` with an empty candidate.
    pub(crate) fn setup_bgp() -> Shell {
        let mut shell = test_shell();
        start_candidate(&mut shell, RunningConfig::default()).unwrap();
        shell.enter_level(ShellLevel::Configure).unwrap();
        shell.enter_level(ShellLevel::BgpService).unwrap();
        shell
    }

    /// Apply `cmd` and record it, as the shell does for a typed command.
    fn type_edit(shell: &mut Shell, cmd: Command, args: &[&str]) {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        apply_edit(shell, cmd, &args).unwrap();
        shell.candidate.as_mut().unwrap().edits.push((cmd, args));
    }

    #[test]
    fn test_exit_at_root_quits_shell() {
        let mut shell = test_shell();
        // Stack starts at [Root]; exit pops Root and signals shell quit.
        assert_eq!(shell.exit_level(), Some(0));
    }

    #[test]
    fn test_exit_from_bgp_service_keeps_candidate() {
        let mut shell = setup_bgp();
        apply_set_top(&mut shell, BgpKey::Asn, "65001").unwrap();

        // Stack: [Root, Configure, BgpService]. Pop BgpService -> Configure.
        assert_eq!(shell.exit_level(), None);
        assert_eq!(shell.levels.last(), Some(&ShellLevel::Configure));
        let body = shell.candidate.as_ref().unwrap().config.bgp().unwrap();
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(Asn::new(65001).unwrap())));

        // Pop Configure -> Root: the candidate and its edits are dropped.
        assert_eq!(shell.exit_level(), None);
        assert_eq!(shell.levels.last(), Some(&ShellLevel::Root));
        assert!(shell.candidate.is_none());
    }

    #[test]
    fn test_rebase_onto() {
        let mut shell = setup_bgp();
        type_edit(&mut shell, Command::SetTop(BgpKey::Asn), &["65001"]);
        type_edit(
            &mut shell,
            Command::SetPeer(PeerKey::Address),
            &["edge1", "10.0.0.1"],
        );
        type_edit(
            &mut shell,
            Command::SetPeer(PeerKey::RemoteAs),
            &["edge1", "65002"],
        );
        // A fresh config with a peer someone else added.
        rebase_onto(
            &mut shell,
            running_bgp("v2", "service bgp {\n  asn 1\n  router-id 1.1.1.1\n  peer edge9 {\n    addr 10.0.0.9\n    remote-as 9\n  }\n}\n"),
        )
        .unwrap();
        let candidate = shell.candidate.as_ref().unwrap();
        assert_eq!(candidate.running.bgp.as_ref().unwrap().hash, "v2");
        assert_eq!(candidate.edits.len(), 3);
        let text = candidate.config.to_string();
        for want in ["asn 65001", "peer edge9", "peer edge1", "remote-as 65002"] {
            assert!(text.contains(want), "{} missing from:\n{}", want, text);
        }

        // Someone else removed the peer: the unset fails on replay and the
        // candidate, hash and edits stay as they were.
        type_edit(&mut shell, Command::UnsetPeer, &["edge9"]);
        let before = shell.candidate.as_ref().unwrap().config.to_string();
        let err = rebase_onto(
            &mut shell,
            running_bgp("v3", "service bgp {\n  asn 1\n  router-id 1.1.1.1\n}\n"),
        )
        .unwrap_err();
        assert!(err.contains("config changed"), "got: {}", err);
        let candidate = shell.candidate.as_ref().unwrap();
        assert_eq!(candidate.running.bgp.as_ref().unwrap().hash, "v2");
        assert_eq!(candidate.edits.len(), 4);
        assert_eq!(candidate.config.to_string(), before);
    }

    #[test]
    fn test_flatten_telemetry() {
        let mut shell = setup_bgp();

        apply_set_telemetry_json(&mut shell).unwrap();
        apply_set_telemetry_prometheus(&mut shell).unwrap();

        let mut lines = flatten(&shell.candidate.as_ref().unwrap().config);
        lines.sort();
        assert_eq!(
            lines,
            vec![
                "telemetry json".to_string(),
                "telemetry prometheus".to_string()
            ]
        );

        apply_set_telemetry_prometheus_listen(&mut shell, "0.0.0.0:9273").unwrap();
        let lines = flatten(&shell.candidate.as_ref().unwrap().config);
        assert!(lines.contains(&"telemetry prometheus listen 0.0.0.0:9273".to_string()));
    }

    #[test]
    fn test_flatten_sorted_deterministic() {
        let mut shell = setup_bgp();

        apply_set_top(&mut shell, BgpKey::Asn, "65001").unwrap();
        apply_set_peer(&mut shell, PeerKey::RemoteAs, "spine1", "65002").unwrap();
        apply_set_peer(&mut shell, PeerKey::Address, "spine1", "fe80::2%eth0").unwrap();
        apply_set_top(&mut shell, BgpKey::RouterId, "1.2.3.4").unwrap();

        let mut lines = flatten(&shell.candidate.as_ref().unwrap().config);
        lines.sort();
        let expected = vec![
            "asn 65001".to_string(),
            "peer spine1 addr fe80::2%eth0".to_string(),
            "peer spine1 remote-as 65002".to_string(),
            "router-id 1.2.3.4".to_string(),
        ];
        assert_eq!(lines, expected);
    }
}
