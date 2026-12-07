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

//! BGP-side commit orchestration. `commit_config` runs check, write, apply:
//! check everything that can fail, write `rogg.conf`, then apply in memory.
//! Disk primitives live in `crate::conf::fs`.

use super::prometheus::PrometheusChange;
use super::Error;
use super::{parse_prefix_and_nexthop, rpki_cache_to_transport, BgpServer, SERVICE_KIND};
use crate::bgp::log::{error, info};
use crate::bgp::metrics;
use crate::bgp::policy::PolicyContext;
use crate::bgp::rib::{RouteDelta, RoutePath};
use crate::conf::bgp::{BgpConfig, TelemetrySink};
use crate::conf::comments::carry_comments;
use crate::conf::fs::write_service_block;
use crate::telemetry::{EmfSink, JsonSink, Sink, Unit};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

/// A config that passed `check_config`, with what the check built.
pub(crate) struct CheckedConfig {
    config: BgpConfig,
    policy_ctx: PolicyContext,
}

/// A checked config, its text as written, and the sockets it needs,
/// bound before the write.
struct PreparedConfig {
    checked: CheckedConfig,
    text: String,
    prometheus: PrometheusChange,
}

/// Commit a whole config parsed from `text`, plus reload metrics. The
/// comments in `text` are kept.
pub(crate) async fn commit_config(
    server: &mut BgpServer,
    new_config: BgpConfig,
    text: &str,
    bind_addr: SocketAddr,
) -> Result<(), Error> {
    let start = Instant::now();
    let result = check_write_apply(server, new_config, text, bind_addr).await;
    let name = if result.is_ok() {
        metrics::CONFIG_RELOAD_SUCCESS_COUNT
    } else {
        metrics::CONFIG_RELOAD_FAILURE_COUNT
    };
    server.telemetry.metric(
        name,
        1,
        Unit::Count,
        &[],
        &[],
        &[("DurationMs", &start.elapsed().as_millis())],
    );
    result
}

/// Change the config with a single call. The comments of the running
/// config are kept.
pub(crate) async fn change_config(
    server: &mut BgpServer,
    new_config: BgpConfig,
    bind_addr: SocketAddr,
) -> Result<(), Error> {
    let comments_from = server.config_text.clone();
    check_write_apply(server, new_config, &comments_from, bind_addr).await
}

/// Check, write, apply. Every config change goes through here. A failed
/// check or write changes nothing. `comments_from` is the text whose `#`
/// comments the written text keeps.
async fn check_write_apply(
    server: &mut BgpServer,
    new_config: BgpConfig,
    comments_from: &str,
    bind_addr: SocketAddr,
) -> Result<(), Error> {
    let prepared = check_and_write(server, new_config, comments_from).await?;
    apply_config(server, prepared, bind_addr).await;
    Ok(())
}

async fn check_and_write(
    server: &BgpServer,
    new_config: BgpConfig,
    comments_from: &str,
) -> Result<PreparedConfig, Error> {
    let checked = check_config(&server.config, new_config)?;
    let prometheus = server
        .bind_prometheus(&checked.config)
        .await
        .map_err(Error::InvalidArgument)?;
    let text = carry_comments(comments_from, &checked.config.to_conf_str());
    write_config(server, &text)?;
    Ok(PreparedConfig {
        checked,
        text,
        prometheus,
    })
}

/// Run every check a new config must pass before anything changes.
pub(crate) fn check_config(old: &BgpConfig, new: BgpConfig) -> Result<CheckedConfig, Error> {
    reject_unsupported_changes(old, &new).map_err(Error::InvalidArgument)?;
    let policy_ctx = check_values(&new).map_err(Error::InvalidArgument)?;
    Ok(CheckedConfig {
        config: new,
        policy_ctx,
    })
}

/// Check every value in `config` and build its policy context. Startup
/// runs this too, so a running config always passes it.
pub(crate) fn check_values(config: &BgpConfig) -> Result<PolicyContext, String> {
    for peer in &config.peers {
        peer.validate()
            .map_err(|e| format!("peer {}: {}", peer.address, e))?;
    }
    for entry in &config.originate {
        parse_prefix_and_nexthop(&entry.prefix, &entry.nexthop)?;
    }
    check_addresses(config)?;
    PolicyContext::from_config(config)
}

/// Check the BMP, RPKI and Prometheus addresses that apply parses.
fn check_addresses(config: &BgpConfig) -> Result<(), String> {
    for bmp in &config.bmp_servers {
        bmp.address
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid BMP server address '{}': {}", bmp.address, e))?;
    }
    for cache in &config.rpki_caches {
        cache
            .address
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid RPKI cache address '{}': {}", cache.address, e))?;
        rpki_cache_to_transport(cache)?;
    }
    if let Some(prometheus) = config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.prometheus.as_ref())
    {
        prometheus.listen.parse::<SocketAddr>().map_err(|e| {
            format!(
                "invalid prometheus listen address '{}': {}",
                prometheus.listen, e
            )
        })?;
    }
    Ok(())
}

/// Write the `service bgp` block `text` to `rogg.conf`. No-op without a
/// config file.
fn write_config(server: &BgpServer, text: &str) -> Result<(), Error> {
    let Some(path) = &server.config_path else {
        return Ok(());
    };
    write_service_block(path, SERVICE_KIND, text).map_err(|e| {
        error!(error = %e, "failed to write rogg.conf");
        Error::Internal(format!("failed to write rogg.conf: {}", e))
    })
}

/// Apply a checked config in memory. Can't fail.
async fn apply_config(server: &mut BgpServer, prepared: PreparedConfig, bind_addr: SocketAddr) {
    let PreparedConfig {
        checked: CheckedConfig { config, policy_ctx },
        text,
        prometheus,
    } = prepared;
    server.config_text = text;
    let old_config = server.config.clone();
    server.policy_ctx = policy_ctx;
    let changed_peers = server.reconfigure_peers(&config, bind_addr).await;
    server
        .reconfigure_originate_routes(&old_config, &config)
        .await;
    server.reconfigure_bmp_servers(&old_config, &config);
    server.reconfigure_rpki_caches(&old_config, &config);
    server.apply_prometheus(prometheus);

    let old_sink = old_config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.sink.as_ref());
    let new_sink = config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.sink.as_ref());
    if old_sink != new_sink {
        server.telemetry.set_sink(build_telemetry_sink(&config));
    }

    let policies_changed = old_config.policy_definitions != config.policy_definitions
        || old_config.defined_sets != config.defined_sets;
    server.config = config;
    let refresh = if policies_changed {
        server.peers.keys().copied().collect()
    } else {
        changed_peers
    };
    if !refresh.is_empty() {
        refresh_peer_policies(server, &refresh).await;
    }
}

/// Re-resolve the peers' policies from `server.policy_ctx` and
/// `server.config`, re-run import on Adj-RIB-In and resend exports. Peers
/// restarted by `reconfigure_peers` resolve on their next handshake.
async fn refresh_peer_policies(server: &mut BgpServer, peer_ips: &[IpAddr]) {
    let mut delta = RouteDelta::new();
    for peer_ip in peer_ips {
        let Some(asn) = server.peers.get(peer_ip).and_then(|peer| peer.conn.asn) else {
            continue;
        };
        let Some(peer_config) = server.config.find_peer(*peer_ip).cloned() else {
            continue;
        };
        let (import_policies, export_policies) =
            server.build_peer_policies(&peer_config, asn != server.config.asn);
        let Some(peer) = server.peers.get_mut(peer_ip) else {
            continue;
        };
        peer.import_policies = import_policies;
        peer.export_policies = export_policies;
        let routes: Vec<RoutePath> = peer
            .adj_rib_in
            .get_routes(None)
            .into_iter()
            .flat_map(|route| {
                route.paths.into_iter().map(move |path| RoutePath {
                    key: route.key.clone(),
                    path: Arc::clone(&path),
                })
            })
            .collect();
        delta.extend(server.reevaluate_routes(vec![(*peer_ip, routes)]));
    }
    if delta.has_changes() {
        server.propagate_routes(delta).await;
    }
    for peer_ip in peer_ips {
        let families = server
            .peers
            .get(peer_ip)
            .and_then(|peer| peer.established_conn())
            .and_then(|conn| conn.capabilities.as_ref())
            .map(|caps| caps.afi_safis())
            .unwrap_or_default();
        for family in families {
            server.resend_routes_to_peer(*peer_ip, family.afi, family.safi);
        }
    }
    info!(
        peers = peer_ips.len(),
        "policies refreshed after config change"
    );
}

/// Map telemetry config to a metric sink. Shared by daemon startup and
/// config commit (hot reload).
pub fn build_telemetry_sink(config: &BgpConfig) -> Option<Arc<dyn Sink>> {
    match config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.sink.as_ref())
    {
        Some(TelemetrySink::Json) => Some(Arc::new(JsonSink::new())),
        Some(TelemetrySink::CloudwatchEmf { namespace }) => {
            Some(Arc::new(EmfSink::new(namespace.clone())))
        }
        None => None,
    }
}

/// Reject changes to fields that require a daemon restart: identity (asn,
/// router-id) and the bound listener addresses.
fn reject_unsupported_changes(old: &BgpConfig, new: &BgpConfig) -> Result<(), String> {
    if old.asn != new.asn {
        return Err("changing 'asn' requires daemon restart".into());
    }
    if old.router_id != new.router_id {
        return Err("changing 'router-id' requires daemon restart".into());
    }
    if old.listen_addr != new.listen_addr {
        return Err("changing 'listen-addr' requires daemon restart".into());
    }
    if old.grpc_listen_addr != new.grpc_listen_addr {
        return Err("changing 'grpc-listen-addr' requires daemon restart".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{build_telemetry_sink, BgpConfig, TelemetrySink};
    use crate::conf::bgp::TelemetryConfig;

    #[test]
    fn test_build_telemetry_sink() {
        let mut config = BgpConfig::default();
        assert!(build_telemetry_sink(&config).is_none());

        config.telemetry = Some(TelemetryConfig {
            sink: None,
            prometheus: None,
        });
        assert!(build_telemetry_sink(&config).is_none());

        config.telemetry = Some(TelemetryConfig {
            sink: Some(TelemetrySink::Json),
            prometheus: None,
        });
        assert!(build_telemetry_sink(&config).is_some());

        config.telemetry = Some(TelemetryConfig {
            sink: Some(TelemetrySink::CloudwatchEmf {
                namespace: "Rogg/Bgpgg".to_string(),
            }),
            prometheus: None,
        });
        assert!(build_telemetry_sink(&config).is_some());
    }
}
