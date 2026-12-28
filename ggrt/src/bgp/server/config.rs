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

//! BGP-side commit orchestration. `commit_config` validates the new config,
//! writes `ggrt.conf`, then applies it in memory. Also converts between
//! `originate` and `originate-ls` config and Loc-RIB routes.

use super::rpki::rpki_cache_to_transport;
use super::Error;
use super::{BgpServer, SERVICE_KIND};
use crate::bgp::log::{error, info, warn};
use crate::bgp::metrics;
use crate::bgp::peer::is_multihop;
use crate::bgp::policy::set_tunnel::TunnelSet;
use crate::bgp::policy::PolicyContext;
use crate::bgp::table::{PathAttrs, RouteKey, SessionType};
use crate::bgp::wire::comm::Community;
use crate::bgp::wire::comm_ext::{format_ext_comm, parse_ext_comm};
use crate::bgp::wire::comm_large::parse_large_comm;
use crate::bgp::wire::ls::{LsAttrTlvType, LsTlv};
use crate::bgp::wire::ls_attr::{
    build_ls_attr, parse_ls_attr, LinkAttrTlv, LsAttrTlv, NodeAttrTlv, PrefixAttrTlv,
};
use crate::bgp::wire::ls_nlri::{
    encode_ls_nlri_body, parse_ls_nlri_list, write_ls_nlri_list, LinkDescriptor, LsDescriptors,
    LsNlri, LsNlriBody, LsNlriType, NodeDescriptor, PrefixDescriptor,
};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg_update::{NextHopAddr, Origin};
use crate::bgp::wire::msg_update_types::{Aggregator, AsPathSegment, AsPathSegmentType};
use crate::conf::bgp::{
    AfiSafiConfig, Asn, BgpConfig, LlgrConfig, PeerConfig, TelemetrySink, TunnelSetConfig,
};
use crate::conf::fs::{write_service_block, WRITE_LOCK_TIMEOUT};
use crate::conf::lang::{remove_stmts, set_stmt};
use crate::conf::lang_bgp::{
    is_printable_word, AsSegment, AsSegmentType, BgpServiceBody, BgpStmt, LsAttrItem, LsLinkBlock,
    LsNlriKind, LsNodeBlock, LsPrefixBlock, LsTlvEntry, OriginateLsBlock, OriginateLsRoute,
    OriginateRoute, RouteOrigin, Setting,
};
use crate::net::IpNetwork;
use crate::telemetry::{EmfSink, JsonSink, Sink, Unit};
use std::collections::HashSet;
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

/// A validated config and the policies built from it.
pub(crate) struct ValidatedConfig {
    config: BgpConfig,
    policy_ctx: PolicyContext,
}

/// Commit a whole `service bgp` block, plus reload metrics.
pub(crate) async fn commit_config(
    server: &mut BgpServer,
    body: BgpServiceBody,
) -> Result<(), Error> {
    let start = Instant::now();
    let result = apply_body(server, body).await;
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

/// Change the `service bgp` block with `edit` and apply it, unless it
/// stays the same.
pub(crate) async fn change_config(
    server: &mut BgpServer,
    edit: impl FnOnce(&mut BgpServiceBody),
) -> Result<(), Error> {
    let mut body = server.config_body.clone();
    edit(&mut body);
    if body == server.config_body {
        return Ok(());
    }
    apply_body(server, body).await
}

/// Validate, write and apply a `service bgp` block. A failed validation or
/// write changes nothing.
async fn apply_body(server: &mut BgpServer, body: BgpServiceBody) -> Result<(), Error> {
    let validated = check_body(server, &body)?;
    write_config(server, &block_text(&body))?;
    apply_config(server, validated, body).await;
    Ok(())
}

/// Check a new `service bgp` block against the running config.
pub(crate) fn check_body(
    server: &BgpServer,
    body: &BgpServiceBody,
) -> Result<ValidatedConfig, Error> {
    let new_config = BgpConfig::from_body(body).map_err(Error::InvalidArgument)?;
    validate_config(&server.config, new_config)
}

/// The text of the `service bgp` block `body`, as written to `ggrt.conf`.
pub(crate) fn block_text(body: &BgpServiceBody) -> String {
    format!("{}\n", body)
}

/// Validate everything in a new config that can fail to apply.
pub(crate) fn validate_config(old: &BgpConfig, new: BgpConfig) -> Result<ValidatedConfig, Error> {
    validate_changes(old, &new).map_err(Error::InvalidArgument)?;
    let policy_ctx = validate_values(&new).map_err(Error::InvalidArgument)?;
    Ok(ValidatedConfig {
        config: new,
        policy_ctx,
    })
}

/// Validate every value in `config` and build its policy context.
pub(crate) fn validate_values(config: &BgpConfig) -> Result<PolicyContext, String> {
    config.validate()?;
    for cache in &config.rpki_caches {
        rpki_cache_to_transport(cache)?;
    }
    validate_originate(&config.originate, &config.defined_sets.tunnel_sets)?;
    validate_originate_ls(&config.originate_ls, config.bgp_ls.instance_id)?;
    let policy_ctx = PolicyContext::from_config(config)?;
    validate_policy_refs(config, &policy_ctx)?;
    Ok(policy_ctx)
}

/// Check that every policy a peer names is defined.
fn validate_policy_refs(config: &BgpConfig, policy_ctx: &PolicyContext) -> Result<(), String> {
    for peer in &config.peers {
        for entry in &peer.afi_safis {
            for name in entry.import_policy.iter().chain(&entry.export_policy) {
                if !policy_ctx.policies.contains_key(name) {
                    return Err(format!("peer {}: policy '{}' not found", peer.name, name));
                }
            }
        }
    }
    Ok(())
}

/// Write the `service bgp` block `text` to `ggrt.conf`. No-op without a
/// config file.
fn write_config(server: &BgpServer, text: &str) -> Result<(), Error> {
    let Some(path) = &server.config_path else {
        return Ok(());
    };
    write_service_block(path, SERVICE_KIND, text, WRITE_LOCK_TIMEOUT).map_err(|e| {
        error!(error = %e, "failed to write ggrt.conf");
        Error::Internal(format!("failed to write ggrt.conf: {}", e))
    })
}

/// What a peer config change means for the running session.
#[derive(Debug, PartialEq)]
pub(super) enum SessionEffect {
    /// The session must restart.
    Reset,
    /// The running session takes the change.
    Live {
        /// Import on Adj-RIB-In and export must run again.
        rerun_routes: bool,
        /// The peer must send its routes again (RFC 2918).
        route_refresh: bool,
    },
}

/// The peer's families in a fixed order, with the peer's settings where they
/// have none of their own. No families means IPv4 unicast (RFC 4760).
fn families(peer: &PeerConfig) -> Vec<AfiSafiConfig> {
    let mut families = peer.afi_safis.clone();
    if families.is_empty() {
        families.push(AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast));
    }
    for family in &mut families {
        family.max_prefix = family.max_prefix.or(peer.max_prefix);
        family.add_path_send = family.add_path_send.or(Some(peer.add_path_send));
    }
    families.sort_by_key(|family| family_order(&family.afi_safi()));
    families
}

fn without_policies(families: &[AfiSafiConfig]) -> Vec<AfiSafiConfig> {
    families
        .iter()
        .map(|family| AfiSafiConfig {
            import_policy: Vec::new(),
            export_policy: Vec::new(),
            ..family.clone()
        })
        .collect()
}

/// The peer's LLGR config with its families in a fixed order.
fn sorted_llgr(peer: &PeerConfig) -> Option<LlgrConfig> {
    let mut llgr = peer.llgr.clone()?;
    if let Some(afi_safis) = &mut llgr.afi_safis {
        afi_safis.sort_by_key(family_order);
    }
    Some(llgr)
}

fn family_order(afi_safi: &AfiSafi) -> (u16, u8) {
    (afi_safi.afi as u16, afi_safi.safi as u8)
}

/// The peer's `multihop`, or its default when the peer's AS tells it.
fn multihop_in_effect(peer: &PeerConfig, local_asn: Asn) -> Option<bool> {
    match peer.asn {
        Some(asn) => Some(is_multihop(peer, SessionType::new(local_asn, asn))),
        None => peer.multihop,
    }
}

/// The effect of changing a peer's config from `old` to `new` on its
/// running session. Values are compared as they take effect: writing out a
/// default changes nothing. Destructured so that every field is listed as
/// applied live or needing a reset.
pub(super) fn session_effect(old: &PeerConfig, new: &PeerConfig, local_asn: Asn) -> SessionEffect {
    let PeerConfig {
        // Applied live
        name: _,
        admin_down: _,
        graceful_shutdown,
        next_hop_self,
        send_rpki_community,
        tunnel_encap_send,
        tunnel_encap_accept,
        enforce_first_as,
        // Families need a reset, their policies apply live
        afi_safis: _,
        // Need a session reset
        addr,
        port,
        idle_hold_time_secs,
        damp_peer_oscillations,
        allow_automatic_stop,
        passive_mode,
        delay_open_time_secs: _,
        max_prefix,
        send_notification_without_open,
        min_route_advertisement_interval_secs: _,
        graceful_restart,
        rr_client,
        rs_client,
        add_path_send,
        add_path_receive,
        asn,
        md5_key_file,
        ttl_min,
        multihop: _,
        local_addr,
        llgr: _,
        extended_next_hop,
    } = new;
    let old_families = families(old);
    let new_families = families(new);
    if old.addr != *addr
        || old.port != *port
        || old.idle_hold_time_secs != *idle_hold_time_secs
        || old.damp_peer_oscillations != *damp_peer_oscillations
        || old.allow_automatic_stop != *allow_automatic_stop
        || old.passive_mode != *passive_mode
        || old.delay_open_time() != new.delay_open_time()
        || old.max_prefix != *max_prefix
        || old.send_notification_without_open != *send_notification_without_open
        || old.min_route_advertisement_interval() != new.min_route_advertisement_interval()
        || old.graceful_restart != *graceful_restart
        || old.rr_client != *rr_client
        || old.rs_client != *rs_client
        || old.add_path_send != *add_path_send
        || old.add_path_receive != *add_path_receive
        || old.asn != *asn
        || old.md5_key_file != *md5_key_file
        || old.ttl_min != *ttl_min
        || multihop_in_effect(old, local_asn) != multihop_in_effect(new, local_asn)
        || old.local_addr != *local_addr
        || sorted_llgr(old) != sorted_llgr(new)
        || old.extended_next_hop != *extended_next_hop
        || without_policies(&old_families) != without_policies(&new_families)
    {
        return SessionEffect::Reset;
    }
    // Adj-RIB-In doesn't hold what these filtered out.
    let route_refresh = old.tunnel_encap_accept != *tunnel_encap_accept
        || old.enforce_first_as != *enforce_first_as;
    let rerun_routes = old.graceful_shutdown != *graceful_shutdown
        || old.next_hop_self != *next_hop_self
        || old.send_rpki_community != *send_rpki_community
        || old.tunnel_encap_send != *tunnel_encap_send
        || old.enforce_first_as != *enforce_first_as
        || old_families != new_families;
    SessionEffect::Live {
        rerun_routes,
        route_refresh,
    }
}

/// Apply a validated config, written as `body`, in memory. Runtime
/// failures, such as a listener bind, are logged.
async fn apply_config(server: &mut BgpServer, validated: ValidatedConfig, body: BgpServiceBody) {
    let ValidatedConfig { config, policy_ctx } = validated;
    server.config_body = body;
    let old_config = server.config.clone();
    server.policy_ctx = policy_ctx;
    let refresh_peer_ips = server.reconfigure_peers(&config).await;
    server
        .reconfigure_originate_routes(&old_config, &config)
        .await;
    server.reconfigure_bmp_servers(&old_config, &config);
    server.reconfigure_rpki_caches(&old_config, &config);
    server.reconfigure_prometheus(&config);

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
    let peers = if policies_changed {
        server.peers.keys().copied().collect()
    } else {
        refresh_peer_ips
    };
    if !peers.is_empty() {
        refresh_peers(server, &peers).await;
    }
}

/// Rebuild the peers' policies, re-run import on their Adj-RIB-In and
/// send the exports that changed.
async fn refresh_peers(server: &mut BgpServer, peer_ips: &[IpAddr]) {
    for peer_ip in peer_ips {
        server.refresh_peer_policies(*peer_ip);
    }
    let delta = server.reapply_import_policy(peer_ips, None);
    if delta.has_changes() {
        server.apply_delta(delta).await;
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
            server.send_routes_to_peer(*peer_ip, family.afi, family.safi);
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
/// router-id) and the BGP listen address.
fn validate_changes(old: &BgpConfig, new: &BgpConfig) -> Result<(), String> {
    if old.asn != new.asn {
        return Err("changing 'asn' requires daemon restart".into());
    }
    if old.router_id != new.router_id {
        return Err("changing 'router-id' requires daemon restart".into());
    }
    if old.listen_addr != new.listen_addr {
        return Err("changing 'listen-addr' requires daemon restart".into());
    }
    Ok(())
}

/// Replace the `originate` and `originate-ls` entries for these routes and
/// save the config. A route listed twice keeps its last entry.
pub(crate) async fn save_originates(
    server: &mut BgpServer,
    ip_entries: Vec<(IpNetwork, OriginateRoute)>,
    ls_entries: Vec<(LsNlri, OriginateLsRoute)>,
) -> Result<(), Error> {
    let identifier = server.config.bgp_ls.instance_id;
    info!(
        count = ip_entries.len() + ls_entries.len(),
        "saving originated routes via request"
    );
    let edit = |body: &mut BgpServiceBody| {
        for (prefix, entry) in ip_entries {
            let stmt = BgpStmt::Setting(Setting::Originate(Box::new(entry)));
            set_stmt(&mut body.items, stmt, |stmt| {
                ip_stmt_key(stmt).as_ref() == Some(&prefix)
            });
        }
        for (nlri, entry) in ls_entries {
            let stmt = BgpStmt::OriginateLs(OriginateLsBlock::from(&entry));
            set_stmt(&mut body.items, stmt, |stmt| {
                ls_stmt_key(stmt, identifier).as_ref() == Some(&nlri)
            });
        }
    };
    change_config(server, edit).await
}

/// Remove the `originate` or `originate-ls` entry for a route and save the
/// config. Returns whether there was one. A BGP-LS key must be canonical.
pub(crate) async fn remove_originate(
    server: &mut BgpServer,
    key: &RouteKey,
) -> Result<bool, Error> {
    let identifier = server.config.bgp_ls.instance_id;
    let mut removed = false;
    let edit = |body: &mut BgpServiceBody| {
        removed = remove_stmts(&mut body.items, |stmt| match key {
            RouteKey::Prefix(prefix) => ip_stmt_key(stmt).as_ref() == Some(prefix),
            RouteKey::LinkState(nlri) => {
                ls_stmt_key(stmt, identifier).as_ref() == Some(nlri.as_ref())
            }
        });
    };
    change_config(server, edit).await?;
    Ok(removed)
}

fn ip_key(entry: &OriginateRoute) -> Option<IpNetwork> {
    IpNetwork::from_str(&entry.prefix).ok()
}

fn ls_key(entry: &OriginateLsRoute, identifier: u64) -> Option<LsNlri> {
    entry.to_route(identifier).ok().map(|(nlri, _)| nlri)
}

/// The prefix of an `originate` statement.
fn ip_stmt_key(stmt: &BgpStmt) -> Option<IpNetwork> {
    match stmt {
        BgpStmt::Setting(Setting::Originate(entry)) => ip_key(entry),
        _ => None,
    }
}

/// The NLRI of an `originate-ls` block.
fn ls_stmt_key(stmt: &BgpStmt, identifier: u64) -> Option<LsNlri> {
    match stmt {
        BgpStmt::OriginateLs(block) => ls_key(&block.route(), identifier),
        _ => None,
    }
}

/// The routes the config originates, in config order. Invalid entries are
/// left out.
pub(crate) fn originated_routes(config: &BgpConfig) -> Vec<(RouteKey, PathAttrs)> {
    let ip_routes = config.originate.iter().filter_map(|entry| {
        match entry.to_route(&config.defined_sets.tunnel_sets) {
            Ok((prefix, attrs)) => Some((RouteKey::Prefix(prefix), attrs)),
            Err(err) => {
                warn!(prefix = %entry.prefix, %err, "skipping invalid originate entry");
                None
            }
        }
    });
    // RFC 9552 Section 8.2.3: locally originated NLRIs carry the Instance-ID.
    let identifier = config.bgp_ls.instance_id;
    let ls_routes =
        config
            .originate_ls
            .iter()
            .filter_map(|entry| match entry.to_route(identifier) {
                Ok((nlri, attrs)) => Some((RouteKey::LinkState(Box::new(nlri)), attrs)),
                Err(err) => {
                    warn!(%err, "skipping invalid originate-ls entry");
                    None
                }
            });
    ip_routes.chain(ls_routes).collect()
}

/// The next hop for a global address and an optional link-local one.
fn nh_addr(addr: IpAddr, link_local: Option<Ipv6Addr>) -> Result<NextHopAddr, String> {
    match (addr, link_local) {
        (IpAddr::V4(v4), None) => Ok(NextHopAddr::Ipv4(v4)),
        (IpAddr::V6(v6), None) => Ok(NextHopAddr::Ipv6(v6)),
        (IpAddr::V6(global), Some(link_local)) => {
            Ok(NextHopAddr::Ipv6WithLinkLocal(global, link_local))
        }
        (IpAddr::V4(_), Some(_)) => Err("link-local needs an IPv6 nexthop".to_string()),
    }
}

/// The global address and link-local address of a next hop.
fn split_nh(nh: NextHopAddr) -> (IpAddr, Option<Ipv6Addr>) {
    match nh {
        NextHopAddr::Ipv4(addr) => (IpAddr::V4(addr), None),
        NextHopAddr::Ipv6(addr) => (IpAddr::V6(addr), None),
        NextHopAddr::Ipv6WithLinkLocal(global, link_local) => {
            (IpAddr::V6(global), Some(link_local))
        }
    }
}

/// Parse every value of an `originate` attribute.
fn parse_all<T, E: Display>(
    key: &str,
    values: &[String],
    parse: impl Fn(&str) -> Result<T, E>,
) -> Result<Vec<T>, String> {
    values
        .iter()
        .map(|value| parse(value).map_err(|err| format!("invalid {} '{}': {}", key, value, err)))
        .collect()
}

impl OriginateRoute {
    /// The prefix and path attributes of this entry.
    pub(crate) fn to_route(
        &self,
        tunnel_sets: &[TunnelSetConfig],
    ) -> Result<(IpNetwork, PathAttrs), String> {
        let prefix = IpNetwork::from_str(&self.prefix)
            .map_err(|err| format!("invalid prefix '{}': {}", self.prefix, err))?;
        let addr: IpAddr = self
            .nexthop
            .parse()
            .map_err(|_| format!("invalid nexthop '{}'", self.nexthop))?;
        let nh = nh_addr(addr, self.link_local)?;
        let comms = parse_all("community", &self.communities, Community::from_str)?;
        let ext_comms = parse_all("ext-community", &self.ext_communities, parse_ext_comm)?;
        let large_comms = parse_all("large-community", &self.large_communities, parse_large_comm)?;
        let mut attrs = PathAttrs {
            origin: match self.origin {
                RouteOrigin::Igp => Origin::IGP,
                RouteOrigin::Egp => Origin::EGP,
                RouteOrigin::Incomplete => Origin::INCOMPLETE,
            },
            as_path: self
                .as_path
                .iter()
                .map(|seg| AsPathSegment {
                    segment_type: match seg.segment_type {
                        AsSegmentType::Sequence => AsPathSegmentType::AsSequence,
                        AsSegmentType::Set => AsPathSegmentType::AsSet,
                        AsSegmentType::ConfedSequence => AsPathSegmentType::AsConfedSequence,
                        AsSegmentType::ConfedSet => AsPathSegmentType::AsConfedSet,
                    },
                    asn_list: seg.asns.clone(),
                })
                .collect(),
            local_pref: self.local_pref,
            med: self.med,
            atomic_aggregate: self.atomic_aggregate,
            aggregator: self
                .aggregator
                .map(|(asn, ip_addr)| Aggregator { asn, ip_addr }),
            communities: comms.into(),
            extended_communities: ext_comms.into(),
            large_communities: large_comms.into(),
            originator_id: self.originator_id,
            cluster_list: self.cluster_list.clone().into(),
            ..PathAttrs::local(nh)
        };
        if let Some(name) = &self.tunnel_encap {
            let config = tunnel_sets
                .iter()
                .find(|set| &set.name == name)
                .ok_or_else(|| format!("tunnel-set '{}' not found", name))?;
            TunnelSet::new(config)?.attach(&mut attrs);
        }
        Ok((prefix, attrs))
    }

    /// The entry for a route. Fails for attributes the config can't hold:
    /// unknown attributes and a BGP-LS attribute.
    pub(crate) fn from_route(prefix: &IpNetwork, attrs: &PathAttrs) -> Result<Self, String> {
        if !attrs.unknown_attrs.is_empty() {
            return Err("routes with unknown attributes can't be saved to the config".to_string());
        }
        if attrs.ls_attr.is_some() {
            return Err("an IP route can't carry a BGP-LS attribute".to_string());
        }
        if attrs.tunnel_encap.is_some() {
            return Err(
                "routes with a Tunnel Encapsulation attribute can't be saved to the config"
                    .to_string(),
            );
        }
        let (nexthop, link_local) = split_nh(attrs.next_hop);
        Ok(Self {
            prefix: prefix.to_string(),
            nexthop: nexthop.to_string(),
            link_local,
            origin: match attrs.origin {
                Origin::IGP => RouteOrigin::Igp,
                Origin::EGP => RouteOrigin::Egp,
                Origin::INCOMPLETE => RouteOrigin::Incomplete,
            },
            as_path: attrs
                .as_path
                .iter()
                .map(|seg| AsSegment {
                    segment_type: match seg.segment_type {
                        AsPathSegmentType::AsSequence => AsSegmentType::Sequence,
                        AsPathSegmentType::AsSet => AsSegmentType::Set,
                        AsPathSegmentType::AsConfedSequence => AsSegmentType::ConfedSequence,
                        AsPathSegmentType::AsConfedSet => AsSegmentType::ConfedSet,
                    },
                    asns: seg.asn_list.clone(),
                })
                .collect(),
            med: attrs.med,
            local_pref: attrs.local_pref,
            atomic_aggregate: attrs.atomic_aggregate,
            aggregator: attrs.aggregator.as_ref().map(|agg| (agg.asn, agg.ip_addr)),
            communities: attrs.communities.iter().map(Community::to_string).collect(),
            ext_communities: attrs
                .extended_communities
                .iter()
                .map(|value| round_trip_ext_comm(*value))
                .collect(),
            large_communities: attrs
                .large_communities
                .iter()
                .map(ToString::to_string)
                .collect(),
            originator_id: attrs.originator_id,
            cluster_list: attrs.cluster_list.to_vec(),
            tunnel_encap: None,
        })
    }
}

/// Check every `originate` entry and that no prefix is listed twice.
pub(crate) fn validate_originate(
    entries: &[OriginateRoute],
    tunnel_sets: &[TunnelSetConfig],
) -> Result<(), String> {
    let mut prefixes = HashSet::new();
    for entry in entries {
        let (prefix, _) = entry.to_route(tunnel_sets)?;
        if !prefixes.insert(prefix) {
            return Err(format!("originate {} is listed twice", prefix));
        }
    }
    Ok(())
}

/// Check every `originate-ls` entry and that no NLRI is listed twice.
pub(crate) fn validate_originate_ls(
    entries: &[OriginateLsRoute],
    identifier: u64,
) -> Result<(), String> {
    let mut keys = HashSet::new();
    for entry in entries {
        let (nlri, _) = entry.to_route(identifier)?;
        if !keys.insert(nlri) {
            return Err("two originate-ls blocks have the same NLRI".to_string());
        }
    }
    Ok(())
}

/// The NLRI with this Identifier, as a peer would decode it.
pub(crate) fn canonical_ls_nlri(nlri: &LsNlri, identifier: u64) -> Result<LsNlri, String> {
    let body = nlri
        .body
        .as_ref()
        .ok_or("an opaque BGP-LS NLRI can't be saved to the config")?;
    if nlri.route_distinguisher.is_some() {
        return Err("a BGP-LS-VPN NLRI can't be saved to the config".to_string());
    }
    let nlri_type = match body.descriptors {
        LsDescriptors::Node { .. } => LsNlriType::Node,
        LsDescriptors::Link { .. } => LsNlriType::Link,
        LsDescriptors::PrefixV4 { .. } => LsNlriType::PrefixV4,
        LsDescriptors::PrefixV6 { .. } => LsNlriType::PrefixV6,
    };
    let bytes = write_ls_nlri_list(&[LsNlri {
        nlri_type: nlri_type as u16,
        raw: encode_ls_nlri_body(body.protocol_id, identifier, &body.descriptors),
        body: None,
        route_distinguisher: None,
    }]);
    let mut parsed = parse_ls_nlri_list(&bytes, Safi::LinkState).unwrap_or_default();
    match parsed.pop() {
        Some(nlri) if parsed.is_empty() && nlri.body.is_some() => Ok(nlri),
        _ => Err("invalid BGP-LS NLRI".to_string()),
    }
}

impl OriginateLsRoute {
    /// The NLRI and path attributes of this entry, as a peer would decode
    /// them.
    pub(crate) fn to_route(&self, identifier: u64) -> Result<(LsNlri, PathAttrs), String> {
        let local_node = node_descriptor(&self.local_node);
        let prefix_descriptors = PrefixDescriptor {
            multi_topology_id: non_empty(&self.prefix.multi_topology_id),
            ospf_route_type: self.prefix.ospf_route_type,
            ip_reachability: self.prefix.ip_reachability.clone(),
            unknown: wire_tlvs(&self.prefix.tlvs),
        };
        let descriptors = match self.nlri_type {
            LsNlriKind::Node => LsDescriptors::Node { local_node },
            LsNlriKind::Link => LsDescriptors::Link {
                local_node,
                remote_node: node_descriptor(&self.remote_node),
                link_descriptors: LinkDescriptor {
                    link_local_id: self.link.ids.map(|(local, _)| local),
                    link_remote_id: self.link.ids.map(|(_, remote)| remote),
                    ipv4_interface_addr: self.link.ipv4_interface.map(|addr| addr.octets()),
                    ipv4_neighbor_addr: self.link.ipv4_neighbor.map(|addr| addr.octets()),
                    ipv6_interface_addr: self.link.ipv6_interface.map(|addr| addr.octets()),
                    ipv6_neighbor_addr: self.link.ipv6_neighbor.map(|addr| addr.octets()),
                    multi_topology_id: non_empty(&self.link.multi_topology_id),
                    unknown: wire_tlvs(&self.link.tlvs),
                },
            },
            LsNlriKind::PrefixV4 => LsDescriptors::PrefixV4 {
                local_node,
                prefix_descriptors,
            },
            LsNlriKind::PrefixV6 => LsDescriptors::PrefixV6 {
                local_node,
                prefix_descriptors,
            },
        };
        let nlri = LsNlri {
            nlri_type: 0,
            raw: vec![],
            body: Some(LsNlriBody {
                protocol_id: self.protocol,
                identifier,
                descriptors,
            }),
            route_distinguisher: None,
        };
        let nlri = canonical_ls_nlri(&nlri, identifier)?;
        let ls_attr = match &self.attribute {
            None => None,
            Some(items) => {
                let built = build_ls_attr(items.iter().map(attr_tlv).collect());
                Some(parse_ls_attr(&built.raw).ok_or("invalid BGP-LS attribute")?)
            }
        };
        let attrs = PathAttrs {
            ls_attr: ls_attr.map(Box::new),
            ..PathAttrs::local(nh_addr(self.nexthop, self.link_local)?)
        };
        Ok((nlri, attrs))
    }

    /// The entry for a route. Fails for what the config can't hold: an
    /// opaque or VPN NLRI and path attributes other than the next hop and
    /// the BGP-LS attribute.
    pub(crate) fn from_route(nlri: &LsNlri, attrs: &PathAttrs) -> Result<Self, String> {
        let plain = PathAttrs {
            ls_attr: attrs.ls_attr.clone(),
            ..PathAttrs::local(attrs.next_hop)
        };
        if *attrs != plain {
            return Err(
                "a BGP-LS route can only carry a next hop and the BGP-LS attribute".to_string(),
            );
        }
        let body = canonical_ls_nlri(nlri, 0)?
            .body
            .ok_or("invalid BGP-LS NLRI")?;
        let (nexthop, link_local) = split_nh(attrs.next_hop);
        let mut entry = OriginateLsRoute {
            nlri_type: LsNlriKind::Node,
            protocol: body.protocol_id,
            nexthop,
            link_local,
            local_node: node_block(body.descriptors.local_node()),
            remote_node: LsNodeBlock::default(),
            link: LsLinkBlock::default(),
            prefix: LsPrefixBlock::default(),
            attribute: attrs
                .ls_attr
                .as_ref()
                .map(|attr| attr.tlvs.iter().map(attr_item).collect()),
        };
        match &body.descriptors {
            LsDescriptors::Node { .. } => {}
            LsDescriptors::Link {
                remote_node,
                link_descriptors: link,
                ..
            } => {
                entry.nlri_type = LsNlriKind::Link;
                entry.remote_node = node_block(remote_node);
                entry.link = LsLinkBlock {
                    ids: link.link_local_id.zip(link.link_remote_id),
                    ipv4_interface: link.ipv4_interface_addr.map(Ipv4Addr::from),
                    ipv4_neighbor: link.ipv4_neighbor_addr.map(Ipv4Addr::from),
                    ipv6_interface: link.ipv6_interface_addr.map(Ipv6Addr::from),
                    ipv6_neighbor: link.ipv6_neighbor_addr.map(Ipv6Addr::from),
                    multi_topology_id: link.multi_topology_id.clone().unwrap_or_default(),
                    tlvs: conf_tlvs(&link.unknown),
                };
            }
            LsDescriptors::PrefixV4 {
                prefix_descriptors, ..
            } => {
                entry.nlri_type = LsNlriKind::PrefixV4;
                entry.prefix = prefix_block(prefix_descriptors);
            }
            LsDescriptors::PrefixV6 {
                prefix_descriptors, ..
            } => {
                entry.nlri_type = LsNlriKind::PrefixV6;
                entry.prefix = prefix_block(prefix_descriptors);
            }
        }
        Ok(entry)
    }
}

fn node_descriptor(node: &LsNodeBlock) -> NodeDescriptor {
    NodeDescriptor {
        as_number: node.as_number,
        bgp_ls_id: node.bgp_ls_id,
        ospf_area_id: node.ospf_area_id,
        igp_router_id: node.igp_router_id.clone(),
        unknown: wire_tlvs(&node.tlvs),
    }
}

fn node_block(node: &NodeDescriptor) -> LsNodeBlock {
    LsNodeBlock {
        as_number: node.as_number,
        bgp_ls_id: node.bgp_ls_id,
        ospf_area_id: node.ospf_area_id,
        igp_router_id: node.igp_router_id.clone(),
        tlvs: conf_tlvs(&node.unknown),
    }
}

fn prefix_block(prefix: &PrefixDescriptor) -> LsPrefixBlock {
    LsPrefixBlock {
        multi_topology_id: prefix.multi_topology_id.clone().unwrap_or_default(),
        ospf_route_type: prefix.ospf_route_type,
        ip_reachability: prefix.ip_reachability.clone(),
        tlvs: conf_tlvs(&prefix.unknown),
    }
}

fn non_empty(ids: &[u16]) -> Option<Vec<u16>> {
    (!ids.is_empty()).then(|| ids.to_vec())
}

fn wire_tlvs(tlvs: &[LsTlvEntry]) -> Vec<LsTlv> {
    tlvs.iter().map(wire_tlv).collect()
}

fn wire_tlv(tlv: &LsTlvEntry) -> LsTlv {
    LsTlv {
        tlv_type: tlv.tlv_type,
        value: tlv.value.clone(),
    }
}

fn conf_tlvs(tlvs: &[LsTlv]) -> Vec<LsTlvEntry> {
    tlvs.iter()
        .map(|tlv| LsTlvEntry {
            tlv_type: tlv.tlv_type,
            value: tlv.value.clone(),
        })
        .collect()
}

/// A BGP-LS attribute TLV for a config item.
fn attr_tlv(item: &LsAttrItem) -> LsAttrTlv {
    match item {
        LsAttrItem::NodeFlags(val) => LsAttrTlv::Node(NodeAttrTlv::FlagBits(*val)),
        LsAttrItem::NodeOpaque(val) => LsAttrTlv::Node(NodeAttrTlv::Opaque(val.clone())),
        LsAttrItem::NodeName(val) => LsAttrTlv::Node(NodeAttrTlv::Name(val.clone())),
        LsAttrItem::IsisAreaId(val) => LsAttrTlv::Node(NodeAttrTlv::IsisAreaId(val.clone())),
        LsAttrItem::LocalIpv4RouterId(val) => LsAttrTlv::Node(NodeAttrTlv::Ipv4RouterId(*val)),
        LsAttrItem::LocalIpv6RouterId(val) => LsAttrTlv::Node(NodeAttrTlv::Ipv6RouterId(*val)),
        LsAttrItem::RemoteIpv4RouterId(val) => {
            LsAttrTlv::Link(LinkAttrTlv::Ipv4RouterIdRemote(*val))
        }
        LsAttrItem::RemoteIpv6RouterId(val) => {
            LsAttrTlv::Link(LinkAttrTlv::Ipv6RouterIdRemote(*val))
        }
        LsAttrItem::AdminGroup(val) => LsAttrTlv::Link(LinkAttrTlv::AdminGroup(*val)),
        LsAttrItem::MaxBandwidth(val) => LsAttrTlv::Link(LinkAttrTlv::MaxLinkBw(*val)),
        LsAttrItem::MaxReservableBandwidth(val) => {
            LsAttrTlv::Link(LinkAttrTlv::MaxRsvblLinkBw(*val))
        }
        LsAttrItem::UnreservedBandwidth(val) => LsAttrTlv::Link(LinkAttrTlv::UnreservedBw(*val)),
        LsAttrItem::TeDefaultMetric(val) => LsAttrTlv::Link(LinkAttrTlv::TeDefaultMetric(*val)),
        LsAttrItem::LinkProtection(val) => LsAttrTlv::Link(LinkAttrTlv::LinkProtection(*val)),
        LsAttrItem::MplsProtocolMask(val) => LsAttrTlv::Link(LinkAttrTlv::MplsProtocolMask(*val)),
        LsAttrItem::IgpMetric(val) => LsAttrTlv::Link(LinkAttrTlv::IgpMetric(*val)),
        LsAttrItem::Srlg(val) => LsAttrTlv::Link(LinkAttrTlv::Srlg(val.clone())),
        LsAttrItem::LinkOpaque(val) => LsAttrTlv::Link(LinkAttrTlv::Opaque(val.clone())),
        LsAttrItem::LinkName(val) => LsAttrTlv::Link(LinkAttrTlv::Name(val.clone())),
        LsAttrItem::IgpFlags(val) => LsAttrTlv::Prefix(PrefixAttrTlv::IgpFlags(*val)),
        LsAttrItem::RouteTag(val) => LsAttrTlv::Prefix(PrefixAttrTlv::IgpRouteTag(val.clone())),
        LsAttrItem::ExtendedRouteTag(val) => {
            LsAttrTlv::Prefix(PrefixAttrTlv::IgpExtendedRouteTag(val.clone()))
        }
        LsAttrItem::PrefixMetric(val) => LsAttrTlv::Prefix(PrefixAttrTlv::Metric(*val)),
        LsAttrItem::OspfForwardingAddress(val) => {
            LsAttrTlv::Prefix(PrefixAttrTlv::OspfFwdAddr(*val))
        }
        LsAttrItem::PrefixOpaque(val) => LsAttrTlv::Prefix(PrefixAttrTlv::Opaque(val.clone())),
        LsAttrItem::Tlv(tlv) => LsAttrTlv::Unknown(wire_tlv(tlv)),
    }
}

/// The config item for a BGP-LS attribute TLV. A name that can't be
/// written in the config is kept as a raw TLV.
fn attr_item(tlv: &LsAttrTlv) -> LsAttrItem {
    let raw_name = |tlv_type: LsAttrTlvType, name: &str| {
        LsAttrItem::Tlv(LsTlvEntry {
            tlv_type: tlv_type as u16,
            value: name.as_bytes().to_vec(),
        })
    };
    match tlv {
        LsAttrTlv::Node(node) => match node {
            NodeAttrTlv::FlagBits(val) => LsAttrItem::NodeFlags(*val),
            NodeAttrTlv::Opaque(val) => LsAttrItem::NodeOpaque(val.clone()),
            NodeAttrTlv::Name(val) if is_printable_word(val) => LsAttrItem::NodeName(val.clone()),
            NodeAttrTlv::Name(val) => raw_name(LsAttrTlvType::NodeName, val),
            NodeAttrTlv::IsisAreaId(val) => LsAttrItem::IsisAreaId(val.clone()),
            NodeAttrTlv::Ipv4RouterId(val) => LsAttrItem::LocalIpv4RouterId(*val),
            NodeAttrTlv::Ipv6RouterId(val) => LsAttrItem::LocalIpv6RouterId(*val),
        },
        LsAttrTlv::Link(link) => match link {
            LinkAttrTlv::Ipv4RouterIdLocal(val) => LsAttrItem::LocalIpv4RouterId(*val),
            LinkAttrTlv::Ipv6RouterIdLocal(val) => LsAttrItem::LocalIpv6RouterId(*val),
            LinkAttrTlv::Ipv4RouterIdRemote(val) => LsAttrItem::RemoteIpv4RouterId(*val),
            LinkAttrTlv::Ipv6RouterIdRemote(val) => LsAttrItem::RemoteIpv6RouterId(*val),
            LinkAttrTlv::AdminGroup(val) => LsAttrItem::AdminGroup(*val),
            LinkAttrTlv::MaxLinkBw(val) => LsAttrItem::MaxBandwidth(*val),
            LinkAttrTlv::MaxRsvblLinkBw(val) => LsAttrItem::MaxReservableBandwidth(*val),
            LinkAttrTlv::UnreservedBw(val) => LsAttrItem::UnreservedBandwidth(*val),
            LinkAttrTlv::TeDefaultMetric(val) => LsAttrItem::TeDefaultMetric(*val),
            LinkAttrTlv::LinkProtection(val) => LsAttrItem::LinkProtection(*val),
            LinkAttrTlv::MplsProtocolMask(val) => LsAttrItem::MplsProtocolMask(*val),
            LinkAttrTlv::IgpMetric(val) => LsAttrItem::IgpMetric(*val),
            LinkAttrTlv::Srlg(val) => LsAttrItem::Srlg(val.clone()),
            LinkAttrTlv::Opaque(val) => LsAttrItem::LinkOpaque(val.clone()),
            LinkAttrTlv::Name(val) if is_printable_word(val) => LsAttrItem::LinkName(val.clone()),
            LinkAttrTlv::Name(val) => raw_name(LsAttrTlvType::LinkName, val),
        },
        LsAttrTlv::Prefix(prefix) => match prefix {
            PrefixAttrTlv::IgpFlags(val) => LsAttrItem::IgpFlags(*val),
            PrefixAttrTlv::IgpRouteTag(val) => LsAttrItem::RouteTag(val.clone()),
            PrefixAttrTlv::IgpExtendedRouteTag(val) => LsAttrItem::ExtendedRouteTag(val.clone()),
            PrefixAttrTlv::Metric(val) => LsAttrItem::PrefixMetric(*val),
            PrefixAttrTlv::OspfFwdAddr(val) => LsAttrItem::OspfForwardingAddress(*val),
            PrefixAttrTlv::Opaque(val) => LsAttrItem::PrefixOpaque(val.clone()),
        },
        LsAttrTlv::Unknown(tlv) => LsAttrItem::Tlv(LsTlvEntry {
            tlv_type: tlv.tlv_type,
            value: tlv.value.clone(),
        }),
    }
}

/// An extended community in a form that parses back to the same value.
fn round_trip_ext_comm(value: u64) -> String {
    let text = format_ext_comm(value);
    match parse_ext_comm(&text) {
        Ok(parsed) if parsed == value => text,
        _ => format!("0x{:016x}", value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::comm::NO_EXPORT;
    use crate::bgp::wire::comm_ext::from_encapsulation;
    use crate::bgp::wire::comm_large::LargeCommunity;
    use crate::bgp::wire::rd::RouteDistinguisher;
    use crate::bgp::wire::tunnel::{Tunnel, TunnelEndpoint, IP_IN_IP};
    use crate::conf::bgp::{AddPathSend, MaxPrefixAction, MaxPrefixSetting, TelemetryConfig};
    use crate::conf::lang_bgp::ORIGINATE_LS_EXAMPLE;
    use std::net::Ipv4Addr;
    use thin_vec::thin_vec;
    use AsPathSegmentType::{AsSequence, AsSet};

    #[test]
    fn test_session_effect() {
        fn ipv4_export(policy: &str) -> AfiSafiConfig {
            let mut family = AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast);
            family.export_policy = vec![policy.to_string()];
            family
        }
        const KEEP: SessionEffect = SessionEffect::Live {
            rerun_routes: false,
            route_refresh: false,
        };
        const RERUN: SessionEffect = SessionEffect::Live {
            rerun_routes: true,
            route_refresh: false,
        };
        const REFRESH: SessionEffect = SessionEffect::Live {
            rerun_routes: false,
            route_refresh: true,
        };
        struct TestCase {
            desc: &'static str,
            change: fn(&mut PeerConfig),
            want: SessionEffect,
        }
        let cases = [
            TestCase {
                desc: "name",
                change: |peer| peer.name = "edge1".to_string(),
                want: KEEP,
            },
            TestCase {
                desc: "admin-down",
                change: |peer| peer.admin_down = true,
                want: KEEP,
            },
            TestCase {
                desc: "graceful shutdown",
                change: |peer| peer.graceful_shutdown = true,
                want: RERUN,
            },
            TestCase {
                desc: "next-hop-self",
                change: |peer| peer.next_hop_self = true,
                want: RERUN,
            },
            TestCase {
                desc: "send-rpki-community",
                change: |peer| peer.send_rpki_community = true,
                want: RERUN,
            },
            TestCase {
                desc: "tunnel-encap-send",
                change: |peer| peer.tunnel_encap_send = true,
                want: RERUN,
            },
            TestCase {
                desc: "tunnel-encap-accept",
                change: |peer| peer.tunnel_encap_accept = true,
                want: REFRESH,
            },
            TestCase {
                desc: "enforce-first-as",
                change: |peer| peer.enforce_first_as = false,
                want: SessionEffect::Live {
                    rerun_routes: true,
                    route_refresh: true,
                },
            },
            TestCase {
                desc: "policy on implicit ipv4 unicast",
                change: |peer| peer.afi_safis = vec![ipv4_export("deny")],
                want: RERUN,
            },
            TestCase {
                desc: "rr-client",
                change: |peer| peer.rr_client = true,
                want: SessionEffect::Reset,
            },
            TestCase {
                desc: "remote asn",
                change: |peer| peer.asn = Asn::new(65002),
                want: SessionEffect::Reset,
            },
            TestCase {
                desc: "new family",
                change: |peer| peer.afi_safis = vec![AfiSafiConfig::new(Afi::Ipv6, Safi::Unicast)],
                want: SessionEffect::Reset,
            },
        ];
        let local_asn = Asn::new(65000).unwrap();
        let old = PeerConfig::new(Ipv4Addr::new(10, 0, 0, 1).into(), Asn::new(65001).unwrap());
        for tc in cases {
            let mut new = old.clone();
            (tc.change)(&mut new);
            assert_eq!(
                session_effect(&old, &new, local_asn),
                tc.want,
                "{}",
                tc.desc
            );
        }
    }

    /// A peer changed from `old` to `new`, both starting from a default eBGP
    /// peer.
    #[test]
    fn test_session_effect_same_settings() {
        const IPV4: AfiSafi = AfiSafi {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        };
        const IPV6: AfiSafi = AfiSafi {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        };
        const LIMIT: MaxPrefixSetting = MaxPrefixSetting {
            limit: 100,
            action: MaxPrefixAction::Terminate,
        };
        fn family(afi_safi: AfiSafi, policy: &str) -> AfiSafiConfig {
            let mut family = AfiSafiConfig::new(afi_safi.afi, afi_safi.safi);
            family.export_policy = vec![policy.to_string()];
            family
        }
        fn llgr(families: &[AfiSafi]) -> Option<LlgrConfig> {
            Some(LlgrConfig {
                enabled: true,
                stale_time: None,
                afi_safis: Some(families.to_vec()),
            })
        }
        type Change = fn(&mut PeerConfig);
        const DEFAULT: Change = |_| {};
        const KEEP: SessionEffect = SessionEffect::Live {
            rerun_routes: false,
            route_refresh: false,
        };
        const RERUN: SessionEffect = SessionEffect::Live {
            rerun_routes: true,
            route_refresh: false,
        };
        let cases: [(&str, Change, Change, SessionEffect); 14] = [
            (
                "family order",
                |peer| peer.afi_safis = vec![family(IPV4, "a"), family(IPV6, "b")],
                |peer| peer.afi_safis = vec![family(IPV6, "b"), family(IPV4, "a")],
                KEEP,
            ),
            (
                "family order and policy",
                |peer| peer.afi_safis = vec![family(IPV4, "a"), family(IPV6, "b")],
                |peer| peer.afi_safis = vec![family(IPV6, "a"), family(IPV4, "a")],
                RERUN,
            ),
            (
                "family order and removed family",
                |peer| peer.afi_safis = vec![family(IPV4, "a"), family(IPV6, "b")],
                |peer| peer.afi_safis = vec![family(IPV6, "b")],
                SessionEffect::Reset,
            ),
            (
                "llgr family order",
                |peer| peer.llgr = llgr(&[IPV4, IPV6]),
                |peer| peer.llgr = llgr(&[IPV6, IPV4]),
                KEEP,
            ),
            (
                "removed llgr family",
                |peer| peer.llgr = llgr(&[IPV4, IPV6]),
                |peer| peer.llgr = llgr(&[IPV6]),
                SessionEffect::Reset,
            ),
            (
                "min-route-advertisement-interval-secs 0",
                DEFAULT,
                |peer| peer.min_route_advertisement_interval_secs = Some(0),
                KEEP,
            ),
            (
                "delay-open-time-secs 0",
                DEFAULT,
                |peer| peer.delay_open_time_secs = Some(0),
                KEEP,
            ),
            (
                "delay-open-time-secs 1",
                DEFAULT,
                |peer| peer.delay_open_time_secs = Some(1),
                SessionEffect::Reset,
            ),
            (
                "multihop false on eBGP",
                DEFAULT,
                |peer| peer.multihop = Some(false),
                KEEP,
            ),
            (
                "multihop true on eBGP",
                DEFAULT,
                |peer| peer.multihop = Some(true),
                SessionEffect::Reset,
            ),
            (
                "multihop true on iBGP",
                |peer| peer.asn = Asn::new(65000),
                |peer| {
                    peer.asn = Asn::new(65000);
                    peer.multihop = Some(true);
                },
                KEEP,
            ),
            (
                "multihop false without a remote AS",
                |peer| peer.asn = None,
                |peer| {
                    peer.asn = None;
                    peer.multihop = Some(false);
                },
                SessionEffect::Reset,
            ),
            (
                "family with the peer's add-path-send and max-prefix",
                |peer| peer.max_prefix = Some(LIMIT),
                |peer| {
                    peer.max_prefix = Some(LIMIT);
                    let mut ipv4 = AfiSafiConfig::new(IPV4.afi, IPV4.safi);
                    ipv4.add_path_send = Some(AddPathSend::Disabled);
                    ipv4.max_prefix = Some(LIMIT);
                    peer.afi_safis = vec![ipv4];
                },
                KEEP,
            ),
            (
                "family with its own add-path-send",
                DEFAULT,
                |peer| {
                    let mut ipv4 = AfiSafiConfig::new(IPV4.afi, IPV4.safi);
                    ipv4.add_path_send = Some(AddPathSend::All);
                    peer.afi_safis = vec![ipv4];
                },
                SessionEffect::Reset,
            ),
        ];
        let base = PeerConfig::new(Ipv4Addr::new(10, 0, 0, 1).into(), Asn::new(65001).unwrap());
        for (desc, set_old, set_new, want) in cases {
            let (mut old, mut new) = (base.clone(), base.clone());
            set_old(&mut old);
            set_new(&mut new);
            let local_asn = Asn::new(65000).unwrap();
            assert_eq!(session_effect(&old, &new, local_asn), want, "{desc}");
        }
    }

    fn seg(segment_type: AsPathSegmentType, asns: &[u32]) -> AsPathSegment {
        AsPathSegment {
            segment_type,
            asn_list: asns.iter().map(|asn| Asn::new(*asn).unwrap()).collect(),
        }
    }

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
                namespace: "Ggrt/Bgp".to_string(),
            }),
            prometheus: None,
        });
        assert!(build_telemetry_sink(&config).is_some());
    }

    #[test]
    fn test_originate_round_trip() {
        let nh = NextHopAddr::Ipv6WithLinkLocal(
            "2001:db8::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        );
        let attrs = PathAttrs {
            origin: Origin::EGP,
            as_path: thin_vec![seg(AsSequence, &[65010, 65020]), seg(AsSet, &[65030])],
            local_pref: Some(200),
            med: Some(50),
            atomic_aggregate: true,
            aggregator: Some(Aggregator {
                asn: Asn::new(65001).unwrap(),
                ip_addr: Ipv4Addr::new(1, 1, 1, 1),
            }),
            communities: thin_vec![Community::new(65000, 100), NO_EXPORT],
            extended_communities: thin_vec![
                parse_ext_comm("rt:65000:1").unwrap(),
                0x4304_0000_0000_0001,
            ],
            large_communities: thin_vec![LargeCommunity::new(65000, 1, 2)],
            originator_id: Some(Ipv4Addr::new(1, 1, 1, 1)),
            cluster_list: thin_vec![Ipv4Addr::new(2, 2, 2, 2), Ipv4Addr::new(3, 3, 3, 3)],
            ..PathAttrs::local(nh)
        };
        let local = PathAttrs::local(NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        for (prefix, attrs) in [("2001:db8:1::/48", attrs), ("10.0.0.0/24", local)] {
            let prefix = IpNetwork::from_str(prefix).unwrap();
            let entry = OriginateRoute::from_route(&prefix, &attrs).unwrap();
            assert_eq!(entry.to_route(&[]).unwrap(), (prefix, attrs));
        }
    }

    #[test]
    fn test_originate_tunnel_encap() {
        let config = BgpConfig::from_conf_str(
            "service bgp {
  asn 65001
  router-id 1.1.1.1
  tunnel-set edge {
    tunnel ip-in-ip {
      endpoint 10.0.0.10
    }
    tunnel ip-in-ip {
      endpoint next-hop
    }
  }
  originate 10.0.0.0/24 nexthop 192.168.1.1 ext-community encapsulation:8,rt:65000:1 tunnel-encap edge
}",
        )
        .unwrap();
        let routes = originated_routes(&config);
        let (_, attrs) = &routes[0];
        let tunnels = &attrs.tunnel_encap.as_ref().unwrap().tunnels;
        assert_eq!(
            tunnels,
            &vec![Tunnel::new_ip_in_ip(TunnelEndpoint::Addr(
                "10.0.0.10".parse().unwrap()
            ))]
        );
        // The set's tunnels replace the line's Encapsulation communities
        assert_eq!(
            attrs.extended_communities,
            vec![
                parse_ext_comm("rt:65000:1").unwrap(),
                from_encapsulation(IP_IN_IP),
            ]
        );
        assert!(attrs.partial_attrs.is_empty());
        assert!(
            OriginateRoute::from_route(&IpNetwork::from_str("10.0.0.0/24").unwrap(), attrs)
                .is_err()
        );
    }

    #[test]
    fn test_originate_invalid() {
        let base = OriginateRoute {
            prefix: "10.0.0.0/24".to_string(),
            nexthop: "192.168.1.1".to_string(),
            ..Default::default()
        };
        let cases = vec![
            OriginateRoute {
                prefix: "10.0.0.0/33".to_string(),
                ..base.clone()
            },
            OriginateRoute {
                nexthop: "x".to_string(),
                ..base.clone()
            },
            OriginateRoute {
                link_local: Some("fe80::1".parse().unwrap()),
                ..base.clone()
            },
            OriginateRoute {
                communities: vec!["1:2".to_string(), "65536:1".to_string()],
                ..base.clone()
            },
            OriginateRoute {
                ext_communities: vec!["xx:1:2".to_string()],
                ..base.clone()
            },
            OriginateRoute {
                large_communities: vec!["1:2".to_string()],
                ..base.clone()
            },
            OriginateRoute {
                tunnel_encap: Some("missing".to_string()),
                ..base.clone()
            },
        ];
        for entry in cases {
            assert!(entry.to_route(&[]).is_err(), "{:?}", entry);
        }
        let twice = vec![
            base.clone(),
            OriginateRoute {
                nexthop: "192.168.1.2".to_string(),
                ..base.clone()
            },
        ];
        assert!(validate_originate(&twice, &[]).is_err());
    }

    #[test]
    fn test_originate_ls_round_trip() {
        let config = BgpConfig::from_conf_str(ORIGINATE_LS_EXAMPLE).unwrap();
        assert_eq!(config.originate_ls.len(), 5);
        for entry in &config.originate_ls {
            let (nlri, attrs) = entry.to_route(7).unwrap();
            assert_eq!(nlri.body.as_ref().unwrap().identifier, 7);
            let saved = OriginateLsRoute::from_route(&nlri, &attrs).unwrap();
            assert_eq!(&saved, entry);
            assert_eq!(saved.to_route(7).unwrap(), (nlri, attrs));
        }
        assert!(validate_originate_ls(&config.originate_ls, 0).is_ok());
        let twice = vec![
            config.originate_ls[0].clone(),
            config.originate_ls[0].clone(),
        ];
        assert!(validate_originate_ls(&twice, 0).is_err());
    }

    /// Routes added through the API are saved in the form a peer would
    /// decode, and what the config can't hold is refused.
    #[test]
    fn test_originate_ls_saves_decoded_form_and_refuses_the_rest() {
        let config = BgpConfig::from_conf_str(ORIGINATE_LS_EXAMPLE).unwrap();
        let (link_nlri, link_attrs) = config.originate_ls[1].to_route(0).unwrap();

        // A name the config can't write is kept as a raw TLV.
        let name = "a\"b";
        let attrs = PathAttrs {
            ls_attr: Some(Box::new(build_ls_attr(vec![LsAttrTlv::Link(
                LinkAttrTlv::Name(name.to_string()),
            )]))),
            ..link_attrs.clone()
        };
        let entry = OriginateLsRoute::from_route(&link_nlri, &attrs).unwrap();
        assert_eq!(
            entry.attribute,
            Some(vec![LsAttrItem::Tlv(LsTlvEntry {
                tlv_type: LsAttrTlvType::LinkName as u16,
                value: name.as_bytes().to_vec(),
            })])
        );
        assert_eq!(entry.to_route(0).unwrap().1, attrs);

        // Identifiers are replaced and a lone link ID is dropped, as on the wire.
        let mut nlri = link_nlri.clone();
        let body = nlri.body.as_mut().unwrap();
        body.identifier = 9;
        if let LsDescriptors::Link {
            link_descriptors, ..
        } = &mut body.descriptors
        {
            link_descriptors.link_remote_id = None;
        }
        let entry = OriginateLsRoute::from_route(&nlri, &link_attrs).unwrap();
        assert_eq!(entry.link.ids, None);

        let opaque = LsNlri {
            body: None,
            ..link_nlri.clone()
        };
        let vpn = LsNlri {
            route_distinguisher: Some(RouteDistinguisher::default()),
            ..link_nlri.clone()
        };
        let with_med = PathAttrs {
            med: Some(1),
            ..link_attrs.clone()
        };
        for (nlri, attrs) in [
            (&opaque, &link_attrs),
            (&vpn, &link_attrs),
            (&link_nlri, &with_med),
        ] {
            assert!(OriginateLsRoute::from_route(nlri, attrs).is_err());
        }

        // A known TLV with a bad length doesn't make a valid attribute.
        let bad = OriginateLsRoute {
            attribute: Some(vec![LsAttrItem::Tlv(LsTlvEntry {
                tlv_type: LsAttrTlvType::IgpMetric as u16,
                value: vec![0; 4],
            })]),
            ..config.originate_ls[1].clone()
        };
        assert!(bad.to_route(0).is_err());
    }
}
