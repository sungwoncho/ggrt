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

//! Routes received from a peer: checks, import policy and prefix limits.

use super::krib::Krib;
use super::{AdminState, BgpServer, BmpOp, PeerInfo};
use crate::bgp::log::{info, warn};
use crate::bgp::peer::{BgpState, PeerDownReason, PeerOp};
use crate::bgp::policy::{AfiSafiPolicies, PolicyResult};
use crate::bgp::rpki::vrp::{RpkiValidation, Vrp, VrpTable};
use crate::bgp::table::{
    filter_and_mark_llgr_stale, ImportDecision, Interned, Path, PathAttrs, PendingRoute,
    RouteDelta, RouteKey, RouteSource, SessionType, DEFAULT_LOCAL_PREF,
};
use crate::bgp::wire::comm;
use crate::bgp::wire::comm_ext::{is_rpki_state_comm, rpki_state_comm_value};
use crate::bgp::wire::mp::AfiSafi;
use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};
use crate::bgp::wire::msg_update::NextHopAddr;
use crate::conf::bgp::{Asn, MaxPrefixAction, MaxPrefixSetting};
use crate::net::IpNetwork;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

/// Drop announcements in AFI/SAFIs not negotiated with the peer.
fn drop_unnegotiated_routes(
    peer_ip: IpAddr,
    routes: &mut Vec<PendingRoute>,
    negotiated: &HashSet<AfiSafi>,
) {
    if negotiated.is_empty() {
        return;
    }
    let mut dropped = HashSet::new();
    routes.retain(|route| match route {
        PendingRoute::Announce(route_path) if !negotiated.contains(&route_path.key.afi_safi()) => {
            dropped.insert(route_path.key.afi_safi());
            false
        }
        _ => true,
    });
    for afi_safi in dropped {
        warn!(%peer_ip, %afi_safi, "ignoring routes for non-negotiated AFI/SAFI");
    }
}

/// RFC 4271 Section 6.3: Check first AS in path matches peer ASN. The path
/// already has AS4_PATH merged (RFC 6793 Section 4.2.3). An empty path fails.
fn check_first_as(path: &Path, peer_asn: Asn, peer_ip: IpAddr) -> bool {
    let leftmost_as = path
        .as_path()
        .first()
        .and_then(|segment| segment.asn_list.first());
    let Some(&leftmost_as) = leftmost_as else {
        warn!(
            %peer_ip,
            %peer_asn,
            "AS_PATH is empty, treat-as-withdraw per RFC 7606"
        );
        return false;
    };
    if leftmost_as != peer_asn {
        warn!(
            %peer_ip,
            %leftmost_as,
            %peer_asn,
            "AS_PATH first AS does not match peer AS, treat-as-withdraw per RFC 7606"
        );
        return false;
    }
    true
}

/// What we need to know about a peer to import its routes.
struct PeerImportContext {
    peer_ip: IpAddr,
    peer_asn: Asn,
    local_asn: Asn,
    local_addr: Option<IpAddr>,
    local_bgp_id: Ipv4Addr,
    cluster_id: Ipv4Addr,
    enforce_first_as: bool,
}

impl PeerImportContext {
    fn is_ebgp(&self) -> bool {
        SessionType::new(self.local_asn, self.peer_asn) == SessionType::Ebgp
    }

    fn is_invalid(&self, path: &Path) -> bool {
        let is_ebgp = self.is_ebgp();
        (is_ebgp && self.enforce_first_as && !check_first_as(path, self.peer_asn, self.peer_ip))
            || is_nh_local(path, self.local_addr)
            || has_as_path_loop(path, self.local_asn)
            || (!is_ebgp && has_route_reflector_loop(path, self.local_bgp_id, self.cluster_id))
    }

    /// If the peer is eBGP, drop the attributes that are only for iBGP, and set
    /// LOCAL_PREF to 0 for GRACEFUL_SHUTDOWN (RFC 4456, RFC 8097, RFC 8326).
    fn apply_rules(&self, path: &mut Arc<Path>) {
        if !self.is_ebgp() {
            return;
        }
        let attrs = &path.attrs;
        let graceful_shutdown = attrs.communities.contains(&comm::GRACEFUL_SHUTDOWN);
        let needs_change = attrs.originator_id.is_some()
            || !attrs.cluster_list.is_empty()
            || attrs
                .extended_communities
                .iter()
                .any(|ec| is_rpki_state_comm(*ec))
            || (graceful_shutdown && attrs.local_pref != Some(0));
        if needs_change {
            Arc::make_mut(path).update_attrs(|attrs| {
                attrs.originator_id = None;
                attrs.cluster_list.clear();
                attrs
                    .extended_communities
                    .retain(|ec| !is_rpki_state_comm(*ec));
                if graceful_shutdown {
                    attrs.local_pref = Some(0);
                }
            });
        }
    }
}

/// Turn announcements whose path fails `is_invalid` into withdrawals. A batch
/// can hold several UPDATEs, so each attribute set (shared by one UPDATE's
/// NLRI) is checked once.
fn withdraw_invalid_routes(routes: &mut [PendingRoute], is_invalid: impl Fn(&Path) -> bool) {
    let mut verdicts: HashMap<*const PathAttrs, bool> = HashMap::new();
    for route in routes.iter_mut() {
        let PendingRoute::Announce(route_path) = route else {
            continue;
        };
        let invalid = *verdicts
            .entry(Interned::as_ptr(&route_path.path.attrs))
            .or_insert_with(|| is_invalid(&route_path.path));
        if invalid {
            *route =
                PendingRoute::Withdraw((route_path.key.clone(), route_path.path.remote_path_id));
        }
    }
}

/// RFC 4271 5.1.3a: NEXT_HOP must not be local address.
fn is_nh_local(path: &Path, local_addr: Option<IpAddr>) -> bool {
    let Some(local_ip) = local_addr else {
        return false;
    };
    match (&path.attrs.next_hop, local_ip) {
        (NextHopAddr::Ipv4(nh), IpAddr::V4(local)) => nh == &local,
        (NextHopAddr::Ipv6(nh), IpAddr::V6(local)) => nh == &local,
        _ => false,
    }
}

/// RFC 4271 9.1.2: AS_PATH must not contain local ASN.
fn has_as_path_loop(path: &Path, local_asn: Asn) -> bool {
    path.as_path()
        .iter()
        .any(|seg| seg.asn_list.contains(&local_asn))
}

/// RFC 4456 Section 8: Check for route reflector loop.
fn has_route_reflector_loop(path: &Path, local_bgp_id: Ipv4Addr, cluster_id: Ipv4Addr) -> bool {
    if path.originator_id() == Some(local_bgp_id) {
        return true;
    }
    path.cluster_list().contains(&cluster_id)
}

/// RFC 8097 Section 2: for a path learned over iBGP, drop origin validation
/// state communities whose value is above 2 and return the greatest remaining
/// state. Other sources never carry a usable state community.
fn take_rpki_state_comm(path: &mut Path) -> Option<RpkiValidation> {
    if !matches!(path.source(), RouteSource::Ibgp { .. }) {
        return None;
    }
    let invalid_value =
        |ec: &u64| is_rpki_state_comm(*ec) && rpki_state_comm_value(*ec) > RpkiValidation::INVALID;
    if path.ext_comms().iter().any(invalid_value) {
        warn!(source = ?path.source(), "discarding RPKI state community with undefined value");
        path.update_attrs(|attrs| attrs.extended_communities.retain(|ec| !invalid_value(ec)));
    }
    path.ext_comms()
        .iter()
        .filter(|ec| is_rpki_state_comm(**ec))
        .map(|ec| rpki_state_comm_value(*ec))
        .max()
        .map(|v| match v {
            RpkiValidation::VALID => RpkiValidation::Valid,
            RpkiValidation::NOT_FOUND => RpkiValidation::NotFound,
            _ => RpkiValidation::Invalid,
        })
}

/// Shared import policy evaluation: stamp RPKI validation state, run the
/// import policies for the route's AFI/SAFI, then set default LOCAL_PREF.
fn apply_import(
    vrp_table: &VrpTable,
    local_asn: Asn,
    import_policies: &AfiSafiPolicies,
    route_key: &RouteKey,
    path: &mut Path,
) -> bool {
    if let RouteKey::Prefix(prefix) = route_key {
        let from_comm = take_rpki_state_comm(path);
        path.rpki_state = if vrp_table.is_empty() {
            // RFC 8097 Section 2: without local validation data, derive the state
            // from the community received over iBGP.
            from_comm.unwrap_or_default()
        } else {
            let origin = path.origin_as().unwrap_or(local_asn.get());
            vrp_table.validate(*prefix, origin)
        };
    }
    let policies = import_policies
        .get(&route_key.afi_safi())
        .map(|v| v.as_slice())
        .unwrap_or(&[]);
    let mut accepted = false;
    for policy in policies {
        match policy.evaluate(route_key, path) {
            PolicyResult::Accept => {
                accepted = true;
                break;
            }
            PolicyResult::Reject => break,
            PolicyResult::Continue => continue,
        }
    }
    // Defaulted after policy, only for routes that still have none.
    if path.attrs.local_pref.is_none() {
        path.update_attrs(|attrs| attrs.local_pref = Some(DEFAULT_LOCAL_PREF));
    }
    accepted
}

/// Import policy, LLGR and the next hop check for a path we already have.
fn reimport_path(
    peer: &PeerInfo,
    vrp_table: &VrpTable,
    krib: &Krib,
    local_asn: Asn,
    route_key: &RouteKey,
    path: &mut Path,
) -> ImportDecision {
    if !apply_import(vrp_table, local_asn, &peer.import_policies, route_key, path) {
        return ImportDecision::Reject;
    }
    // RFC 9494 Section 4.2
    let in_llgr = path.stale && peer.llgr_timers.contains(&route_key.afi_safi());
    if in_llgr && !filter_and_mark_llgr_stale(path) {
        return ImportDecision::Reject;
    }
    krib.import_decision(peer.last_iface, route_key, path)
}

impl BgpServer {
    /// Server-initiated session teardown for max-prefix exceeded.
    /// Server owns all state; peer just sends the NOTIFICATION and closes TCP.
    async fn handle_max_prefix_terminate(&mut self, peer_ip: IpAddr) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };

        // Extract peer_op_tx and BMP info before mutating
        let peer_op_tx = peer.established_peer_op_tx().cloned();
        let bmp_info = peer
            .established_conn()
            .and_then(|c| match (c.asn, c.bgp_id) {
                (Some(asn), Some(bgp_id)) => Some((asn, bgp_id, peer.supports_4byte_asn())),
                _ => None,
            });

        // Server handles all state cleanup
        peer.admin_state = AdminState::PrefixLimitReached;
        self.rib.clear_adj_out(peer_ip);
        // PeerDown is sent below, not again when the peer reports the disconnect
        peer.bmp_session = None;

        // Reset session state to Idle
        if peer.conn.state == BgpState::Established {
            peer.conn.reset();
        }

        // Tell peer to send NOTIFICATION and close TCP
        if let Some(tx) = peer_op_tx {
            let _ = tx.send(PeerOp::AutomaticStop(CeaseSubcode::MaxPrefixesReached));
        }

        // Remove the peer's routes and propagate withdrawals
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.gr_stale_afi_safis.clear();
        }
        let delta = self.rib.remove_peer(peer_ip);
        self.apply_delta(delta).await;

        // BMP PeerDown
        if let Some((peer_as, peer_bgp_id, use_4byte_asn)) = bmp_info {
            self.broadcast_bmp(BmpOp::PeerDown {
                peer_ip,
                peer_as,
                peer_bgp_id,
                reason: PeerDownReason::LocalNotification(NotificationMessage::new(
                    BgpError::Cease(CeaseSubcode::MaxPrefixesReached),
                    vec![],
                )),
                use_4byte_asn,
            });
        }

        info!(%peer_ip, "max prefix terminate: session torn down");
    }

    /// Process a peer UPDATE on the server: validate AFI/SAFIs, treat-as-withdraw
    /// routes that fail a check, store in adj-rib-in, enforce max-prefix, then
    /// apply the routes.
    pub(super) async fn handle_peer_update(
        &mut self,
        peer_ip: IpAddr,
        mut routes: Vec<PendingRoute>,
    ) {
        let Some(ctx) = self.import_context(peer_ip) else {
            return;
        };
        let Some(peer) = self.peers.get(&peer_ip) else {
            return;
        };
        let Some(conn) = peer.established_conn() else {
            return;
        };
        let negotiated_afi_safis = conn
            .capabilities
            .as_ref()
            .map(|c| c.multiprotocol.clone())
            .unwrap_or_default();
        let bmp_peer = (conn.asn, conn.bgp_id);

        // AFI/SAFI validation (RFC 4760 Section 7)
        drop_unnegotiated_routes(peer_ip, &mut routes, &negotiated_afi_safis);

        let max_prefix = self.max_prefix_settings(peer_ip, &routes);
        // Treat-as-withdraw routes that fail a check, so they neither stay in
        // adj-rib-in nor count toward max-prefix
        withdraw_invalid_routes(&mut routes, |path| ctx.is_invalid(path));

        let (delta, over_limit) = self.import_update(peer_ip, &mut routes, &ctx, &max_prefix);
        // Before max-prefix: closing the session only withdraws routes that are
        // still in the Loc-RIB
        self.apply_delta(delta).await;
        if self
            .enforce_max_prefix(peer_ip, &over_limit, &max_prefix)
            .await
        {
            return;
        }

        info!(%peer_ip, "UPDATE processing complete");

        // BMP route monitoring (uses validated routes, not pre-validation snapshot)
        if let (Some(asn), Some(bgp_id)) = bmp_peer {
            let (bmp_announced, bmp_withdrawn) = PendingRoute::split(&routes);
            self.send_bmp_route_monitoring(peer_ip, asn, bgp_id, &bmp_withdrawn, &bmp_announced);
        }
    }

    /// The max-prefix setting of each family in `routes`: its own, or else the
    /// peer's.
    fn max_prefix_settings(
        &self,
        peer_ip: IpAddr,
        routes: &[PendingRoute],
    ) -> HashMap<AfiSafi, MaxPrefixSetting> {
        let Some(peer_cfg) = self.config.find_peer(peer_ip) else {
            return HashMap::new();
        };
        let families: HashSet<AfiSafi> = routes
            .iter()
            .map(|route| route.route_key().afi_safi())
            .collect();
        families
            .into_iter()
            .filter_map(|family| Some((family, peer_cfg.effective_max_prefix(&family)?)))
            .collect()
    }

    /// Log the families over their limit, and terminate the session if
    /// configured to. Returns true if it was terminated.
    async fn enforce_max_prefix(
        &mut self,
        peer_ip: IpAddr,
        over_limit: &HashSet<AfiSafi>,
        max_prefix: &HashMap<AfiSafi, MaxPrefixSetting>,
    ) -> bool {
        let allow_automatic_stop = self
            .config
            .find_peer(peer_ip)
            .is_some_and(|peer_cfg| peer_cfg.allow_automatic_stop);
        for family in over_limit {
            let Some(setting) = max_prefix.get(family) else {
                continue;
            };
            warn!(%peer_ip, %family, limit = setting.limit, "max prefix limit exceeded");
            if matches!(setting.action, MaxPrefixAction::Terminate) && allow_automatic_stop {
                self.handle_max_prefix_terminate(peer_ip).await;
                return true;
            }
            warn!(%peer_ip, %family, "discarding new prefixes over the limit");
        }
        false
    }

    /// Store routes in adj-rib-in in arrival order (RFC 4271 Section 3.2:
    /// "unprocessed"), then apply the eBGP rules, import policy and the next
    /// hop check. Routes that are rejected stay in adj-rib-in only.
    /// Returns the delta and the families over their limit.
    fn import_update(
        &mut self,
        peer_ip: IpAddr,
        routes: &mut Vec<PendingRoute>,
        ctx: &PeerImportContext,
        max_prefix: &HashMap<AfiSafi, MaxPrefixSetting>,
    ) -> (RouteDelta, HashSet<AfiSafi>) {
        let limits: HashMap<AfiSafi, usize> = max_prefix
            .iter()
            .map(|(family, setting)| (*family, setting.limit as usize))
            .collect();
        self.track_announced(peer_ip, routes);
        let Some(peer) = self.peers.get(&peer_ip) else {
            return (RouteDelta::new(), HashSet::new());
        };
        let iface = self.session_iface(peer_ip);
        let local_asn = self.config.asn;
        let vrp_table = &self.vrp_table;
        let krib = &self.krib;
        self.rib.apply_update(
            peer_ip,
            routes,
            &limits,
            |routes| {
                for route in routes {
                    if let PendingRoute::Announce(route_path) = route {
                        ctx.apply_rules(&mut route_path.path);
                    }
                }
            },
            |route_key, path| {
                if !apply_import(vrp_table, local_asn, &peer.import_policies, route_key, path) {
                    return ImportDecision::Reject;
                }
                krib.import_decision(iface, route_key, path)
            },
        )
    }

    /// Handle VRP table update from RtrManager. Apply diff to VrpTable and
    /// re-run import policy on the adj-rib-in routes the changed VRPs cover.
    pub(super) async fn handle_vrp_update(&mut self, added: Vec<Vrp>, removed: Vec<Vrp>) {
        info!(
            added = added.len(),
            removed = removed.len(),
            "applying VRP update"
        );

        self.vrp_table.add(&added);
        self.vrp_table.remove(&removed);

        // Includes routes import policy rejected, e.g. as Invalid.
        let affected: HashSet<IpNetwork> = added
            .iter()
            .chain(&removed)
            .flat_map(|vrp| self.rib.subtree(&vrp.prefix))
            .collect();
        if affected.is_empty() {
            return;
        }

        info!(
            affected_prefixes = affected.len(),
            "re-evaluating routes after VRP change"
        );

        let keys: Vec<RouteKey> = affected.into_iter().map(RouteKey::Prefix).collect();
        let delta = self.reevaluate_routes(Some(&keys));
        if delta.has_changes() {
            self.apply_delta(delta).await;
        }
    }

    /// Run import again on the routes we have from `peer_ips`: only those at
    /// `keys`, or all of them if None.
    pub(super) fn reapply_import_policy(
        &mut self,
        peer_ips: &[IpAddr],
        keys: Option<&[RouteKey]>,
    ) -> RouteDelta {
        // A peer that never had a session has no context, and no routes.
        let contexts: HashMap<IpAddr, PeerImportContext> = peer_ips
            .iter()
            .filter_map(|peer_ip| Some((*peer_ip, self.import_context(*peer_ip)?)))
            .collect();
        let local_asn = self.config.asn;
        let peers = &self.peers;
        let vrp_table = &self.vrp_table;
        let krib = &self.krib;
        // adj-rib-in holds paths as received: repeat the UPDATE-time checks.
        self.rib
            .reimport(peer_ips, keys, |peer_ip, route_key, path| {
                let (Some(ctx), Some(peer)) = (contexts.get(&peer_ip), peers.get(&peer_ip)) else {
                    return ImportDecision::Reject;
                };
                if ctx.is_invalid(path) {
                    return ImportDecision::Reject;
                }
                ctx.apply_rules(path);
                reimport_path(
                    peer,
                    vrp_table,
                    krib,
                    local_asn,
                    route_key,
                    Arc::make_mut(path),
                )
            })
    }

    /// Re-run import policy on every peer's adj-rib-in, on the routes at
    /// `keys` or on all of them.
    pub(super) fn reevaluate_routes(&mut self, keys: Option<&[RouteKey]>) -> RouteDelta {
        let peer_ips: Vec<IpAddr> = self.peers.keys().copied().collect();
        self.reapply_import_policy(&peer_ips, keys)
    }

    /// Context for the peer's last established session, None if
    /// it never had one.
    fn import_context(&self, peer_ip: IpAddr) -> Option<PeerImportContext> {
        let session = self.peers.get(&peer_ip)?.last_session?;
        let peer_cfg = self.config.find_peer(peer_ip).cloned().unwrap_or_default();
        Some(PeerImportContext {
            peer_ip,
            peer_asn: session.asn,
            local_asn: self.config.asn,
            local_addr: session.local_addr,
            local_bgp_id: self.config.router_id,
            cluster_id: self.config.cluster_id(),
            enforce_first_as: peer_cfg.enforce_first_as,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::server::test_helpers::{announce, peer_ip};

    #[test]
    fn test_withdraw_invalid_routes() {
        // The announced path has AS_PATH 100 200 and next hop 192.0.2.1.
        let ctx = |local_asn, peer_asn| PeerImportContext {
            peer_ip: peer_ip(),
            peer_asn,
            local_asn,
            local_addr: None,
            local_bgp_id: Ipv4Addr::new(1, 1, 1, 1),
            cluster_id: Ipv4Addr::new(2, 2, 2, 2),
            enforce_first_as: true,
        };
        let no_change: fn(&mut PathAttrs) = |_| {};
        let own_originator: fn(&mut PathAttrs) =
            |attrs| attrs.originator_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        let own_cluster: fn(&mut PathAttrs) =
            |attrs| attrs.cluster_list.push(Ipv4Addr::new(2, 2, 2, 2));
        let own_addr = PeerImportContext {
            local_addr: Some("192.0.2.1".parse().unwrap()),
            ..ctx(Asn::new(65000).unwrap(), Asn::new(100).unwrap())
        };
        let any_first_as = PeerImportContext {
            enforce_first_as: false,
            ..ctx(Asn::new(65000).unwrap(), Asn::new(300).unwrap())
        };

        // (name, ctx, change to the path, whether it is withdrawn)
        let cases = [
            (
                "valid eBGP",
                ctx(Asn::new(65000).unwrap(), Asn::new(100).unwrap()),
                no_change,
                false,
            ),
            (
                "wrong first AS",
                ctx(Asn::new(65000).unwrap(), Asn::new(300).unwrap()),
                no_change,
                true,
            ),
            ("first AS not enforced", any_first_as, no_change, false),
            (
                "our AS in the path",
                ctx(Asn::new(200).unwrap(), Asn::new(100).unwrap()),
                no_change,
                true,
            ),
            ("our address as next hop", own_addr, no_change, true),
            (
                "valid iBGP",
                ctx(Asn::new(65000).unwrap(), Asn::new(65000).unwrap()),
                no_change,
                false,
            ),
            (
                "our originator ID",
                ctx(Asn::new(65000).unwrap(), Asn::new(65000).unwrap()),
                own_originator,
                true,
            ),
            (
                "our cluster ID",
                ctx(Asn::new(65000).unwrap(), Asn::new(65000).unwrap()),
                own_cluster,
                true,
            ),
            (
                "eBGP originator ID",
                ctx(Asn::new(65000).unwrap(), Asn::new(100).unwrap()),
                own_originator,
                false,
            ),
        ];
        for (name, ctx, change, withdrawn) in cases {
            let mut routes = [announce("10.1.0.0/24")];
            if let PendingRoute::Announce(route_path) = &mut routes[0] {
                Arc::make_mut(&mut route_path.path).update_attrs(change);
            }
            withdraw_invalid_routes(&mut routes, |path| ctx.is_invalid(path));
            let is_withdrawn = matches!(routes[0], PendingRoute::Withdraw(_));
            assert_eq!(is_withdrawn, withdrawn, "{name}");
        }
    }
}
