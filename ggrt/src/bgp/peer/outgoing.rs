// Copyright 2025 bgpgg Authors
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

//! Route propagation logic for BGP UPDATE messages

use super::outgoing_attrs::{build_export_attrs, own_asn_to_prepend, set_export_defaults};
use crate::bgp::log::{error, info};
use crate::bgp::peer::{PeerCapabilities, PeerOp, SessionNum, SessionType};
use crate::bgp::policy::{AfiSafiPolicies, PolicyResult};
use crate::bgp::table::rib_loc::LocRib;
use crate::bgp::table::{
    withdrawal_updates, AdjRibOut, Interned, Path, PathAttrs, RouteDelta, RouteKey, RoutePath,
    Withdrawal,
};
use crate::bgp::wire::comm::{self, Community};
use crate::bgp::wire::evpn_nlri::EvpnNlri;
use crate::bgp::wire::ls_nlri::LsNlri;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg::{AfiSafiMask, Message, MessageFormat, MAX_MESSAGE_SIZE};
use crate::bgp::wire::msg_update::UpdateMessage;
use crate::bgp::wire::msg_update_types::{
    NextHopAddr, PathId, NO_ADVERTISE, NO_EXPORT, NO_EXPORT_SUBCONFED,
};
use crate::conf::bgp::Asn;
use crate::net::IpNetwork;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::mpsc;

/// A batch of route announcements sharing the same AFI and path attributes.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq))]
pub struct AnnouncementBatch {
    pub afi_safi: AfiSafi,
    pub path: Arc<Path>,
    pub keys: Vec<RouteKey>,
}

impl AnnouncementBatch {
    /// Build UPDATEs from this batch, split to fit MAX_MESSAGE_SIZE.
    pub fn to_updates(&self, format: MessageFormat) -> Vec<UpdateMessage> {
        match self.afi_safi.afi {
            Afi::Ipv4 | Afi::Ipv6 => {
                let prefixes: Vec<IpNetwork> = self
                    .keys
                    .iter()
                    .filter_map(|k| match k {
                        RouteKey::Prefix(p) => Some(*p),
                        _ => None,
                    })
                    .collect();
                UpdateMessage::new_announces(&self.path, prefixes, format)
            }
            Afi::L2vpn => {
                let evpn_attrs = self
                    .path
                    .attrs
                    .evpn_attrs
                    .as_deref()
                    .cloned()
                    .unwrap_or_default();
                let evpn_nlri: Vec<EvpnNlri> = self
                    .keys
                    .iter()
                    .filter_map(|k| match k {
                        RouteKey::Evpn(nlri) => Some(nlri.with_attrs(&evpn_attrs)),
                        _ => None,
                    })
                    .collect();
                UpdateMessage::new_evpn_announces(&self.path, evpn_nlri, format)
            }
            Afi::LinkState => {
                let ls_nlri: Vec<LsNlri> = self
                    .keys
                    .iter()
                    .filter_map(|k| match k {
                        RouteKey::LinkState(nlri) => Some((**nlri).clone()),
                        _ => None,
                    })
                    .collect();
                UpdateMessage::new_ls_announces(&self.path, ls_nlri, self.afi_safi, format)
            }
        }
    }
}

/// Bundles per-peer parameters needed for route export
pub struct PeerExportContext<'a> {
    pub peer_addr: IpAddr,
    pub peer_op_tx: &'a mpsc::UnboundedSender<PeerOp>,
    /// Peer session the UPDATEs are for.
    pub session_num: SessionNum,
    pub local_asn: Asn,
    pub peer_asn: Asn,
    /// Our addresses for NEXT_HOP, one per family
    pub local_ipv4: Option<Ipv4Addr>,
    pub local_ipv6: Option<Ipv6Addr>,
    /// RFC 2545: local link-local IPv6 for 32-byte next-hop in MP_REACH_NLRI
    pub local_link_local: Option<Ipv6Addr>,
    /// Vec already includes RFC 8212 fallback (eBGP deny-all, iBGP accept-all).
    pub export_policies: &'a AfiSafiPolicies,
    pub rr_client: bool,
    pub rs_client: bool,
    pub cluster_id: Ipv4Addr,
    pub send_format: MessageFormat,
    pub negotiated_afi_safis: &'a HashSet<AfiSafi>,
    pub next_hop_self: bool,
    /// RFC 8326: tag exported routes with GRACEFUL_SHUTDOWN community (65535:0).
    pub graceful_shutdown: bool,
    /// Negotiated capabilities for this peer
    pub capabilities: &'a PeerCapabilities,
    /// RFC 8097: attach RPKI state extended community on export
    pub send_rpki_community: bool,
    /// Send the Tunnel Encapsulation attribute, and the Encapsulation and
    /// Router's MAC extended communities.
    pub tunnel_encap_send: bool,
}

impl<'a> PeerExportContext<'a> {
    /// Returns AFI/SAFIs to propagate. Falls back to IPv4/Unicast if no multiprotocol
    /// capabilities were negotiated (RFC 4760).
    pub(super) fn is_ebgp(&self) -> bool {
        SessionType::new(self.local_asn, self.peer_asn) == SessionType::Ebgp
    }

    /// Our address as next hop: the route's family if we have one, else the
    /// other. With extended next hop over an IPv6 session, IPv4 routes use
    /// IPv6 (RFC 8950).
    pub(super) fn local_nh(&self, ipv6_route: bool, ipv6_for_ipv4: bool) -> IpAddr {
        let ipv4 = self.local_ipv4.map(IpAddr::V4);
        let ipv6 = self.local_ipv6.map(IpAddr::V6);
        let (preferred, other) = if ipv6_route || (ipv6_for_ipv4 && self.is_ipv6_session()) {
            (ipv6, ipv4)
        } else {
            (ipv4, ipv6)
        };
        preferred
            .or(other)
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    /// Whether next-hop-self sets NEXT_HOP to the session's local address for
    /// this path.
    /// RFC 4456 Section 10: an RR SHOULD NOT modify NEXT_HOP when it reflects a
    /// route. iBGP-learned routes go to iBGP peers only when reflected (RFC 4271
    /// Section 9.2).
    pub(super) fn is_ipv6_session(&self) -> bool {
        self.peer_addr.to_canonical().is_ipv6()
    }

    pub(super) fn is_next_hop_self(&self, path: &Path) -> bool {
        self.next_hop_self && !path.source().is_ibgp()
    }

    pub(super) fn is_ibgp(&self) -> bool {
        SessionType::new(self.local_asn, self.peer_asn) == SessionType::Ibgp
    }

    fn afi_safis(&self) -> Vec<AfiSafi> {
        if self.negotiated_afi_safis.is_empty() {
            vec![AfiSafi::new(Afi::Ipv4, Safi::Unicast)]
        } else {
            self.negotiated_afi_safis.iter().copied().collect()
        }
    }
}

/// Check if a path should be exported to a peer (pre-policy filtering).
fn should_export_to_peer(path: &Path, ctx: &PeerExportContext) -> bool {
    // RFC 4456: iBGP reflection requires at least one RR client
    if ctx.is_ibgp() && path.source().is_ibgp() && !path.source().is_rr_client() && !ctx.rr_client {
        return false;
    }

    // Don't send a path back to the peer it was learned from
    if path.source().peer_ip() == Some(ctx.peer_addr) {
        return false;
    }

    // RFC 1997: NO_ADVERTISE, NO_EXPORT, NO_EXPORT_SUBCONFED
    if should_filter_by_comm(path.comms(), ctx.local_asn, ctx.peer_asn) {
        return false;
    }

    // RFC 9494 Section 4.3: LLGR_STALE routes SHOULD NOT be advertised to a peer
    // from which LLGR capability was not received.
    if path.comms().contains(&comm::LLGR_STALE) && ctx.capabilities.llgr.is_none() {
        return false;
    }

    true
}

/// Check if a route should be filtered based on well-known communities
/// RFC 1997 Section 3: Well-known communities
fn should_filter_by_comm(comms: &[Community], local_asn: Asn, peer_asn: Asn) -> bool {
    if comms.contains(&NO_ADVERTISE) {
        return true;
    }

    let is_ebgp = local_asn != peer_asn;

    is_ebgp && (comms.contains(&NO_EXPORT) || comms.contains(&NO_EXPORT_SUBCONFED))
}

/// Send withdrawal messages to a peer, one or more UPDATEs per family.
fn send_withdrawals(ctx: &PeerExportContext, withdrawn: Vec<Withdrawal>, format: MessageFormat) {
    let count = withdrawn.len();
    let updates = withdrawal_updates(&withdrawn, format);
    let mut sent = 0;
    for update in updates {
        if let Err(e) = ctx.peer_op_tx.send(PeerOp::SendUpdate {
            session_num: ctx.session_num,
            update: update.serialize(),
        }) {
            error!(peer_addr = %ctx.peer_addr, error = %e, "failed to send withdrawals to peer");
            return;
        }
        sent += 1;
    }
    if sent > 0 {
        info!(count, updates = sent, peer_addr = %ctx.peer_addr, "propagated withdrawals to peer");
    }
}

/// Batching key: AFI/SAFI + path attributes + the path ID sent on the wire.
/// AFI/SAFI ensures different families never share a batch (RFC 4271 Section 6.3).
/// The path ID is None unless ADD-PATH send is on for the family, so paths
/// with the same attributes share UPDATEs (RFC 7911 Section 3).
type BatchingKey = (AfiSafi, Interned<PathAttrs>, Option<PathId>);

/// Group announcements by path attributes to enable batching
/// Returns a vector of batches, where each batch contains a path and all prefixes sharing those attributes
pub(crate) fn batch_announcements(
    to_announce: &[RoutePath],
    add_path: &AfiSafiMask,
) -> Vec<AnnouncementBatch> {
    let mut batches: HashMap<BatchingKey, AnnouncementBatch> = HashMap::new();

    for RoutePath { key, path } in to_announce {
        let afi_safi = key.afi_safi();
        let path_id = path.path_id_for(add_path, &afi_safi);
        let batch_key = (afi_safi, path.attrs.clone(), path_id);
        let batch = batches
            .entry(batch_key)
            .or_insert_with(|| AnnouncementBatch {
                afi_safi,
                path: Arc::clone(path),
                keys: Vec::new(),
            });
        batch.keys.push(key.clone());
    }

    batches.into_values().collect()
}

/// Apply per-prefix export filtering and attribute transformation for a peer.
/// Returns None if the path should be filtered (RR rules, source-peer, community, policy).
fn compute_export_path(
    route_key: &RouteKey,
    path: &Arc<Path>,
    ctx: &PeerExportContext,
) -> Option<Path> {
    if !should_export_to_peer(path, ctx) {
        return None;
    }

    let own_asn = own_asn_to_prepend(path, ctx);
    let mut exported = Path::clone(path);
    set_export_defaults(&mut exported, ctx, route_key);
    let policies = ctx
        .export_policies
        .get(&route_key.afi_safi())
        .map(|v| v.as_slice())
        .unwrap_or(&[]);
    if !evaluate_export_policy(policies, route_key, &mut exported) {
        return None;
    }

    Some(
        Path::new(build_export_attrs(&exported, ctx, route_key, own_asn)?)
            .with_local_path_id(exported.local_path_id)
            .with_remote_path_id(exported.remote_path_id),
    )
}

/// Compute filtered and transformed routes for a peer
/// Returns Vec of (prefix, transformed_path) ready to advertise
///
/// RFC 4456 Route Reflector rules for iBGP routes to iBGP peers:
/// - Route from client -> reflect to all (clients + non-clients)
/// - Route from non-client -> reflect to clients only
/// - Sets ORIGINATOR_ID and prepends cluster_id to CLUSTER_LIST when reflecting
pub fn compute_routes_for_peer(
    to_announce: &[RoutePath],
    ctx: &PeerExportContext,
) -> Vec<RoutePath> {
    to_announce
        .iter()
        .filter_map(|RoutePath { key, path }| {
            compute_export_path(key, path, ctx)
                .map(|exported_path| RoutePath::new(key.clone(), exported_path))
        })
        .collect()
}

/// Evaluate export policies. Returns true if accepted.
fn evaluate_export_policy(
    policies: &[Arc<crate::bgp::policy::Policy>],
    route_key: &RouteKey,
    path: &mut Path,
) -> bool {
    for policy in policies {
        match policy.evaluate(route_key, path) {
            PolicyResult::Accept => return true,
            PolicyResult::Reject => return false,
            PolicyResult::Continue => continue,
        }
    }
    false
}

/// UPDATEs encoded from a peer's announcements.
struct EncodedUpdates {
    /// Serialized UPDATEs, ready to send.
    updates: Vec<Vec<u8>>,
    /// Routes not encoded, as (route key, path ID or None without ADD-PATH).
    skipped: HashSet<(RouteKey, Option<PathId>)>,
}

impl EncodedUpdates {
    fn skip(&mut self, batch: AnnouncementBatch, add_path: &AfiSafiMask) {
        let path_id = batch.path.path_id_for(add_path, &batch.afi_safi);
        self.skipped
            .extend(batch.keys.into_iter().map(|key| (key, path_id)));
    }
}

/// Whether the batch's next hop can be sent to the peer.
fn nh_encodable(batch: &AnnouncementBatch, format: MessageFormat) -> bool {
    match (batch.afi_safi.afi, batch.path.nh()) {
        (Afi::Ipv4, NextHopAddr::Ipv4(_)) => true,
        // RFC 8950 Section 4: IPv6 next hop for IPv4 routes, if negotiated
        (Afi::Ipv4, _) => format.extended_next_hop.contains(&batch.afi_safi),
        _ => true,
    }
}

/// Batch announcements by shared path attributes and encode them into UPDATEs
/// of at most MAX_MESSAGE_SIZE. Routes go in `skipped` instead if their
/// attributes are too large for that (RFC 4271 Section 9.2) or their next hop
/// can't be encoded for the peer.
fn encode_announcements(
    peer_addr: IpAddr,
    routes: &[RoutePath],
    format: MessageFormat,
) -> EncodedUpdates {
    let mut encoded = EncodedUpdates {
        updates: Vec::new(),
        skipped: HashSet::new(),
    };
    for batch in batch_announcements(routes, &format.add_path) {
        if !nh_encodable(&batch, format) {
            error!(%peer_addr, count = batch.keys.len(),
                   next_hop = %batch.path.nh(),
                   "IPv6 next hop for IPv4 routes not negotiated, not advertising");
            encoded.skip(batch, &format.add_path);
            continue;
        }
        let updates: Vec<Vec<u8>> = batch
            .to_updates(format)
            .iter()
            .map(UpdateMessage::serialize)
            .collect();
        if updates
            .iter()
            .any(|update| update.len() > MAX_MESSAGE_SIZE as usize)
        {
            error!(%peer_addr, count = batch.keys.len(),
                   max_size = MAX_MESSAGE_SIZE,
                   "path attributes exceed maximum UPDATE size, not advertising");
            encoded.skip(batch, &format.add_path);
            continue;
        }
        encoded.updates.extend(updates);
    }
    encoded
}

/// Send encoded UPDATEs, which announce `count` routes.
fn send_updates(
    peer_addr: IpAddr,
    peer_op_tx: &mpsc::UnboundedSender<PeerOp>,
    session_num: SessionNum,
    updates: Vec<Vec<u8>>,
    count: usize,
) {
    let sent = updates.len();
    for update in updates {
        if let Err(e) = peer_op_tx.send(PeerOp::SendUpdate {
            session_num,
            update,
        }) {
            error!(%peer_addr, error = %e, "failed to send UPDATE to peer");
            return;
        }
    }
    if sent > 0 {
        info!(count, updates = sent, %peer_addr, "propagated routes to peer");
    }
}

/// Encode routes into UPDATEs and send them.
pub fn announce_routes(
    peer_addr: IpAddr,
    peer_op_tx: &mpsc::UnboundedSender<PeerOp>,
    session_num: SessionNum,
    routes: &[RoutePath],
    format: MessageFormat,
) {
    let encoded = encode_announcements(peer_addr, routes, format);
    let count = routes.len() - encoded.skipped.len();
    send_updates(peer_addr, peer_op_tx, session_num, encoded.updates, count);
}

/// Select paths for export to a peer, applying export policy.
///
/// - ADD-PATH peers: all paths that pass policy
/// - Non-ADD-PATH RS clients: iterate in preference order, return first accepted (RFC 7947 route iteration)
/// - Normal peers: best path only
fn select_paths_for_export(
    route_key: &RouteKey,
    send_add_path: bool,
    loc_rib: &LocRib,
    ctx: &PeerExportContext,
) -> Vec<RoutePath> {
    if send_add_path {
        loc_rib
            .get_all_paths(route_key)
            .iter()
            .filter_map(|path| {
                compute_export_path(route_key, path, ctx)
                    .map(|exported_path| RoutePath::new(route_key.clone(), exported_path))
            })
            .collect()
    } else if ctx.rs_client {
        // RFC 7947 route iteration: try paths in preference order, return first that passes policy.
        for path in loc_rib.get_all_paths(route_key) {
            if let Some(p) = compute_export_path(route_key, &path, ctx) {
                return vec![RoutePath::new(route_key.clone(), p)];
            }
        }
        vec![]
    } else {
        loc_rib
            .get_best_path(route_key)
            .into_iter()
            .filter_map(|path| {
                compute_export_path(route_key, path, ctx)
                    .map(|exported_path| RoutePath::new(route_key.clone(), exported_path))
            })
            .collect()
    }
}

/// Build withdrawal NLRIs for withdrawn paths.
/// ADD-PATH mode: one withdrawal per path_id. Normal mode: one withdrawal if all paths removed.
fn build_withdrawals_for_route(
    route_key: &RouteKey,
    withdrawn_path_ids: &[PathId],
    export_paths: &[RoutePath],
    send_add_path: bool,
) -> Vec<Withdrawal> {
    if send_add_path {
        withdrawn_path_ids
            .iter()
            .map(|path_id| (route_key.clone(), Some(*path_id)))
            .collect()
    } else if export_paths.is_empty() && !withdrawn_path_ids.is_empty() {
        vec![(route_key.clone(), None)]
    } else {
        vec![]
    }
}

/// Export paths to a peer and update adj-rib-out.
///
/// For each changed prefix, computes the desired export state and diffs against
/// adj-rib-out. Withdrawals fall out naturally when a prefix has no exportable path
/// (filtered, withdrawn, absent, or too large to send) but exists in adj-rib-out.
/// Announcements are encoded before the diff, so a route that doesn't fit in an
/// UPDATE is handled like a policy reject (RFC 4271 Sections 9.1.3 and 9.2).
///
/// Unified for both ADD-PATH and non-ADD-PATH peers. The only difference is:
/// - Candidate selection: all paths (ADD-PATH) vs best path only
/// - Withdrawal NLRIs: path_id included (ADD-PATH) vs omitted
///
/// A path that adj-rib-out already holds with the same attributes is not
/// announced again.
pub fn propagate_routes_to_peer(
    ctx: &PeerExportContext,
    delta: &RouteDelta,
    loc_rib: &LocRib,
    adj_rib_out: &mut AdjRibOut,
) {
    let add_path = &ctx.send_format.add_path;
    for afi_safi in ctx.afi_safis() {
        let send_add_path = add_path.contains(&afi_safi);
        // ADD-PATH peers need all changed paths to track per-path state.
        // RFC 7947: RS clients without ADD-PATH also need all changes to avoid path hiding.
        let route_keys = if send_add_path || ctx.rs_client {
            &delta.changed
        } else {
            &delta.best_changed
        };

        let selected: Vec<(&RouteKey, Vec<RoutePath>)> = route_keys
            .iter()
            .filter(|route_key| route_key.afi_safi() == afi_safi)
            .map(|route_key| {
                let export_paths = select_paths_for_export(route_key, send_add_path, loc_rib, ctx);
                (route_key, export_paths)
            })
            .collect();
        let announcements: Vec<RoutePath> = selected
            .iter()
            .flat_map(|(_, export_paths)| export_paths.iter())
            .filter(|route| !adj_rib_out.contains(route))
            .cloned()
            .collect();
        let encoded = encode_announcements(ctx.peer_addr, &announcements, ctx.send_format);

        let mut withdrawals: Vec<Withdrawal> = Vec::new();
        for (route_key, mut export_paths) in selected {
            if !encoded.skipped.is_empty() {
                export_paths.retain(|route| {
                    let path_id = route.path.path_id_for(add_path, &afi_safi);
                    !encoded.skipped.contains(&(route.key.clone(), path_id))
                });
            }
            let withdrawn_path_ids = adj_rib_out.withdrawn_path_ids(route_key, &export_paths);

            withdrawals.extend(build_withdrawals_for_route(
                route_key,
                &withdrawn_path_ids,
                &export_paths,
                send_add_path,
            ));

            for path_id in withdrawn_path_ids {
                adj_rib_out.remove_path(route_key, Some(path_id));
            }
            for RoutePath { key, path } in export_paths {
                adj_rib_out.insert_path(key, &path);
            }
        }

        send_withdrawals(ctx, withdrawals, ctx.send_format);
        let count = announcements.len() - encoded.skipped.len();
        send_updates(
            ctx.peer_addr,
            ctx.peer_op_tx,
            ctx.session_num,
            encoded.updates,
            count,
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::PendingRoute;
    use super::*;
    use crate::bgp::policy::stmt::{Action, Condition};
    use crate::bgp::policy::Policy;
    use crate::bgp::policy::Statement;
    use crate::bgp::table::{ImportDecision, Rib, RouteSource};
    use crate::bgp::test_helpers::ebgp_source;
    use crate::bgp::wire::msg_update::{AsPathSegment, AsPathSegmentType, Origin};
    use crate::net::Ipv4Net;
    use std::slice;
    use thin_vec::ThinVec;

    pub(crate) fn test_ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    pub(crate) fn test_bgp_id(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(1, 1, 1, last)
    }

    pub(crate) fn make_path(
        source: RouteSource,
        as_path: Vec<AsPathSegment>,
        nh: NextHopAddr,
    ) -> Path {
        Path::new(PathAttrs {
            origin: Origin::IGP,
            as_path: as_path.into(),
            next_hop: nh,
            source,
            local_pref: Some(100),
            med: None,
            atomic_aggregate: false,
            aggregator: None,
            communities: ThinVec::new(),
            extended_communities: ThinVec::new(),
            large_communities: ThinVec::new(),
            unknown_attrs: ThinVec::new(),
            originator_id: None,
            cluster_list: ThinVec::new(),
            ls_attr: None,
            tunnel_encap: None,
            evpn_attrs: None,
            partial_attrs: ThinVec::new(),
        })
    }

    fn as_seq(asns: Vec<Asn>) -> AsPathSegment {
        AsPathSegment {
            segment_type: AsPathSegmentType::AsSequence,
            asn_list: asns,
        }
    }

    /// Build a per-family export-policy lookup that applies the same
    /// `policies` list to every common test family (IPv4/IPv6 unicast,
    /// LinkState). Tests that need per-family discrimination should
    /// build their own HashMap.
    fn test_export_policies(policies: Vec<Arc<Policy>>) -> AfiSafiPolicies {
        let mut map = HashMap::new();
        for fam in [
            AfiSafi::new(Afi::Ipv4, Safi::Unicast),
            AfiSafi::new(Afi::Ipv6, Safi::Unicast),
            AfiSafi::new(Afi::LinkState, Safi::LinkState),
        ] {
            map.insert(fam, policies.clone());
        }
        map
    }

    pub(crate) fn make_peer_export_ctx(
        local_asn: Asn,
        peer_asn: Asn,
        rs_client: bool,
        next_hop_self: bool,
        send_rpki_community: bool,
    ) -> PeerExportContext<'static> {
        let (tx, _rx) = mpsc::unbounded_channel();
        // Leak the channel to get 'static lifetime for test
        let tx_static: &'static mpsc::UnboundedSender<PeerOp> = Box::leak(Box::new(tx));

        // Default test setup: negotiate both IPv4 and IPv6 Unicast
        let negotiated: &'static HashSet<AfiSafi> = Box::leak(Box::new(
            vec![
                AfiSafi::new(Afi::Ipv4, Safi::Unicast),
                AfiSafi::new(Afi::Ipv6, Safi::Unicast),
            ]
            .into_iter()
            .collect(),
        ));
        let empty_policies: &'static AfiSafiPolicies = Box::leak(Box::new(AfiSafiPolicies::new()));

        let capabilities: &'static PeerCapabilities =
            Box::leak(Box::new(PeerCapabilities::default()));

        PeerExportContext {
            peer_addr: test_ip(1),
            peer_op_tx: tx_static,
            session_num: SessionNum::NONE,
            local_asn,
            peer_asn,
            local_ipv4: Some(Ipv4Addr::new(1, 1, 1, 1)),
            local_ipv6: None,
            local_link_local: None,
            export_policies: empty_policies,
            rr_client: false,
            rs_client,
            cluster_id: Ipv4Addr::new(1, 1, 1, 1),
            send_format: MessageFormat {
                use_4byte_asn: false,
                add_path: AfiSafiMask::NONE,
                afi_safis: AfiSafiMask::ALL,
                is_ebgp: local_asn != peer_asn,
                enhanced_rr: false,
                extended_next_hop: AfiSafiMask::NONE,
            },
            negotiated_afi_safis: negotiated,
            next_hop_self,
            graceful_shutdown: false,
            capabilities,
            send_rpki_community,
            tunnel_encap_send: false,
        }
    }

    #[test]
    fn test_batch_announcements() {
        let path = |nh: [u8; 4], local_path_id: u32| {
            let mut path = make_path(
                RouteSource::Local,
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(65000).unwrap()],
                }],
                NextHopAddr::Ipv4(Ipv4Addr::from(nh)),
            );
            path.local_path_id = Some(PathId::from(local_path_id));
            path
        };
        let prefix = |octet: u8| {
            RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::new(10, 0, octet, 0),
                prefix_length: 24,
            }))
        };
        // p1 and p3 have the same attributes but different local path IDs
        let announcements = vec![
            RoutePath::new(prefix(1), path([192, 168, 1, 1], 1)),
            RoutePath::new(prefix(2), path([192, 168, 1, 2], 2)),
            RoutePath::new(prefix(3), path([192, 168, 1, 1], 3)),
        ];

        // (ADD-PATH mask, expected prefix groups)
        let cases = [
            (
                AfiSafiMask::NONE,
                vec![vec![prefix(1), prefix(3)], vec![prefix(2)]],
            ),
            (
                AfiSafiMask::ALL,
                vec![vec![prefix(1)], vec![prefix(2)], vec![prefix(3)]],
            ),
        ];
        for (add_path, expected) in cases {
            let batches = batch_announcements(&announcements, &add_path);
            let mut actual: Vec<Vec<RouteKey>> =
                batches.into_iter().map(|batch| batch.keys).collect();
            actual.sort_by_key(|keys| format!("{keys:?}"));
            assert_eq!(actual, expected, "{add_path:?}");
        }
    }

    #[test]
    fn test_encode_announcements_too_large() {
        // RFC 4271 Section 9.2: a route that doesn't fit is not advertised
        let (tx, _rx) = mpsc::unbounded_channel();
        let peer_addr = test_ip(1);
        let policy = Arc::new(Policy::new("test".to_string()).with(Statement::new().accept()));

        // Create huge AS_PATH to make UPDATE message exceed 4096 bytes
        // Multiple AS_SEQUENCE segments with 255 ASNs each = ~4000 bytes total
        let mut as_path = vec![];
        for seg in 0..10 {
            let mut asn_list = vec![];
            for i in 0..255 {
                asn_list.push(Asn::new(65000 + ((seg * 255 + i) % 536)).unwrap());
            }
            as_path.push(AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list,
            });
        }

        let path = make_path(
            ebgp_source(test_ip(2), test_bgp_id(2)),
            as_path,
            NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
        );

        // Just one prefix, but huge AS_PATH should make UPDATE > 4096 bytes
        let prefix = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        });
        let routes = vec![RoutePath {
            key: RouteKey::Prefix(prefix),
            path: Arc::new(path),
        }];

        // Send announcements - should skip due to size
        let policies = vec![policy];
        let export_policies = test_export_policies(policies);
        let negotiated: HashSet<AfiSafi> = vec![
            AfiSafi::new(Afi::Ipv4, Safi::Unicast),
            AfiSafi::new(Afi::Ipv6, Safi::Unicast),
        ]
        .into_iter()
        .collect();
        let ctx = PeerExportContext {
            peer_addr,
            peer_op_tx: &tx,
            session_num: SessionNum::NONE,
            local_asn: Asn::new(65000).unwrap(),
            peer_asn: Asn::new(65001).unwrap(),
            local_ipv4: Some(Ipv4Addr::new(1, 1, 1, 1)),
            local_ipv6: None,
            local_link_local: None,
            export_policies: &export_policies,
            rr_client: false,
            rs_client: false,
            cluster_id: Ipv4Addr::new(1, 1, 1, 1),
            send_format: MessageFormat {
                use_4byte_asn: false,
                add_path: AfiSafiMask::NONE,
                afi_safis: AfiSafiMask::ALL,
                is_ebgp: false,
                enhanced_rr: false,
                extended_next_hop: AfiSafiMask::NONE,
            },
            negotiated_afi_safis: &negotiated,
            next_hop_self: false,
            graceful_shutdown: false,
            capabilities: &PeerCapabilities::default(),
            send_rpki_community: false,
            tunnel_encap_send: false,
        };
        let filtered = compute_routes_for_peer(&routes, &ctx);
        let encoded = encode_announcements(ctx.peer_addr, &filtered, ctx.send_format);

        assert!(encoded.updates.is_empty());
        assert_eq!(
            encoded.skipped,
            HashSet::from([(RouteKey::Prefix(prefix), None)])
        );
    }

    #[test]
    fn test_encode_announcements_ipv6_nh() {
        let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let ipv6_nh = NextHopAddr::Ipv6("2001:db8::1".parse().unwrap());
        let ipv4_nh = NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
        let ctx = make_peer_export_ctx(
            Asn::new(65000).unwrap(),
            Asn::new(65001).unwrap(),
            false,
            false,
            false,
        );

        // (name, next hop, IPv6 next hop negotiated, encoded)
        let cases = vec![
            ("IPv4 next hop", ipv4_nh, false, true),
            ("IPv6 next hop negotiated", ipv6_nh, true, true),
            ("IPv6 next hop not negotiated", ipv6_nh, false, false),
        ];
        for (name, nh, negotiated, expected) in cases {
            let path = make_path(RouteSource::Local, vec![], nh);
            let routes = vec![RoutePath {
                key: RouteKey::Prefix(prefix),
                path: Arc::new(path),
            }];
            let format = MessageFormat {
                extended_next_hop: if negotiated {
                    AfiSafiMask::NONE.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast))
                } else {
                    AfiSafiMask::NONE
                },
                ..ctx.send_format
            };
            let encoded = encode_announcements(ctx.peer_addr, &routes, format);
            assert_eq!(!encoded.updates.is_empty(), expected, "{name}");
            assert_eq!(encoded.skipped.is_empty(), expected, "{name}");
        }
    }

    #[test]
    fn test_should_filter_by_comm_no_advertise() {
        let comms = vec![NO_ADVERTISE, Community(65001)];
        assert!(should_filter_by_comm(
            &comms,
            Asn::new(65000).unwrap(),
            Asn::new(65001).unwrap()
        ));
        assert!(should_filter_by_comm(
            &comms,
            Asn::new(65000).unwrap(),
            Asn::new(65000).unwrap()
        ));
    }

    #[test]
    fn test_should_filter_by_comm_no_export_ebgp() {
        let comms = vec![NO_EXPORT, Community(65001)];
        assert!(
            should_filter_by_comm(&comms, Asn::new(65000).unwrap(), Asn::new(65001).unwrap()),
            "NO_EXPORT should filter for eBGP"
        );
        assert!(
            !should_filter_by_comm(&comms, Asn::new(65000).unwrap(), Asn::new(65000).unwrap()),
            "NO_EXPORT should not filter for iBGP"
        );
    }

    #[test]
    fn test_should_filter_by_comm_no_export_subconfed_ebgp() {
        let comms = vec![NO_EXPORT_SUBCONFED];
        assert!(
            should_filter_by_comm(&comms, Asn::new(65000).unwrap(), Asn::new(65001).unwrap()),
            "NO_EXPORT_SUBCONFED should filter for eBGP"
        );
        assert!(
            !should_filter_by_comm(&comms, Asn::new(65000).unwrap(), Asn::new(65000).unwrap()),
            "NO_EXPORT_SUBCONFED should not filter for iBGP"
        );
    }

    #[test]
    fn test_should_filter_by_comm_regular() {
        let comms = vec![Community(65001), Community(65002)];
        assert!(
            !should_filter_by_comm(&comms, Asn::new(65000).unwrap(), Asn::new(65001).unwrap()),
            "Regular communities should not filter"
        );
        assert!(
            !should_filter_by_comm(&comms, Asn::new(65000).unwrap(), Asn::new(65000).unwrap()),
            "Regular communities should not filter"
        );
    }

    #[test]
    fn test_select_paths_rs_route_iteration() {
        let prefix = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        });
        let nh1 = NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1));
        let nh2 = NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 2));

        // path1 (best, bgp_id 1.1.1.1): rejected by policy (sourced from test_ip(2))
        // path2 (second-best, bgp_id 1.1.1.2): accepted
        let path1 = make_path(
            ebgp_source(test_ip(2), test_bgp_id(1)),
            vec![as_seq(vec![Asn::new(65001).unwrap()])],
            nh1,
        );

        let path2 = make_path(
            ebgp_source(test_ip(3), test_bgp_id(2)),
            vec![as_seq(vec![Asn::new(65002).unwrap()])],
            nh2,
        );

        let mut rib = Rib::default();
        for (peer_ip, path) in [(test_ip(2), path1), (test_ip(3), path2)] {
            let mut routes = vec![PendingRoute::Announce(RoutePath::new(
                RouteKey::Prefix(prefix),
                path,
            ))];
            rib.apply_update(
                peer_ip,
                &mut routes,
                &HashMap::new(),
                |_| {},
                |_, _| ImportDecision::Accept { igp_metric: 0 },
            );
        }
        let loc_rib = rib.loc();
        assert_eq!(loc_rib.get_all_paths(&RouteKey::Prefix(prefix)).len(), 2);

        let policies = vec![Arc::new(
            Policy::new("test".to_string())
                .with(
                    Statement::new()
                        .when(Condition::Neighbor(test_ip(2)))
                        .reject(),
                )
                .with(Statement::new().accept()),
        )];
        let export_policies = test_export_policies(policies);
        let rs_ctx = PeerExportContext {
            export_policies: &export_policies,
            ..make_peer_export_ctx(
                Asn::new(65000).unwrap(),
                Asn::new(65003).unwrap(),
                true,
                false,
                false,
            )
        };
        let non_rs_ctx = PeerExportContext {
            export_policies: &export_policies,
            ..make_peer_export_ctx(
                Asn::new(65000).unwrap(),
                Asn::new(65003).unwrap(),
                false,
                false,
                false,
            )
        };

        // RS client iterates to path2 (passes policy)
        let route_key = RouteKey::Prefix(prefix);
        let result = select_paths_for_export(&route_key, false, &loc_rib, &rs_ctx);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].path.attrs.next_hop, nh2);

        // Non-RS client only checks best path (path1) -> rejected
        let result = select_paths_for_export(&route_key, false, &loc_rib, &non_rs_ctx);
        assert!(result.is_empty());
    }

    #[test]
    fn test_export_policy_next_hop() {
        let ipv4 = "10.0.0.0/24";
        let ipv6 = "2001:db8:1::/48";
        let addr_v4: IpAddr = "10.9.9.9".parse().unwrap();
        let addr_v6: IpAddr = "fd42::1".parse().unwrap();

        // The session is IPv4, and we have only a link-local IPv6 address.
        // (name, prefix, extended next hop, `set next-hop`, expected)
        let cases = [
            ("IPv6 route, not set", ipv6, false, None, None),
            (
                "IPv6 route, IPv6",
                ipv6,
                false,
                Some(addr_v6),
                Some(addr_v6),
            ),
            ("IPv6 route, IPv4", ipv6, false, Some(addr_v4), None),
            (
                "IPv4 route, IPv4",
                ipv4,
                false,
                Some(addr_v4),
                Some(addr_v4),
            ),
            ("IPv4 route, IPv6", ipv4, false, Some(addr_v6), None),
            (
                "IPv4 route, IPv6 negotiated",
                ipv4,
                true,
                Some(addr_v6),
                Some(addr_v6),
            ),
        ];
        // (peer ASN, next-hop-self)
        let peers = [(65000, true), (65001, false)];
        for (name, prefix, extended_next_hop, set_nh, expected) in cases {
            let set_nh = set_nh.map(Action::SetNextHop);
            let statement = set_nh.into_iter().fold(Statement::new(), Statement::then);
            let policy = Policy::new("test".to_string()).with(statement.accept());
            let export_policies = test_export_policies(vec![Arc::new(policy)]);
            let route = RoutePath::new(
                RouteKey::Prefix(prefix.parse().unwrap()),
                make_path(
                    RouteSource::Local,
                    vec![],
                    NextHopAddr::Ipv4(Ipv4Addr::UNSPECIFIED),
                ),
            );
            for (peer_asn, next_hop_self) in peers {
                let mut ctx = PeerExportContext {
                    export_policies: &export_policies,
                    local_link_local: Some("fe80::1".parse().unwrap()),
                    ..make_peer_export_ctx(
                        Asn::new(65000).unwrap(),
                        Asn::new(peer_asn).unwrap(),
                        false,
                        next_hop_self,
                        false,
                    )
                };
                if extended_next_hop {
                    ctx.send_format.extended_next_hop = AfiSafiMask::ALL;
                }
                let sent = compute_routes_for_peer(slice::from_ref(&route), &ctx);
                let next_hops: Vec<NextHopAddr> =
                    sent.iter().map(|route| *route.path.nh()).collect();
                let expected: Vec<NextHopAddr> = expected.map(Into::into).into_iter().collect();
                assert_eq!(next_hops, expected, "{name}, peer AS {peer_asn}");
            }
        }
    }

    #[test]
    fn test_export_policy_as_path_prepend() {
        // Our own route, with AS 65009 prepended twice by the export policy.
        // (peer ASN, rs-client, expected AS_PATH)
        let cases = [
            (65000, false, vec![65009, 65009]),
            (65001, false, vec![65000, 65009, 65009]),
            (65001, true, vec![65000, 65009, 65009]),
        ];
        let prepend = Action::AsPathPrepend {
            asn: Asn::new(65009).unwrap(),
            count: 2,
        };
        let policy = Policy::new("test".to_string()).with(Statement::new().then(prepend).accept());
        let export_policies = test_export_policies(vec![Arc::new(policy)]);
        let route = RoutePath::new(
            RouteKey::Prefix("10.0.0.0/24".parse().unwrap()),
            make_path(
                RouteSource::Local,
                vec![],
                NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
            ),
        );
        for (peer_asn, rs_client, expected) in cases {
            let ctx = PeerExportContext {
                export_policies: &export_policies,
                ..make_peer_export_ctx(
                    Asn::new(65000).unwrap(),
                    Asn::new(peer_asn).unwrap(),
                    rs_client,
                    false,
                    false,
                )
            };
            let sent = compute_routes_for_peer(slice::from_ref(&route), &ctx);
            let asns: Vec<u32> = sent[0].path.as_path()[0]
                .asn_list
                .iter()
                .map(|asn| asn.get())
                .collect();
            assert_eq!(asns, expected, "peer AS {peer_asn}, rs-client {rs_client}");
        }
    }

    #[test]
    fn test_is_ebgp_is_ibgp() {
        let ebgp_ctx = make_peer_export_ctx(
            Asn::new(65001).unwrap(),
            Asn::new(65002).unwrap(),
            false,
            false,
            false,
        );
        assert!(ebgp_ctx.is_ebgp());
        assert!(!ebgp_ctx.is_ibgp());

        let ibgp_ctx = make_peer_export_ctx(
            Asn::new(65001).unwrap(),
            Asn::new(65001).unwrap(),
            false,
            false,
            false,
        );
        assert!(!ibgp_ctx.is_ebgp());
        assert!(ibgp_ctx.is_ibgp());
    }
}
