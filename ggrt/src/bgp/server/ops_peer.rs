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

//! Events from the peer tasks, and the session changes they report.

use super::{
    BgpServer, BmpOp, BmpPeerIdentity, ConnectionInfo, LastSession, LocalNextHops, PeerInfo,
};
use crate::bgp::log::{debug, info, warn};
use crate::bgp::metrics;
use crate::bgp::peer::{BgpState, PeerCapabilities, PeerDownReason, SessionNum};
use crate::bgp::policy::AfiSafiPolicies;
use crate::bgp::table::PendingRoute;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{AddPathSend, Asn, PeerConfig, StaleTime};
use crate::krib::{IfaceInfo, SessionAddrs};
use crate::telemetry::{MetricRecord, Unit};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Instant, SystemTime};
use tokio::sync::{mpsc, OwnedSemaphorePermit};

/// Events from a peer task and its timers.
pub struct PeerEvent {
    /// The task that sent it.
    pub task_id: PeerTaskId,
    pub body: PeerEventBody,
}

/// Sends the events of one peer task.
#[derive(Clone)]
pub struct PeerEventSender {
    task_id: PeerTaskId,
    peer_event_tx: mpsc::UnboundedSender<PeerEvent>,
}

impl PeerEventSender {
    pub fn new(task_id: PeerTaskId, peer_event_tx: mpsc::UnboundedSender<PeerEvent>) -> Self {
        Self {
            task_id,
            peer_event_tx,
        }
    }

    pub fn send(&self, body: PeerEventBody) {
        let _ = self.peer_event_tx.send(PeerEvent {
            task_id: self.task_id,
            body,
        });
    }
}

/// What happened.
pub enum PeerEventBody {
    StateChanged {
        state: BgpState,
        /// The peer task's session number.
        session_num: SessionNum,
    },
    HandshakeComplete {
        asn: Asn,
    },
    /// Connection info sent when peer establishes
    ConnectionInfo {
        conn_info: ConnectionInfo,
        negotiated_capabilities: PeerCapabilities,
    },
    Update {
        routes: Vec<PendingRoute>,
        /// One of the peer's route update permits. Dropping the event
        /// returns it.
        permit: Option<OwnedSemaphorePermit>,
    },
    Disconnected {
        reason: PeerDownReason,
        /// False when the connection ended before Established.
        was_established: bool,
        gr_afi_safis: Vec<AfiSafi>,
    },
    /// The session was stopped, by the operator or over the max prefix limit,
    /// and won't restart by itself. The peer's routes are not kept, not even
    /// for graceful restart.
    SessionStopped,
    /// Route Refresh request from peer
    RouteRefresh {
        afi: Afi,
        safi: Safi,
        received_at: Instant,
    },
    /// RFC 7313: Beginning of Route Refresh from peer
    RouteRefreshBoRR {
        afi: Afi,
        safi: Safi,
    },
    /// RFC 7313: End of Route Refresh from peer
    RouteRefreshEoRR {
        afi: Afi,
        safi: Safi,
    },
    /// Graceful Restart timer expired for a peer (RFC 4724)
    GracefulRestartTimerExpired {
        /// RFC 9494: LLGR-capable AFI/SAFIs and their stale times from peer capability
        llgr_afi_safis: Vec<(AfiSafi, StaleTime)>,
    },
    /// RFC 9494: Long-Lived Graceful Restart stale timer expired for a peer's AFI/SAFI
    LlgrTimerExpired {
        afi_safi: AfiSafi,
    },
    /// RFC 7313: Enhanced route refresh stale TTL expired for a peer's AFI/SAFI
    EnhancedRrStaleTimerExpired {
        afi_safi: AfiSafi,
    },
    /// Graceful Restart completed for a peer (all EORs received)
    GracefulRestartComplete {
        afi_safi: AfiSafi,
    },
    /// The peer sent End-of-RIB (RFC 4724 Section 2).
    EndOfRib {
        afi_safi: AfiSafi,
    },
    /// A metric for the server to emit, even after the peer is removed.
    Metric(MetricRecord),
}

/// A peer's task. A new task for the same peer has another `num`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerTaskId {
    pub peer_ip: IpAddr,
    pub num: u64,
}

/// The first address in `addrs` usable as an IPv6 next hop.
fn ipv6_nh(addrs: &[IpAddr]) -> Option<Ipv6Addr> {
    addrs.iter().find_map(|addr| match addr {
        IpAddr::V6(v6)
            if !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some()) =>
        {
            Some(*v6)
        }
        _ => None,
    })
}

/// The first address in `addrs` usable as an IPv4 next hop. A link-local one
/// (169.254.0.0/16) only if there is no other.
fn ipv4_nh(addrs: &[IpAddr]) -> Option<Ipv4Addr> {
    let usable: Vec<Ipv4Addr> = addrs
        .iter()
        .filter_map(|addr| match addr {
            IpAddr::V4(v4)
                if !(v4.is_unspecified()
                    || v4.is_loopback()
                    || v4.is_multicast()
                    || v4.is_broadcast()) =>
            {
                Some(*v4)
            }
            _ => None,
        })
        .collect();
    usable
        .iter()
        .find(|addr| !addr.is_link_local())
        .or(usable.first())
        .copied()
}

impl BgpServer {
    /// Handle an event of a peer task. Dropped if the task isn't the peer's
    /// current one: the peer was removed, and maybe added again.
    pub(crate) async fn handle_peer_event(&mut self, event: PeerEvent) {
        let PeerEvent { task_id, body } = event;
        let peer_ip = task_id.peer_ip;
        let is_current = self
            .peers
            .get(&peer_ip)
            .is_some_and(|peer| peer.task_id == task_id);
        if !is_current && !matches!(body, PeerEventBody::Metric(_)) {
            debug!(%peer_ip, "dropping event of an old peer task");
            return;
        }
        match body {
            PeerEventBody::StateChanged { state, session_num } => {
                self.handle_peer_state_changed(peer_ip, state, session_num)
                    .await;
            }
            PeerEventBody::HandshakeComplete { asn } => {
                self.handle_peer_handshake_complete(peer_ip, asn);
            }
            PeerEventBody::Update {
                routes,
                permit: _permit,
            } => {
                self.handle_peer_update(peer_ip, routes).await;
            }
            PeerEventBody::ConnectionInfo {
                conn_info,
                negotiated_capabilities,
            } => {
                self.handle_peer_connection_info(peer_ip, conn_info, negotiated_capabilities)
                    .await;
            }
            PeerEventBody::Disconnected {
                reason,
                was_established,
                gr_afi_safis,
            } => {
                self.handle_peer_disconnected(peer_ip, reason, was_established, gr_afi_safis)
                    .await;
            }
            PeerEventBody::SessionStopped => {
                self.remove_peer_routes(peer_ip).await;
            }
            PeerEventBody::RouteRefresh {
                afi,
                safi,
                received_at,
            } => {
                self.handle_route_refresh(peer_ip, afi, safi, received_at)
                    .await;
            }
            PeerEventBody::RouteRefreshBoRR { afi, safi } => {
                self.handle_route_refresh_borr(peer_ip, afi, safi).await;
            }
            PeerEventBody::RouteRefreshEoRR { afi, safi } => {
                self.handle_route_refresh_eorr(peer_ip, afi, safi).await;
            }
            PeerEventBody::GracefulRestartTimerExpired { llgr_afi_safis } => {
                self.handle_gr_timer_expired(peer_ip, llgr_afi_safis).await;
            }
            PeerEventBody::GracefulRestartComplete { afi_safi } => {
                info!(%peer_ip, %afi_safi, "Graceful Restart completed for AFI/SAFI");
                self.clear_stale_afi_safi(peer_ip, afi_safi).await;
            }
            PeerEventBody::EndOfRib { afi_safi } => {
                self.restart_mgr.add_eor(peer_ip, afi_safi);
            }
            PeerEventBody::LlgrTimerExpired { afi_safi } => {
                info!(%peer_ip, %afi_safi, "LLGR stale timer expired");
                self.clear_stale_afi_safi(peer_ip, afi_safi).await;
            }
            PeerEventBody::EnhancedRrStaleTimerExpired { afi_safi } => {
                self.handle_enhanced_rr_stale_expired(peer_ip, afi_safi)
                    .await;
            }
            PeerEventBody::Metric(record) => self.telemetry.emit(record),
        }
    }

    pub(super) async fn handle_peer_state_changed(
        &mut self,
        peer_ip: IpAddr,
        state: BgpState,
        session_num: SessionNum,
    ) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };

        peer.conn.state = state;
        peer.conn.session_num = session_num;
        peer.conn.state_changed_at = Some(Instant::now());
        peer.conn.established_at = (state == BgpState::Established).then(SystemTime::now);
        if state == BgpState::Established {
            peer.last_session = peer.conn.asn.map(|asn| LastSession {
                asn,
                local_addr: peer.conn.conn_info.as_ref().map(|ci| ci.local_addr),
            });
        }
        info!(%peer_ip, ?state, "peer state changed");

        // When peer becomes Established, send BMP PeerUp and propagate all routes
        if state == BgpState::Established {
            self.handle_peer_established(peer_ip).await;
        }
    }

    pub(super) fn handle_peer_handshake_complete(&mut self, peer_ip: IpAddr, asn: Asn) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };
        peer.conn.asn = Some(asn);
        self.refresh_peer_policies(peer_ip);
        info!(%peer_ip, %asn, "peer handshake complete");
    }

    /// Rebuild a peer's import and export policies from its config.
    pub(super) fn refresh_peer_policies(&mut self, peer_ip: IpAddr) {
        let Some(asn) = self.peers.get(&peer_ip).and_then(PeerInfo::last_known_asn) else {
            return;
        };
        let Some(peer_config) = self.config.find_peer(peer_ip) else {
            return;
        };
        let (import_policies, export_policies) =
            self.build_peer_policies(peer_config, asn != self.config.asn);
        if let Some(peer) = self.peers.get_mut(&peer_ip) {
            peer.import_policies = import_policies;
            peer.export_policies = export_policies;
        }
    }

    /// Resolve (import, export) policy maps for every configured family.
    /// Falls back to IPv4 Unicast if no families are configured (RFC 4760).
    fn build_peer_policies(
        &self,
        peer_config: &PeerConfig,
        is_ebgp: bool,
    ) -> (AfiSafiPolicies, AfiSafiPolicies) {
        let mut by_family: HashMap<AfiSafi, (&[String], &[String])> = peer_config
            .afi_safis
            .iter()
            .map(|c| {
                (
                    AfiSafi::new(c.afi, c.safi),
                    (c.import_policy.as_slice(), c.export_policy.as_slice()),
                )
            })
            .collect();
        if by_family.is_empty() {
            by_family.insert(AfiSafi::new(Afi::Ipv4, Safi::Unicast), (&[], &[]));
        }

        let mut import_policies = AfiSafiPolicies::new();
        let mut export_policies = AfiSafiPolicies::new();
        for (family, (imports, exports)) in by_family {
            import_policies.insert(family, self.resolve_policies(imports, is_ebgp));
            export_policies.insert(family, self.resolve_policies(exports, is_ebgp));
        }
        (import_policies, export_policies)
    }

    pub(super) async fn handle_peer_connection_info(
        &mut self,
        peer_ip: IpAddr,
        conn_info: ConnectionInfo,
        negotiated_capabilities: PeerCapabilities,
    ) {
        let addrs = SessionAddrs {
            local: conn_info.local_addr,
            peer: peer_ip,
        };
        let session_iface = self.find_session_iface(addrs).await;
        let nh_iface = self.find_nh_iface(addrs).await;
        let nhs = self.session_nhs(addrs, nh_iface.as_ref());

        if let Some(peer) = self.peers.get_mut(&peer_ip) {
            peer.conn.bgp_id = Some(conn_info.received_open.bgp_identifier);
            peer.conn.conn_info = Some(conn_info);
            peer.conn.next_hops = Some(nhs);
            peer.conn.capabilities = Some(negotiated_capabilities);
        }
        self.set_session_iface(peer_ip, session_iface.map(|iface| iface.index))
            .await;
    }

    /// The interface that the config names for the peer: eth1 for `fe80::2%eth1`.
    pub(super) fn named_iface(&self, peer_addr: IpAddr) -> Option<&str> {
        self.config.find_peer(peer_addr)?.interface()
    }

    /// The interface that the session runs on. If the config names it
    /// (`fe80::2%eth1`), it is that one. If not, krib finds it by the addresses.
    pub(super) async fn find_session_iface(&self, addrs: SessionAddrs) -> Option<IfaceInfo> {
        match self.named_iface(addrs.peer) {
            Some(name) => self.krib.iface(name).await,
            None => self.krib.get_session_iface(addrs).await,
        }
    }

    /// The interface whose addresses we send the peer as next hops. If the
    /// config names the session's interface, it is that one.
    pub(super) async fn find_nh_iface(&self, addrs: SessionAddrs) -> Option<IfaceInfo> {
        match self.named_iface(addrs.peer) {
            Some(name) => self.krib.iface(name).await,
            None => self.krib.get_nh_iface(addrs).await,
        }
    }

    /// Our next hops for a session: our address, and the others from `iface`.
    pub(super) fn session_nhs(
        &self,
        addrs: SessionAddrs,
        iface: Option<&IfaceInfo>,
    ) -> LocalNextHops {
        let on_named_iface = self.named_iface(addrs.peer).is_some();
        let link_local = iface
            .filter(|_| on_named_iface)
            .and_then(IfaceInfo::link_local);
        let iface_addrs = iface
            .map(|iface| iface.addrs.as_slice())
            .unwrap_or_default();
        let (ipv4, ipv6) = match addrs.local {
            IpAddr::V4(local) => (Some(local), ipv6_nh(iface_addrs)),
            IpAddr::V6(local) => (ipv4_nh(iface_addrs), Some(local)),
        };
        LocalNextHops {
            ipv4,
            ipv6,
            link_local,
        }
    }

    pub(super) async fn handle_peer_disconnected(
        &mut self,
        peer_ip: IpAddr,
        reason: PeerDownReason,
        was_established: bool,
        gr_afi_safis: Vec<AfiSafi>,
    ) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };

        peer.conn.reset();
        self.rib.clear_adj_out(peer_ip);
        self.restart_mgr.remove_eors(peer_ip);
        peer.rr_stale_timers.cancel_all();
        if was_established {
            info!(%peer_ip, ?gr_afi_safis, "peer session ended");
            self.retain_gr_routes(peer_ip, gr_afi_safis).await;
        } else {
            // Stale routes and their timers stay (RFC 4724 Section 4.2,
            // RFC 9494 Section 4.2).
            debug!(%peer_ip, "connection ended before Established");
        }

        // BMP: Peer Down notification (only if a PeerUp was emitted and no
        // Established connection remains).
        self.bmp_peer_down_if_ended(peer_ip, reason);
    }

    /// Mark the ended session's routes of the GR families stale and remove
    /// the rest.
    async fn retain_gr_routes(&mut self, peer_ip: IpAddr, gr_afi_safis: Vec<AfiSafi>) {
        // RFC 4724 Section 4.2: only families in the GR capability are retained
        let delta = self.rib.retain_families(peer_ip, &gr_afi_safis);
        self.apply_delta(delta).await;

        // Delete routes still stale from the previous restart (RFC 4724
        // Section 4.2). Families in the LLGR phase keep theirs (RFC 9494).
        let llgr_families: HashSet<AfiSafi> = self
            .peers
            .get(&peer_ip)
            .map(|peer_info| peer_info.llgr_timers.keys().into_iter().collect())
            .unwrap_or_default();
        let previously_stale: Vec<AfiSafi> = self
            .peers
            .get(&peer_ip)
            .map(|peer_info| {
                gr_afi_safis
                    .iter()
                    .filter(|afi_safi| {
                        peer_info.gr_stale_afi_safis.contains(afi_safi)
                            && !llgr_families.contains(afi_safi)
                    })
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        let delta = self.sweep_stale_routes(peer_ip, &previously_stale);
        self.apply_delta(delta).await;

        for afi_safi in &gr_afi_safis {
            let count = self.rib.mark_stale(peer_ip, *afi_safi);
            debug!(%peer_ip, %afi_safi, count, "marked routes as stale");
        }
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.gr_stale_afi_safis = gr_afi_safis.iter().copied().collect();
        }
    }

    /// Emit a BMP PeerDown if the peer's session just ended: a PeerUp was
    /// outstanding and no connection is Established anymore. Idempotent; clears
    /// the stored session identity so the next establishment emits a PeerUp.
    fn bmp_peer_down_if_ended(&mut self, peer_ip: IpAddr, reason: PeerDownReason) {
        let Some(peer) = self.peers.get(&peer_ip) else {
            return;
        };
        if peer.established_conn().is_some() {
            return;
        }
        let Some(identity) = peer.bmp_session else {
            return;
        };
        self.broadcast_bmp(BmpOp::PeerDown {
            peer_ip,
            peer_as: identity.peer_as,
            peer_bgp_id: identity.peer_bgp_id,
            reason,
            use_4byte_asn: identity.use_4byte_asn,
        });
        if let Some(peer) = self.peers.get_mut(&peer_ip) {
            peer.bmp_session = None;
        }
    }

    /// Handle peer reaching Established state - BMP PeerUp, route propagation, GR stale handling
    async fn handle_peer_established(&mut self, peer_ip: IpAddr) {
        let Some(peer) = self.peers.get(&peer_ip) else {
            return;
        };

        // Get the established connection
        let Some(conn) = peer.established_conn() else {
            return;
        };

        // Extract capabilities and peer_op_tx before propagate_routes.
        // Capabilities are always present for an established connection.
        let Some(capabilities) = conn.capabilities.clone() else {
            return;
        };
        let peer_op_tx = peer.peer_op_tx.clone();
        let session_num = conn.session_num;

        // BMP PeerUp: emit once per session.
        let peer_up = if peer.bmp_session.is_none() {
            match (conn.asn, conn.bgp_id, &conn.conn_info) {
                (Some(asn), Some(bgp_id), Some(conn_info)) => Some((
                    BmpPeerIdentity {
                        peer_as: asn,
                        peer_bgp_id: bgp_id,
                        use_4byte_asn: peer.supports_4byte_asn(),
                    },
                    conn_info.clone(),
                )),
                _ => None,
            }
        } else {
            None
        };

        if let Some((identity, conn_info)) = peer_up {
            self.broadcast_bmp(BmpOp::PeerUp {
                peer_ip,
                peer_as: identity.peer_as,
                peer_bgp_id: identity.peer_bgp_id,
                local_addr: conn_info.local_addr,
                local_port: conn_info.local_port,
                remote_port: conn_info.remote_port,
                sent_open: conn_info.sent_open,
                received_open: conn_info.received_open,
                use_4byte_asn: identity.use_4byte_asn,
            });
            if let Some(peer) = self.peers.get_mut(&peer_ip) {
                peer.bmp_session = Some(identity);
            }
        }

        // RFC 7947: Warn if route-server client doesn't have ADD-PATH enabled
        if let Some(cfg) = self.config.find_peer(peer_ip) {
            if cfg.rs_client && matches!(cfg.add_path_send, AddPathSend::Disabled) {
                warn!(
                    %peer_ip,
                    "Route server could hide paths without add-path. Enable add-path send."
                );
            }
        }

        self.sweep_stale(peer_ip, &capabilities).await;

        // Send full loc-rib to the newly established peer
        let mut negotiated_afi_safis = capabilities.afi_safis();
        // The deferred ones are sent once their routes are selected.
        negotiated_afi_safis.retain(|afi_safi| !self.restart_mgr.is_deferred(afi_safi));
        for afi_safi in &negotiated_afi_safis {
            let start = Instant::now();
            self.send_routes_to_peer(peer_ip, afi_safi.afi, afi_safi.safi);
            self.telemetry.metric(
                metrics::INITIAL_ADVERTISEMENT_MILLISECONDS,
                start.elapsed().as_millis() as u64,
                Unit::Milliseconds,
                &[("Peer", &peer_ip), ("AfiSafi", afi_safi)],
                &[&["Peer"], &["AfiSafi"], &["Peer", "AfiSafi"]],
                &[],
            );
        }

        self.installs
            .queue_eor(peer_op_tx, session_num, negotiated_afi_safis);
    }

    /// Remove every route learned from the peer, stale ones included, and
    /// stop the LLGR timers that would expire them.
    pub(crate) async fn remove_peer_routes(&mut self, peer_ip: IpAddr) {
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.llgr_timers.cancel_all();
            peer_info.gr_stale_afi_safis.clear();
        }
        let delta = self.rib.remove_peer(peer_ip);
        self.apply_delta(delta).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::PeerOp;
    use crate::bgp::rpki::vrp::RpkiValidation;
    use crate::bgp::server::test_helpers::{make_server, peer_task_id};
    use crate::bgp::table::{PathAttrs, RouteKey};
    use crate::bgp::wire::msg_update::NextHopAddr;
    use crate::conf::bgp::{BgpConfig, PeerAddr};
    use crate::krib::{
        start as start_krib, IfaceIndex, KribChange, MemoryKernel, ProtocolRoute, RouteInstall,
        RouteProtocol,
    };
    use crate::net::IpNetwork;
    use crate::telemetry::Telemetry;
    use std::collections::BTreeMap;
    use std::str::FromStr;

    fn addrs(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    async fn add_local_route(server: &mut BgpServer, prefix: &str) {
        let prefix = IpNetwork::from_str(prefix).unwrap();
        let nh = NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1));
        let delta = server
            .rib
            .add_local_route(RouteKey::Prefix(prefix), PathAttrs::local(nh), |_, _| {
                RpkiValidation::NotFound
            })
            .unwrap();
        server.apply_delta(delta).await;
    }

    #[test]
    fn test_ipv4_nh() {
        let cases = [
            (
                vec!["2001:db8::1", "169.254.0.1", "10.0.0.1", "10.0.0.2"],
                Some("10.0.0.1"),
            ),
            (
                vec!["2001:db8::1", "127.0.0.1", "169.254.0.1", "169.254.0.2"],
                Some("169.254.0.1"),
            ),
            (vec!["2001:db8:1::1", "fe80::1"], None),
            (vec!["::1", "127.0.0.1"], None),
            (vec![], None),
        ];
        for (list, expected) in cases {
            let expected = expected.map(|addr| addr.parse::<Ipv4Addr>().unwrap());
            assert_eq!(ipv4_nh(&addrs(&list)), expected, "{:?}", list);
        }
    }

    #[test]
    fn test_ipv6_nh() {
        let cases = [
            (
                vec![
                    "10.0.0.1",
                    "fe80::1",
                    "::ffff:10.0.0.1",
                    "2001:db8::1",
                    "2001:db8::2",
                ],
                Some("2001:db8::1"),
            ),
            (vec!["10.0.2.1", "fe80::2"], None),
            (vec!["127.0.0.1", "::1"], None),
            (vec![], None),
        ];
        for (list, expected) in cases {
            let expected = expected.map(|addr| addr.parse::<Ipv6Addr>().unwrap());
            assert_eq!(ipv6_nh(&addrs(&list)), expected, "{:?}", list);
        }
    }

    #[tokio::test]
    async fn test_session_nhs_come_from_peer_iface() {
        // eth0.10 and eth0.20 share eth0's MAC, so their link-local address.
        let vlan = |index, name: &str, v4: &str| IfaceInfo {
            index: IfaceIndex::new(index).unwrap(),
            name: name.to_string(),
            addrs: vec!["fe80::1".parse().unwrap(), v4.parse().unwrap()],
            up: true,
        };
        let kernel = MemoryKernel::new();
        kernel.set_ifaces(vec![
            vlan(3, "eth0.10", "10.0.10.1"),
            vlan(4, "eth0.20", "10.0.20.1"),
        ]);
        let krib = start_krib(kernel, RouteInstall::Off, Telemetry::default())
            .await
            .unwrap();

        let cases = [
            ("fe80::2%eth0.10", "10.0.10.1"),
            ("fe80::2%eth0.20", "10.0.20.1"),
        ];
        for (peer, expected) in cases {
            let (mut server, _dir) = make_server();
            server.set_krib(krib.clone());
            let addr: PeerAddr = peer.parse().unwrap();
            let peer_ip = addr.ip();
            server
                .config
                .insert_peer(PeerConfig::new(addr, Asn::new(65001).unwrap()))
                .unwrap();
            let addrs = SessionAddrs {
                local: "fe80::1".parse().unwrap(),
                peer: peer_ip,
            };
            let iface = server.find_nh_iface(addrs).await;
            let nhs = server.session_nhs(addrs, iface.as_ref());
            assert_eq!(
                nhs,
                LocalNextHops {
                    ipv4: Some(expected.parse().unwrap()),
                    ipv6: Some("fe80::1".parse().unwrap()),
                    link_local: Some("fe80::1".parse().unwrap()),
                },
                "{}",
                peer
            );
        }
    }

    /// A server with one iBGP peer that hasn't established yet, and what the
    /// peer's task gets.
    fn server_with_peer(peer_ip: IpAddr) -> (BgpServer, mpsc::UnboundedReceiver<PeerOp>) {
        let mut config = BgpConfig::new(Asn::new(65000).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        config.peers.push(PeerConfig {
            addr: Some(PeerAddr::new(peer_ip, None).unwrap()),
            ..Default::default()
        });
        let mut server = BgpServer::from_config(config).unwrap();
        let (peer_op_tx, peer_op_rx) = mpsc::unbounded_channel();
        let mut peer = PeerInfo::new(peer_task_id(), false, peer_op_tx);
        peer.conn.asn = Asn::new(65000);
        peer.conn.capabilities = Some(PeerCapabilities::default());
        server.peers.insert(peer_ip, peer);
        server.refresh_peer_policies(peer_ip);
        (server, peer_op_rx)
    }

    async fn establish(server: &mut BgpServer, session_num: SessionNum) {
        server
            .handle_peer_event(PeerEvent {
                task_id: peer_task_id(),
                body: PeerEventBody::StateChanged {
                    state: BgpState::Established,
                    session_num,
                },
            })
            .await;
    }

    /// The UPDATEs and End-of-RIBs the peer's task got, with their session.
    fn sent_ops(peer_op_rx: &mut mpsc::UnboundedReceiver<PeerOp>) -> Vec<(&'static str, u64)> {
        let mut ops = Vec::new();
        while let Ok(op) = peer_op_rx.try_recv() {
            match op {
                PeerOp::SendUpdate { session_num, .. } => ops.push(("update", session_num.0)),
                PeerOp::SendEndOfRib { session_num, .. } => ops.push(("end-of-rib", session_num.0)),
                _ => {}
            }
        }
        ops
    }

    #[tokio::test]
    async fn test_peer_ops_tagged_with_session() {
        let (mut server, mut peer_op_rx) = server_with_peer("10.0.0.1".parse().unwrap());

        // Idle: nothing sent
        add_local_route(&mut server, "10.1.0.0/24").await;
        // Sends 10.1.0.0/24, then SendEndOfRib
        establish(&mut server, SessionNum(7)).await;
        add_local_route(&mut server, "10.2.0.0/24").await;

        assert_eq!(
            sent_ops(&mut peer_op_rx),
            [("update", 7), ("end-of-rib", 7), ("update", 7)]
        );
    }

    /// RFC 4724 Section 4: a new peer gets End-of-RIB after the routes that
    /// were on their way to the kernel.
    #[tokio::test]
    async fn test_eor_waits_for_installs() {
        let (mut server, mut peer_op_rx) = server_with_peer("10.0.0.1".parse().unwrap());
        let route_install = RouteInstall::On {
            metric: 20,
            retain_fib: false,
            fib_sync_interval: None,
        };
        let krib = start_krib(MemoryKernel::new(), route_install, Telemetry::default())
            .await
            .unwrap();
        server.set_krib(krib);
        server.start_nh_tracking();

        let prefix = "10.1.0.0/24";
        add_local_route(&mut server, prefix).await;
        let route = ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: prefix.parse().unwrap(),
            nhs: BTreeMap::new(),
        };
        server
            .installs
            .send(&server.krib, vec![KribChange::Set(route)]);
        establish(&mut server, SessionNum(7)).await;
        assert_eq!(sent_ops(&mut peer_op_rx), []);

        let written = server.krib.next_event().await.unwrap();
        server.handle_krib_event(written).await;
        assert_eq!(
            sent_ops(&mut peer_op_rx),
            [("update", 7), ("end-of-rib", 7)]
        );
    }
}
