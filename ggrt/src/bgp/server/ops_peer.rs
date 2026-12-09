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

//! Session changes reported by the peer tasks.

use super::ops::ServerOp;
use super::{
    BgpServer, BmpOp, BmpPeerIdentity, ConnectionInfo, LastSession, LocalNextHops, PeerInfo,
};
use crate::bgp::log::{debug, info, warn};
use crate::bgp::metrics;
use crate::bgp::peer::{BgpState, PeerCapabilities, PeerDownReason, PeerOp, SessionNum};
use crate::bgp::policy::AfiSafiPolicies;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{AddPathSend, Asn, PeerConfig, StaleTime};
use crate::krib::{InterfaceInfo, SessionAddrs};
use crate::telemetry::Unit;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Instant, SystemTime};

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

/// The first address in `addrs` usable as an IPv4 next hop.
fn ipv4_nh(addrs: &[IpAddr]) -> Option<Ipv4Addr> {
    addrs.iter().find_map(|addr| match addr {
        IpAddr::V4(v4)
            if !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()) =>
        {
            Some(*v4)
        }
        _ => None,
    })
}

impl BgpServer {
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
    pub(super) async fn find_session_iface(&self, addrs: SessionAddrs) -> Option<InterfaceInfo> {
        match self.named_iface(addrs.peer) {
            Some(name) => self.krib.iface(name).await,
            None => self.krib.get_session_iface(addrs).await,
        }
    }

    /// The interface whose addresses we send the peer as next hops. If the
    /// config names the session's interface, it is that one.
    pub(super) async fn find_nh_iface(&self, addrs: SessionAddrs) -> Option<InterfaceInfo> {
        match self.named_iface(addrs.peer) {
            Some(name) => self.krib.iface(name).await,
            None => self.krib.get_nh_iface(addrs).await,
        }
    }

    /// Our next hops for a session: our address, and the others from `iface`.
    pub(super) fn session_nhs(
        &self,
        addrs: SessionAddrs,
        iface: Option<&InterfaceInfo>,
    ) -> LocalNextHops {
        let on_named_iface = self.named_iface(addrs.peer).is_some();
        let link_local = iface
            .filter(|_| on_named_iface)
            .and_then(InterfaceInfo::link_local);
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
        gr_afi_safis: Vec<AfiSafi>,
    ) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };

        // RFC 9494 Section 4.1: LLGR-only families enter LLGR right away
        let llgr_only: Vec<(AfiSafi, StaleTime)> = peer
            .conn
            .capabilities
            .as_ref()
            .map(|caps| caps.llgr_only_afi_safis())
            .unwrap_or_default()
            .into_iter()
            .filter(|(afi_safi, _)| gr_afi_safis.contains(afi_safi))
            .collect();
        peer.conn.reset();
        self.rib.clear_adj_out(peer_ip);
        peer.rr_stale_timers.cancel_all();
        info!(%peer_ip, ?gr_afi_safis, "peer session ended");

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

        // A family already in LLGR keeps its timer (RFC 9494 Section 4.2)
        let llgr_start: Vec<(AfiSafi, StaleTime)> = llgr_only
            .into_iter()
            .filter(|(afi_safi, _)| !llgr_families.contains(afi_safi))
            .collect();
        let llgr_start_families: Vec<AfiSafi> =
            llgr_start.iter().map(|(afi_safi, _)| *afi_safi).collect();
        let delta = self.rib.apply_llgr(peer_ip, &llgr_start_families);
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            for (afi_safi, llst) in llgr_start {
                peer_info.llgr_timers.run(
                    afi_safi,
                    llst.get().into(),
                    ServerOp::LlgrTimerExpired { peer_ip, afi_safi },
                    self.op_tx.clone(),
                );
            }
        }
        self.apply_delta(delta).await;

        // BMP: Peer Down notification (only if a PeerUp was emitted and no
        // Established connection remains).
        self.bmp_peer_down_if_ended(peer_ip, reason);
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

        // Extract capabilities and peer_tx before propagate_routes.
        // Capabilities are always present for an established connection.
        let Some(capabilities) = conn.capabilities.clone() else {
            return;
        };
        let peer_tx = peer.peer_tx.clone();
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

        // Signal that loc-rib has been sent for all negotiated AFI/SAFIs
        for afi_safi in &negotiated_afi_safis {
            let _ = peer_tx.send(PeerOp::LocalRibSent {
                session_num,
                afi_safi: *afi_safi,
            });
        }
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
    use crate::bgp::server::test_helpers::make_server;
    use crate::bgp::table::{PathAttrs, RouteKey};
    use crate::bgp::wire::mp::{Afi, Safi};
    use crate::bgp::wire::msg_update::NextHopAddr;
    use crate::conf::bgp::{BgpConfig, PeerAddr};
    use crate::krib::{start as start_krib, InterfaceIndex, MemoryKernel, RouteInstall};
    use crate::net::IpNetwork;
    use std::str::FromStr;
    use tokio::sync::mpsc;

    fn addrs(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    async fn add_local_route(server: &mut BgpServer, prefix: &str) {
        let prefix = IpNetwork::from_str(prefix).unwrap();
        let nh = NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1));
        let delta = server
            .rib
            .add_local_route(RouteKey::Prefix(prefix), PathAttrs::local(nh))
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
        let vlan = |index, name: &str, v4: &str| InterfaceInfo {
            index: InterfaceIndex::new(index).unwrap(),
            name: name.to_string(),
            addrs: vec!["fe80::1".parse().unwrap(), v4.parse().unwrap()],
            up: true,
        };
        let kernel = MemoryKernel::new();
        kernel.set_ifaces(vec![
            vlan(3, "eth0.10", "10.0.10.1"),
            vlan(4, "eth0.20", "10.0.20.1"),
        ]);
        let krib = start_krib(kernel, RouteInstall::Off).await.unwrap();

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

    #[tokio::test]
    async fn test_peer_ops_tagged_with_session() {
        let peer_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let mut config = BgpConfig::new(Asn::new(65000).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        config.peers.push(PeerConfig {
            addr: Some("10.0.0.1".parse().unwrap()),
            ..Default::default()
        });
        let mut server = BgpServer::from_config(config).unwrap();
        let (peer_tx, mut peer_rx) = mpsc::unbounded_channel();
        let mut peer = PeerInfo::new(false, peer_tx);
        peer.conn.asn = Asn::new(65000);
        peer.conn.capabilities = Some(PeerCapabilities::default());
        server.peers.insert(peer_ip, peer);
        server.refresh_peer_policies(peer_ip);
        let afi_safi = AfiSafi::new(Afi::Ipv4, Safi::Unicast);

        // Idle: nothing sent
        add_local_route(&mut server, "10.1.0.0/24").await;
        // Resends 10.1.0.0/24, then LocalRibSent
        server
            .handle_server_op(ServerOp::PeerStateChanged {
                peer_ip,
                state: BgpState::Established,
                session_num: SessionNum(7),
            })
            .await;
        add_local_route(&mut server, "10.2.0.0/24").await;
        server
            .handle_server_op(ServerOp::LocalRibSent { peer_ip, afi_safi })
            .await;

        let mut ops = Vec::new();
        while let Ok(op) = peer_rx.try_recv() {
            match op {
                PeerOp::SendUpdate { session_num, .. } => ops.push(("update", session_num.0)),
                PeerOp::LocalRibSent { session_num, .. } => {
                    ops.push(("loc-rib sent", session_num.0))
                }
                _ => {}
            }
        }
        assert_eq!(
            ops,
            [
                ("update", 7),
                ("loc-rib sent", 7),
                ("update", 7),
                ("loc-rib sent", 7)
            ]
        );
    }
}
