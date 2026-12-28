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

use super::krib::forwarding_nh;
use super::{bmp_route_format, BgpServer, BmpOp, LocalNextHops};
use crate::bgp::log::{info, warn};
use crate::bgp::peer::outgoing::{
    announce_routes, batch_announcements, propagate_routes_to_peer, PeerExportContext,
};
use crate::bgp::table::{
    withdrawal_updates, Path, Route, RouteDelta, RouteKey, RoutePath, Withdrawal,
};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{is_supported_family, Asn, PeerConfig};
use crate::krib::{IfaceIndex, KribChange, ProtocolRoute, RouteProtocol, Weight};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

impl BgpServer {
    /// Broadcast a BMP operation to all active BMP tasks
    pub(crate) fn broadcast_bmp(&self, op: BmpOp) {
        let op = Arc::new(op);
        for task_info in self.bmp_tasks.values() {
            let _ = task_info.bmp_op_tx.send(Arc::clone(&op));
        }
    }

    /// Installs best route changes and propagates them to peers.
    pub(crate) async fn apply_delta(&mut self, delta: RouteDelta) {
        self.install_best_routes(&delta.best_changed);
        self.propagate_routes(delta).await;
    }

    /// Tells krib the best routes for `keys`.
    pub(super) fn install_best_routes(&self, keys: &[RouteKey]) {
        let loc = self.rib.loc();
        let changes: Vec<KribChange> = keys
            .iter()
            .filter(|key| !self.restart_mgr.is_deferred(&key.afi_safi()))
            .filter_map(|key| {
                let best = loc.get_best_path(key);
                let iface = best
                    .and_then(|path| path.source().peer_ip())
                    .and_then(|peer_ip| self.session_iface(peer_ip));
                krib_change(key, best, iface)
            })
            .collect();
        if !changes.is_empty() {
            self.krib.update(changes);
        }
    }

    /// Kernel index of the interface a peer's last session ran on.
    pub(super) fn session_iface(&self, peer_ip: IpAddr) -> Option<IfaceIndex> {
        self.peers.get(&peer_ip)?.last_iface
    }

    /// Propagate route changes to all established peers.
    ///
    /// This includes the peer whose UPDATE caused the change: it may need a withdraw
    /// or a replacement path. Split horizon is applied per path on export.
    ///
    /// Loops per-AFI/SAFI so ADD-PATH is checked per address family, not globally.
    ///
    /// RFC 4456 Route Reflector filtering is handled by compute_export_path based on:
    /// - path.source.is_rr_client(): whether source peer was an RR client
    /// - rr_client: whether peer is an RR client
    pub(crate) async fn propagate_routes(&mut self, mut delta: RouteDelta) {
        for keys in [&mut delta.changed, &mut delta.best_changed] {
            keys.retain(|key| !self.restart_mgr.is_deferred(&key.afi_safi()));
        }
        if !delta.has_changes() {
            return;
        }

        let local_asn = self.config.asn;
        let cluster_id = self.config.cluster_id();
        let local_addr = self.local_addr;
        let peer_cfg_by_ip: HashMap<IpAddr, &PeerConfig> = self
            .config
            .peers
            .iter()
            .filter_map(|cfg| cfg.ip().map(|ip| (ip, cfg)))
            .collect();

        for (peer_addr, entry) in &self.peers {
            let Some(peer_cfg) = peer_cfg_by_ip.get(peer_addr).copied() else {
                continue;
            };
            let Some(conn) = entry.established_conn() else {
                continue;
            };

            let peer_op_tx = entry.peer_op_tx.clone();
            let Some(capabilities) = conn.capabilities.clone() else {
                continue;
            };

            let peer_asn = conn.asn.unwrap_or(local_asn);
            let nhs = conn.next_hops.as_ref();
            let (local_ipv4, local_ipv6) = local_nhs(nhs, local_addr);
            let local_link_local = nhs.and_then(|nhs| nhs.link_local);
            let send_format = conn.send_format();
            let negotiated_afi_safis = conn.negotiated_afi_safis();

            let ctx = PeerExportContext {
                peer_addr: *peer_addr,
                peer_op_tx: &peer_op_tx,
                session_num: conn.session_num,
                local_asn,
                peer_asn,
                local_ipv4,
                local_ipv6,
                local_link_local,
                export_policies: &entry.export_policies,
                rr_client: peer_cfg.rr_client,
                rs_client: peer_cfg.rs_client,
                cluster_id,
                send_format,
                negotiated_afi_safis: &negotiated_afi_safis,
                next_hop_self: peer_cfg.next_hop_self,
                graceful_shutdown: peer_cfg.graceful_shutdown,
                capabilities: &capabilities,
                send_rpki_community: peer_cfg.send_rpki_community,
                tunnel_encap_send: peer_cfg.tunnel_encap_send,
            };

            let (loc_rib, adj_rib_out) = self.rib.export_tables(*peer_addr);
            propagate_routes_to_peer(&ctx, &delta, &loc_rib, adj_rib_out);
        }
    }

    /// Send the peer the routes of a family that its Adj-RIB-Out doesn't hold.
    pub(super) fn send_routes_to_peer(&mut self, peer_ip: IpAddr, afi: Afi, safi: Safi) {
        let Some(peer_info) = self.peers.get(&peer_ip) else {
            warn!(%peer_ip, "send routes to unknown peer");
            return;
        };

        if !is_supported_family(afi, safi) {
            warn!(?afi, ?safi, "unsupported AFI/SAFI");
            return;
        }
        if self.restart_mgr.is_deferred(&AfiSafi::new(afi, safi)) {
            return;
        }
        let (
            peer_asn,
            peer_op_tx,
            session_num,
            capabilities,
            send_format,
            local_ipv4,
            local_ipv6,
            local_link_local,
            negotiated_afi_safis,
        ) = {
            let peer_op_tx = peer_info.peer_op_tx.clone();
            let Some(conn) = peer_info.established_conn() else {
                return;
            };
            let Some(peer_asn) = conn.asn else {
                return;
            };
            let Some(capabilities) = conn.capabilities.clone() else {
                return;
            };
            let send_format = conn.send_format();
            let nhs = conn.next_hops.as_ref();
            let (local_ipv4, local_ipv6) = local_nhs(nhs, self.local_addr);
            let local_link_local = nhs.and_then(|nhs| nhs.link_local);
            let negotiated_afi_safis = conn.negotiated_afi_safis();
            (
                peer_asn,
                peer_op_tx,
                conn.session_num,
                capabilities,
                send_format,
                local_ipv4,
                local_ipv6,
                local_link_local,
                negotiated_afi_safis,
            )
        };

        let Some(peer_cfg) = self.config.find_peer(peer_ip) else {
            warn!(%peer_ip, "send routes: peer config missing");
            return;
        };
        let ctx = PeerExportContext {
            peer_addr: peer_ip,
            peer_op_tx: &peer_op_tx,
            session_num,
            local_asn: self.config.asn,
            peer_asn,
            local_ipv4,
            local_ipv6,
            local_link_local,
            export_policies: &peer_info.export_policies,
            rr_client: peer_cfg.rr_client,
            rs_client: peer_cfg.rs_client,
            cluster_id: self.config.cluster_id(),
            send_format,
            negotiated_afi_safis: &negotiated_afi_safis,
            next_hop_self: peer_cfg.next_hop_self,
            graceful_shutdown: peer_cfg.graceful_shutdown,
            capabilities: &capabilities,
            send_rpki_community: peer_cfg.send_rpki_community,
            tunnel_encap_send: peer_cfg.tunnel_encap_send,
        };

        let all_keys: Vec<RouteKey> = self
            .rib
            .loc()
            .routes(Some(AfiSafi::new(afi, safi)))
            .map(|dest| dest.key.clone())
            .collect();
        let delta = RouteDelta {
            best_changed: all_keys.clone(),
            changed: all_keys,
        };
        let (loc_rib, adj_rib_out) = self.rib.export_tables(peer_ip);
        propagate_routes_to_peer(&ctx, &delta, &loc_rib, adj_rib_out);

        info!(%peer_ip, ?afi, "sent routes to peer");
    }

    /// Send the peer its Adj-RIB-Out of a family again (RFC 2918 Section 4).
    pub(super) fn resend_routes_to_peer(&self, peer_ip: IpAddr, afi: Afi, safi: Safi) {
        let Some(peer) = self.peers.get(&peer_ip) else {
            return;
        };
        let (Some(conn), Some(adj_rib_out)) = (peer.established_conn(), self.rib.adj_out(peer_ip))
        else {
            return;
        };
        let routes: Vec<RoutePath> = adj_rib_out
            .get_routes(Some(AfiSafi::new(afi, safi)))
            .into_iter()
            .flat_map(|Route { key, paths }| {
                paths.into_iter().map(move |path| RoutePath {
                    key: key.clone(),
                    path,
                })
            })
            .collect();
        announce_routes(
            peer_ip,
            &peer.peer_op_tx,
            conn.session_num,
            &routes,
            conn.send_format(),
        );
    }

    pub(super) fn send_bmp_route_monitoring(
        &self,
        peer_ip: IpAddr,
        peer_as: Asn,
        peer_bgp_id: u32,
        withdrawn: &[Withdrawal],
        announced: &[RoutePath],
    ) {
        // Mirror the actual BGP session encoding
        let format = bmp_route_format(self.peers.get(&peer_ip));

        // Send withdrawals like on the BGP session
        for update in withdrawal_updates(withdrawn, format) {
            self.broadcast_bmp(BmpOp::RouteMonitoring {
                peer_ip,
                peer_as,
                peer_bgp_id,
                update,
            });
        }

        // Send announcements batched by path attributes
        if !announced.is_empty() {
            let batches = batch_announcements(announced, &format.add_path);
            for update in batches.iter().flat_map(|batch| batch.to_updates(format)) {
                self.broadcast_bmp(BmpOp::RouteMonitoring {
                    peer_ip,
                    peer_as,
                    peer_bgp_id,
                    update,
                });
            }
        }
    }
}

/// Our NEXT_HOP addresses by family. Before connection info arrives, use the
/// listen address.
fn local_nhs(
    nhs: Option<&LocalNextHops>,
    listen_addr: IpAddr,
) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    match (nhs, listen_addr) {
        (Some(nhs), _) => (nhs.ipv4, nhs.ipv6),
        (None, IpAddr::V4(addr)) => (Some(addr), None),
        (None, IpAddr::V6(addr)) => (None, Some(addr)),
    }
}

/// The krib change for a prefix's best path in BGP's Loc-RIB. No best path,
/// a locally originated one, or one without a usable next hop is a remove.
/// Keys other than prefixes are skipped. `iface` is the source session's.
fn krib_change(
    key: &RouteKey,
    best: Option<&Arc<Path>>,
    iface: Option<IfaceIndex>,
) -> Option<KribChange> {
    let RouteKey::Prefix(prefix) = *key else {
        return None;
    };
    let nh_and_source = best.and_then(|path| {
        let nh = forwarding_nh(path.source(), *path.nh(), iface)?;
        Some((nh, path.attrs.source_addr))
    });
    let Some((nh, source)) = nh_and_source else {
        return Some(KribChange::Remove(RouteProtocol::Bgp, prefix));
    };
    Some(KribChange::Set(ProtocolRoute {
        protocol: RouteProtocol::Bgp,
        prefix,
        nhs: BTreeMap::from([(nh, Weight::ONE)]),
        source,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::table::{PathAttrs, RouteSource};
    use crate::bgp::test_helpers::create_test_path_with;
    use crate::bgp::wire::msg_update::NextHopAddr;
    use crate::krib::Nh;
    use crate::net::IpNetwork;

    #[test]
    fn test_krib_change() {
        let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        let eth1 = || IfaceIndex::new(3);
        let on_eth1 = Nh::LinkLocal(link_local, IfaceIndex::new(3).unwrap());
        let path = |nh, multihop| {
            let peer_ip = "192.0.2.9".parse().unwrap();
            let bgp_id = Ipv4Addr::new(192, 0, 2, 9);
            Some(create_test_path_with(peer_ip, bgp_id, |path| {
                path.update_attrs(|attrs| {
                    attrs.next_hop = nh;
                    attrs.source = RouteSource::Ebgp {
                        peer_ip,
                        bgp_id,
                        multihop,
                    };
                })
            }))
        };
        let in_both = NextHopAddr::Ipv6WithLinkLocal(link_local, link_local);
        let set = |nh| {
            Some(KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix,
                nhs: BTreeMap::from([(nh, Weight::ONE)]),
                source: None,
            }))
        };
        let source: IpAddr = "192.0.2.10".parse().unwrap();
        let remove = Some(KribChange::Remove(RouteProtocol::Bgp, prefix));
        let local = Arc::new(Path::new(PathAttrs::local(NextHopAddr::Ipv4(
            Ipv4Addr::new(192, 0, 2, 1),
        ))));

        // (name, best path, interface, change)
        let cases = vec![
            ("no best path", None, None, remove.clone()),
            ("local", Some(local), None, remove.clone()),
            (
                "ipv4",
                path(NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1)), false),
                None,
                set(Nh::Direct("192.0.2.1".parse().unwrap())),
            ),
            (
                "ipv4 with a source address",
                path(NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1)), false).map(|path| {
                    let mut path = Path::clone(&path);
                    path.update_attrs(|attrs| attrs.source_addr = Some(source));
                    Arc::new(path)
                }),
                None,
                Some(KribChange::Set(ProtocolRoute {
                    protocol: RouteProtocol::Bgp,
                    prefix,
                    nhs: BTreeMap::from([(Nh::Direct("192.0.2.1".parse().unwrap()), Weight::ONE)]),
                    source: Some(source),
                })),
            ),
            (
                "ipv6",
                path(NextHopAddr::Ipv6(global), false),
                eth1(),
                set(Nh::Direct(IpAddr::V6(global))),
            ),
            (
                "link-local on the session's interface",
                path(NextHopAddr::Ipv6WithLinkLocal(global, link_local), false),
                eth1(),
                set(on_eth1),
            ),
            (
                "link-local without an interface uses the global",
                path(NextHopAddr::Ipv6WithLinkLocal(global, link_local), false),
                None,
                set(Nh::Direct(IpAddr::V6(global))),
            ),
            (
                "link-local with an unspecified global",
                path(
                    NextHopAddr::Ipv6WithLinkLocal(Ipv6Addr::UNSPECIFIED, link_local),
                    false,
                ),
                eth1(),
                set(on_eth1),
            ),
            (
                "link-local and unspecified global without an interface",
                path(
                    NextHopAddr::Ipv6WithLinkLocal(Ipv6Addr::UNSPECIFIED, link_local),
                    false,
                ),
                None,
                remove.clone(),
            ),
            (
                "only link-local",
                path(NextHopAddr::Ipv6(link_local), false),
                eth1(),
                set(on_eth1),
            ),
            (
                "only link-local without an interface",
                path(NextHopAddr::Ipv6(link_local), false),
                None,
                remove.clone(),
            ),
            (
                "ipv4 from a multihop peer",
                path(NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1)), true),
                None,
                set(Nh::Recursive("192.0.2.1".parse().unwrap())),
            ),
            (
                "ipv6 from a multihop peer",
                path(NextHopAddr::Ipv6(global), true),
                eth1(),
                set(Nh::Recursive(IpAddr::V6(global))),
            ),
            (
                "global and link-local from a multihop peer",
                path(NextHopAddr::Ipv6WithLinkLocal(global, link_local), true),
                eth1(),
                set(Nh::Recursive(IpAddr::V6(global))),
            ),
            (
                "only link-local from a multihop peer",
                path(NextHopAddr::Ipv6(link_local), true),
                eth1(),
                set(on_eth1),
            ),
            (
                "link-local with an unspecified global from a multihop peer",
                path(
                    NextHopAddr::Ipv6WithLinkLocal(Ipv6Addr::UNSPECIFIED, link_local),
                    true,
                ),
                eth1(),
                set(on_eth1),
            ),
            (
                "link-local in both fields",
                path(in_both, false),
                eth1(),
                set(on_eth1),
            ),
            (
                "link-local in both fields without an interface",
                path(in_both, false),
                None,
                remove.clone(),
            ),
            (
                "link-local in both fields from a multihop peer",
                path(in_both, true),
                eth1(),
                set(on_eth1),
            ),
            (
                "link-local in both fields from a multihop peer without an interface",
                path(in_both, true),
                None,
                remove,
            ),
        ];
        for (name, best, iface, expected) in cases {
            assert_eq!(
                krib_change(&RouteKey::Prefix(prefix), best.as_ref(), iface),
                expected,
                "{}",
                name
            );
        }
    }
}
