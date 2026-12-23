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
use super::{bmp_route_format, BgpServer, BmpOp, ConnectionInfo};
use crate::bgp::log::{info, warn};
use crate::bgp::peer::outgoing::{
    batch_announcements, propagate_routes_to_peer, PeerExportContext,
};
use crate::bgp::table::{split_withdrawals, Path, RouteDelta, RouteKey, RoutePath, Withdrawal};
use crate::bgp::wire::msg_update::UpdateMessage;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{is_supported_family, PeerConfig};
use crate::krib::{InterfaceIndex, KribChange, ProtocolRoute, RouteProtocol, Weight, WrittenRoute};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

impl BgpServer {
    /// Broadcast a BMP operation to all active BMP tasks
    pub(crate) fn broadcast_bmp(&self, op: BmpOp) {
        let op = Arc::new(op);
        for task_info in self.bmp_tasks.values() {
            let _ = task_info.task_tx.send(Arc::clone(&op));
        }
    }

    /// Sends best route changes to krib and propagates the change to peers.
    /// With installs, peers get a new best route once the kernel has it.
    pub(crate) async fn apply_delta(&mut self, delta: RouteDelta) {
        self.install_best_routes(&delta.best_changed);
        self.propagate_routes(delta).await;
        self.installs.send_due_eors();
    }

    /// Propagates routes that waited for their write to the kernel. None
    /// when krib has stopped.
    pub(super) async fn handle_written_routes(&mut self, written: Option<Vec<WrittenRoute>>) {
        let keys = self.installs.finish(written);
        self.propagate_routes(RouteDelta {
            best_changed: keys.clone(),
            changed: keys,
        })
        .await;
        self.installs.send_due_eors();
    }

    /// Tells krib the best routes for `keys`. Those it installs wait for their
    /// write.
    pub(super) fn install_best_routes(&mut self, keys: &[RouteKey]) {
        let loc = self.rib.loc();
        let changes: Vec<KribChange> = keys
            .iter()
            .filter_map(|key| {
                let best = loc.get_best_path(key);
                let iface = best
                    .and_then(|path| path.source().peer_ip())
                    .and_then(|peer_ip| self.session_iface(peer_ip));
                krib_change(key, best, iface)
            })
            .collect();
        if !changes.is_empty() {
            self.installs.send(&self.krib, changes);
        }
    }

    /// Kernel index of the interface a peer's last session ran on.
    pub(super) fn session_iface(&self, peer_ip: IpAddr) -> Option<InterfaceIndex> {
        self.peers.get(&peer_ip)?.last_iface
    }

    /// Propagate route changes to all established peers.
    ///
    /// This includes the peer whose UPDATE caused the change: it may need a withdraw
    /// or a replacement path. Split horizon is applied per path on export.
    ///
    /// A route not in the kernel yet is only withdrawn (RFC 4271 Section 9.1.3).
    ///
    /// Loops per-AFI/SAFI so ADD-PATH is checked per address family, not globally.
    ///
    /// RFC 4456 Route Reflector filtering is handled by compute_export_path based on:
    /// - path.source.is_rr_client(): whether source peer was an RR client
    /// - rr_client: whether peer is an RR client
    pub(crate) async fn propagate_routes(&mut self, delta: RouteDelta) {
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

            let peer_tx = entry.peer_tx.clone();
            let Some(capabilities) = conn.capabilities.clone() else {
                continue;
            };

            let peer_asn = conn.asn.unwrap_or(local_asn);
            let conn_info = conn.conn_info.as_ref();
            let (local_ipv4, local_ipv6) = local_next_hops(conn_info, local_addr);
            let local_link_local = conn_info.and_then(|ci| ci.next_hops.link_local);
            let send_format = conn.send_format();
            let negotiated_afi_safis = conn.negotiated_afi_safis();

            let ctx = PeerExportContext {
                peer_addr: *peer_addr,
                peer_tx: &peer_tx,
                session: conn.session,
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
            propagate_routes_to_peer(&ctx, &delta, &loc_rib, adj_rib_out, |key| {
                self.installs.contains(key)
            });
        }
    }

    pub(super) fn resend_routes_to_peer(&mut self, peer_ip: IpAddr, afi: Afi, safi: Safi) {
        let Some(peer_info) = self.peers.get(&peer_ip) else {
            warn!(%peer_ip, "resend routes for unknown peer");
            return;
        };

        if !is_supported_family(afi, safi) {
            warn!(?afi, ?safi, "unsupported AFI/SAFI");
            return;
        }
        let (
            peer_asn,
            peer_tx,
            session,
            capabilities,
            send_format,
            local_ipv4,
            local_ipv6,
            local_link_local,
            negotiated_afi_safis,
        ) = {
            let peer_tx = peer_info.peer_tx.clone();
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
            let conn_info = conn.conn_info.as_ref();
            let (local_ipv4, local_ipv6) = local_next_hops(conn_info, self.local_addr);
            let local_link_local = conn_info.and_then(|ci| ci.next_hops.link_local);
            let negotiated_afi_safis = conn.negotiated_afi_safis();
            (
                peer_asn,
                peer_tx,
                conn.session,
                capabilities,
                send_format,
                local_ipv4,
                local_ipv6,
                local_link_local,
                negotiated_afi_safis,
            )
        };

        let Some(peer_cfg) = self.config.find_peer(peer_ip) else {
            warn!(%peer_ip, "resend routes: peer config missing");
            return;
        };
        let ctx = PeerExportContext {
            peer_addr: peer_ip,
            peer_tx: &peer_tx,
            session,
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

        // A route on its way to the kernel follows once written, unless the
        // peer has it already.
        let adj_rib_out = self.rib.adj_out(peer_ip);
        let all_keys: Vec<RouteKey> = self
            .rib
            .loc()
            .routes(Some(AfiSafi::new(afi, safi)))
            .map(|dest| &dest.key)
            .filter(|key| {
                !self.installs.contains(key) || adj_rib_out.is_some_and(|sent| sent.contains(key))
            })
            .cloned()
            .collect();
        let delta = RouteDelta {
            best_changed: all_keys.clone(),
            changed: all_keys,
        };
        let (loc_rib, adj_rib_out) = self.rib.export_tables(peer_ip);
        propagate_routes_to_peer(&ctx, &delta, &loc_rib, adj_rib_out, |_| false);

        info!(%peer_ip, ?afi, "resent routes to peer");
    }

    pub(super) fn send_bmp_route_monitoring(
        &self,
        peer_ip: IpAddr,
        peer_as: u32,
        peer_bgp_id: u32,
        withdrawn: &[Withdrawal],
        announced: &[RoutePath],
    ) {
        // Mirror the actual BGP session encoding
        let format = bmp_route_format(self.peers.get(&peer_ip));

        // Send withdrawals: IP, LS, and LS-VPN in separate UPDATEs, each split
        // to fit MAX_MESSAGE_SIZE like on the BGP session
        let (ip_withdrawn, ls_withdrawn, ls_vpn_withdrawn) = split_withdrawals(withdrawn);
        let ls = AfiSafi::new(Afi::LinkState, Safi::LinkState);
        let ls_vpn = AfiSafi::new(Afi::LinkState, Safi::LinkStateVpn);
        let updates = UpdateMessage::new_withdraws(ip_withdrawn, format)
            .into_iter()
            .chain(UpdateMessage::new_ls_withdraws(ls_withdrawn, ls, format))
            .chain(UpdateMessage::new_ls_withdraws(
                ls_vpn_withdrawn,
                ls_vpn,
                format,
            ));
        for update in updates {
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
fn local_next_hops(
    conn_info: Option<&ConnectionInfo>,
    listen_addr: IpAddr,
) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    match (conn_info, listen_addr) {
        (Some(info), _) => (info.next_hops.ipv4, info.next_hops.ipv6),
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
    iface: Option<InterfaceIndex>,
) -> Option<KribChange> {
    let RouteKey::Prefix(prefix) = *key else {
        return None;
    };
    let nh = best.and_then(|path| forwarding_nh(path.source(), *path.next_hop(), iface));
    let Some(nh) = nh else {
        return Some(KribChange::Remove(RouteProtocol::Bgp, prefix));
    };
    Some(KribChange::Set(ProtocolRoute {
        protocol: RouteProtocol::Bgp,
        prefix,
        nhs: BTreeMap::from([(nh, Weight::ONE)]),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::table::{PathAttrs, RouteSource};
    use crate::bgp::test_helpers::create_test_path_with;
    use crate::bgp::wire::msg_update::NextHopAddr;
    use crate::krib::NextHop;
    use crate::net::IpNetwork;

    #[test]
    fn test_krib_change() {
        let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        let eth1 = || InterfaceIndex::new(3);
        let on_eth1 = NextHop::LinkLocal(link_local, InterfaceIndex::new(3).unwrap());
        let path = |next_hop, multihop| {
            let peer_ip = "192.0.2.9".parse().unwrap();
            let bgp_id = Ipv4Addr::new(192, 0, 2, 9);
            Some(create_test_path_with(peer_ip, bgp_id, |path| {
                path.update_attrs(|attrs| {
                    attrs.next_hop = next_hop;
                    attrs.source = RouteSource::Ebgp {
                        peer_ip,
                        bgp_id,
                        multihop,
                    };
                })
            }))
        };
        let set = |next_hop| {
            Some(KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix,
                nhs: BTreeMap::from([(next_hop, Weight::ONE)]),
            }))
        };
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
                set(NextHop::Direct("192.0.2.1".parse().unwrap())),
            ),
            (
                "ipv6",
                path(NextHopAddr::Ipv6(global), false),
                eth1(),
                set(NextHop::Direct(IpAddr::V6(global))),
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
                set(NextHop::Direct(IpAddr::V6(global))),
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
                remove,
            ),
            (
                "ipv4 from a multihop peer",
                path(NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1)), true),
                None,
                set(NextHop::Recursive("192.0.2.1".parse().unwrap())),
            ),
            (
                "ipv6 from a multihop peer",
                path(NextHopAddr::Ipv6(global), true),
                eth1(),
                set(NextHop::Recursive(IpAddr::V6(global))),
            ),
            (
                "global and link-local from a multihop peer",
                path(NextHopAddr::Ipv6WithLinkLocal(global, link_local), true),
                eth1(),
                set(NextHop::Recursive(IpAddr::V6(global))),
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
