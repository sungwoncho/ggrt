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

use super::{
    bmp_route_format, BgpServer, BmpOp, BmpPeerStats, Error, GetPeerResponse, GetPeersResponse,
    PeerInfo, ResetType, Table,
};
use crate::bgp::peer::outgoing::batch_announcements;
use crate::bgp::policy::DefinedSetType;
use crate::bgp::rpki::manager::{RpkiCacheState, RpkiOp};
use crate::bgp::rpki::vrp::{RpkiValidation, Vrp};
use crate::bgp::table::{Rib, Route, RoutePath};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::channel::request;
use crate::conf::bgp::{ActionsConfig, Asn, DefinedSetConfig, StatementConfig};
use crate::net::IpNetwork;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

/// Requests from gRPC and library users that leave the config alone.
pub enum MgmtOp {
    ResetPeer {
        addr: IpAddr,
        reset_type: ResetType,
        afi: Option<Afi>,
        safi: Option<Safi>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    GetPeers {
        response: oneshot::Sender<Result<Vec<GetPeersResponse>, Error>>,
    },
    GetPeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<GetPeerResponse, Error>>,
    },
    GetRoutes {
        table: Table,
        afi_safi: Option<AfiSafi>,
        response: oneshot::Sender<Result<Vec<Route>, Error>>,
    },
    GetRoutesStream {
        table: Table,
        afi_safi: Option<AfiSafi>,
        response: oneshot::Sender<Result<mpsc::UnboundedReceiver<Route>, Error>>,
    },
    GetPeersStream {
        response: oneshot::Sender<Result<mpsc::UnboundedReceiver<GetPeersResponse>, Error>>,
    },
    GetServerInfo {
        response: oneshot::Sender<Result<(IpAddr, u16, u64, u64), Error>>,
    },
    GetBmpServers {
        response: oneshot::Sender<Result<Vec<String>, Error>>,
    },
    ListDefinedSets {
        set_type: Option<DefinedSetType>,
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<DefinedSetConfig>, Error>>,
    },
    ListPolicies {
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<PolicyInfoResponse>, Error>>,
    },
    GetRpkiCaches {
        response: oneshot::Sender<Result<(Vec<RpkiCacheState>, usize), Error>>,
    },
    GetRpkiValidation {
        prefix: IpNetwork,
        origin_as: u32,
        response: oneshot::Sender<Result<(RpkiValidation, Vec<Vrp>), Error>>,
    },
    /// Stop the server. Replies once peers got Cease and tasks stopped.
    Shutdown {
        response: oneshot::Sender<Result<(), Error>>,
    },
}

#[derive(Debug, Clone)]
pub struct PolicyInfoResponse {
    pub name: String,
    pub statements: Vec<StatementConfig>,
    pub default_action: Option<ActionsConfig>,
}

/// Send initial BMP messages for existing peers after BMP server connects.
pub(super) fn send_initial_bmp_state(
    bmp_op_tx: &mpsc::UnboundedSender<Arc<BmpOp>>,
    established_peers: Vec<(IpAddr, &PeerInfo)>,
    rib: &Rib,
) {
    // Send all PeerUp messages first
    for (peer_ip, peer_info) in &established_peers {
        let Some(conn) = peer_info.established_conn() else {
            continue;
        };
        if let (Some(asn), Some(bgp_id), Some(conn_info)) = (conn.asn, conn.bgp_id, &conn.conn_info)
        {
            let use_4byte_asn = peer_info.supports_4byte_asn();
            let _ = bmp_op_tx.send(Arc::new(BmpOp::PeerUp {
                peer_ip: *peer_ip,
                peer_as: asn,
                peer_bgp_id: bgp_id,
                local_addr: conn_info.local_addr,
                local_port: conn_info.local_port,
                remote_port: conn_info.remote_port,
                sent_open: conn_info.sent_open.clone(),
                received_open: conn_info.received_open.clone(),
                use_4byte_asn,
            }));
        }
    }

    // Then send all RouteMonitoring messages from each peer's adj-rib-in
    for (peer_ip, peer_info) in established_peers {
        let Some(conn) = peer_info.established_conn() else {
            continue;
        };
        if let (Some(asn), Some(bgp_id)) = (conn.asn, conn.bgp_id) {
            let routes = rib.adj_in(peer_ip).get_routes(None);
            let format = bmp_route_format(Some(peer_info));

            // Build BMP Route Monitoring messages for this peer's routes.
            let announcements: Vec<RoutePath> = routes
                .iter()
                .flat_map(|route| {
                    route.paths.iter().map(|path| RoutePath {
                        key: route.key.clone(),
                        path: Arc::clone(path),
                    })
                })
                .collect();
            let batches = batch_announcements(&announcements, &format.add_path);
            for update in batches.iter().flat_map(|batch| batch.to_updates(format)) {
                let _ = bmp_op_tx.send(Arc::new(BmpOp::RouteMonitoring {
                    peer_ip,
                    peer_as: asn,
                    peer_bgp_id: bgp_id,
                    update,
                }));
            }
        }
    }
}

impl BgpServer {
    pub(crate) async fn handle_mgmt_op(&mut self, op: MgmtOp) {
        match op {
            MgmtOp::ResetPeer {
                addr,
                reset_type,
                afi,
                safi,
                response,
            } => {
                self.handle_reset_peer(addr, reset_type, afi, safi, response)
                    .await;
            }
            MgmtOp::GetPeers { response } => {
                self.handle_get_peers(response);
            }
            MgmtOp::GetPeer { addr, response } => {
                self.handle_get_peer(addr, response);
            }
            MgmtOp::GetRoutes {
                table,
                afi_safi,
                response,
            } => {
                let _ = response.send(self.get_routes(table, afi_safi));
            }
            MgmtOp::GetRoutesStream {
                table,
                afi_safi,
                response,
            } => {
                let (tx, rx) = mpsc::unbounded_channel();
                let _ = response.send(Ok(rx));
                if let Ok(routes) = self.get_routes(table, afi_safi) {
                    for route in routes {
                        if tx.send(route).is_err() {
                            break;
                        }
                    }
                }
            }
            MgmtOp::GetPeersStream { response } => {
                self.handle_get_peers_stream(response);
            }
            MgmtOp::GetServerInfo { response } => {
                let num_routes = self.rib.loc().len() as u64;
                let num_paths = self.rib.loc().paths_len() as u64;
                let _ = response.send(Ok((
                    self.local_addr,
                    self.local_port,
                    num_routes,
                    num_paths,
                )));
            }
            MgmtOp::GetBmpServers { response } => {
                self.handle_get_bmp_servers(response);
            }
            MgmtOp::ListDefinedSets {
                set_type,
                name,
                response,
            } => {
                self.handle_list_defined_sets(set_type, name, response);
            }
            MgmtOp::ListPolicies { name, response } => {
                self.handle_list_policies(name, response);
            }
            MgmtOp::GetRpkiCaches { response } => {
                self.handle_get_rpki_caches(response).await;
            }
            MgmtOp::GetRpkiValidation {
                prefix,
                origin_as,
                response,
            } => {
                self.handle_get_rpki_validation(prefix, origin_as, response);
            }
            // Handled by the server loop, which exits after it.
            MgmtOp::Shutdown { response } => {
                let _ = response.send(Ok(()));
            }
        }
    }

    fn get_routes(&self, table: Table, afi_safi: Option<AfiSafi>) -> Result<Vec<Route>, Error> {
        match table {
            Table::Loc => Ok(self.rib.loc().get_routes(afi_safi)),
            Table::AdjIn(peer_ip) => self.get_adj_rib_in(peer_ip, afi_safi),
            Table::AdjOut(peer_ip) => self.get_adj_rib_out(peer_ip, afi_safi),
        }
    }

    pub(super) fn adj_rib_in_count(&self, peer_ip: IpAddr) -> u64 {
        self.rib.adj_in(peer_ip).len() as u64
    }

    fn get_adj_rib_in(
        &self,
        peer_addr: IpAddr,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Vec<Route>, Error> {
        let peer_info = self
            .peers
            .get(&peer_addr)
            .ok_or(Error::PeerNotFound(peer_addr))?;

        if peer_info.established_conn().is_none() {
            return Err(Error::PeerNotEstablished(peer_addr));
        }

        Ok(self.rib.adj_in(peer_addr).get_routes(afi_safi))
    }

    fn get_adj_rib_out(
        &self,
        peer_addr: IpAddr,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Vec<Route>, Error> {
        if !self.peers.contains_key(&peer_addr) {
            return Err(Error::PeerNotFound(peer_addr));
        }
        Ok(self
            .rib
            .adj_out(peer_addr)
            .map(|adj_rib_out| adj_rib_out.get_routes(afi_safi))
            .unwrap_or_default())
    }

    fn handle_get_bmp_servers(&self, response: oneshot::Sender<Result<Vec<String>, Error>>) {
        let addrs: Vec<String> = self.bmp_tasks.keys().map(|a| a.to_string()).collect();
        let _ = response.send(Ok(addrs));
    }

    pub(super) fn handle_get_bmp_statistics(&self, response: oneshot::Sender<Vec<BmpPeerStats>>) {
        let mut stats = Vec::new();

        for (peer_ip, peer_info) in self.get_established_peers() {
            let Some(conn) = peer_info.established_conn() else {
                continue;
            };
            let Some(asn) = conn.asn else {
                continue;
            };
            let Some(bgp_id) = conn.bgp_id else {
                continue;
            };

            stats.push(BmpPeerStats {
                peer_ip,
                peer_as: asn,
                peer_bgp_id: bgp_id,
                adj_rib_in_count: self.adj_rib_in_count(peer_ip),
            });
        }

        let _ = response.send(stats);
    }

    async fn handle_get_rpki_caches(
        &self,
        response: oneshot::Sender<Result<(Vec<RpkiCacheState>, usize), Error>>,
    ) {
        let vrp_table_len = self.vrp_table.len();

        let Some(rpki_op_tx) = &self.rpki_op_tx else {
            let _ = response.send(Ok((vec![], vrp_table_len)));
            return;
        };

        let state = request(rpki_op_tx, |response| RpkiOp::GetState { response }).await;
        let caches = state.map(|state| state.caches).unwrap_or_default();
        let _ = response.send(Ok((caches, vrp_table_len)));
    }

    fn handle_get_rpki_validation(
        &self,
        prefix: IpNetwork,
        origin_as: u32,
        response: oneshot::Sender<Result<(RpkiValidation, Vec<Vrp>), Error>>,
    ) {
        let validation = self.vrp_table.validate(prefix, Asn::new(origin_as));
        let covering = self.vrp_table.covering_vrps(prefix);
        let _ = response.send(Ok((validation, covering)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::BgpState;
    use crate::bgp::server::test_helpers::{announce, make_established, peer_ip};

    #[tokio::test]
    async fn test_get_routes() {
        let (mut server, _dir, _peer_op_rx) = make_established();
        server
            .handle_peer_update(peer_ip(), vec![announce("10.1.0.0/24")])
            .await;
        let unknown: IpAddr = "10.0.0.9".parse().unwrap();

        // (session state, table, number of routes)
        let cases = [
            (BgpState::Established, Table::AdjIn(peer_ip()), Ok(1)),
            (BgpState::Established, Table::AdjOut(peer_ip()), Ok(0)),
            (
                BgpState::Established,
                Table::AdjIn(unknown),
                Err(Error::PeerNotFound(unknown)),
            ),
            (
                BgpState::Established,
                Table::AdjOut(unknown),
                Err(Error::PeerNotFound(unknown)),
            ),
            (
                BgpState::Idle,
                Table::AdjIn(peer_ip()),
                Err(Error::PeerNotEstablished(peer_ip())),
            ),
            (BgpState::Idle, Table::AdjOut(peer_ip()), Ok(0)),
        ];
        for (state, table, expected) in cases {
            server.peers.get_mut(&peer_ip()).unwrap().conn.state = state;
            let count = server.get_routes(table, None).map(|routes| routes.len());
            assert_eq!(count, expected, "{state:?} {table:?}");
        }
    }
}
