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

use super::metrics::MetricsSnapshot;
use super::ops_mgmt::send_initial_bmp_state;
use super::{AdminState, BgpServer, BmpPeerStats, ConnectionInfo};
use crate::bgp::log::info;
use crate::bgp::peer::{BgpState, PeerCapabilities, PeerDownReason, PeerOp, SessionNum};
use crate::bgp::rpki::vrp::Vrp;
use crate::bgp::table::PendingRoute;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{Asn, StaleTime};
use crate::telemetry::MetricRecord;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;
use tokio::sync::{oneshot, OwnedSemaphorePermit};

// Server operations sent from peer tasks to the main server loop
pub enum ServerOp {
    PeerStateChanged {
        peer_ip: IpAddr,
        state: BgpState,
        /// The peer task's session number.
        session_num: SessionNum,
    },
    PeerHandshakeComplete {
        peer_ip: IpAddr,
        asn: Asn,
    },
    /// Connection info sent when peer establishes
    PeerConnectionInfo {
        peer_ip: IpAddr,
        conn_info: ConnectionInfo,
        negotiated_capabilities: PeerCapabilities,
    },
    PeerUpdate {
        peer_ip: IpAddr,
        routes: Vec<PendingRoute>,
        /// One of the peer's route update permits. Dropping the op returns
        /// it.
        permit: Option<OwnedSemaphorePermit>,
    },
    PeerDisconnected {
        peer_ip: IpAddr,
        reason: PeerDownReason,
        gr_afi_safis: Vec<AfiSafi>,
    },
    /// Set peer's admin state (e.g., when max prefix limit exceeded)
    SetAdminState {
        peer_ip: IpAddr,
        state: AdminState,
    },
    /// Route Refresh request from peer
    RouteRefresh {
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
        received_at: Instant,
    },
    /// RFC 7313: Beginning of Route Refresh from peer
    RouteRefreshBoRR {
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
    },
    /// RFC 7313: End of Route Refresh from peer
    RouteRefreshEoRR {
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
    },
    /// Graceful Restart timer expired for a peer (RFC 4724)
    GracefulRestartTimerExpired {
        peer_ip: IpAddr,
        /// RFC 9494: LLGR-capable AFI/SAFIs and their stale times from peer capability
        llgr_afi_safis: Vec<(AfiSafi, StaleTime)>,
    },
    /// RFC 9494: Long-Lived Graceful Restart stale timer expired for a peer's AFI/SAFI
    LlgrTimerExpired {
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    },
    /// RFC 7313: Enhanced route refresh stale TTL expired for a peer's AFI/SAFI
    EnhancedRrStaleTimerExpired {
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    },
    /// Graceful Restart completed for a peer (all EORs received)
    GracefulRestartComplete {
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    },
    /// The peer sent End-of-RIB (RFC 4724 Section 2).
    EndOfRib {
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    },
    /// Server signals peer that loc-rib has been sent
    LocalRibSent {
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    },
    /// Query BMP statistics for all established peers
    GetBmpStatistics {
        response: oneshot::Sender<Vec<BmpPeerStats>>,
    },
    /// A BMP task started a session: send it the established peers and their
    /// Adj-RIB-In
    SendBmpInitialState {
        addr: SocketAddr,
    },
    /// Query server-owned gauges for a Prometheus scrape
    GetMetricsSnapshot {
        response: oneshot::Sender<MetricsSnapshot>,
    },
    /// VRP table update from RtrManager (RPKI).
    VrpUpdate {
        added: Vec<Vrp>,
        removed: Vec<Vrp>,
    },
    /// A metric for the server to emit.
    Metric(MetricRecord),
}

impl BgpServer {
    pub(crate) async fn handle_server_op(&mut self, op: ServerOp) {
        match op {
            ServerOp::PeerStateChanged {
                peer_ip,
                state,
                session_num,
            } => {
                self.handle_peer_state_changed(peer_ip, state, session_num)
                    .await;
            }
            ServerOp::PeerHandshakeComplete { peer_ip, asn } => {
                self.handle_peer_handshake_complete(peer_ip, asn);
            }
            ServerOp::PeerUpdate {
                peer_ip,
                routes,
                permit: _permit,
            } => {
                self.handle_peer_update(peer_ip, routes).await;
            }
            ServerOp::PeerConnectionInfo {
                peer_ip,
                conn_info,
                negotiated_capabilities,
            } => {
                self.handle_peer_connection_info(peer_ip, conn_info, negotiated_capabilities)
                    .await;
            }
            ServerOp::PeerDisconnected {
                peer_ip,
                reason,
                gr_afi_safis,
            } => {
                self.handle_peer_disconnected(peer_ip, reason, gr_afi_safis)
                    .await;
            }
            ServerOp::SetAdminState { peer_ip, state } => {
                if let Some(peer) = self.peers.get_mut(&peer_ip) {
                    peer.admin_state = state;
                }
            }
            ServerOp::RouteRefresh {
                peer_ip,
                afi,
                safi,
                received_at,
            } => {
                self.handle_route_refresh(peer_ip, afi, safi, received_at)
                    .await;
            }
            ServerOp::RouteRefreshBoRR { peer_ip, afi, safi } => {
                self.handle_route_refresh_borr(peer_ip, afi, safi).await;
            }
            ServerOp::RouteRefreshEoRR { peer_ip, afi, safi } => {
                self.handle_route_refresh_eorr(peer_ip, afi, safi).await;
            }
            ServerOp::GracefulRestartTimerExpired {
                peer_ip,
                llgr_afi_safis,
            } => {
                self.handle_gr_timer_expired(peer_ip, llgr_afi_safis).await;
            }
            ServerOp::GracefulRestartComplete { peer_ip, afi_safi } => {
                info!(%peer_ip, %afi_safi, "Graceful Restart completed for AFI/SAFI");
                self.clear_stale_afi_safi(peer_ip, afi_safi).await;
            }
            ServerOp::EndOfRib { peer_ip, afi_safi } => {
                self.restart_mgr.add_eor(peer_ip, afi_safi);
            }
            ServerOp::LlgrTimerExpired { peer_ip, afi_safi } => {
                info!(%peer_ip, %afi_safi, "LLGR stale timer expired");
                self.clear_stale_afi_safi(peer_ip, afi_safi).await;
            }
            ServerOp::EnhancedRrStaleTimerExpired { peer_ip, afi_safi } => {
                self.handle_enhanced_rr_stale_expired(peer_ip, afi_safi)
                    .await;
            }
            ServerOp::LocalRibSent { peer_ip, afi_safi } => {
                if let Some(peer) = self.peers.get(&peer_ip) {
                    if let Some(peer_tx) = peer.established_peer_tx() {
                        let _ = peer_tx.send(PeerOp::LocalRibSent {
                            session_num: peer.conn.session_num,
                            afi_safi,
                        });
                    }
                }
            }
            ServerOp::GetBmpStatistics { response } => {
                self.handle_get_bmp_statistics(response);
            }
            ServerOp::SendBmpInitialState { addr } => {
                if let Some(task_info) = self.bmp_tasks.get(&addr) {
                    send_initial_bmp_state(
                        &task_info.task_tx,
                        self.get_established_peers(),
                        &self.rib,
                    );
                }
            }
            ServerOp::GetMetricsSnapshot { response } => {
                let _ = response.send(self.collect_metrics_snapshot());
            }
            ServerOp::VrpUpdate { added, removed } => {
                self.handle_vrp_update(added, removed).await;
            }
            ServerOp::Metric(record) => self.telemetry.emit(record),
        }
    }
}
