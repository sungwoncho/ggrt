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

//! Management requests for peers.

use super::metrics::STATS_TIMEOUT;
use super::Error;
use super::{AdminState, BgpServer, GetPeerResponse, GetPeersResponse, PeerInfo, ResetType};
use crate::bgp::log::info;
use crate::bgp::peer::{PeerOp, PeerStatistics};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use std::net::IpAddr;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

impl BgpServer {
    /// Start a peer that is down for any reason, e.g. the max-prefix limit.
    pub(super) fn start_stopped_peer(&mut self, peer_ip: IpAddr) {
        let stopped = self
            .peers
            .get(&peer_ip)
            .is_some_and(|peer| peer.admin_state != AdminState::Up);
        if stopped {
            let passive = self
                .config
                .find_peer(peer_ip)
                .is_some_and(|cfg| cfg.passive_mode);
            self.admin_start_peer(peer_ip, passive);
        }
    }

    pub(super) async fn handle_reset_peer(
        &mut self,
        peer_ip: IpAddr,
        reset_type: ResetType,
        afi: Option<Afi>,
        safi: Option<Safi>,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        let Some(entry) = self.peers.get(&peer_ip) else {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        };

        // Only allow soft reset on Established peers
        let Some(caps) = entry
            .established_conn()
            .and_then(|conn| conn.capabilities.as_ref())
        else {
            let _ = response.send(Err(Error::PeerNotEstablished(peer_ip)));
            return;
        };
        let negotiated = caps.afi_safis();

        // Determine which AFI/SAFIs to reset based on parameters
        let afi_safis: Vec<AfiSafi> = match (afi, safi) {
            // Both specified: validate it's negotiated
            (Some(afi), Some(safi)) => {
                let requested = AfiSafi::new(afi, safi);
                if !negotiated.contains(&requested) {
                    let _ = response.send(Err(Error::FailedPrecondition(format!(
                        "AFI/SAFI {:?}/{:?} not negotiated with peer {}",
                        afi, safi, peer_ip
                    ))));
                    return;
                }
                vec![requested]
            }

            // Any parameter unset: filter negotiated capabilities
            _ => negotiated
                .into_iter()
                .filter(|cap| {
                    afi.is_none_or(|a| cap.afi == a) && safi.is_none_or(|s| cap.safi == s)
                })
                .collect(),
        };

        match reset_type {
            ResetType::SoftIn => {
                self.handle_reset_soft_in(peer_ip, &afi_safis, Some(response));
            }
            ResetType::SoftOut => {
                self.handle_reset_soft_out(peer_ip, &afi_safis, response);
            }
            ResetType::Soft => {
                self.handle_reset_soft_in(peer_ip, &afi_safis, None);
                self.handle_reset_soft_out(peer_ip, &afi_safis, response);
            }
            ResetType::Hard => {
                self.handle_reset_hard(peer_ip, response);
            }
        }
    }

    fn handle_reset_hard(&mut self, peer_ip: IpAddr, response: oneshot::Sender<Result<(), Error>>) {
        let Some(peer) = self.peers.get(&peer_ip) else {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        };

        // Hard reset only applies to the established connection
        let Some(peer_op_tx) = peer.established_peer_op_tx() else {
            let _ = response.send(Err(Error::PeerNotEstablished(peer_ip)));
            return;
        };

        if peer_op_tx.send(PeerOp::HardReset).is_err() {
            let _ = response.send(Err(Error::Internal(format!(
                "failed to send hard reset to peer {}",
                peer_ip
            ))));
            return;
        }

        info!(%peer_ip, "hard reset initiated");
        let _ = response.send(Ok(()));
    }

    pub(super) fn handle_reset_soft_in(
        &mut self,
        peer_ip: IpAddr,
        afi_safis: &[AfiSafi],
        response: Option<oneshot::Sender<Result<(), Error>>>,
    ) {
        if let Some(peer_op_tx) = self
            .peers
            .get(&peer_ip)
            .and_then(|p| p.established_peer_op_tx())
        {
            for afi_safi in afi_safis {
                let _ = peer_op_tx.send(PeerOp::SendRouteRefresh {
                    afi: afi_safi.afi,
                    safi: afi_safi.safi,
                    subtype: RouteRefreshSubtype::Normal,
                });
            }
        }
        if let Some(resp) = response {
            let _ = resp.send(Ok(()));
        }
    }

    fn handle_reset_soft_out(
        &mut self,
        peer_ip: IpAddr,
        afi_safis: &[AfiSafi],
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        for afi_safi in afi_safis {
            self.resend_routes_to_peer(peer_ip, afi_safi.afi, afi_safi.safi);
        }
        let _ = response.send(Ok(()));
    }

    fn peer_summary(&self, addr: IpAddr, entry: &PeerInfo) -> GetPeersResponse {
        let cfg = self.config.find_peer(addr);
        GetPeersResponse {
            name: cfg.map(|c| c.name.clone()).unwrap_or_default(),
            addr: addr.to_string(),
            asn: entry.conn.asn.or_else(|| cfg.and_then(|c| c.asn)),
            state: entry.conn.state,
            admin_state: entry.admin_state,
            import_policies: cfg.map(|c| c.import_policy_names()).unwrap_or_default(),
            export_policies: cfg.map(|c| c.export_policy_names()).unwrap_or_default(),
            established_at: entry.conn.established_at,
        }
    }

    pub(super) fn handle_get_peers(
        &self,
        response: oneshot::Sender<Result<Vec<GetPeersResponse>, Error>>,
    ) {
        let peers: Vec<GetPeersResponse> = self
            .peers
            .iter()
            .map(|(addr, entry)| self.peer_summary(*addr, entry))
            .collect();
        let _ = response.send(Ok(peers));
    }

    pub(super) fn handle_get_peer(
        &self,
        peer_ip: IpAddr,
        response: oneshot::Sender<Result<GetPeerResponse, Error>>,
    ) {
        let (Some(entry), Some(cfg)) = (self.peers.get(&peer_ip), self.config.find_peer(peer_ip))
        else {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        };

        let stats_rx = entry.request_statistics();
        let adj_rib_in_count = self.adj_rib_in_count(peer_ip);
        let (asn, state) = (entry.conn.asn, entry.conn.state);
        let mut reply = GetPeerResponse {
            name: cfg.name.clone(),
            addr: peer_ip.to_string(),
            asn: asn.or(cfg.asn),
            state,
            admin_state: entry.admin_state,
            import_policies: cfg.import_policy_names(),
            export_policies: cfg.export_policy_names(),
            established_at: entry.conn.established_at,
            statistics: PeerStatistics::default(),
            config: cfg.clone(),
        };

        // Off the server loop: a peer task stuck on a full socket doesn't
        // answer. Its counters read zero on timeout.
        tokio::spawn(async move {
            if let Some(stats_rx) = stats_rx {
                if let Ok(Ok(stats)) = timeout(STATS_TIMEOUT, stats_rx).await {
                    reply.statistics = stats;
                }
            }
            reply.statistics.adj_rib_in_count = adj_rib_in_count;
            let _ = response.send(Ok(reply));
        });
    }

    pub(super) fn handle_get_peers_stream(
        &self,
        response: oneshot::Sender<Result<mpsc::UnboundedReceiver<GetPeersResponse>, Error>>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = response.send(Ok(rx));
        for (addr, entry) in self.peers.iter() {
            if tx.send(self.peer_summary(*addr, entry)).is_err() {
                break;
            }
        }
    }

    pub(super) fn get_established_peers(&self) -> Vec<(IpAddr, &PeerInfo)> {
        self.peers
            .iter()
            .filter(|(_, peer_info)| peer_info.established_conn().is_some())
            .map(|(peer_ip, peer_info)| (*peer_ip, peer_info))
            .collect()
    }
}
