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

use super::config::change_config;
use super::metrics::STATS_TIMEOUT;
use super::Error;
use super::{AdminState, BgpServer, GetPeerResponse, GetPeersResponse, PeerInfo, ResetType};
use crate::bgp::log::info;
use crate::bgp::peer::{PeerOp, PeerStatistics};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use crate::conf::bgp::{peer_block_from_config, PeerConfig};
use crate::conf::lang::{push_block, remove_stmts};
use crate::conf::lang_bgp::{BgpServiceBody, BgpStmt, PeerBlock, PeerKey, Setting};
use std::net::IpAddr;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

impl BgpServer {
    pub(super) async fn handle_add_peer(
        &mut self,
        peer_ip: IpAddr,
        mut config: PeerConfig,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        info!(peer_addr = %peer_ip, "adding peer via request");
        if self.peers.contains_key(&peer_ip) {
            let _ = response.send(Err(Error::PeerExists(peer_ip)));
            return;
        }
        config.fill_name();
        let block = peer_block_from_config(&config);
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, BgpStmt::Peer(block));
        let _ = response.send(change_config(self, edit).await);
    }

    pub(super) async fn handle_remove_peer(
        &mut self,
        peer_ip: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        info!(peer_ip = %peer_ip, "removing peer via request");
        if !self.peers.contains_key(&peer_ip) {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        }
        let Some(name) = self.config.find_peer(peer_ip).map(|peer| peer.name.clone()) else {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        };
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(
                &mut body.items,
                |stmt| matches!(stmt, BgpStmt::Peer(peer) if peer.name == name),
            );
        };
        let _ = response.send(change_config(self, edit).await);
    }

    pub(super) async fn handle_disable_peer(
        &mut self,
        peer_ip: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        let result = self
            .change_peer_config(peer_ip, |block| {
                block.set(PeerKey::AdminDown, Setting::AdminDown(true))
            })
            .await;
        let _ = response.send(result);
    }

    pub(super) async fn handle_set_peer_graceful_shutdown(
        &mut self,
        peer_ip: IpAddr,
        enabled: bool,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        let result = self
            .change_peer_config(peer_ip, |block| match enabled {
                true => block.set(PeerKey::GracefulShutdown, Setting::GracefulShutdown(true)),
                false => {
                    block.unset(PeerKey::GracefulShutdown);
                }
            })
            .await;
        let _ = response.send(result);
    }

    /// Clear admin-down, and start a session stopped at runtime (e.g. by
    /// the max-prefix limit) even when the config doesn't change.
    pub(super) async fn handle_enable_peer(
        &mut self,
        peer_ip: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        let result = self
            .change_peer_config(peer_ip, |block| {
                block.unset(PeerKey::AdminDown);
            })
            .await;
        if result.is_err() {
            let _ = response.send(result);
            return;
        }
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
        let _ = response.send(Ok(()));
    }

    /// Change a configured peer's `peer` block with `edit`.
    pub(super) async fn change_peer_config(
        &mut self,
        peer_ip: IpAddr,
        edit: impl FnOnce(&mut PeerBlock),
    ) -> Result<(), Error> {
        let name = self
            .config
            .find_peer(peer_ip)
            .map(|peer| peer.name.clone())
            .ok_or(Error::PeerNotFound(peer_ip))?;
        let edit = |body: &mut BgpServiceBody| {
            if let Some(block) = body.peers_mut().find(|block| block.name == name) {
                edit(block);
            }
        };
        change_config(self, edit).await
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
        let route_refresh = caps.route_refresh;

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
                self.handle_reset_soft_in(peer_ip, &afi_safis, route_refresh, Some(response))
                    .await;
            }
            ResetType::SoftOut => {
                self.handle_reset_soft_out(peer_ip, &afi_safis, response);
            }
            ResetType::Soft => {
                self.handle_reset_soft_in(peer_ip, &afi_safis, route_refresh, None)
                    .await;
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
        let Some(peer_tx) = peer.established_peer_tx() else {
            let _ = response.send(Err(Error::PeerNotEstablished(peer_ip)));
            return;
        };

        if peer_tx.send(PeerOp::HardReset).is_err() {
            let _ = response.send(Err(Error::Internal(format!(
                "failed to send hard reset to peer {}",
                peer_ip
            ))));
            return;
        }

        info!(%peer_ip, "hard reset initiated");
        let _ = response.send(Ok(()));
    }

    /// Without the Route Refresh capability the peer cannot be asked to resend
    /// (RFC 2918), so re-run import policy on the stored Adj-RIB-In instead.
    pub(super) async fn handle_reset_soft_in(
        &mut self,
        peer_ip: IpAddr,
        afi_safis: &[AfiSafi],
        route_refresh: bool,
        response: Option<oneshot::Sender<Result<(), Error>>>,
    ) {
        if route_refresh {
            if let Some(peer_tx) = self
                .peers
                .get(&peer_ip)
                .and_then(|p| p.established_peer_tx())
            {
                for afi_safi in afi_safis {
                    let _ = peer_tx.send(PeerOp::SendRouteRefresh {
                        afi: afi_safi.afi,
                        safi: afi_safi.safi,
                        subtype: RouteRefreshSubtype::Normal,
                    });
                }
            }
        } else {
            self.reevaluate_adj_rib_in(peer_ip, afi_safis).await;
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

    pub(super) fn handle_get_peers_stream(&self, tx: mpsc::UnboundedSender<GetPeersResponse>) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::server::test_helpers::{make_server, peer_ip};
    use crate::conf::bgp::Asn;

    #[tokio::test]
    async fn test_add_remove_peer() {
        let (mut server, _dir) = make_server();
        let config = PeerConfig {
            addr: Some("10.0.0.1".parse().unwrap()),
            asn: Asn::new(65001),
            passive_mode: true,
            ..Default::default()
        };
        for expected in [Ok(()), Err(Error::PeerExists(peer_ip()))] {
            let (tx, rx) = oneshot::channel();
            server.handle_add_peer(peer_ip(), config.clone(), tx).await;
            assert_eq!(rx.await.unwrap(), expected);
            assert_eq!(server.peers.len(), 1);
        }
        for expected in [Ok(()), Err(Error::PeerNotFound(peer_ip()))] {
            let (tx, rx) = oneshot::channel();
            server.handle_remove_peer(peer_ip(), tx).await;
            assert_eq!(rx.await.unwrap(), expected);
            assert_eq!(server.peers.len(), 0);
        }
    }
}
