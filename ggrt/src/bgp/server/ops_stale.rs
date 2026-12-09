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

//! ROUTE-REFRESH from a peer (RFC 2918, RFC 7313), and stale routes of Graceful
//! Restart (RFC 4724), LLGR (RFC 9494) and enhanced route refresh.

use super::ops::ServerOp;
use super::BgpServer;
use crate::bgp::log::{debug, info};
use crate::bgp::metrics;
use crate::bgp::peer::{PeerCapabilities, PeerOp};
use crate::bgp::table::RouteDelta;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg_open_types::StaleFilter;
use crate::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use crate::conf::bgp::StaleTime;
use crate::telemetry::Unit;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Instant;

impl BgpServer {
    /// Remove the peer's stale paths of the AFI/SAFIs.
    pub(super) fn sweep_stale_routes(
        &mut self,
        peer_ip: IpAddr,
        afi_safis: &[AfiSafi],
    ) -> RouteDelta {
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info
                .gr_stale_afi_safis
                .retain(|afi_safi| !afi_safis.contains(afi_safi));
        }
        self.rib.sweep_stale(peer_ip, afi_safis)
    }

    /// GR timer expired: sweep non-LLGR stale routes, transition LLGR-capable ones.
    pub(super) async fn handle_gr_timer_expired(
        &mut self,
        peer_ip: IpAddr,
        llgr_afi_safis: Vec<(AfiSafi, StaleTime)>,
    ) {
        info!(%peer_ip, "Graceful Restart timer expired");

        let stale_afi_safis = self.rib.stale_afi_safis(peer_ip);
        // No stale routes left (e.g. removed by DisablePeer): don't start LLGR timers.
        if stale_afi_safis.is_empty() {
            return;
        }

        // RFC 9494 Section 4.2: LLST=0 means no LLGR phase for that AFI/SAFI.
        let llgr_map: HashMap<AfiSafi, StaleTime> = llgr_afi_safis
            .into_iter()
            .filter(|(afi_safi, llst)| {
                if llst.is_zero() {
                    info!(
                        "Peer {}: LLGR disabled for {:?} (LLST=0)",
                        peer_ip, afi_safi
                    );
                    return false;
                }
                true
            })
            .collect();

        let in_llgr: HashSet<AfiSafi> = self
            .peers
            .get(&peer_ip)
            .map(|peer_info| peer_info.llgr_timers.keys().into_iter().collect())
            .unwrap_or_default();
        // LLGR-only families are already in LLGR; leave them to their timer
        let (llgr, gr): (Vec<_>, Vec<_>) = stale_afi_safis
            .iter()
            .filter(|afi_safi| llgr_map.contains_key(afi_safi) || !in_llgr.contains(afi_safi))
            .partition(|afi_safi| llgr_map.contains_key(afi_safi));

        // GR-only: sweep stale routes immediately. LLGR: transition and schedule expiry.
        let mut delta = self.sweep_stale_routes(peer_ip, &gr);
        delta.extend(self.rib.apply_llgr(peer_ip, &llgr));

        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            for (afi_safi, llst) in llgr_map {
                // RFC 9494 Section 4.2: a running LLST timer is not restarted.
                if peer_info.llgr_timers.contains(&afi_safi) {
                    continue;
                }
                peer_info.llgr_timers.run(
                    afi_safi,
                    llst.get().into(),
                    ServerOp::LlgrTimerExpired { peer_ip, afi_safi },
                    self.op_tx.clone(),
                );
            }
        }
        self.apply_delta(delta).await;
    }

    /// Cancel LLGR timer (if any) and sweep remaining stale routes for this AFI/SAFI.
    pub(super) async fn clear_stale_afi_safi(&mut self, peer_ip: IpAddr, afi_safi: AfiSafi) {
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.llgr_timers.cancel(&afi_safi);
        }

        let delta = self.sweep_stale_routes(peer_ip, &[afi_safi]);
        self.apply_delta(delta).await;
    }

    /// Sweep stale routes on reconnect (GR + LLGR) and propagate.
    pub(super) async fn sweep_stale(&mut self, peer_ip: IpAddr, capabilities: &PeerCapabilities) {
        let mut delta = self.sweep_gr_stale(peer_ip, capabilities);
        delta.extend(self.sweep_llgr_stale(peer_ip, capabilities));
        self.apply_delta(delta).await;
    }

    /// RFC 4724 Section 4.2: Sweep stale routes where F-bit=0,
    /// AFI/SAFI is absent from GR cap, or no GR cap at all.
    fn sweep_gr_stale(&mut self, peer_ip: IpAddr, capabilities: &PeerCapabilities) -> RouteDelta {
        let mut stale = self.rib.stale_afi_safis(peer_ip);
        // LLGR-phase families not in the GR capability are left to sweep_llgr_stale
        if let Some(peer_info) = self.peers.get(&peer_ip) {
            let gr_list = capabilities.gr_afi_safis();
            for afi_safi in peer_info.llgr_timers.keys() {
                if !gr_list.contains(&afi_safi) {
                    stale.remove(&afi_safi);
                }
            }
        }
        let to_clear: Vec<AfiSafi> = match &capabilities.graceful_restart {
            Some(cap) => cap.filter_stale(stale),
            None => stale.into_iter().collect(),
        };
        self.sweep_stale_routes(peer_ip, &to_clear)
    }

    /// RFC 9494 Section 4.2: Abort LLGR timers and sweep stale routes where
    /// F-bit=0, AFI/SAFI is absent from LLGR cap, or no LLGR cap at all.
    fn sweep_llgr_stale(&mut self, peer_ip: IpAddr, capabilities: &PeerCapabilities) -> RouteDelta {
        let Some(peer_info) = self.peers.get_mut(&peer_ip) else {
            return RouteDelta::new();
        };
        let stale: HashSet<AfiSafi> = peer_info.llgr_timers.keys().into_iter().collect();
        let to_clear: Vec<AfiSafi> = match &capabilities.llgr {
            Some(cap) => cap.filter_stale(stale),
            None => stale.into_iter().collect(),
        };
        for afi_safi in &to_clear {
            peer_info.llgr_timers.cancel(afi_safi);
        }
        self.sweep_stale_routes(peer_ip, &to_clear)
    }

    pub(super) async fn handle_route_refresh(
        &mut self,
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
        received_at: Instant,
    ) {
        let afi_safi = AfiSafi::new(afi, safi);
        // Every route is sent once it is selected.
        if self.restart_mgr.is_deferred(&afi_safi) {
            return;
        }
        let Some(peer_info) = self.peers.get_mut(&peer_ip) else {
            return;
        };
        // A resend that started after the request was received answers it
        if peer_info
            .last_resend
            .get(&afi_safi)
            .is_some_and(|started| received_at < *started)
        {
            debug!(%peer_ip, %afi_safi, "ROUTE_REFRESH already answered by a later resend");
            return;
        }
        let start = Instant::now();
        peer_info.last_resend.insert(afi_safi, start);

        info!(%peer_ip, ?afi, ?safi, "processing ROUTE_REFRESH");

        let enhanced = self
            .peers
            .get(&peer_ip)
            .and_then(|p| p.established_conn())
            .is_some_and(|c| c.has_enhanced_route_refresh());

        if enhanced {
            self.send_enhanced_route_refresh(peer_ip, afi, safi);
        } else {
            self.resend_routes_to_peer(peer_ip, afi, safi);
        }

        self.telemetry.metric(
            metrics::ROUTE_REFRESH_PROCESSING_MILLISECONDS,
            start.elapsed().as_millis() as u64,
            Unit::Milliseconds,
            &[("Peer", &peer_ip), ("AfiSafi", &AfiSafi::new(afi, safi))],
            &[&["Peer"], &["AfiSafi"], &["Peer", "AfiSafi"]],
            &[],
        );
    }

    /// RFC 7313: Wrap route resend with BoRR/EoRR demarcation.
    fn send_enhanced_route_refresh(&mut self, peer_ip: IpAddr, afi: Afi, safi: Safi) {
        let peer_tx = self
            .peers
            .get(&peer_ip)
            .and_then(|p| p.established_peer_tx())
            .cloned();

        let Some(peer_tx) = peer_tx else { return };

        let _ = peer_tx.send(PeerOp::SendRouteRefresh {
            afi,
            safi,
            subtype: RouteRefreshSubtype::BoRR,
        });
        self.resend_routes_to_peer(peer_ip, afi, safi);
        let _ = peer_tx.send(PeerOp::SendRouteRefresh {
            afi,
            safi,
            subtype: RouteRefreshSubtype::EoRR,
        });
    }

    /// RFC 7313: Mark all routes from peer as stale for the given AFI/SAFI.
    pub(super) async fn handle_route_refresh_borr(
        &mut self,
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
    ) {
        let afi_safi = AfiSafi::new(afi, safi);
        let count = self.rib.mark_stale(peer_ip, afi_safi);
        info!(%peer_ip, ?afi, ?safi, count, "BoRR: marked routes stale (RFC 7313)");

        if let Some(ttl) = self.config.enhanced_rr_stale_ttl {
            if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
                peer_info.rr_stale_timers.run(
                    afi_safi,
                    ttl,
                    ServerOp::EnhancedRrStaleTimerExpired { peer_ip, afi_safi },
                    self.op_tx.clone(),
                );
            }
        }
    }

    /// RFC 7313: Sweep remaining stale routes from peer for the given AFI/SAFI.
    pub(super) async fn handle_route_refresh_eorr(
        &mut self,
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
    ) {
        let afi_safi = AfiSafi::new(afi, safi);
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.rr_stale_timers.cancel(&afi_safi);
        }
        let delta = self.sweep_stale_routes(peer_ip, &[afi_safi]);
        let removed = delta.changed.len();
        if removed > 0 {
            info!(%peer_ip, ?afi, ?safi, removed, "EoRR: purged stale routes (RFC 7313)");
        } else {
            info!(%peer_ip, ?afi, ?safi, "EoRR: no stale routes to purge (RFC 7313)");
        }
        self.apply_delta(delta).await;
    }

    /// RFC 7313: Stale TTL expired without receiving EoRR. Sweep remaining stale routes.
    pub(super) async fn handle_enhanced_rr_stale_expired(
        &mut self,
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    ) {
        info!(%peer_ip, %afi_safi, "enhanced RR stale TTL expired (RFC 7313)");
        let delta = self.sweep_stale_routes(peer_ip, &[afi_safi]);
        self.apply_delta(delta).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::server::test_helpers::{
        announce, ipv4_unicast, make_established, peer_ip, received_prefixes,
    };
    use std::time::Duration;

    #[tokio::test]
    async fn test_gr_timer_expired() {
        // (name, the peer's LLGR stale time, whether the stale route is kept)
        let cases = [
            ("no LLGR", None, false),
            ("LLGR stale time 0", Some(0), false),
            ("LLGR", Some(3600), true),
        ];
        for (name, stale_time, kept) in cases {
            let (mut server, _dir, _peer_rx) = make_established();
            server
                .handle_peer_update(peer_ip(), vec![announce("10.1.0.0/24")])
                .await;
            server.rib.mark_stale(peer_ip(), ipv4_unicast());

            let llgr = stale_time.map(|secs| (ipv4_unicast(), StaleTime::new(secs).unwrap()));
            server
                .handle_gr_timer_expired(peer_ip(), llgr.into_iter().collect())
                .await;

            assert_eq!(!received_prefixes(&server).is_empty(), kept, "{name}");
            let peer = &server.peers[&peer_ip()];
            assert_eq!(peer.llgr_timers.contains(&ipv4_unicast()), kept, "{name}");
        }
    }

    #[tokio::test]
    async fn test_eorr_removes_routes_not_sent_again() {
        let (mut server, _dir, _peer_rx) = make_established();
        let routes = vec![announce("10.1.0.0/24"), announce("10.2.0.0/24")];
        server.handle_peer_update(peer_ip(), routes).await;

        let (afi, safi) = (Afi::Ipv4, Safi::Unicast);
        server.handle_route_refresh_borr(peer_ip(), afi, safi).await;
        assert_eq!(received_prefixes(&server).len(), 2);
        server
            .handle_peer_update(peer_ip(), vec![announce("10.1.0.0/24")])
            .await;
        server.handle_route_refresh_eorr(peer_ip(), afi, safi).await;
        assert_eq!(received_prefixes(&server), ["10.1.0.0/24"]);
    }

    #[tokio::test]
    async fn test_route_refresh_answered_once() {
        let (mut server, _dir, mut peer_rx) = make_established();
        let received_at = Instant::now();
        let later = received_at + Duration::from_secs(3600);
        // (name, when the request was received, whether we resend)
        let cases = [
            ("first request", received_at, true),
            ("received before the resend", received_at, false),
            ("received after the resend", later, true),
        ];
        for (name, received_at, resends) in cases {
            server
                .handle_route_refresh(peer_ip(), Afi::Ipv4, Safi::Unicast, received_at)
                .await;
            let mut subtypes = Vec::new();
            while let Ok(op) = peer_rx.try_recv() {
                if let PeerOp::SendRouteRefresh { subtype, .. } = op {
                    subtypes.push(subtype);
                }
            }
            let expected = match resends {
                true => vec![RouteRefreshSubtype::BoRR, RouteRefreshSubtype::EoRR],
                false => vec![],
            };
            assert_eq!(subtypes, expected, "{name}");
        }
    }
}
