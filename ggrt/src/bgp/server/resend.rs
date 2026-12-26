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

//! Full resends: every route of a family, sent to one peer.
//!
//! A resend runs in steps, so a large table doesn't hold up other peers.
//! One resend runs at a time. The others wait in `BgpServer::resends`.

use super::BgpServer;
use crate::bgp::log::{debug, info, warn};
use crate::bgp::metrics;
use crate::bgp::peer::PeerOp;
use crate::bgp::table::{Interned, PathAttrs, RouteKey};
use crate::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use crate::bgp::wire::multiprotocol::AfiSafi;
use crate::conf::bgp::is_supported_family;
use crate::telemetry::Unit;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;
use std::vec;

/// Routes grouped or sent in one step.
const STEP_ROUTES: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResendReason {
    SessionUp,
    /// ROUTE-REFRESH from the peer.
    RouteRefresh,
    /// Our export policy or peer settings changed, or an operator asked.
    SoftOut,
}

pub(crate) struct Resend {
    peer_ip: IpAddr,
    afi_safi: AfiSafi,
    reason: ResendReason,
    /// None until the first step.
    progress: Option<Progress>,
}

struct Progress {
    started: Instant,
    phase: Phase,
}

enum Phase {
    /// Grouping routes by best path attributes, so the ones that share an
    /// UPDATE are sent in the same step.
    Group {
        ungrouped: vec::IntoIter<RouteKey>,
        groups: HashMap<Option<Interned<PathAttrs>>, Vec<RouteKey>>,
    },
    /// Sending the routes left.
    Send(vec::IntoIter<RouteKey>),
}

impl BgpServer {
    /// Queue a resend to the peer. No-op if the same one is already waiting.
    pub(super) fn queue_resend(
        &mut self,
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
        reason: ResendReason,
    ) {
        let waiting = self.resends.iter().any(|resend| {
            resend.progress.is_none()
                && resend.peer_ip == peer_ip
                && resend.afi_safi == afi_safi
                && resend.reason == reason
        });
        if waiting {
            debug!(%peer_ip, %afi_safi, ?reason, "resend already queued");
            return;
        }
        self.resends.push_back(Resend {
            peer_ip,
            afi_safi,
            reason,
            progress: None,
        });
    }

    /// Drop the peer's resends.
    pub(super) fn cancel_resends(&mut self, peer_ip: IpAddr) {
        self.resends.retain(|resend| resend.peer_ip != peer_ip);
    }

    /// Run one step of the first resend in the queue.
    pub(super) fn step_resend(&mut self) {
        let Some(mut resend) = self.resends.pop_front() else {
            return;
        };
        let established = self
            .peers
            .get(&resend.peer_ip)
            .is_some_and(|peer| peer.established_conn().is_some());
        if !established {
            return;
        }

        let Progress { started, phase } = match resend.progress.take() {
            Some(progress) => progress,
            None => self.start_resend(&resend),
        };
        let phase = match phase {
            Phase::Group { ungrouped, groups } => self.group_step(ungrouped, groups),
            Phase::Send(mut route_keys) => {
                let mut step: Vec<RouteKey> = route_keys.by_ref().take(STEP_ROUTES).collect();
                if resend.reason == ResendReason::SessionUp {
                    // Routes that changed meanwhile are already sent
                    if let Some(sent) = self.rib.adj_out(resend.peer_ip) {
                        step.retain(|route_key| !sent.contains_key(route_key));
                    }
                }
                self.export_routes_to_peer(resend.peer_ip, step);
                Phase::Send(route_keys)
            }
        };
        if matches!(&phase, Phase::Send(route_keys) if route_keys.len() == 0) {
            self.finish_resend(&resend, started);
        } else {
            resend.progress = Some(Progress { started, phase });
            self.resends.push_front(resend);
        }
    }

    fn group_step(
        &self,
        mut ungrouped: vec::IntoIter<RouteKey>,
        mut groups: HashMap<Option<Interned<PathAttrs>>, Vec<RouteKey>>,
    ) -> Phase {
        for route_key in ungrouped.by_ref().take(STEP_ROUTES) {
            let best = self.rib.loc().get_best_path(&route_key);
            let attrs = best.map(|path| path.attrs.clone());
            groups.entry(attrs).or_default().push(route_key);
        }
        if ungrouped.len() > 0 {
            return Phase::Group { ungrouped, groups };
        }
        let route_keys: Vec<RouteKey> = groups.into_values().flatten().collect();
        Phase::Send(route_keys.into_iter())
    }

    fn start_resend(&mut self, resend: &Resend) -> Progress {
        let started = Instant::now();
        if resend.reason == ResendReason::RouteRefresh {
            if let Some(peer) = self.peers.get_mut(&resend.peer_ip) {
                peer.last_resend.insert(resend.afi_safi, started);
            }
            self.send_refresh_marker(resend, RouteRefreshSubtype::BoRR);
        }
        Progress {
            started,
            phase: Phase::Group {
                ungrouped: self.family_route_keys(resend.afi_safi).into_iter(),
                groups: HashMap::new(),
            },
        }
    }

    fn finish_resend(&self, resend: &Resend, started: Instant) {
        let Resend {
            peer_ip,
            afi_safi,
            reason,
            ..
        } = resend;
        let metric = match reason {
            ResendReason::SessionUp => {
                self.finish_initial_table(*peer_ip);
                Some(metrics::INITIAL_ADVERTISEMENT_MILLISECONDS)
            }
            ResendReason::RouteRefresh => {
                self.send_refresh_marker(resend, RouteRefreshSubtype::EoRR);
                Some(metrics::ROUTE_REFRESH_PROCESSING_MILLISECONDS)
            }
            ResendReason::SoftOut => None,
        };
        if let Some(metric) = metric {
            self.telemetry.metric(
                metric,
                started.elapsed().as_millis() as u64,
                Unit::Milliseconds,
                &[("Peer", peer_ip), ("AfiSafi", afi_safi)],
                &[&["Peer"], &["AfiSafi"], &["Peer", "AfiSafi"]],
                &[],
            );
        }
        info!(%peer_ip, %afi_safi, ?reason, "resent routes to peer");
    }

    /// Tell the peer task the Loc-RIB is sent, once every family is.
    fn finish_initial_table(&self, peer_ip: IpAddr) {
        let families_left = self
            .resends
            .iter()
            .any(|resend| resend.peer_ip == peer_ip && resend.reason == ResendReason::SessionUp);
        if families_left {
            return;
        }
        let Some(peer) = self.peers.get(&peer_ip) else {
            return;
        };
        let Some(capabilities) = &peer.conn.capabilities else {
            return;
        };
        for afi_safi in capabilities.afi_safis() {
            let _ = peer.peer_tx.send(PeerOp::LocalRibSent {
                session: peer.conn.session,
                afi_safi,
            });
        }
    }

    /// RFC 7313: Send BoRR or EoRR if the peer supports them.
    fn send_refresh_marker(&self, resend: &Resend, subtype: RouteRefreshSubtype) {
        let Some(peer) = self.peers.get(&resend.peer_ip) else {
            return;
        };
        if peer.conn.has_enhanced_route_refresh() {
            let _ = peer.peer_tx.send(PeerOp::SendRouteRefresh {
                afi: resend.afi_safi.afi,
                safi: resend.afi_safi.safi,
                subtype,
            });
        }
    }

    fn family_route_keys(&self, afi_safi: AfiSafi) -> Vec<RouteKey> {
        if !is_supported_family(afi_safi.afi, afi_safi.safi) {
            warn!(%afi_safi, "unsupported AFI/SAFI");
            return Vec::new();
        }
        self.rib
            .loc()
            .routes(Some(afi_safi))
            .map(|dest| dest.key.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::{BgpState, PeerCapabilities};
    use crate::bgp::server::ops::ServerOp;
    use crate::bgp::server::PeerInfo;
    use crate::bgp::wire::msg::PRE_OPEN_FORMAT;
    use crate::bgp::wire::msg_update::{NextHopAddr, UpdateMessage};
    use crate::bgp::wire::multiprotocol::{Afi, Safi};
    use crate::conf::bgp::{BgpConfig, PeerConfig};
    use crate::net::{IpNetwork, Ipv4Net};
    use std::net::Ipv4Addr;
    use tokio::sync::mpsc;

    const IPV4: AfiSafi = AfiSafi {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    };

    fn peer_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }

    fn route_key(index: usize) -> RouteKey {
        let addr = Ipv4Addr::from(0x1400_0000 + ((index as u32) << 8));
        RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
            addr,
            prefix_length: 24,
        }))
    }

    /// Originate a route. Every other route has another MED.
    async fn add_route(server: &mut BgpServer, index: usize) {
        let attrs = PathAttrs {
            med: Some(index as u32 % 2),
            ..PathAttrs::local(NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)))
        };
        let delta = server.rib.add_local_route(route_key(index), attrs).unwrap();
        server.propagate_routes(delta).await;
    }

    /// Server with an iBGP peer that supports enhanced route refresh, not
    /// established yet.
    async fn server_with_routes(routes: usize) -> (BgpServer, mpsc::UnboundedReceiver<PeerOp>) {
        let mut config = BgpConfig::new(65000, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        config.peers.push(PeerConfig {
            addr: Some(Ipv4Addr::new(10, 0, 0, 1).into()),
            ..Default::default()
        });
        let mut server = BgpServer::from_config(config).unwrap();
        for index in 0..routes {
            add_route(&mut server, index).await;
        }
        let (peer_tx, peer_rx) = mpsc::unbounded_channel();
        let mut peer = PeerInfo::new(false, peer_tx);
        peer.conn.asn = Some(65000);
        peer.conn.capabilities = Some(PeerCapabilities {
            enhanced_route_refresh: true,
            ..Default::default()
        });
        server.peers.insert(peer_ip(), peer);
        server.refresh_peer_policies(peer_ip());
        (server, peer_rx)
    }

    async fn set_state(server: &mut BgpServer, state: BgpState, session: u64) {
        server
            .handle_server_op(ServerOp::PeerStateChanged {
                peer_ip: peer_ip(),
                state,
                session,
            })
            .await;
    }

    async fn request_refresh(server: &mut BgpServer) {
        server
            .handle_server_op(ServerOp::RouteRefresh {
                peer_ip: peer_ip(),
                afi: IPV4.afi,
                safi: IPV4.safi,
                received_at: Instant::now(),
            })
            .await;
    }

    /// What the peer was sent: routes announced and withdrawn between
    /// markers.
    #[derive(Debug, PartialEq)]
    enum Sent {
        Routes(usize),
        Withdrawn(usize),
        LocalRib,
        BoRR,
        EoRR,
    }

    fn drain(peer_rx: &mut mpsc::UnboundedReceiver<PeerOp>) -> Vec<Sent> {
        let mut sent = Vec::new();
        while let Ok(op) = peer_rx.try_recv() {
            match op {
                PeerOp::SendUpdate { update, .. } => {
                    let update =
                        UpdateMessage::from_bytes(update[19..].to_vec(), PRE_OPEN_FORMAT, &[])
                            .unwrap();
                    let withdrawn = update.withdrawn_routes().len();
                    if withdrawn > 0 {
                        sent.push(Sent::Withdrawn(withdrawn));
                    }
                    let announced = update.nlri_list().len();
                    match sent.last_mut() {
                        Some(Sent::Routes(count)) => *count += announced,
                        _ if announced > 0 => sent.push(Sent::Routes(announced)),
                        _ => {}
                    }
                }
                PeerOp::LocalRibSent { .. } => sent.push(Sent::LocalRib),
                PeerOp::SendRouteRefresh { subtype, .. } => sent.push(match subtype {
                    RouteRefreshSubtype::BoRR => Sent::BoRR,
                    RouteRefreshSubtype::EoRR => Sent::EoRR,
                    other => panic!("unexpected {other:?}"),
                }),
                _ => {}
            }
        }
        sent
    }

    /// Step until the peer is sent something.
    fn step_until_sent(
        server: &mut BgpServer,
        peer_rx: &mut mpsc::UnboundedReceiver<PeerOp>,
    ) -> Vec<Sent> {
        while !server.resends.is_empty() {
            server.step_resend();
            let sent = drain(peer_rx);
            if !sent.is_empty() {
                return sent;
            }
        }
        Vec::new()
    }

    fn step_until_done(
        server: &mut BgpServer,
        peer_rx: &mut mpsc::UnboundedReceiver<PeerOp>,
    ) -> Vec<Sent> {
        while !server.resends.is_empty() {
            server.step_resend();
        }
        drain(peer_rx)
    }

    #[tokio::test]
    async fn test_resend_steps() {
        let total = STEP_ROUTES * 2 + 500;
        let (mut server, mut peer_rx) = server_with_routes(total).await;
        set_state(&mut server, BgpState::Established, 1).await;

        // Changes before its turn, so the initial table leaves it out
        let delta = server.rib.remove_local_route(&route_key(0));
        server.propagate_routes(delta).await;
        add_route(&mut server, 0).await;
        assert_eq!(drain(&mut peer_rx), [Sent::Routes(1)]);

        let first = step_until_sent(&mut server, &mut peer_rx);
        let [Sent::Routes(first)] = first[..] else {
            panic!("expected routes, got {first:?}");
        };
        assert!((STEP_ROUTES - 1..=STEP_ROUTES).contains(&first));

        // A new route goes out between steps. A route removed before the
        // resend reaches it is not sent.
        add_route(&mut server, total).await;
        assert_eq!(drain(&mut peer_rx), [Sent::Routes(1)]);
        let adj_rib_out = server.rib.adj_out(peer_ip()).unwrap();
        let unsent = (0..total)
            .map(route_key)
            .find(|key| !adj_rib_out.contains_key(key))
            .unwrap();
        let delta = server.rib.remove_local_route(&unsent);
        server.propagate_routes(delta).await;
        assert_eq!(drain(&mut peer_rx), []);

        // A request during the resend waits for it, and gets its own
        request_refresh(&mut server).await;
        assert_eq!(
            step_until_done(&mut server, &mut peer_rx),
            [
                Sent::Routes(total - first - 2),
                Sent::LocalRib,
                Sent::BoRR,
                Sent::Routes(total),
                Sent::EoRR,
            ]
        );
    }

    #[tokio::test]
    async fn test_refresh_requests_merged() {
        let (mut server, mut peer_rx) = server_with_routes(STEP_ROUTES + 1).await;
        set_state(&mut server, BgpState::Established, 1).await;
        step_until_done(&mut server, &mut peer_rx);

        // Requests waiting together get one resend
        request_refresh(&mut server).await;
        request_refresh(&mut server).await;
        assert_eq!(server.resends.len(), 1);
        assert_eq!(step_until_sent(&mut server, &mut peer_rx), [Sent::BoRR]);

        // Requests made after it started get one more, not interleaved
        request_refresh(&mut server).await;
        request_refresh(&mut server).await;
        assert_eq!(
            step_until_done(&mut server, &mut peer_rx),
            [
                Sent::Routes(STEP_ROUTES + 1),
                Sent::EoRR,
                Sent::BoRR,
                Sent::Routes(STEP_ROUTES + 1),
                Sent::EoRR,
            ]
        );
    }

    #[tokio::test]
    async fn test_resend_stops_with_session() {
        let (mut server, mut peer_rx) = server_with_routes(STEP_ROUTES + 1).await;
        set_state(&mut server, BgpState::Established, 1).await;
        assert_eq!(
            step_until_sent(&mut server, &mut peer_rx),
            [Sent::Routes(STEP_ROUTES)]
        );

        // Back up before the next step: the new session gets every route
        set_state(&mut server, BgpState::Idle, 1).await;
        set_state(&mut server, BgpState::Established, 2).await;
        assert_eq!(
            step_until_done(&mut server, &mut peer_rx),
            [Sent::Routes(STEP_ROUTES + 1), Sent::LocalRib]
        );

        server.queue_resend(peer_ip(), IPV4, ResendReason::SoftOut);
        set_state(&mut server, BgpState::Idle, 2).await;
        assert_eq!(step_until_done(&mut server, &mut peer_rx), []);
    }

    /// Routes with the same attributes share UPDATEs even when the table
    /// alternates between two sets.
    #[tokio::test]
    async fn test_resend_packs_updates() {
        let (mut server, mut peer_rx) = server_with_routes(STEP_ROUTES * 4).await;
        set_state(&mut server, BgpState::Established, 1).await;
        while !server.resends.is_empty() {
            server.step_resend();
        }
        let mut updates = 0;
        while let Ok(op) = peer_rx.try_recv() {
            updates += usize::from(matches!(op, PeerOp::SendUpdate { .. }));
        }
        assert_eq!(updates, 4);
    }
}
