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

//! Restarting Speaker (RFC 4724 Section 4.1). After a restart, our routes can
//! still be in the kernel. We wait for our peers' routes before we select any.
//!
//! Each address family waits on its own. Until it is done, its routes aren't
//! installed or advertised, and we don't send End-of-RIB.

use super::{AdminState, BgpServer, PeerInfo};
use crate::bgp::log::info;
use crate::bgp::peer::PeerOp;
use crate::bgp::table::RouteKey;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg::AfiSafiMask;
use crate::conf::bgp::{BgpConfig, PeerConfig};
use crate::krib::RouteFamilies;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::Instant;

/// Our restart.
pub(super) struct RestartManager {
    /// Address families whose routes the kernel preserved.
    preserved_afi_safis: AfiSafiMask,
    /// Set until every address family is selected.
    deferral: Option<SelectionDeferral>,
}

struct SelectionDeferral {
    started: Instant,
    /// Address families that still wait.
    families: HashSet<AfiSafi>,
    /// End-of-RIBs received in the peers' current sessions.
    eors: HashSet<(IpAddr, AfiSafi)>,
}

impl RestartManager {
    pub(super) fn new() -> Self {
        RestartManager {
            preserved_afi_safis: AfiSafiMask::NONE,
            deferral: None,
        }
    }

    /// Defers the selection of `families`.
    fn start(&mut self, preserved_afi_safis: AfiSafiMask, families: HashSet<AfiSafi>) {
        self.preserved_afi_safis = preserved_afi_safis;
        self.deferral = Some(SelectionDeferral {
            started: Instant::now(),
            families,
            eors: HashSet::new(),
        });
    }

    pub(super) fn preserved_afi_safis(&self) -> AfiSafiMask {
        self.preserved_afi_safis
    }

    /// Whether the family's routes aren't selected yet.
    pub(super) fn is_deferred(&self, afi_safi: &AfiSafi) -> bool {
        let deferral = self.deferral.as_ref();
        deferral.is_some_and(|deferral| deferral.families.contains(afi_safi))
    }

    pub(super) fn add_eor(&mut self, peer_ip: IpAddr, afi_safi: AfiSafi) {
        if let Some(deferral) = &mut self.deferral {
            deferral.eors.insert((peer_ip, afi_safi));
        }
    }

    /// Forgets the End-of-RIBs of the peer's session.
    pub(super) fn remove_eors(&mut self, peer_ip: IpAddr) {
        if let Some(deferral) = &mut self.deferral {
            deferral.eors.retain(|(eor_peer, _)| *eor_peer != peer_ip);
        }
    }

    /// Families that wait for no peer. None if all of them still wait.
    fn ready_families(
        &self,
        peers: &HashMap<IpAddr, PeerInfo>,
        config: &BgpConfig,
    ) -> Option<Vec<AfiSafi>> {
        let deferral = self.deferral.as_ref()?;
        let waits_for = |peer_ip: &IpAddr, peer: &PeerInfo, afi_safi: &AfiSafi| {
            !deferral.eors.contains(&(*peer_ip, *afi_safi))
                && sends_eor(config, *peer_ip, peer, afi_safi)
        };
        let families = deferral.families.iter().copied();
        let ready: Vec<AfiSafi> = families
            .filter(|afi_safi| {
                let mut peers = peers.iter();
                !peers.any(|(peer_ip, peer)| waits_for(peer_ip, peer, afi_safi))
            })
            .collect();
        let all_wait = ready.is_empty() && !deferral.families.is_empty();
        (!all_wait).then_some(ready)
    }

    /// Address families whose routes aren't selected yet.
    pub(super) fn deferred_afi_safis(&self) -> AfiSafiMask {
        let families = self.deferred_families();
        families
            .iter()
            .fold(AfiSafiMask::NONE, |mask, afi_safi| mask.with(afi_safi))
    }

    fn deferred_families(&self) -> Vec<AfiSafi> {
        let deferral = self.deferral.iter();
        deferral
            .flat_map(|deferral| deferral.families.iter().copied())
            .collect()
    }

    /// Stops deferring these families. Returns whether none is left.
    fn finish(&mut self, ready: &[AfiSafi]) -> bool {
        if let Some(deferral) = &mut self.deferral {
            deferral
                .families
                .retain(|afi_safi| !ready.contains(afi_safi));
            if !deferral.families.is_empty() {
                return false;
            }
        }
        self.deferral = None;
        true
    }
}

/// Whether we expect End-of-RIB for the family from the peer. We don't if
/// either side has graceful restart off (RFC 4724 Section 4), or if the peer
/// restarted too (RFC 4724 Section 4.1).
fn sends_eor(config: &BgpConfig, peer_ip: IpAddr, peer: &PeerInfo, afi_safi: &AfiSafi) -> bool {
    if peer.admin_state != AdminState::Up {
        return false;
    }
    let peer_config = config.find_peer(peer_ip);
    let conn = peer.established_conn();
    match conn.and_then(|conn| conn.capabilities.as_ref()) {
        Some(capabilities) => {
            let graceful_restart_enabled =
                peer_config.is_some_and(|peer| peer.graceful_restart.enabled);
            let peer_graceful_restart = capabilities.graceful_restart.as_ref();
            graceful_restart_enabled
                && peer_graceful_restart.is_some_and(|capability| !capability.restart_state)
                && capabilities.supports_afi_safi(afi_safi)
        }
        None => peer_config.is_some_and(|peer| peer.advertised_afi_safis().contains(afi_safi)),
    }
}

/// The unicast AFI/SAFIs of krib's address families.
fn unicast_afi_safis(families: RouteFamilies) -> AfiSafiMask {
    let mut afi_safis = AfiSafiMask::NONE;
    if families.ipv4 {
        afi_safis = afi_safis.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast));
    }
    if families.ipv6 {
        afi_safis = afi_safis.with(&AfiSafi::new(Afi::Ipv6, Safi::Unicast));
    }
    afi_safis
}

impl BgpServer {
    /// Defers route selection if the kernel kept our routes over the restart.
    pub(super) async fn start_deferral(&mut self) {
        let stale_families = self.krib.stale_families().await.unwrap_or_default();
        let preserved_afi_safis = unicast_afi_safis(stale_families);
        if preserved_afi_safis.is_empty() {
            self.krib.converged();
            return;
        }
        info!("routes left in the kernel, waiting for the peers' routes");
        let peers = self.config.peers.iter();
        let families = peers.flat_map(PeerConfig::advertised_afi_safis).collect();
        self.restart_mgr.start(preserved_afi_safis, families);
    }

    /// When to stop waiting: the Selection_Deferral_Timer.
    pub(super) fn deferral_deadline(&self) -> Option<Instant> {
        let deferral = self.restart_mgr.deferral.as_ref()?;
        let secs = self.config.selection_deferral_secs;
        Some(deferral.started + Duration::from_secs(secs.into()))
    }

    /// Selects the routes of each family that has nothing left to wait for.
    /// After the last one, krib can delete what is still stale.
    pub(super) fn check_deferral(&mut self) {
        let Some(deadline) = self.deferral_deadline() else {
            return;
        };
        let expired = Instant::now() >= deadline;
        let ready = if expired {
            self.restart_mgr.deferred_families()
        } else {
            let ready = self.restart_mgr.ready_families(&self.peers, &self.config);
            // Paths with a pending next hop can't be selected yet, nor routes that
            // are still to be imported again.
            let krib = &self.krib;
            match ready.filter(|_| !krib.has_pending_nhs() && krib.reimports.is_empty()) {
                Some(ready) => ready,
                None => return,
            }
        };

        let finished = self.restart_mgr.finish(&ready);
        let deferred_afi_safis = self.restart_mgr.deferred_afi_safis();
        for peer in self.peers.values() {
            let _ = peer
                .peer_op_tx
                .send(PeerOp::SetDeferredAfiSafis(deferred_afi_safis));
        }
        for afi_safi in ready {
            info!(%afi_safi, expired, "selecting routes after the restart");
            self.install_and_advertise(afi_safi);
        }
        if finished {
            self.krib.converged();
        }
    }

    /// Installs and advertises the family's best routes, then sends End-of-RIB.
    fn install_and_advertise(&mut self, afi_safi: AfiSafi) {
        let routes = self.rib.loc().routes(Some(afi_safi));
        let keys: Vec<RouteKey> = routes.map(|dest| dest.key.clone()).collect();
        self.install_best_routes(&keys);

        let peer_ips: Vec<IpAddr> = self.peers.keys().copied().collect();
        for peer_ip in peer_ips {
            let conn = self
                .peers
                .get(&peer_ip)
                .and_then(PeerInfo::established_conn);
            let capabilities = conn.and_then(|conn| conn.capabilities.as_ref());
            if !capabilities.is_some_and(|caps| caps.supports_afi_safi(&afi_safi)) {
                continue;
            }
            self.send_routes_to_peer(peer_ip, afi_safi.afi, afi_safi.safi);
            if let Some(peer) = self.peers.get(&peer_ip) {
                let _ = peer.peer_op_tx.send(PeerOp::SendEndOfRib {
                    session_num: peer.conn.session_num,
                    afi_safi,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::{BgpState, PeerCapabilities, SessionNum};
    use crate::bgp::rpki::vrp::RpkiValidation;
    use crate::bgp::server::ops_peer::{PeerEvent, PeerEventBody};
    use crate::bgp::server::test_helpers::peer_task_id;
    use crate::bgp::table::PathAttrs;
    use crate::bgp::wire::msg_open_types::GracefulRestartCapability;
    use crate::bgp::wire::msg_update::NextHopAddr;
    use crate::conf::bgp::{Asn, GracefulRestartConfig, RestartTime};
    use crate::krib::{
        self, Gateway, IfaceIndex, IntendedNh, IntendedNhs, IntendedRoute, Kernel, MemoryKernel,
        Nh, RouteInstall, Weight,
    };
    use crate::telemetry::Telemetry;
    use std::net::Ipv4Addr;
    use tokio::sync::mpsc;

    /// A krib that found a route of ours in the kernel.
    async fn restarted_krib() -> krib::KribClient {
        let mut kernel = MemoryKernel::new();
        let leftover = IntendedRoute {
            prefix: "10.9.0.0/24".parse().unwrap(),
            nhs: IntendedNhs::Inline(vec![IntendedNh {
                gateway: Gateway {
                    addr: "192.0.2.9".parse().unwrap(),
                    ifindex: IfaceIndex::new(1).unwrap(),
                    onlink: false,
                },
                weight: Weight::ONE,
            }]),
        };
        assert_eq!(kernel.add_routes(20, &[leftover]).await, vec![Ok(())]);
        krib::start(
            kernel,
            RouteInstall::On {
                metric: 20,
                retain_fib: false,
                fib_sync_interval: None,
            },
            Telemetry::default(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn test_selection_is_deferred() {
        let graceful_restart = |restart_state| {
            Some(GracefulRestartCapability {
                restart_time: RestartTime::default(),
                restart_state,
                families: vec![],
            })
        };
        // (name, graceful restart enabled here, the peer's capability,
        // End-of-RIB received, selection-deferral-time, routes selected)
        let cases = [
            (
                "no End-of-RIB",
                true,
                graceful_restart(false),
                false,
                120,
                false,
            ),
            ("End-of-RIB", true, graceful_restart(false), true, 120, true),
            (
                "peer restarted too",
                true,
                graceful_restart(true),
                false,
                120,
                true,
            ),
            ("no graceful restart", true, None, false, 120, true),
            (
                "graceful restart disabled here",
                false,
                graceful_restart(false),
                false,
                120,
                true,
            ),
            (
                "timer expired",
                true,
                graceful_restart(false),
                false,
                0,
                true,
            ),
        ];
        let peer_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let ipv4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        for (name, enabled, graceful_restart, eor_received, deferral_secs, selected) in cases {
            let mut config = BgpConfig::new(Asn::new(65000).unwrap(), Ipv4Addr::new(1, 1, 1, 1));
            config.selection_deferral_secs = deferral_secs;
            config.peers.push(PeerConfig {
                addr: Some("10.0.0.1".parse().unwrap()),
                graceful_restart: GracefulRestartConfig {
                    enabled,
                    ..Default::default()
                },
                ..Default::default()
            });
            let mut server = BgpServer::from_config(config).unwrap();
            server.set_krib(restarted_krib().await);
            server.start_deferral().await;
            assert!(server.restart_mgr.deferral.is_some(), "{}", name);

            let (peer_op_tx, mut peer_op_rx) = mpsc::unbounded_channel();
            let mut peer = PeerInfo::new(peer_task_id(), false, peer_op_tx);
            peer.conn.asn = Asn::new(65000);
            peer.conn.capabilities = Some(PeerCapabilities {
                graceful_restart,
                ..Default::default()
            });
            server.peers.insert(peer_ip, peer);
            server.refresh_peer_policies(peer_ip);
            let prefix = RouteKey::Prefix("10.1.0.0/24".parse().unwrap());
            let nh = NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1));
            let delta = server
                .rib
                .add_local_route(prefix, PathAttrs::local(nh), |_, _| {
                    RpkiValidation::NotFound
                })
                .unwrap();
            server.apply_delta(delta).await;
            if deferral_secs > 0 {
                // The session isn't up yet.
                server.check_deferral();
                assert!(server.restart_mgr.is_deferred(&ipv4), "{}", name);
            }
            server
                .handle_peer_event(PeerEvent {
                    task_id: peer_task_id(),
                    body: PeerEventBody::StateChanged {
                        state: BgpState::Established,
                        session_num: SessionNum(1),
                    },
                })
                .await;
            assert!(peer_op_rx.try_recv().is_err(), "{}: sent too early", name);

            if eor_received {
                let eor = PeerEvent {
                    task_id: peer_task_id(),
                    body: PeerEventBody::EndOfRib { afi_safi: ipv4 },
                };
                server.handle_peer_event(eor).await;
            }
            if deferral_secs > 0 {
                // A next hop has changed, and its routes aren't imported again yet.
                let changed = Nh::Recursive("10.0.0.2".parse().unwrap());
                server.krib.reimports.add(HashSet::from([changed]));
                server.check_deferral();
                assert!(server.restart_mgr.is_deferred(&ipv4), "{}", name);
                while !server.krib.reimports.is_empty() {
                    server.step_nh_reimport().await;
                }
            }
            server.check_deferral();
            assert_eq!(server.restart_mgr.deferral.is_none(), selected, "{}", name);
            let sent_deferred = matches!(
                peer_op_rx.try_recv(),
                Ok(PeerOp::SetDeferredAfiSafis(AfiSafiMask::NONE))
            );
            assert_eq!(sent_deferred, selected, "{}", name);
            let sent_route = matches!(peer_op_rx.try_recv(), Ok(PeerOp::SendUpdate { .. }));
            let sent_eor = matches!(peer_op_rx.try_recv(), Ok(PeerOp::SendEndOfRib { .. }));
            assert_eq!((sent_route, sent_eor), (selected, selected), "{}", name);
        }
    }
}
