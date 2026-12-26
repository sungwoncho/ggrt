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

//! Imports the routes behind a next hop again when its state changes.
//!
//! It runs in steps, so that a next hop with many routes doesn't hold up
//! other peers. Each step uses the current next hop states and routes.

use super::krib::forwarding_nh;
use super::BgpServer;
use crate::bgp::table::{Interned, Path, RouteDelta, RouteKey, RouteSource};
use crate::bgp::wire::msg_update::NextHopAddr;
use crate::krib::NextHop;
use std::collections::{HashMap, HashSet};
use std::mem;
use std::net::IpAddr;
use std::sync::Arc;
use std::vec;

/// Routes grouped or imported in one step.
const STEP_ROUTES: usize = 1000;

/// One pass runs at a time. Next hops that change meanwhile wait for the
/// next one, so a next hop that keeps changing can't stop a pass from
/// reaching its last routes.
#[derive(Default)]
pub(super) struct NhReimports {
    running: Option<Pass>,
    waiting: HashSet<NextHop>,
}

impl NhReimports {
    pub fn is_empty(&self) -> bool {
        self.running.is_none() && self.waiting.is_empty()
    }

    pub fn add(&mut self, nhs: HashSet<NextHop>) {
        self.waiting.extend(nhs);
    }
}

struct Pass {
    nhs: HashSet<NextHop>,
    phase: Phase,
}

enum Phase {
    /// Grouping routes by the attributes they were received with, so that
    /// those that can share an UPDATE are sent in the same step.
    Group {
        /// Sources and next hops whose routes aren't in `ungrouped` yet.
        sources: Vec<(RouteSource, NextHopAddr)>,
        ungrouped: vec::IntoIter<RouteKey>,
        seen: HashSet<RouteKey>,
        /// By address of the shared attributes.
        groups: HashMap<usize, Vec<RouteKey>>,
    },
    /// Importing the routes left.
    Import(vec::IntoIter<RouteKey>),
}

impl BgpServer {
    /// Runs one step, if there is anything to import again.
    pub(super) async fn step_nh_reimport(&mut self) {
        let Pass { nhs, phase } = match self.krib.reimports.running.take() {
            Some(pass) => pass,
            None => {
                let nhs = mem::take(&mut self.krib.reimports.waiting);
                if nhs.is_empty() {
                    return;
                }
                self.start_pass(nhs)
            }
        };
        let phase = match phase {
            Phase::Group {
                sources,
                ungrouped,
                seen,
                groups,
            } => self.group_step(&nhs, sources, ungrouped, seen, groups),
            Phase::Import(mut keys) => {
                let step: Vec<RouteKey> = keys.by_ref().take(STEP_ROUTES).collect();
                let delta = self.reimport_step(&nhs, &step);
                self.apply_delta(delta).await;
                Phase::Import(keys)
            }
        };
        let finished = matches!(&phase, Phase::Import(keys) if keys.len() == 0);
        if !finished {
            self.krib.reimports.running = Some(Pass { nhs, phase });
        }
    }

    fn start_pass(&self, nhs: HashSet<NextHop>) -> Pass {
        let sources = self
            .rib
            .routes_by_nh()
            .keys()
            .filter(|(source, next_hop)| self.is_via(*source, *next_hop, &nhs))
            .copied()
            .collect();
        Pass {
            nhs,
            phase: Phase::Group {
                sources,
                ungrouped: Vec::new().into_iter(),
                seen: HashSet::new(),
                groups: HashMap::new(),
            },
        }
    }

    fn group_step(
        &self,
        nhs: &HashSet<NextHop>,
        mut sources: Vec<(RouteSource, NextHopAddr)>,
        mut ungrouped: vec::IntoIter<RouteKey>,
        mut seen: HashSet<RouteKey>,
        mut groups: HashMap<usize, Vec<RouteKey>>,
    ) -> Phase {
        for _ in 0..STEP_ROUTES {
            let Some(key) = ungrouped.next() else {
                let Some(source) = sources.pop() else {
                    let keys: Vec<RouteKey> = groups.into_values().flatten().collect();
                    return Phase::Import(keys.into_iter());
                };
                if let Some(keys) = self.rib.routes_by_nh().get(&source) {
                    ungrouped = keys.iter().cloned().collect::<Vec<_>>().into_iter();
                }
                continue;
            };
            // Gone if it was withdrawn meanwhile, or got another next hop.
            let attrs = self
                .paths_via(&key, nhs)
                .next()
                .map(|(_, path)| Interned::as_ptr(&path.attrs) as usize);
            if let Some(attrs) = attrs {
                if seen.insert(key.clone()) {
                    groups.entry(attrs).or_default().push(key);
                }
            }
        }
        Phase::Group {
            sources,
            ungrouped,
            seen,
            groups,
        }
    }

    /// Runs import again for the paths at `keys` with these next hops. Those
    /// that pass go into the Loc-RIB, the others are taken out.
    fn reimport_step(&mut self, nhs: &HashSet<NextHop>, keys: &[RouteKey]) -> RouteDelta {
        let mut by_peer: HashMap<IpAddr, HashSet<&RouteKey>> = HashMap::new();
        for key in keys {
            for (peer_ip, _) in self.paths_via(key, nhs) {
                by_peer.entry(peer_ip).or_default().insert(key);
            }
        }
        let mut delta = RouteDelta::new();
        for (peer_ip, keys) in by_peer {
            let keys: Vec<RouteKey> = keys.into_iter().cloned().collect();
            delta.extend(self.reapply_import_policy(peer_ip, Some(&keys)));
        }
        delta
    }

    /// The received paths at `key` with these next hops, and their peers.
    fn paths_via<'a>(
        &'a self,
        key: &RouteKey,
        nhs: &'a HashSet<NextHop>,
    ) -> impl Iterator<Item = (IpAddr, &'a Arc<Path>)> {
        self.rib.received(key).iter().filter_map(move |path| {
            let peer_ip = path.source().peer_ip()?;
            self.is_via(path.source(), *path.next_hop(), nhs)
                .then_some((peer_ip, path))
        })
    }

    fn is_via(&self, source: RouteSource, next_hop: NextHopAddr, nhs: &HashSet<NextHop>) -> bool {
        let iface = source
            .peer_ip()
            .and_then(|peer_ip| self.session_iface(peer_ip));
        forwarding_nh(source, next_hop, iface).is_some_and(|nh| nhs.contains(&nh))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::PendingRoute;
    use crate::bgp::server::krib::TrackedNextHop;
    use crate::bgp::server::{LastSession, PeerInfo};
    use crate::bgp::table::RoutePath;
    use crate::bgp::test_helpers::create_test_path_with;
    use crate::conf::bgp::{BgpConfig, PeerConfig};
    use crate::krib::{
        start as start_krib, KribEvent, MemoryKernel, NextHopState, NextHopUpdate, RouteInstall,
    };
    use crate::net::{IpNetwork, Ipv4Net};
    use std::net::Ipv4Addr;
    use tokio::sync::mpsc;

    const ROUTES: usize = 2500;
    /// Routes with the same MED, and so the same attributes.
    const GROUP: usize = 500;
    const FIRST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

    fn route_key(index: usize) -> RouteKey {
        RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::from(0x1400_0000 + ((index as u32) << 8)),
            prefix_length: 24,
        }))
    }

    fn reachable(metric: u32) -> NextHopState {
        NextHopState::Reachable {
            metric,
            lookups: Vec::new(),
        }
    }

    /// Announces the route from the peer, with the peer as its next hop.
    fn announce(server: &mut BgpServer, peer: Ipv4Addr, index: usize) {
        let path = create_test_path_with(peer.into(), peer, |path| {
            path.update_attrs(|attrs| {
                attrs.next_hop = NextHopAddr::Ipv4(peer);
                attrs.source = RouteSource::Ibgp {
                    peer_ip: peer.into(),
                    bgp_id: peer,
                    rr_client: false,
                    multihop: true,
                };
                attrs.med = Some((index % (ROUTES / GROUP)) as u32);
            })
        });
        let key = route_key(index);
        let mut routes = vec![PendingRoute::Announce(RoutePath { key, path })];
        let BgpServer { rib, krib, .. } = server;
        rib.apply_update(
            peer.into(),
            &mut routes,
            &HashMap::new(),
            |_| {},
            |key, path| krib.import_decision(None, key, path),
        );
    }

    /// Both peers announce every route. The first one's next hop is closer.
    async fn setup() -> BgpServer {
        let mut config = BgpConfig::new(65000, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        for peer in [FIRST, SECOND] {
            config.peers.push(PeerConfig {
                addr: Some(peer.into()),
                ..Default::default()
            });
        }
        let mut server = BgpServer::from_config(config).unwrap();
        let krib = start_krib(MemoryKernel::new(), RouteInstall::On { metric: 20 });
        server.set_krib(krib.await.unwrap());
        server.start_nh_tracking();
        for (peer, metric) in [(FIRST, 10), (SECOND, 50)] {
            let mut peer_info = PeerInfo::new(false, mpsc::unbounded_channel().0);
            peer_info.last_session = Some(LastSession {
                asn: 65000,
                local_addr: None,
            });
            server.peers.insert(peer.into(), peer_info);
            server.refresh_peer_policies(peer.into());
            let state = TrackedNextHop::Resolved(reachable(metric));
            server
                .krib
                .nhs
                .insert(NextHop::Recursive(peer.into()), state);
            for index in 0..ROUTES {
                announce(&mut server, peer, index);
            }
        }
        server
    }

    async fn change(server: &mut BgpServer, states: &[(Ipv4Addr, NextHopState)]) {
        let updates = states
            .iter()
            .map(|(peer, state)| NextHopUpdate {
                nh: NextHop::Recursive((*peer).into()),
                state: state.clone(),
            })
            .collect();
        server
            .handle_krib_event(KribEvent::NextHopUpdates(updates))
            .await;
    }

    /// The peer that each route's best path is from.
    fn best(server: &BgpServer) -> Vec<Option<IpAddr>> {
        (0..ROUTES)
            .map(|index| {
                let loc = server.rib.loc();
                loc.get_best_path(&route_key(index))?.source().peer_ip()
            })
            .collect()
    }

    fn count(server: &BgpServer, peer: Ipv4Addr) -> usize {
        let from_peer = |best: &&Option<IpAddr>| **best == Some(peer.into());
        best(server).iter().filter(from_peer).count()
    }

    /// Runs steps until `moved` routes have a best path from `peer`.
    async fn step_until(server: &mut BgpServer, peer: Ipv4Addr, moved: usize) {
        while count(server, peer) < moved {
            assert!(!server.krib.reimports.is_empty(), "stopped early");
            server.step_nh_reimport().await;
        }
    }

    async fn finish(server: &mut BgpServer) {
        while !server.krib.reimports.is_empty() {
            server.step_nh_reimport().await;
        }
    }

    #[tokio::test]
    async fn test_nh_reimport_steps() {
        let mut server = setup().await;
        assert_eq!(count(&server, FIRST), ROUTES);

        // Nothing moves until the first step.
        change(&mut server, &[(FIRST, reachable(60))]).await;
        assert_eq!(count(&server, FIRST), ROUTES);
        step_until(&mut server, SECOND, 1).await;
        assert_eq!(count(&server, SECOND), STEP_ROUTES);
        // Routes with the same attributes move together.
        let meds: HashSet<usize> = best(&server)
            .iter()
            .enumerate()
            .filter(|(_, best)| **best == Some(SECOND.into()))
            .map(|(index, _)| index % (ROUTES / GROUP))
            .collect();
        assert_eq!(meds.len(), STEP_ROUTES / GROUP);

        // A route received between steps uses the current state.
        let index = (0..ROUTES)
            .find(|index| best(&server)[*index] == Some(FIRST.into()))
            .unwrap();
        announce(&mut server, FIRST, index);
        assert_eq!(best(&server)[index], Some(SECOND.into()));

        // The next hop changes again between steps: the routes already done
        // are done again.
        change(&mut server, &[(FIRST, reachable(10))]).await;
        finish(&mut server).await;
        assert_eq!(count(&server, FIRST), ROUTES);
    }

    #[tokio::test]
    async fn test_nh_reimport_switches_without_gap() {
        let mut server = setup().await;
        change(&mut server, &[(SECOND, NextHopState::Unreachable)]).await;
        finish(&mut server).await;

        // One next hop replaces the other: every route has a path throughout.
        let states = [(FIRST, NextHopState::Unreachable), (SECOND, reachable(50))];
        change(&mut server, &states).await;
        while !server.krib.reimports.is_empty() {
            server.step_nh_reimport().await;
            assert!(best(&server).iter().all(Option::is_some));
        }
        assert_eq!(count(&server, SECOND), ROUTES);
    }

    #[tokio::test]
    async fn test_nh_loop_drops_routes_at_once() {
        let mut server = setup().await;
        let states = [(FIRST, NextHopState::Loop), (SECOND, NextHopState::Loop)];
        change(&mut server, &states).await;
        // krib is asked about the second one only once the first one's
        // routes are gone.
        assert!(server.krib.reimports.is_empty());
        assert_eq!(count(&server, SECOND), ROUTES);
    }
}
