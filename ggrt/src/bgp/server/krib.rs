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

//! What the server gets from krib: next hop states and interface changes.
//! Paths whose next hop is unreachable are kept out of the Loc-RIB (RFC 4271
//! Section 9.1.2).

use super::BgpServer;
use crate::bgp::log::{info, warn};
use crate::bgp::peer::PendingRoute;
use crate::bgp::table::{
    ImportDecision, Path, ReceivedNextHop, RouteDelta, RouteKey, RouteSource, RoutesByNextHop,
};
use crate::bgp::wire::msg_update::NextHopAddr;
use crate::krib::{
    InterfaceIndex, InterfaceInfo, KribClient, KribEvent, NextHop, NextHopState, NextHopUpdate,
    RouteLookup,
};
use crate::net::IpNetwork;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::future::pending;
use std::mem;
use std::net::IpAddr;
use std::ops::Deref;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{sleep_until, Instant};

/// How long krib has to tell us the state of a new next hop.
const NH_ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// A next hop of received paths:
///
/// ```text
/// Pending -- krib tells us its state --> Resolved (again on each change)
/// Pending -- deadline ----------------> Resolved(Unreachable)
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TrackedNextHop {
    /// krib hasn't told us its state yet.
    Pending {
        deadline: Instant,
    },
    Resolved(NextHopState),
}

/// The received next hops that each tracked one stands for. Two peers can send
/// the same one, or one peer the same link-local address with several global
/// ones.
#[derive(Default)]
struct ReceivedNextHops {
    tracked_as: HashMap<ReceivedNextHop, NextHop>,
    by_nh: HashMap<NextHop, HashSet<ReceivedNextHop>>,
    /// Added since the last check. Their routes may not have been stored.
    unchecked: Vec<ReceivedNextHop>,
}

impl ReceivedNextHops {
    /// Returns the tracked next hop that it stood for before, if that has no
    /// others left.
    fn add(&mut self, received: ReceivedNextHop, nh: NextHop) -> Option<NextHop> {
        if self.tracked_as.get(&received) == Some(&nh) {
            return None;
        }
        let unused = self.remove(&received);
        self.tracked_as.insert(received, nh);
        self.by_nh.entry(nh).or_default().insert(received);
        self.unchecked.push(received);
        unused
    }

    /// Returns the tracked next hop if that has no others left.
    fn remove(&mut self, received: &ReceivedNextHop) -> Option<NextHop> {
        let nh = self.tracked_as.remove(received)?;
        let same_nh = self.by_nh.get_mut(&nh)?;
        same_nh.remove(received);
        if !same_nh.is_empty() {
            return None;
        }
        self.by_nh.remove(&nh);
        Some(nh)
    }

    fn of(&self, nh: &NextHop) -> impl Iterator<Item = &ReceivedNextHop> {
        self.by_nh.get(nh).into_iter().flatten()
    }
}

/// The client, and what krib sent us.
pub(super) struct Krib {
    pub client: KribClient,
    pub nhs: HashMap<NextHop, TrackedNextHop>,
    received_nhs: ReceivedNextHops,
    /// Next hops by deadline, earliest first. They may be resolved already.
    deadlines: VecDeque<(Instant, NextHop)>,
    pub events_rx: mpsc::UnboundedReceiver<KribEvent>,
}

impl Krib {
    /// With no krib behind it.
    pub fn disconnected() -> Self {
        Krib {
            client: KribClient::disconnected(),
            nhs: HashMap::new(),
            received_nhs: ReceivedNextHops::default(),
            deadlines: VecDeque::new(),
            // Closed until next hops are tracked.
            events_rx: mpsc::unbounded_channel().1,
        }
    }

    /// Saves and logs what krib said about a next hop.
    fn set_nh_state(&mut self, nh: NextHop, state: NextHopState) {
        log_state(&nh, &state);
        self.nhs.insert(nh, TrackedNextHop::Resolved(state));
    }

    /// Subscribes to the next hops in `announced` that aren't tracked yet, and
    /// unsubscribes from those that no route in `routes` has anymore. `unused`
    /// lost their last route since the last call.
    fn track(
        &mut self,
        announced: HashMap<ReceivedNextHop, NextHop>,
        unused: Vec<ReceivedNextHop>,
        routes: &RoutesByNextHop,
    ) {
        let mut unused_nhs = HashSet::new();
        for received in unused
            .into_iter()
            .chain(mem::take(&mut self.received_nhs.unchecked))
        {
            if !routes.contains_key(&received) {
                unused_nhs.extend(self.received_nhs.remove(&received));
            }
        }
        let mut new = HashSet::new();
        for (received, nh) in announced {
            unused_nhs.extend(self.received_nhs.add(received, nh));
            if !self.nhs.contains_key(&nh) {
                new.insert(nh);
            }
        }
        // Some may be announced again.
        unused_nhs.retain(|nh| !self.received_nhs.by_nh.contains_key(nh));
        for nh in &unused_nhs {
            self.nhs.remove(nh);
        }
        if !unused_nhs.is_empty() {
            self.client.untrack_nhs(unused_nhs.into_iter().collect());
        }
        if !new.is_empty() {
            self.track_new(new.into_iter().collect());
        }
    }

    /// Subscribes to new next hops.
    fn track_new(&mut self, nhs: Vec<NextHop>) {
        let deadline = Instant::now() + NH_ANSWER_TIMEOUT;
        for nh in &nhs {
            self.nhs.insert(*nh, TrackedNextHop::Pending { deadline });
            self.deadlines.push_back((deadline, *nh));
        }
        self.client.track_nhs(nhs);
    }

    /// Whether krib still has to tell us the state of a next hop.
    pub fn has_pending_nhs(&self) -> bool {
        let mut nhs = self.nhs.values();
        nhs.any(|nh| matches!(nh, TrackedNextHop::Pending { .. }))
    }

    /// When to stop waiting for the next hop that is pending the longest.
    pub fn pending_nh_deadline(&self) -> Option<Instant> {
        self.deadlines.front().map(|(deadline, _)| *deadline)
    }

    /// The next hops that krib didn't answer for in time.
    fn take_expired(&mut self, now: Instant) -> Vec<NextHop> {
        let mut expired = Vec::new();
        while let Some((deadline, nh)) = self.deadlines.pop_front_if(|(at, _)| *at <= now) {
            if self.nhs.get(&nh) == Some(&TrackedNextHop::Pending { deadline }) {
                expired.push(nh);
            }
        }
        expired
    }

    /// Whether the path can be used: not if its next hop is unreachable or in
    /// a loop, or if installing the route makes a loop. `iface` is the
    /// interface of the peer's session.
    pub fn import_decision(
        &self,
        iface: Option<InterfaceIndex>,
        key: &RouteKey,
        path: &Path,
    ) -> ImportDecision {
        let RouteKey::Prefix(prefix) = key else {
            return ImportDecision::Accept { igp_metric: 0 };
        };
        if !self.installs_routes() {
            return ImportDecision::Accept { igp_metric: 0 };
        }
        let Some(nh) = forwarding_nh(path.source(), *path.next_hop(), iface) else {
            return ImportDecision::Reject;
        };
        let (metric, lookups) = match self.nhs.get(&nh) {
            Some(TrackedNextHop::Resolved(NextHopState::Reachable { metric, lookups })) => {
                (metric, lookups)
            }
            Some(TrackedNextHop::Pending { .. }) => return ImportDecision::Wait,
            Some(TrackedNextHop::Resolved(NextHopState::Unreachable | NextHopState::Loop))
            | None => return ImportDecision::Reject,
        };
        if makes_loop(prefix, self.metric(), lookups) {
            warn!(%prefix, next_hop = ?nh, "route not used: installing it makes a loop");
            return ImportDecision::Reject;
        }
        ImportDecision::Accept {
            igp_metric: *metric,
        }
    }
}

impl Deref for Krib {
    type Target = KribClient;

    fn deref(&self) -> &KribClient {
        &self.client
    }
}

/// Returns the time at `deadline`. Never returns without one.
pub(super) async fn wait_until(deadline: Option<Instant>) -> Instant {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
    Instant::now()
}

/// Whether installing a route for `prefix` makes a loop: its next hop is then
/// reached through the route itself. `lookups` are how its next hop is reached
/// now.
///
/// Example:
/// 1. 10.0.0.1 is reached through 10.0.0.0/16.
/// 2. A peer sends 10.0.0.0/24 via 10.0.0.1.
/// 3. If we install it, 10.0.0.1 is reached through 10.0.0.0/24, because it is
///    more specific. That route goes via 10.0.0.1: a loop.
fn makes_loop(prefix: &IpNetwork, metric: u32, lookups: &[RouteLookup]) -> bool {
    lookups.iter().any(|lookup| {
        let covers_nh = prefix.contains(&IpNetwork::host(lookup.addr));
        let more_specific = prefix.prefix_len() > lookup.prefix.prefix_len();
        let same_prefix = *prefix == lookup.prefix;
        covers_nh && (more_specific || (same_prefix && metric <= lookup.metric))
    })
}

/// The next hop we forward packets to, for a route from `source` with
/// `next_hop`. It can have a global and a link-local address:
/// - From a multihop peer, we prefer the global one.
/// - From a direct peer, we prefer the link-local one.
///
/// A link-local address needs `iface`, the interface of the peer's session.
/// None if no address is usable, or the route is local.
pub(super) fn forwarding_nh(
    source: RouteSource,
    next_hop: NextHopAddr,
    iface: Option<InterfaceIndex>,
) -> Option<NextHop> {
    if source.is_local() {
        return None;
    }
    let (global, link_local) = match next_hop {
        NextHopAddr::Ipv4(addr) => (Some(IpAddr::V4(addr)), None),
        NextHopAddr::Ipv6(addr) if addr.is_unicast_link_local() => (None, Some(addr)),
        NextHopAddr::Ipv6(addr) => (Some(IpAddr::V6(addr)), None),
        NextHopAddr::Ipv6WithLinkLocal(global, link_local) => {
            let global = Some(IpAddr::V6(global)).filter(|addr| !addr.is_unspecified());
            (global, Some(link_local))
        }
    };
    let link_local = link_local
        .zip(iface)
        .map(|(addr, iface)| NextHop::LinkLocal(addr, iface));
    if source.is_multihop() {
        global.map(NextHop::Recursive).or(link_local)
    } else {
        link_local.or(global.map(NextHop::Direct))
    }
}

fn log_state(nh: &NextHop, state: &NextHopState) {
    match state {
        NextHopState::Unreachable => {
            warn!(next_hop = ?nh, "next hop is unreachable, not using its routes");
        }
        NextHopState::Loop => {
            warn!(
                next_hop = ?nh,
                "routes to the next hop need each other, not using its routes"
            );
        }
        NextHopState::Reachable { metric, .. } => {
            info!(next_hop = ?nh, metric, "next hop is reachable")
        }
    }
}

impl BgpServer {
    /// Tracks the next hops of received paths if krib installs routes.
    pub(super) fn start_nh_tracking(&mut self) {
        if !self.krib.installs_routes() {
            return;
        }
        self.krib.events_rx = self.krib.watch();
        self.rib.set_track_nhs(true);
    }

    /// Tracks the next hops of the peer's announcements.
    pub(super) fn track_announced(&mut self, peer_ip: IpAddr, routes: &[PendingRoute]) {
        if !self.krib.installs_routes() {
            return;
        }
        let iface = self.session_iface(peer_ip);
        let mut announced = HashMap::new();
        for route in routes {
            let PendingRoute::Announce(route_path) = route else {
                continue;
            };
            if !matches!(route_path.key, RouteKey::Prefix(_)) {
                continue;
            }
            let path = &route_path.path;
            match forwarding_nh(path.source(), *path.next_hop(), iface) {
                Some(nh) => {
                    announced.insert((path.source(), *path.next_hop()), nh);
                }
                None => {
                    warn!(%peer_ip, route = ?route_path.key,
                        "route not used: link-local next hop without an interface");
                }
            }
        }
        self.track_nhs(announced);
    }

    /// Tracks the next hops in `announced`, and stops tracking those that no
    /// received path has anymore.
    fn track_nhs(&mut self, announced: HashMap<ReceivedNextHop, NextHop>) {
        let unused = self.rib.take_unused_nhs();
        self.krib.track(announced, unused, self.rib.routes_by_nh());
    }

    /// Handles the event and all others that are waiting, so that a burst
    /// costs one pass. Interfaces first: a session may have moved off the one
    /// its next hops went down with.
    pub(super) async fn handle_krib_event(&mut self, event: KribEvent) {
        let mut updates = Vec::new();
        let mut new_ifaces = None;
        let mut next = Some(event);
        while let Some(event) = next {
            match event {
                KribEvent::NextHopUpdates(changed) => updates.extend(changed),
                KribEvent::InterfacesChanged(ifaces) => new_ifaces = Some(ifaces),
            }
            next = self.krib.events_rx.try_recv().ok();
        }
        if let Some(ifaces) = new_ifaces {
            self.handle_iface_changes(&ifaces).await;
        }
        if !updates.is_empty() {
            self.handle_nh_changes(updates).await;
        }
    }

    /// Selects again for the prefixes through next hops whose state changed.
    ///
    /// Routes that need each other are dropped one next hop at a time, until
    /// there is no loop. Say 10.1.0.0/16 has next hop 10.2.0.1, and 10.2.0.0/16
    /// has next hop 10.1.0.1. We drop the route with the lowest next hop,
    /// 10.2.0.0/16. Now 10.1.0.0/16 isn't in a loop anymore, so we keep it.
    ///
    /// If we dropped both, both would look usable again. We would add them
    /// back, and the loop with them.
    async fn handle_nh_changes(&mut self, updates: Vec<NextHopUpdate>) {
        // The last state of each is the current one.
        let latest: HashMap<NextHop, NextHopState> = updates
            .into_iter()
            .map(|update| (update.nh, update.state))
            .collect();
        let mut looping = BTreeSet::new();
        let mut changed = HashSet::new();
        for (nh, state) in latest {
            let used = match self.krib.nhs.get(&nh) {
                None => continue,
                Some(TrackedNextHop::Resolved(known)) if *known == state => continue,
                Some(TrackedNextHop::Resolved(NextHopState::Reachable { .. })) => true,
                Some(_) => false,
            };
            if used && state == NextHopState::Loop {
                looping.insert(nh);
                continue;
            }
            self.krib.set_nh_state(nh, state);
            changed.insert(nh);
        }
        // A BTreeSet is sorted.
        if let Some(lowest) = looping.pop_first() {
            self.krib.set_nh_state(lowest, NextHopState::Loop);
            changed.insert(lowest);
        }
        let delta = self.reimport_routes(&changed);
        self.apply_delta(delta).await;
        if !looping.is_empty() {
            // Dropping the lowest may have ended their loop.
            self.krib.client.track_nhs(looping.into_iter().collect());
        }
    }

    /// Stops waiting for next hops that krib didn't answer for in time: they
    /// count as unreachable until it does.
    pub(super) async fn expire_pending_nhs(&mut self, now: Instant) {
        let expired = self.krib.take_expired(now);
        for nh in &expired {
            warn!(next_hop = ?nh, "no answer from krib for the next hop");
            self.krib.set_nh_state(*nh, NextHopState::Unreachable);
        }
        let delta = self.reimport_routes(&expired.into_iter().collect());
        self.apply_delta(delta).await;
    }

    /// Runs import again for the routes with these next hops. Those that pass
    /// go into the Loc-RIB, the others are taken out.
    fn reimport_routes(&mut self, nhs: &HashSet<NextHop>) -> RouteDelta {
        let mut delta = RouteDelta::new();
        if nhs.is_empty() {
            return delta;
        }
        let mut routes: HashMap<IpAddr, HashSet<RouteKey>> = HashMap::new();
        for received in nhs.iter().flat_map(|nh| self.krib.received_nhs.of(nh)) {
            let keys = self.rib.routes_by_nh().get(received);
            if let Some((peer_ip, keys)) = received.0.peer_ip().zip(keys) {
                routes
                    .entry(peer_ip)
                    .or_default()
                    .extend(keys.iter().cloned());
            }
        }
        for (peer_ip, keys) in routes {
            let keys: Vec<RouteKey> = keys.into_iter().collect();
            delta.extend(self.reapply_import_policy(peer_ip, Some(&keys)));
        }
        delta
    }

    /// Finds the interface of each session again: its address may have moved,
    /// or the interface was created again with a new index.
    async fn handle_iface_changes(&mut self, ifaces: &[InterfaceInfo]) {
        let sessions: Vec<(IpAddr, IpAddr)> = self
            .peers
            .iter()
            .filter_map(|(peer_ip, peer)| {
                Some((*peer_ip, peer.conn.conn_info.as_ref()?.local_addr))
            })
            .collect();
        for (peer_ip, local_addr) in sessions {
            let peer_cfg = self.config.find_peer(peer_ip);
            let name = peer_cfg.and_then(|peer_cfg| peer_cfg.interface());
            let iface = ifaces.iter().find(|iface| match name {
                Some(name) => iface.name == name,
                None => iface.addrs.contains(&local_addr),
            });
            // While there is none, keep the last one.
            if let Some(iface) = iface {
                self.set_session_iface(peer_ip, iface.index).await;
            }
        }
    }

    /// Saves the interface that the peer's session runs on. If it changed,
    /// moves the peer's routes with a link-local next hop to the new one.
    ///
    /// Say the session moves from eth0 to eth1. A route with next hop fe80::2
    /// was installed through fe80::2 on eth0. We install it again through
    /// fe80::2 on eth1.
    pub(super) async fn set_session_iface(&mut self, peer_ip: IpAddr, iface: InterfaceIndex) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };
        let before = peer.last_iface.replace(iface);
        if before == Some(iface) || !self.krib.installs_routes() {
            return;
        }
        let mut moved = HashMap::new();
        let mut keys = HashSet::new();
        for ((source, next_hop), nh_keys) in self.rib.routes_by_nh() {
            if source.peer_ip() != Some(peer_ip) {
                continue;
            }
            let nh = forwarding_nh(*source, *next_hop, Some(iface));
            if nh != forwarding_nh(*source, *next_hop, before) {
                moved.extend(nh.map(|nh| ((*source, *next_hop), nh)));
                keys.extend(nh_keys.iter().cloned());
            }
        }
        if keys.is_empty() {
            return;
        }
        let keys: Vec<RouteKey> = keys.into_iter().collect();
        info!(%peer_ip, ?iface, "session moved to another interface");
        self.track_nhs(moved);
        let delta = self.reapply_import_policy(peer_ip, Some(&keys));
        self.apply_delta(delta).await;
        // The paths are the same, but krib has them on the old interface.
        self.install_best_routes(&keys);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::table::RoutePath;
    use crate::bgp::test_helpers::create_test_path_with;
    use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
    use crate::conf::bgp::BgpConfig;
    use crate::krib::{start as start_krib, MemoryKernel, RouteInstall};
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    const PEER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    const OTHER_PEER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

    fn key(prefix: &str) -> RouteKey {
        RouteKey::Prefix(prefix.parse().unwrap())
    }

    fn nh(addr: &str) -> NextHop {
        NextHop::Recursive(addr.parse().unwrap())
    }

    /// A path from a multihop peer.
    fn path_via(peer_ip: IpAddr, next_hop: &str) -> Arc<Path> {
        let bgp_id = Ipv4Addr::new(192, 0, 2, 9);
        create_test_path_with(peer_ip, bgp_id, |path| {
            path.update_attrs(|attrs| {
                attrs.next_hop = NextHopAddr::Ipv4(next_hop.parse().unwrap());
                attrs.source = RouteSource::Ebgp {
                    peer_ip,
                    bgp_id,
                    multihop: true,
                };
            })
        })
    }

    async fn krib_client(route_install: RouteInstall) -> KribClient {
        start_krib(MemoryKernel::new(), route_install)
            .await
            .unwrap()
    }

    #[test]
    fn test_makes_loop() {
        // (name, route the next hop 10.1.0.1 is reached through, its metric,
        // new route with metric 20, loop)
        let cases = [
            ("more specific", "10.0.0.0/8", 10, "10.1.0.0/16", true),
            ("host route", "10.0.0.0/8", 10, "10.1.0.1/32", true),
            ("doesn't cover it", "10.0.0.0/8", 50, "10.2.0.0/16", false),
            ("less specific", "10.1.0.0/16", 50, "10.0.0.0/8", false),
            (
                "same, higher metric",
                "10.1.0.0/16",
                10,
                "10.1.0.0/16",
                false,
            ),
            ("same, equal metric", "10.1.0.0/16", 20, "10.1.0.0/16", true),
            ("same, lower metric", "10.1.0.0/16", 50, "10.1.0.0/16", true),
        ];
        for (name, prefix, metric, new, expected) in cases {
            let lookups = [RouteLookup {
                addr: "10.1.0.1".parse().unwrap(),
                prefix: prefix.parse().unwrap(),
                metric,
            }];
            let new: IpNetwork = new.parse().unwrap();
            assert_eq!(makes_loop(&new, 20, &lookups), expected, "{}", name);
        }
    }

    #[tokio::test]
    async fn test_import_decision() {
        let reachable = |prefix: &str| {
            Some(TrackedNextHop::Resolved(NextHopState::Reachable {
                metric: 15,
                lookups: vec![RouteLookup {
                    addr: "10.255.0.1".parse().unwrap(),
                    prefix: prefix.parse().unwrap(),
                    metric: 15,
                }],
            }))
        };
        let accept = |igp_metric| ImportDecision::Accept { igp_metric };
        let pending = TrackedNextHop::Pending {
            deadline: Instant::now(),
        };
        let on = RouteInstall::On {
            metric: 20,
            retain_fib: false,
        };
        // (name, installs, the next hop 10.255.0.1, route, decision)
        let cases = [
            (
                "reachable",
                on,
                reachable("10.255.0.0/16"),
                "10.0.0.0/24",
                accept(15),
            ),
            (
                "unreachable",
                on,
                Some(TrackedNextHop::Resolved(NextHopState::Unreachable)),
                "10.0.0.0/24",
                ImportDecision::Reject,
            ),
            (
                "in a loop",
                on,
                Some(TrackedNextHop::Resolved(NextHopState::Loop)),
                "10.0.0.0/24",
                ImportDecision::Reject,
            ),
            (
                "not tracked",
                on,
                None,
                "10.0.0.0/24",
                ImportDecision::Reject,
            ),
            (
                "no answer yet",
                on,
                Some(pending),
                "10.0.0.0/24",
                ImportDecision::Wait,
            ),
            (
                "installing it makes a loop",
                on,
                reachable("10.255.0.0/16"),
                "10.255.0.1/32",
                ImportDecision::Reject,
            ),
            (
                "the kernel has the same route with a lower metric",
                on,
                reachable("10.255.0.1/32"),
                "10.255.0.1/32",
                accept(15),
            ),
            (
                "no installs: not checked",
                RouteInstall::Off,
                None,
                "10.0.0.0/24",
                accept(0),
            ),
        ];
        for (name, route_install, tracked, prefix, expected) in cases {
            let mut krib = Krib::disconnected();
            krib.client = krib_client(route_install).await;
            krib.nhs
                .extend(tracked.map(|tracked| (nh("10.255.0.1"), tracked)));
            let decision =
                krib.import_decision(None, &key(prefix), &path_via(PEER_IP, "10.255.0.1"));
            assert_eq!(decision, expected, "{}", name);
        }
    }

    #[tokio::test]
    async fn test_track_nhs() {
        let config = BgpConfig::new(65000, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        let mut server = BgpServer::from_config(config).unwrap();
        server.set_krib(
            krib_client(RouteInstall::On {
                metric: 20,
                retain_fib: false,
            })
            .await,
        );
        server.start_nh_tracking();

        let announce_from = |peer_ip, prefix, next_hop| {
            PendingRoute::Announce(RoutePath {
                key: key(prefix),
                path: path_via(peer_ip, next_hop),
            })
        };
        let announce = |prefix, next_hop| announce_from(PEER_IP, prefix, next_hop);
        let withdraw = |prefix| PendingRoute::Withdraw((key(prefix), None));
        let limits = HashMap::from([(AfiSafi::new(Afi::Ipv4, Safi::Unicast), 3)]);
        // An unused next hop stays tracked until the next UPDATE.
        // (name, peer, routes, tracked next hops)
        let steps = [
            (
                "two next hops",
                PEER_IP,
                vec![
                    announce("10.0.1.0/24", "10.255.0.1"),
                    announce("10.0.2.0/24", "10.255.0.1"),
                    announce("10.0.3.0/24", "10.255.0.2"),
                ],
                vec![nh("10.255.0.1"), nh("10.255.0.2")],
            ),
            (
                "no route has the first one anymore",
                PEER_IP,
                vec![withdraw("10.0.1.0/24"), withdraw("10.0.2.0/24")],
                vec![nh("10.255.0.1"), nh("10.255.0.2")],
            ),
            (
                "it comes back",
                PEER_IP,
                vec![announce("10.0.1.0/24", "10.255.0.1")],
                vec![nh("10.255.0.1"), nh("10.255.0.2")],
            ),
            (
                "the second one is replaced",
                PEER_IP,
                vec![announce("10.0.3.0/24", "10.255.0.3")],
                vec![nh("10.255.0.1"), nh("10.255.0.2"), nh("10.255.0.3")],
            ),
            (
                "next UPDATE",
                PEER_IP,
                vec![withdraw("10.0.9.0/24")],
                vec![nh("10.255.0.1"), nh("10.255.0.3")],
            ),
            (
                "another peer has the first one too",
                OTHER_PEER_IP,
                vec![announce_from(OTHER_PEER_IP, "10.0.1.0/24", "10.255.0.1")],
                vec![nh("10.255.0.1"), nh("10.255.0.3")],
            ),
            (
                "all routes have the first one",
                PEER_IP,
                vec![announce("10.0.3.0/24", "10.255.0.1")],
                vec![nh("10.255.0.1"), nh("10.255.0.3")],
            ),
            (
                "next UPDATE, two peers with one next hop",
                PEER_IP,
                vec![withdraw("10.0.1.0/24"), withdraw("10.0.3.0/24")],
                vec![nh("10.255.0.1")],
            ),
            (
                "the other peer still has it, the last route is over the limit",
                PEER_IP,
                vec![
                    announce("10.0.1.0/24", "10.255.0.3"),
                    announce("10.0.2.0/24", "10.255.0.3"),
                    announce("10.0.3.0/24", "10.255.0.3"),
                    announce("10.0.4.0/24", "10.255.0.4"),
                ],
                vec![nh("10.255.0.1"), nh("10.255.0.3"), nh("10.255.0.4")],
            ),
            (
                "next UPDATE, no route was stored with the last one",
                PEER_IP,
                vec![withdraw("10.0.9.0/24")],
                vec![nh("10.255.0.1"), nh("10.255.0.3")],
            ),
        ];
        for (name, peer_ip, mut routes, expected) in steps {
            server.track_announced(peer_ip, &routes);
            server.rib.apply_update(
                peer_ip,
                &mut routes,
                &limits,
                |_| {},
                |_, _| ImportDecision::Accept { igp_metric: 0 },
            );
            let mut tracked: Vec<NextHop> = server.krib.nhs.keys().copied().collect();
            tracked.sort();
            assert_eq!(tracked, expected, "{}", name);
        }

        // krib's answers are never read here.
        let second = nh("10.255.0.3");
        let answered = NextHopState::Loop;
        server.krib.set_nh_state(second, answered.clone());
        let now = Instant::now();
        for (time, first_expired) in [(now, false), (now + NH_ANSWER_TIMEOUT, true)] {
            server.expire_pending_nhs(time).await;
            let unreachable = TrackedNextHop::Resolved(NextHopState::Unreachable);
            let first = &server.krib.nhs[&nh("10.255.0.1")];
            assert_eq!(*first == unreachable, first_expired);
            let answered = TrackedNextHop::Resolved(answered.clone());
            assert_eq!(server.krib.nhs[&second], answered);
        }
        assert_eq!(server.krib.pending_nh_deadline(), None);
    }
}
