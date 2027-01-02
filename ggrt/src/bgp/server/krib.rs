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
use crate::bgp::peer::PeerOp;
use crate::bgp::table::{
    ImportDecision, NhSource, Path, PendingRoute, RouteDelta, RouteKey, RouteSource,
};
use crate::bgp::wire::msg_update::NextHopAddr;
use crate::krib::{
    IfaceIndex, IfaceInfo, KribClient, KribEvent, Nh, NhState, NhUpdate, RouteLookup,
};
use crate::net::IpNetwork;
use std::collections::{HashMap, HashSet, VecDeque};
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
pub(super) enum TrackedNh {
    /// krib hasn't told us its state yet.
    Pending {
        deadline: Instant,
    },
    Resolved(NhState),
}

/// The client, and what krib sent us.
pub(super) struct Krib {
    pub client: KribClient,
    pub nhs: HashMap<Nh, TrackedNh>,
    /// Next hops by deadline, earliest first. They may be resolved already.
    deadlines: VecDeque<(Instant, Nh)>,
    /// None if we don't watch krib, or if it has stopped.
    krib_event_rx: Option<mpsc::UnboundedReceiver<KribEvent>>,
}

impl Krib {
    /// With no krib behind it.
    pub fn disconnected() -> Self {
        Krib {
            client: KribClient::disconnected(),
            nhs: HashMap::new(),
            deadlines: VecDeque::new(),
            krib_event_rx: None,
        }
    }

    /// The next event. None once, when krib has stopped.
    pub async fn next_event(&mut self) -> Option<KribEvent> {
        let Some(krib_event_rx) = &mut self.krib_event_rx else {
            return pending().await;
        };
        let event = krib_event_rx.recv().await;
        if event.is_none() {
            self.krib_event_rx = None;
        }
        event
    }

    /// The next event, if one is waiting.
    fn waiting_event(&mut self) -> Option<KribEvent> {
        self.krib_event_rx.as_mut()?.try_recv().ok()
    }

    /// Saves and logs what krib said about a next hop.
    fn set_nh_state(&mut self, nh: Nh, state: NhState) {
        log_state(&nh, &state);
        self.nhs.insert(nh, TrackedNh::Resolved(state));
    }

    /// Subscribes to new next hops.
    fn track_new(&mut self, nhs: Vec<Nh>) {
        let deadline = Instant::now() + NH_ANSWER_TIMEOUT;
        for nh in &nhs {
            self.nhs.insert(*nh, TrackedNh::Pending { deadline });
            self.deadlines.push_back((deadline, *nh));
        }
        self.client.track_nhs(nhs);
    }

    /// Whether krib still has to tell us the state of a next hop.
    pub fn has_pending_nhs(&self) -> bool {
        let mut nhs = self.nhs.values();
        nhs.any(|nh| matches!(nh, TrackedNh::Pending { .. }))
    }

    /// When to stop waiting for the next hop that is pending the longest.
    pub fn pending_nh_deadline(&self) -> Option<Instant> {
        self.deadlines.front().map(|(deadline, _)| *deadline)
    }

    /// The next hops that krib didn't answer for in time.
    fn take_expired(&mut self, now: Instant) -> Vec<Nh> {
        let mut expired = Vec::new();
        while let Some((deadline, nh)) = self.deadlines.pop_front_if(|(at, _)| *at <= now) {
            if self.nhs.get(&nh) == Some(&TrackedNh::Pending { deadline }) {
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
        iface: Option<IfaceIndex>,
        key: &RouteKey,
        path: &Path,
    ) -> ImportDecision {
        let RouteKey::Prefix(prefix) = key else {
            return ImportDecision::Accept { igp_metric: 0 };
        };
        if !self.installs_routes() {
            return ImportDecision::Accept { igp_metric: 0 };
        }
        let Some(nh) = forwarding_nh(path.source(), *path.nh(), iface) else {
            return ImportDecision::Reject;
        };
        let (metric, lookups) = match self.nhs.get(&nh) {
            Some(TrackedNh::Resolved(NhState::Reachable { metric, lookups })) => (metric, lookups),
            Some(TrackedNh::Pending { .. }) => return ImportDecision::Wait,
            Some(TrackedNh::Resolved(NhState::Unreachable | NhState::Loop { .. })) | None => {
                return ImportDecision::Reject
            }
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
/// `nh`. It can have a global and a link-local address:
/// - From a multihop peer, we prefer the global one.
/// - From a direct peer, we prefer the link-local one.
///
/// A link-local address needs `iface`, the interface of the peer's session,
/// also if it is in the global field.
/// None if no address is usable, or the route is local.
pub(super) fn forwarding_nh(
    source: RouteSource,
    nh: NextHopAddr,
    iface: Option<IfaceIndex>,
) -> Option<Nh> {
    if source.is_local() {
        return None;
    }
    let (global, link_local) = match nh {
        NextHopAddr::Ipv4(addr) => (Some(IpAddr::V4(addr)), None),
        NextHopAddr::Ipv6(addr) if addr.is_unicast_link_local() => (None, Some(addr)),
        NextHopAddr::Ipv6(addr) => (Some(IpAddr::V6(addr)), None),
        NextHopAddr::Ipv6WithLinkLocal(global, link_local)
            if global.is_unspecified() || global.is_unicast_link_local() =>
        {
            (None, Some(link_local))
        }
        NextHopAddr::Ipv6WithLinkLocal(global, link_local) => {
            (Some(IpAddr::V6(global)), Some(link_local))
        }
    };
    let link_local = link_local
        .zip(iface)
        .map(|(addr, iface)| Nh::LinkLocal(addr, iface));
    if source.is_multihop() {
        global.map(Nh::Recursive).or(link_local)
    } else {
        link_local.or(global.map(Nh::Direct))
    }
}

fn log_state(nh: &Nh, state: &NhState) {
    match state {
        NhState::Unreachable => {
            warn!(next_hop = ?nh, "next hop is unreachable, not using its routes");
        }
        NhState::Loop { .. } => {
            warn!(
                next_hop = ?nh,
                "routes to the next hop need each other, not using its routes"
            );
        }
        NhState::Reachable { metric, .. } => {
            info!(next_hop = ?nh, metric, "next hop is reachable")
        }
    }
}

impl BgpServer {
    /// Watches krib if it installs routes, and tracks the next hops of received
    /// paths.
    pub(super) fn start_nh_tracking(&mut self) {
        if !self.krib.installs_routes() {
            return;
        }
        self.krib.krib_event_rx = Some(self.krib.watch());
        self.rib.set_track_nhs(true);
    }

    /// Tracks the next hops of the peer's announcements.
    pub(super) fn track_announced(&mut self, peer_ip: IpAddr, routes: &[PendingRoute]) {
        if !self.krib.installs_routes() {
            return;
        }
        let iface = self.session_iface(peer_ip);
        let mut nhs = HashSet::new();
        for route in routes {
            let PendingRoute::Announce(route_path) = route else {
                continue;
            };
            if !matches!(route_path.key, RouteKey::Prefix(_)) {
                continue;
            }
            let path = &route_path.path;
            match forwarding_nh(path.source(), *path.nh(), iface) {
                Some(nh) => {
                    nhs.insert(nh);
                }
                None => {
                    warn!(%peer_ip, route = ?route_path.key,
                        "route not used: link-local next hop on an unknown link");
                }
            }
        }
        self.track_nhs(nhs);
    }

    /// Subscribes to the next hops that aren't tracked yet, and unsubscribes
    /// from those that no received path has anymore.
    fn track_nhs(&mut self, nhs: impl IntoIterator<Item = Nh>) {
        // First, as one of `nhs` may be tracked but unused.
        self.untrack_unused_nhs();
        let new: Vec<Nh> = nhs
            .into_iter()
            .filter(|nh| !self.krib.nhs.contains_key(nh))
            .collect();
        if !new.is_empty() {
            self.krib.track_new(new);
        }
    }

    /// Untracks the next hops that no received path has anymore.
    fn untrack_unused_nhs(&mut self) {
        if !self.krib.installs_routes() {
            return;
        }
        // Each entry has at most one next hop, so more tracked ones than
        // entries means that some are unused.
        let routes = self.rib.routes_by_nh();
        if self.krib.nhs.len() <= routes.len() {
            return;
        }
        let used: HashSet<Nh> = routes
            .keys()
            .filter_map(|NhSource { source, nh }| {
                let iface = self.session_iface(source.peer_ip()?);
                forwarding_nh(*source, *nh, iface)
            })
            .collect();
        let unused: Vec<Nh> = self
            .krib
            .nhs
            .keys()
            .filter(|nh| !used.contains(nh))
            .copied()
            .collect();
        for nh in &unused {
            self.krib.nhs.remove(nh);
        }
        self.krib.untrack_nhs(unused);
    }

    /// Handles the event and all others that are waiting, so that a burst of
    /// next hop updates costs one pass. Interfaces first: a session may have
    /// moved off the one its next hops went down with.
    pub(super) async fn handle_krib_event(&mut self, event: KribEvent) {
        let mut updates = Vec::new();
        let mut written = Vec::new();
        let mut next = Some(event);
        while let Some(event) = next {
            match event {
                KribEvent::NhUpdates(changed) => updates.extend(changed),
                KribEvent::IfacesChanged(ifaces) => self.handle_iface_changes(&ifaces).await,
                KribEvent::RoutesWritten(routes) => written.extend(routes),
            }
            next = self.krib.waiting_event();
        }
        if !updates.is_empty() {
            self.handle_nh_changes(updates).await;
        }
        if !written.is_empty() {
            let keys = self.installs.finish(written);
            self.propagate_written_routes(keys).await;
        }
    }

    /// krib has stopped: nothing will be written anymore, so no route waits.
    pub(super) async fn handle_krib_stopped(&mut self) {
        let keys = self.installs.finish_all();
        self.propagate_written_routes(keys).await;
    }

    /// Selects again for the prefixes through next hops whose state changed.
    ///
    /// Of routes that need each other, we drop those with the lowest next hop.
    /// Say 10.1.0.0/16 has next hop 10.2.0.1, and 10.2.0.0/16 has next hop
    /// 10.1.0.1. We drop 10.2.0.0/16. Now 10.1.0.0/16 isn't in a loop anymore,
    /// so we keep it, and the routes reached through it too.
    ///
    /// If we dropped both, both would look usable again. We would add them
    /// back, and the loop with them.
    async fn handle_nh_changes(&mut self, updates: Vec<NhUpdate>) {
        // The last state of each is the current one.
        let latest: HashMap<Nh, NhState> = updates
            .into_iter()
            .map(|update| (update.nh, update.state))
            .collect();
        let mut changed = HashSet::new();
        for (nh, state) in latest {
            let used = match self.krib.nhs.get(&nh) {
                None => continue,
                Some(TrackedNh::Resolved(known)) if *known == state => continue,
                Some(TrackedNh::Resolved(NhState::Reachable { .. })) => true,
                Some(_) => false,
            };
            // Once the lowest is dropped, krib sends the others' new states.
            if used && matches!(state, NhState::Loop { lowest } if lowest != nh) {
                continue;
            }
            self.krib.set_nh_state(nh, state);
            changed.insert(nh);
        }
        let delta = self.reimport_routes(&changed);
        self.apply_delta(delta).await;
    }

    /// Stops waiting for next hops that krib didn't answer for in time: they
    /// count as unreachable until it does.
    pub(super) async fn expire_pending_nhs(&mut self, now: Instant) {
        let expired = self.krib.take_expired(now);
        for nh in &expired {
            warn!(next_hop = ?nh, "no answer from krib for the next hop");
            self.krib.set_nh_state(*nh, NhState::Unreachable);
        }
        let delta = self.reimport_routes(&expired.into_iter().collect());
        self.apply_delta(delta).await;
    }

    /// Runs import again for the routes with these next hops. Those that pass
    /// go into the Loc-RIB, the others are taken out.
    fn reimport_routes(&mut self, nhs: &HashSet<Nh>) -> RouteDelta {
        if nhs.is_empty() {
            return RouteDelta::new();
        }
        let mut peer_ips: HashSet<IpAddr> = HashSet::new();
        let mut routes: HashSet<RouteKey> = HashSet::new();
        for (NhSource { source, nh }, keys) in self.rib.routes_by_nh() {
            let Some(peer_ip) = source.peer_ip() else {
                continue;
            };
            let krib_nh = forwarding_nh(*source, *nh, self.session_iface(peer_ip));
            if krib_nh.is_some_and(|nh| nhs.contains(&nh)) {
                peer_ips.insert(peer_ip);
                routes.extend(keys.iter().cloned());
            }
        }
        let peer_ips: Vec<IpAddr> = peer_ips.into_iter().collect();
        let keys: Vec<RouteKey> = routes.into_iter().collect();
        self.reapply_import_policy(&peer_ips, Some(&keys))
    }

    /// Resets the sessions whose interface is gone.
    async fn handle_iface_changes(&mut self, ifaces: &[IfaceInfo]) {
        let peers: Vec<IpAddr> = self.peers.keys().copied().collect();
        for peer_addr in peers {
            if !self.keeps_iface(ifaces, peer_addr) {
                self.drop_session_iface(peer_addr).await;
            }
        }
    }

    /// Whether the peer's session, or its stale routes if it is down, can stay on
    /// its interface. Not if the interface was deleted, or if the session found it
    /// by our address and it lost that.
    fn keeps_iface(&self, ifaces: &[IfaceInfo], peer_addr: IpAddr) -> bool {
        let Some(peer) = self.peers.get(&peer_addr) else {
            return true;
        };
        let Some(index) = peer.last_iface else {
            return true;
        };
        let Some(iface) = ifaces.iter().find(|iface| iface.index == index) else {
            return false;
        };
        let named = self.named_iface(peer_addr).is_some();
        let conn_info = peer.conn.conn_info.as_ref();
        named || conn_info.is_none_or(|info| iface.addrs.contains(&info.local_addr))
    }

    /// Takes out the routes that need the interface of the peer's session, and
    /// resets the session if it is up.
    async fn drop_session_iface(&mut self, peer_addr: IpAddr) {
        self.set_session_iface(peer_addr, None).await;
        let Some(peer) = self.peers.get(&peer_addr) else {
            return;
        };
        if peer.conn.conn_info.is_some() {
            warn!(%peer_addr, "interface of the session is gone, resetting the session");
            let _ = peer.peer_op_tx.send(PeerOp::HardReset);
        }
    }

    /// Saves the interface that the peer's session runs on, None if it is gone or
    /// we can't tell. If it changed, moves the peer's routes with a link-local next
    /// hop to the new one.
    ///
    /// Say the session moves from eth0 to eth1. A route with next hop fe80::2
    /// was installed through fe80::2 on eth0. We install it again through
    /// fe80::2 on eth1.
    pub(super) async fn set_session_iface(&mut self, peer_ip: IpAddr, iface: Option<IfaceIndex>) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };
        let before = mem::replace(&mut peer.last_iface, iface);
        if before == iface || !self.krib.installs_routes() {
            return;
        }
        let mut nhs = HashSet::new();
        let mut keys = HashSet::new();
        for (NhSource { source, nh }, nh_keys) in self.rib.routes_by_nh() {
            if source.peer_ip() != Some(peer_ip) {
                continue;
            }
            let krib_nh = forwarding_nh(*source, *nh, iface);
            if krib_nh != forwarding_nh(*source, *nh, before) {
                nhs.extend(krib_nh);
                keys.extend(nh_keys.iter().cloned());
            }
        }
        if keys.is_empty() {
            return;
        }
        let keys: Vec<RouteKey> = keys.into_iter().collect();
        match iface {
            Some(iface) => info!(%peer_ip, ?iface, "session moved to another interface"),
            None => info!(%peer_ip, "session has no known interface"),
        }
        self.track_nhs(nhs);
        let delta = self.reapply_import_policy(&[peer_ip], Some(&keys));
        self.apply_delta(delta).await;
        // The paths are the same, but krib has them on the old interface.
        self.install_best_routes(&keys);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::server::peer_info::LastSession;
    use crate::bgp::server::test_helpers::{make_server, peer_info};
    use crate::bgp::table::RoutePath;
    use crate::bgp::test_helpers::create_test_path_with;
    use crate::conf::bgp::{Asn, BgpConfig};
    use crate::krib::{start as start_krib, MemoryKernel, RouteInstall};
    use crate::telemetry::Telemetry;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    const PEER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));

    fn key(prefix: &str) -> RouteKey {
        RouteKey::Prefix(prefix.parse().unwrap())
    }

    fn nh(addr: &str) -> Nh {
        Nh::Recursive(addr.parse().unwrap())
    }

    /// A path from a multihop peer.
    fn path_via(nh: &str) -> Arc<Path> {
        let bgp_id = Ipv4Addr::new(192, 0, 2, 9);
        create_test_path_with(PEER_IP, bgp_id, |path| {
            path.update_attrs(|attrs| {
                attrs.next_hop = NextHopAddr::Ipv4(nh.parse().unwrap());
                attrs.source = RouteSource::Ebgp {
                    peer_ip: PEER_IP,
                    bgp_id,
                    multihop: true,
                };
            })
        })
    }

    async fn krib_client(route_install: RouteInstall) -> KribClient {
        start_krib(MemoryKernel::new(), route_install, Telemetry::default())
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
            Some(TrackedNh::Resolved(NhState::Reachable {
                metric: 15,
                lookups: vec![RouteLookup {
                    addr: "10.255.0.1".parse().unwrap(),
                    prefix: prefix.parse().unwrap(),
                    metric: 15,
                }],
            }))
        };
        let accept = |igp_metric| ImportDecision::Accept { igp_metric };
        let pending = TrackedNh::Pending {
            deadline: Instant::now(),
        };
        let on = RouteInstall::On {
            metric: 20,
            retain_fib: false,
            fib_sync_interval: None,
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
                Some(TrackedNh::Resolved(NhState::Unreachable)),
                "10.0.0.0/24",
                ImportDecision::Reject,
            ),
            (
                "in a loop",
                on,
                Some(TrackedNh::Resolved(NhState::Loop {
                    lowest: nh("10.255.0.1"),
                })),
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
            let decision = krib.import_decision(None, &key(prefix), &path_via("10.255.0.1"));
            assert_eq!(decision, expected, "{}", name);
        }
    }

    #[tokio::test]
    async fn test_stale_routes_iface() {
        let local_addr: IpAddr = "192.0.2.1".parse().unwrap();
        let iface = |idx, name: &str, addrs: &[IpAddr]| IfaceInfo {
            index: IfaceIndex::new(idx).unwrap(),
            name: name.to_string(),
            addrs: addrs.to_vec(),
            up: true,
        };
        // The last session was on eth0, with index 3.
        // (name, interfaces after each change, index of the interface)
        let cases = [
            (
                "address removed",
                vec![vec![iface(3, "eth0", &[])]],
                Some(3),
            ),
            (
                "deleted, eth9 has its index",
                vec![vec![], vec![iface(3, "eth9", &[])]],
                None,
            ),
            (
                "created again",
                vec![vec![], vec![iface(4, "eth0", &[local_addr])]],
                None,
            ),
        ];
        for (name, changes, expected) in cases {
            let (mut server, _dir) = make_server();
            let mut peer = peer_info();
            peer.last_session = Some(LastSession {
                asn: Asn::new(65001).unwrap(),
                local_addr: Some(local_addr),
            });
            peer.last_iface = IfaceIndex::new(3);
            server.peers.insert(PEER_IP, peer);

            for ifaces in changes {
                server.handle_iface_changes(&ifaces).await;
            }
            let found = server.session_iface(PEER_IP);
            assert_eq!(found, expected.and_then(IfaceIndex::new), "{}", name);
        }
    }

    #[tokio::test]
    async fn test_track_nhs() {
        let config = BgpConfig::new(Asn::new(65000).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        let mut server = BgpServer::from_config(config).unwrap();
        server.set_krib(
            krib_client(RouteInstall::On {
                metric: 20,
                retain_fib: false,
                fib_sync_interval: None,
            })
            .await,
        );
        server.start_nh_tracking();

        let announce = |prefix, nh| {
            PendingRoute::Announce(RoutePath {
                key: key(prefix),
                path: path_via(nh),
            })
        };
        let withdraw = |prefix| PendingRoute::Withdraw((key(prefix), None));
        // An unused next hop stays tracked until the next UPDATE.
        // (name, routes, tracked next hops)
        let steps = [
            (
                "two next hops",
                vec![
                    announce("10.0.1.0/24", "10.255.0.1"),
                    announce("10.0.2.0/24", "10.255.0.1"),
                    announce("10.0.3.0/24", "10.255.0.2"),
                ],
                vec![nh("10.255.0.1"), nh("10.255.0.2")],
            ),
            (
                "no route has the first one anymore",
                vec![withdraw("10.0.1.0/24"), withdraw("10.0.2.0/24")],
                vec![nh("10.255.0.1"), nh("10.255.0.2")],
            ),
            (
                "it comes back",
                vec![announce("10.0.1.0/24", "10.255.0.1")],
                vec![nh("10.255.0.1"), nh("10.255.0.2")],
            ),
            (
                "the second one is replaced",
                vec![announce("10.0.3.0/24", "10.255.0.3")],
                vec![nh("10.255.0.1"), nh("10.255.0.2"), nh("10.255.0.3")],
            ),
            (
                "next UPDATE",
                vec![withdraw("10.0.9.0/24")],
                vec![nh("10.255.0.1"), nh("10.255.0.3")],
            ),
        ];
        for (name, mut routes, expected) in steps {
            server.track_announced(PEER_IP, &routes);
            server.rib.apply_update(
                PEER_IP,
                &mut routes,
                &HashMap::new(),
                |_| {},
                |_, _| ImportDecision::Accept { igp_metric: 0 },
            );
            let mut tracked: Vec<Nh> = server.krib.nhs.keys().copied().collect();
            tracked.sort();
            assert_eq!(tracked, expected, "{}", name);
        }

        // krib's answers are never read here.
        let second = nh("10.255.0.3");
        let answered = NhState::Loop { lowest: second };
        server.krib.set_nh_state(second, answered.clone());
        let now = Instant::now();
        for (time, first_expired) in [(now, false), (now + NH_ANSWER_TIMEOUT, true)] {
            server.expire_pending_nhs(time).await;
            let unreachable = TrackedNh::Resolved(NhState::Unreachable);
            let first = &server.krib.nhs[&nh("10.255.0.1")];
            assert_eq!(*first == unreachable, first_expired);
            let answered = TrackedNh::Resolved(answered.clone());
            assert_eq!(server.krib.nhs[&second], answered);
        }
        assert_eq!(server.krib.pending_nh_deadline(), None);
    }
}
