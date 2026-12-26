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

//! The rib: selects routes, and finds the ones to write to the kernel when
//! something changes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::mem;
use std::net::IpAddr;
use std::sync::Arc;

use tracing::info;

use super::kernel::{FibRoute, LinkState, Via};
use super::resolve::{split_weights, Neighbors, Resolver};
use super::table_nh::NextHopTable;
use super::table_route::{Destination, FibState, NextHopGroup, Route, RouteTable};
use super::{
    InterfaceIndex, KernelNextHop, KernelRoute, NextHop, NextHopUpdate, ProtocolRoute,
    RouteProtocol, Weight,
};
use crate::net::IpNetwork;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KribChange {
    /// A protocol's best route for a prefix.
    Set(ProtocolRoute),
    /// Removes a protocol's route for a prefix.
    Remove(RouteProtocol, IpNetwork),
}

#[derive(Default)]
pub struct Rib {
    /// Kernel metric of our routes.
    metric: u32,
    routes: RouteTable,
    next_hops: NextHopTable,
    /// Every group in use, and the prefixes of its routes.
    group_routes: HashMap<Arc<NextHopGroup>, HashSet<IpNetwork>>,
    /// By interface index, prefixes of the kernel's routes through it.
    iface_routes: HashMap<InterfaceIndex, HashSet<IpNetwork>>,
    up_ifaces: HashSet<InterfaceIndex>,
    /// The last state the kernel sent for each link.
    link_states: HashMap<InterfaceIndex, LinkState>,
    /// Prefixes whose routes changed, ours or others': next hops inside them
    /// have to be resolved again.
    to_resolve: HashSet<IpNetwork>,
    /// Prefixes of our routes to write to the kernel.
    to_write: HashSet<IpNetwork>,
}

impl Rib {
    pub fn new(metric: u32) -> Self {
        Rib {
            metric,
            ..Self::default()
        }
    }

    /// Applies changes. Prefixes whose selected route changed have to be
    /// written.
    pub fn apply(&mut self, changes: Vec<KribChange>) {
        for change in changes {
            match change {
                KribChange::Set(route) if route.nhs.is_empty() => {
                    self.remove_route(route.protocol, route.prefix);
                }
                KribChange::Set(route) => self.set_route(route),
                KribChange::Remove(protocol, prefix) => self.remove_route(protocol, prefix),
            }
        }
    }

    /// Removes all routes of a protocol.
    pub fn remove_protocol(&mut self, protocol: RouteProtocol) {
        let prefixes = self.prefixes(|dest| {
            dest.protocol_routes()
                .any(|(existing, _)| existing == protocol)
        });
        for prefix in prefixes {
            self.remove_route(protocol, prefix);
        }
    }

    fn set_route(&mut self, route: ProtocolRoute) {
        let ProtocolRoute {
            protocol,
            prefix,
            nhs,
        } = route;
        let group = self.group(nhs);
        let metric = self.metric;
        let dest = self.routes.get_or_insert(prefix);
        let replaced = dest.remove_protocol(protocol);
        dest.insert(Route::Protocol {
            protocol,
            metric,
            group: Arc::clone(&group),
        });
        if replaced
            .as_ref()
            .is_some_and(|replaced| Arc::ptr_eq(replaced, &group))
        {
            return;
        }
        if dest.selected().map(|(selected, _)| selected) == Some(protocol) {
            self.to_resolve.insert(prefix);
            self.to_write.insert(prefix);
        }
        self.group_routes.entry(group).or_default().insert(prefix);
        if let Some(replaced) = replaced {
            self.unlink_group(replaced, &prefix);
        }
    }

    fn remove_route(&mut self, protocol: RouteProtocol, prefix: IpNetwork) {
        let Some(dest) = self.routes.get_mut(&prefix) else {
            return;
        };
        let was_selected = dest.selected().map(|(selected, _)| selected) == Some(protocol);
        let Some(group) = dest.remove_protocol(protocol) else {
            return;
        };
        if was_selected {
            self.to_resolve.insert(prefix);
            self.to_write.insert(prefix);
        }
        self.unlink_group(group, &prefix);
        self.routes.remove_if_empty(&prefix);
    }

    /// The group for these next hops: the one in use, or a new one.
    fn group(&mut self, nhs: BTreeMap<NextHop, Weight>) -> Arc<NextHopGroup> {
        let group = NextHopGroup { nhs };
        if let Some((in_use, _)) = self.group_routes.get_key_value(&group) {
            return Arc::clone(in_use);
        }
        let group = Arc::new(group);
        self.group_routes.insert(Arc::clone(&group), HashSet::new());
        for nh in group.nhs.keys() {
            self.next_hops.add(*nh, &group);
        }
        group
    }

    /// A route for `prefix` no longer has `group`. Removes the group if it
    /// has no route left.
    fn unlink_group(&mut self, group: Arc<NextHopGroup>, prefix: &IpNetwork) {
        let still_used = self.routes.get(prefix).is_some_and(|dest| {
            dest.protocol_routes()
                .any(|(_, existing)| Arc::ptr_eq(existing, &group))
        });
        if still_used {
            return;
        }
        let Some(routes) = self.group_routes.get_mut(&group) else {
            return;
        };
        routes.remove(prefix);
        if !routes.is_empty() {
            return;
        }
        self.group_routes.remove(&group);
        for nh in group.nhs.keys() {
            self.next_hops.remove(nh, &group);
        }
    }

    /// Whether next hops have to be resolved again.
    fn needs_resolving(&self) -> bool {
        !self.to_resolve.is_empty() || self.next_hops.needs_resolving()
    }

    /// Resolves the next hops that changed routes can affect. The routes of
    /// one that resolves differently changed too, and have to be written.
    pub fn resolve_next_hops(&mut self) {
        // The routes don't change in here, so its answers stay right.
        let mut resolver = Resolver::new(&self.routes, &self.up_ifaces);
        while self.needs_resolving() {
            let mut nhs = self.next_hops.take_to_resolve();
            for prefix in mem::take(&mut self.to_resolve) {
                nhs.extend(self.next_hops.inside(&prefix));
            }
            for nh in nhs {
                let result = resolver.resolve(nh);
                let Some(before) = self.next_hops.set_result(&nh, result) else {
                    // The same, or new: a new one's routes are new too, so
                    // already in both sets.
                    continue;
                };
                let neighbors_changed = before.neighbors() != result.neighbors();
                for group in self.next_hops.groups(&nh) {
                    if let Some(routes) = self.group_routes.get(group) {
                        self.to_resolve.extend(routes);
                        if neighbors_changed {
                            self.to_write.extend(routes);
                        }
                    }
                }
            }
        }
    }

    /// Starts to track next hops.
    pub fn track_nhs(&mut self, nhs: &[NextHop]) {
        for nh in nhs {
            self.next_hops.track(*nh);
        }
        self.resolve_next_hops();
    }

    pub fn untrack_nhs(&mut self, nhs: &[NextHop]) {
        for nh in nhs {
            self.next_hops.untrack(nh);
        }
    }

    /// Takes the states to send to the protocol: of next hops that it just
    /// started to track, and of those that changed.
    pub fn take_changed_nhs(&mut self) -> Vec<NextHopUpdate> {
        self.next_hops.take_changed()
    }

    /// Sets which interfaces are up.
    pub fn set_up_ifaces(&mut self, up_ifaces: HashSet<InterfaceIndex>) {
        for ifindex in &self.up_ifaces ^ &up_ifaces {
            if let Some(routes) = self.iface_routes.get(&ifindex) {
                self.to_resolve.extend(routes);
            }
            self.next_hops.iface_changed(&ifindex);
        }
        self.up_ifaces = up_ifaces;
    }

    /// The kernel sent a link's state. Returns false like
    /// `kernel_route_added`: the link is no longer up, and there are routes
    /// through it that the kernel may have deleted without an event.
    pub fn link_state_changed(&mut self, ifindex: InterfaceIndex, state: LinkState) -> bool {
        let before = match state {
            LinkState::Gone => self.link_states.remove(&ifindex),
            _ => self.link_states.insert(ifindex, state),
        };
        if state == LinkState::Up || before == Some(state) {
            return true;
        }
        let prefixes = self.iface_routes.get(&ifindex);
        let (link_local, others): (Vec<IpNetwork>, Vec<IpNetwork>) = prefixes
            .into_iter()
            .flatten()
            .partition(|prefix| is_link_local(prefix));
        if state != LinkState::NoCarrier {
            // Every link has these. With `skip_notify_on_dev_down` the kernel
            // deletes them without an event too.
            for prefix in link_local {
                self.update_kernel_routes(prefix, |dest| dest.remove_kernel_through(ifindex));
            }
        }
        others.is_empty() && !self.next_hops.has_link_local_on(&ifindex)
    }

    /// A route was added to the kernel. Returns false if we can't tell which
    /// routes are left: read all of them again.
    pub fn kernel_route_added(&mut self, route: FibRoute) -> bool {
        self.kernel_route_changed(route, false)
    }

    /// A route in the kernel took the place of one with its prefix and metric.
    /// Returns false like `kernel_route_added`.
    pub fn kernel_route_replaced(&mut self, route: FibRoute) -> bool {
        self.kernel_route_changed(route, true)
    }

    fn kernel_route_changed(&mut self, route: FibRoute, replaces: bool) -> bool {
        let mut known_routes = true;
        let prefix = route.prefix;
        let metric = route.metric;
        let at_our_metric = metric == self.metric;
        if !route.ours {
            let per_iface = is_link_local_subnet(&route);
            let route = Route::from(route);
            let existing = self.kernel_routes_at(&prefix, metric);
            let known = existing.contains(&&route);
            match existing.len() {
                0 => self.update_kernel_routes(prefix, |dest| dest.insert(route)),
                1 if known => {}
                1 if replaces => self.update_kernel_routes(prefix, |dest| {
                    dest.remove_kernel(metric);
                    dest.insert(route)
                }),
                _ if known && !replaces => {}
                _ if per_iface && !replaces => {
                    self.update_kernel_routes(prefix, |dest| dest.insert(route))
                }
                _ => known_routes = false,
            }
            if at_our_metric {
                self.write_again_if_lost(prefix, None);
            }
        } else if at_our_metric {
            self.update_kernel_routes(prefix, |dest| dest.remove_kernel(route.metric));
            self.write_again_if_lost(prefix, Some(&route));
        }
        known_routes
    }

    /// A route was deleted from the kernel. Returns false like
    /// `kernel_route_added`.
    pub fn kernel_route_deleted(&mut self, route: &FibRoute) -> bool {
        let mut known_routes = true;
        if !route.ours {
            let deleted = Route::from(route.clone());
            match self.kernel_routes_at(&route.prefix, route.metric)[..] {
                [] => {}
                [existing] if *existing == deleted => {
                    self.update_kernel_routes(route.prefix, |dest| dest.remove_kernel(route.metric))
                }
                _ if is_link_local_subnet(route) => self
                    .update_kernel_routes(route.prefix, |dest| dest.remove_kernel_route(&deleted)),
                _ => known_routes = false,
            }
        }
        if route.metric == self.metric {
            self.write_again_if_lost(route.prefix, None);
        }
        known_routes
    }

    fn kernel_routes_at(&self, prefix: &IpNetwork, metric: u32) -> Vec<&Route> {
        let dest = self.routes.get(prefix);
        dest.map_or_else(Vec::new, |dest| dest.kernel_routes_at(metric))
    }

    fn write_again_if_lost(&mut self, prefix: IpNetwork, in_kernel: Option<&FibRoute>) {
        if self.check_installed(prefix, in_kernel) {
            info!(%prefix, "our route is gone from the kernel or changed, writing it again");
        }
    }

    /// Compares our route with the one the kernel has in its place. If it is
    /// missing or different, returns true, and it has to be written again.
    fn check_installed(&mut self, prefix: IpNetwork, in_kernel: Option<&FibRoute>) -> bool {
        if self.fib_state(&prefix) != &FibState::Installed {
            return false;
        }
        match in_kernel {
            Some(in_kernel) => {
                let same = self
                    .kernel_route(&prefix)
                    .is_some_and(|route| route.matches(in_kernel));
                if same {
                    return false;
                }
                // It is still our route, to replace or delete: stays
                // installed.
            }
            None => self.set_fib_state(&prefix, FibState::NotInstalled),
        }
        self.to_write.insert(prefix);
        true
    }

    /// Replaces the kernel's routes with a fresh read of all of them. Ours
    /// that are missing, different or refused have to be written.
    pub fn replace_kernel_routes(&mut self, routes: Vec<FibRoute>) {
        let mut ours = HashSet::new();
        let mut others: HashMap<IpNetwork, Destination> = HashMap::new();
        for route in routes {
            if !route.ours {
                let dest = others.entry(route.prefix).or_default();
                dest.insert(Route::from(route));
            } else if route.metric == self.metric {
                self.check_installed(route.prefix, Some(&route));
                ours.insert(route.prefix);
            }
        }
        for prefix in self.prefixes(|dest| dest.fib_state == FibState::Installed) {
            if !ours.contains(&prefix) {
                self.check_installed(prefix, None);
            }
        }
        // Still refused until the kernel accepts them.
        self.to_write.extend(self.prefixes(Destination::is_refused));
        for prefix in self.prefixes(|dest| dest.kernel_routes().next().is_some()) {
            let read = others.remove(&prefix).unwrap_or_default();
            self.update_kernel_routes(prefix, |dest| dest.replace_kernel(read));
        }
        for (prefix, read) in others {
            self.update_kernel_routes(prefix, |dest| dest.replace_kernel(read));
        }
    }

    /// Changes the kernel's routes for a prefix with `update`, which returns
    /// whether it changed any.
    fn update_kernel_routes(
        &mut self,
        prefix: IpNetwork,
        update: impl FnOnce(&mut Destination) -> bool,
    ) {
        let dest = self.routes.get_or_insert(prefix);
        let before = dest.ifaces();
        let updated = update(dest);
        let after = dest.ifaces();
        self.routes.remove_if_empty(&prefix);
        if !updated {
            return;
        }
        for ifindex in before.difference(&after) {
            unlink(&mut self.iface_routes, ifindex, &prefix);
        }
        for ifindex in after {
            let routes = self.iface_routes.entry(ifindex).or_default();
            routes.insert(prefix);
        }
        self.to_resolve.insert(prefix);
    }

    /// The kernel's route `addr` goes through, skipping ours: longest match,
    /// then lowest metric.
    pub fn kernel_lookup(&self, addr: IpAddr) -> Option<FibRoute> {
        self.routes.kernel_lookup(addr)
    }

    /// Whether there are next hops to resolve or prefixes to write.
    pub fn has_work(&self) -> bool {
        self.needs_resolving() || self.needs_writing()
    }

    pub fn needs_writing(&self) -> bool {
        !self.to_write.is_empty()
    }

    /// Takes up to `max` prefixes to write.
    pub fn take_to_write(&mut self, max: usize) -> Vec<IpNetwork> {
        let prefixes: Vec<IpNetwork> = self.to_write.iter().take(max).copied().collect();
        for prefix in &prefixes {
            self.to_write.remove(prefix);
        }
        if self.to_write.is_empty() {
            // Emptied, it keeps its space, which slows each later take.
            self.to_write = HashSet::new();
        }
        prefixes
    }

    pub fn fib_state(&self, prefix: &IpNetwork) -> &FibState {
        match self.routes.get(prefix) {
            Some(dest) => &dest.fib_state,
            None => &FibState::NotInstalled,
        }
    }

    pub fn set_fib_state(&mut self, prefix: &IpNetwork, state: FibState) {
        let Some(dest) = self.routes.get_mut(prefix) else {
            return;
        };
        let was_refused = dest.is_refused();
        let installed = state == FibState::Installed;
        dest.fib_state = state;
        // Next hops don't resolve through a refused route.
        if dest.is_refused() != was_refused {
            self.to_resolve.insert(*prefix);
        }
        self.routes.remove_if_empty(prefix);
        if installed {
            // Ours took the place of any other route at our metric.
            let metric = self.metric;
            self.update_kernel_routes(*prefix, |dest| dest.remove_kernel(metric));
        }
    }

    /// What to write to the kernel for `prefix`: the neighbors of its selected
    /// route's next hops. None if there is no route or nothing resolves.
    pub fn kernel_route(&self, prefix: &IpNetwork) -> Option<KernelRoute> {
        let (_, group) = self.routes.get(prefix)?.selected()?;
        let resolved: Vec<(Weight, &Neighbors)> = group
            .nhs
            .iter()
            .filter_map(|(nh, weight)| Some((*weight, self.next_hops.result(nh)?.neighbors()?)))
            .collect();
        if resolved.is_empty() {
            return None;
        }
        let nhs = split_weights(&resolved)
            .into_iter()
            .map(|(neighbor, weight)| KernelNextHop { neighbor, weight })
            .collect();
        Some(KernelRoute {
            prefix: *prefix,
            nhs,
        })
    }

    /// How many routes the kernel has from us.
    pub fn installed_count(&self) -> usize {
        self.routes
            .iter()
            .filter(|(_, dest)| dest.fib_state == FibState::Installed)
            .count()
    }

    /// Prefixes of the routes the kernel has from us.
    pub fn installed_prefixes(&self) -> Vec<IpNetwork> {
        self.prefixes(|dest| dest.fib_state == FibState::Installed)
    }

    fn prefixes(&self, matches: impl Fn(&Destination) -> bool) -> Vec<IpNetwork> {
        self.routes
            .iter()
            .filter(|(_, dest)| matches(dest))
            .map(|(prefix, _)| prefix)
            .collect()
    }
}

fn is_link_local(prefix: &IpNetwork) -> bool {
    match prefix {
        IpNetwork::V4(_) => false,
        IpNetwork::V6(net) => net.prefix_length >= 10 && net.addr.is_unicast_link_local(),
    }
}

/// A route like `fe80::/64 dev eth0`. Every interface has its own, with the
/// same metric.
fn is_link_local_subnet(route: &FibRoute) -> bool {
    is_link_local(&route.prefix)
        && matches!(route.nhs[..], [ref nh] if matches!(nh.via, Via::Interface(_)))
}

/// Removes `value` from the set of an interface, and the set once empty.
pub(super) fn unlink<V: Eq + Hash>(
    links: &mut HashMap<InterfaceIndex, HashSet<V>>,
    ifindex: &InterfaceIndex,
    value: &V,
) {
    let Some(values) = links.get_mut(ifindex) else {
        return;
    };
    values.remove(value);
    if values.is_empty() {
        links.remove(ifindex);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::iface::iface_index;
    use crate::krib::kernel::{fib_route, FibNextHop, FibRouteKind, KernelError, Neighbor, Via};
    use crate::krib::NextHopState;
    use crate::net::prefix::Prefix;
    use crate::net::Ipv4Net;
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};
    use std::net::Ipv4Addr;
    use RouteProtocol::Bgp;

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(protocol: RouteProtocol, prefix: &str, gateway: &str) -> ProtocolRoute {
        ecmp_route(protocol, prefix, &[gateway])
    }

    /// A route through each of `gateways`.
    fn ecmp_route(protocol: RouteProtocol, prefix: &str, gateways: &[&str]) -> ProtocolRoute {
        ProtocolRoute {
            protocol,
            prefix: net(prefix),
            nhs: gateways
                .iter()
                .map(|gateway| (NextHop::Direct(gateway.parse().unwrap()), Weight::ONE))
                .collect(),
        }
    }

    fn set(protocol: RouteProtocol, prefix: &str, gateway: &str) -> KribChange {
        KribChange::Set(route(protocol, prefix, gateway))
    }

    fn remove(protocol: RouteProtocol, prefix: &str) -> KribChange {
        KribChange::Remove(protocol, net(prefix))
    }

    /// A route through `gateway` with `weight`, and through 192.0.2.9.
    fn weighted_route(prefix: &str, gateway: &str, weight: u16) -> ProtocolRoute {
        let mut route = ecmp_route(Bgp, prefix, &["192.0.2.9"]);
        route.nhs.insert(
            NextHop::Direct(gateway.parse().unwrap()),
            Weight::new(weight).unwrap(),
        );
        route
    }

    /// The selected route, as its protocol gave it.
    fn selected(rib: &Rib, prefix: &str) -> Option<ProtocolRoute> {
        let prefix = net(prefix);
        let (protocol, group) = rib.routes.get(&prefix)?.selected()?;
        Some(ProtocolRoute {
            protocol,
            prefix,
            nhs: group.nhs.clone(),
        })
    }

    /// A rib with interfaces 1 and 2 up, and 192.0.2.0/24 on 1.
    fn rib() -> Rib {
        let mut rib = Rib::new(20);
        rib.set_up_ifaces(HashSet::from([1, 2].map(iface_index)));
        rib.kernel_route_added(kernel_route("192.0.2.0/24", 0, None, 1));
        rib.resolve_next_hops();
        rib
    }

    /// Another program's route, or the kernel's own.
    fn kernel_route(prefix: &str, metric: u32, gateway: Option<&str>, ifindex: u32) -> FibRoute {
        let ifindex = iface_index(ifindex);
        FibRoute {
            prefix: net(prefix),
            metric,
            ours: false,
            kind: FibRouteKind::Unicast,
            nhs: vec![FibNextHop {
                via: gateway.map_or(Via::Interface(ifindex), |gateway| {
                    Via::Gateway(Neighbor {
                        addr: gateway.parse().unwrap(),
                        ifindex,
                        onlink: false,
                    })
                }),
                weight: Weight::ONE,
            }],
        }
    }

    /// Our route for `prefix`, as the kernel has it once written.
    fn our_route(rib: &Rib, prefix: &str) -> FibRoute {
        fib_route(&rib.kernel_route(&net(prefix)).unwrap(), 20)
    }

    fn recursive(addr: &str) -> NextHop {
        NextHop::Recursive(addr.parse().unwrap())
    }

    /// Prefixes to write, once next hops are resolved.
    fn take_to_write(rib: &mut Rib) -> Vec<String> {
        rib.resolve_next_hops();
        let to_write = rib.take_to_write(usize::MAX);
        let mut to_write: Vec<String> = to_write.iter().map(IpNetwork::to_string).collect();
        to_write.sort();
        to_write
    }

    /// Asserts that the links are exactly those the routes call for, and
    /// that every next hop has the result a fresh resolve gives.
    fn assert_consistent(rib: &Rib, context: &str) {
        let mut group_routes: HashMap<Arc<NextHopGroup>, HashSet<IpNetwork>> = HashMap::new();
        let mut iface_routes: HashMap<InterfaceIndex, HashSet<IpNetwork>> = HashMap::new();
        for (prefix, dest) in rib.routes.iter() {
            for (_, group) in dest.protocol_routes() {
                let routes = group_routes.entry(Arc::clone(group)).or_default();
                routes.insert(prefix);
            }
            for ifindex in dest.ifaces() {
                iface_routes.entry(ifindex).or_default().insert(prefix);
            }
        }
        assert_eq!(rib.group_routes, group_routes, "{}", context);
        assert_eq!(rib.iface_routes, iface_routes, "{}", context);

        rib.next_hops
            .assert_consistent(group_routes.keys(), context);
        for nh in rib.next_hops.iter() {
            let mut resolver = Resolver::new(&rib.routes, &rib.up_ifaces);
            assert_eq!(
                rib.next_hops.result(nh),
                Some(resolver.resolve(*nh)),
                "{} {:?}",
                context,
                nh
            );
        }
    }

    #[test]
    fn test_selection() {
        struct Case {
            name: &'static str,
            /// Changes, and the prefixes to write after them.
            steps: Vec<(Vec<KribChange>, Vec<&'static str>)>,
            /// Selected route per prefix after the last step.
            selected: Vec<(&'static str, Option<ProtocolRoute>)>,
        }

        let cases = vec![
            Case {
                name: "single route",
                steps: vec![(
                    vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")],
                    vec!["10.0.0.0/24"],
                )],
                selected: vec![("10.0.0.0/24", Some(route(Bgp, "10.0.0.0/24", "192.0.2.1")))],
            },
            Case {
                name: "same route again changes nothing",
                steps: vec![
                    (
                        vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")],
                        vec!["10.0.0.0/24"],
                    ),
                    (vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")], vec![]),
                ],
                selected: vec![("10.0.0.0/24", Some(route(Bgp, "10.0.0.0/24", "192.0.2.1")))],
            },
            Case {
                name: "replace next hop",
                steps: vec![
                    (
                        vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")],
                        vec!["10.0.0.0/24"],
                    ),
                    (
                        vec![set(Bgp, "10.0.0.0/24", "192.0.2.2")],
                        vec!["10.0.0.0/24"],
                    ),
                ],
                selected: vec![("10.0.0.0/24", Some(route(Bgp, "10.0.0.0/24", "192.0.2.2")))],
            },
            Case {
                name: "remove last route",
                steps: vec![
                    (
                        vec![set(Bgp, "2001:db8::/32", "2001:db8:1::1")],
                        vec!["2001:db8::/32"],
                    ),
                    (vec![remove(Bgp, "2001:db8::/32")], vec!["2001:db8::/32"]),
                ],
                selected: vec![("2001:db8::/32", None)],
            },
            Case {
                name: "no next hops removes the route",
                steps: vec![
                    (
                        vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")],
                        vec!["10.0.0.0/24"],
                    ),
                    (
                        vec![KribChange::Set(ecmp_route(Bgp, "10.0.0.0/24", &[]))],
                        vec!["10.0.0.0/24"],
                    ),
                ],
                selected: vec![("10.0.0.0/24", None)],
            },
            Case {
                name: "another weight changes the route",
                steps: vec![
                    (
                        vec![KribChange::Set(weighted_route(
                            "10.0.0.0/24",
                            "192.0.2.1",
                            1,
                        ))],
                        vec!["10.0.0.0/24"],
                    ),
                    (
                        vec![KribChange::Set(weighted_route(
                            "10.0.0.0/24",
                            "192.0.2.1",
                            3,
                        ))],
                        vec!["10.0.0.0/24"],
                    ),
                ],
                selected: vec![(
                    "10.0.0.0/24",
                    Some(weighted_route("10.0.0.0/24", "192.0.2.1", 3)),
                )],
            },
            Case {
                name: "remove unknown prefix",
                steps: vec![(vec![remove(Bgp, "10.0.0.0/24")], vec![])],
                selected: vec![("10.0.0.0/24", None)],
            },
            Case {
                name: "flap in one batch writes prefix once",
                steps: vec![(
                    vec![
                        set(Bgp, "10.0.0.0/24", "192.0.2.1"),
                        remove(Bgp, "10.0.0.0/24"),
                        set(Bgp, "10.0.0.0/24", "192.0.2.2"),
                    ],
                    vec!["10.0.0.0/24"],
                )],
                selected: vec![("10.0.0.0/24", Some(route(Bgp, "10.0.0.0/24", "192.0.2.2")))],
            },
        ];

        for case in cases {
            let mut rib = rib();
            for (step, (changes, expected)) in case.steps.into_iter().enumerate() {
                rib.apply(changes);
                let expected: Vec<IpNetwork> = expected.into_iter().map(net).collect();
                assert_eq!(
                    rib.take_to_write(usize::MAX),
                    expected,
                    "{} step {}",
                    case.name,
                    step
                );
            }
            for (prefix, expected) in case.selected {
                assert_eq!(selected(&rib, prefix), expected, "{} {}", case.name, prefix);
            }
        }
    }

    #[test]
    fn test_remove_protocol() {
        let mut rib = rib();
        rib.apply(vec![
            set(Bgp, "10.0.0.0/24", "192.0.2.1"),
            set(Bgp, "10.0.1.0/24", "192.0.2.1"),
            set(Bgp, "2001:db8::/32", "2001:db8:1::1"),
        ]);
        rib.take_to_write(usize::MAX);

        rib.remove_protocol(Bgp);
        let mut to_write = rib.take_to_write(usize::MAX);
        to_write.sort_by_key(|prefix| prefix.to_string());
        assert_eq!(
            to_write,
            vec![net("10.0.0.0/24"), net("10.0.1.0/24"), net("2001:db8::/32")]
        );
        for prefix in ["10.0.0.0/24", "10.0.1.0/24", "2001:db8::/32"] {
            assert_eq!(selected(&rib, prefix), None, "{}", prefix);
        }
        rib.remove_protocol(Bgp);
        assert!(!rib.needs_writing());
    }

    #[test]
    fn test_fib_state() {
        let prefix = net("10.0.0.0/24");
        let mut rib = rib();
        rib.apply(vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")]);
        rib.set_fib_state(&prefix, FibState::Installed);
        assert_eq!(rib.installed_prefixes(), vec![prefix]);

        // The destination stays while the kernel still has the route.
        rib.apply(vec![remove(Bgp, "10.0.0.0/24")]);
        assert_eq!(selected(&rib, "10.0.0.0/24"), None);
        assert_eq!(rib.fib_state(&prefix), &FibState::Installed);

        rib.set_fib_state(&prefix, FibState::NotInstalled);
        assert!(rib.routes.get(&prefix).is_none());
        assert!(rib.installed_prefixes().is_empty());
    }

    #[test]
    fn test_next_hop_groups() {
        let mut rib = rib();
        // (name, changes, groups in use, next hops in use, prefixes to write)
        let steps = [
            (
                "routes with the same next hops share a group",
                vec![
                    set(Bgp, "10.0.0.0/24", "192.0.2.1"),
                    set(Bgp, "10.0.1.0/24", "192.0.2.1"),
                ],
                1,
                1,
                vec!["10.0.0.0/24", "10.0.1.0/24"],
            ),
            (
                "ECMP",
                vec![KribChange::Set(ecmp_route(
                    Bgp,
                    "10.0.0.0/24",
                    &["192.0.2.1", "192.0.2.2"],
                ))],
                2,
                2,
                vec!["10.0.0.0/24"],
            ),
            (
                "in another order: the same group, nothing to write",
                vec![KribChange::Set(ecmp_route(
                    Bgp,
                    "10.0.0.0/24",
                    &["192.0.2.2", "192.0.2.1"],
                ))],
                2,
                2,
                vec![],
            ),
            (
                "another weight makes another group",
                vec![KribChange::Set(weighted_route(
                    "10.0.2.0/24",
                    "192.0.2.1",
                    2,
                ))],
                3,
                3,
                vec!["10.0.2.0/24"],
            ),
            (
                "a group goes with its last route",
                vec![remove(Bgp, "10.0.2.0/24")],
                2,
                2,
                vec!["10.0.2.0/24"],
            ),
            (
                "a route moves to another group",
                vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")],
                1,
                1,
                vec!["10.0.0.0/24"],
            ),
            (
                "all removed",
                vec![remove(Bgp, "10.0.0.0/24"), remove(Bgp, "10.0.1.0/24")],
                0,
                0,
                vec!["10.0.0.0/24", "10.0.1.0/24"],
            ),
        ];
        for (name, changes, groups, nhs, to_write) in steps {
            rib.apply(changes);
            assert_eq!(take_to_write(&mut rib), to_write, "{}", name);
            assert_eq!(rib.group_routes.len(), groups, "{}", name);
            assert_eq!(rib.next_hops.len(), nhs, "{}", name);
            assert_consistent(&rib, name);
        }
    }

    #[test]
    fn test_changed_routes() {
        let via = |prefix: &str, next_hop: &str| {
            KribChange::Set(ProtocolRoute {
                protocol: Bgp,
                prefix: net(prefix),
                nhs: BTreeMap::from([(recursive(next_hop), Weight::ONE)]),
            })
        };
        let igp = |gateway: &str| kernel_route("10.255.0.0/16", 0, Some(gateway), 1);
        let mut rib = rib();
        rib.kernel_route_added(igp("192.0.2.1"));
        rib.apply(vec![
            via("10.0.0.0/24", "10.255.0.1"),
            via("10.5.0.0/16", "10.255.0.1"),
            via("20.0.0.0/24", "10.5.0.1"),
            via("30.0.0.0/24", "192.0.2.7"),
        ]);
        assert_eq!(take_to_write(&mut rib).len(), 4);

        type Change = Box<dyn Fn(&mut Rib)>;
        let through_igp = vec!["10.0.0.0/24", "10.5.0.0/16", "20.0.0.0/24"];
        let refused = || FibState::Failed(KernelError::Unreachable);
        // (name, what changes, prefixes to write)
        let steps: Vec<(&str, Change, Vec<&str>)> = vec![
            (
                "the IGP's gateway moves",
                Box::new(move |rib| {
                    rib.kernel_route_replaced(igp("192.0.2.9"));
                }),
                through_igp.clone(),
            ),
            (
                "the same route again",
                Box::new(move |rib| {
                    rib.kernel_route_added(igp("192.0.2.9"));
                }),
                vec![],
            ),
            (
                "a route that covers no next hop",
                Box::new(|rib| {
                    rib.kernel_route_added(kernel_route("10.9.0.0/16", 0, Some("192.0.2.1"), 1));
                }),
                vec![],
            ),
            (
                "the kernel refuses our route that covers a next hop",
                Box::new(move |rib| rib.set_fib_state(&net("10.5.0.0/16"), refused())),
                vec!["20.0.0.0/24"],
            ),
            (
                "the kernel accepts it",
                Box::new(|rib| rib.set_fib_state(&net("10.5.0.0/16"), FibState::Installed)),
                vec!["20.0.0.0/24"],
            ),
            (
                "the interface goes down",
                Box::new(|rib| rib.set_up_ifaces(HashSet::from([iface_index(2)]))),
                vec!["10.0.0.0/24", "10.5.0.0/16", "20.0.0.0/24", "30.0.0.0/24"],
            ),
            (
                "the interface comes back up",
                Box::new(|rib| rib.set_up_ifaces(HashSet::from([1, 2].map(iface_index)))),
                vec!["10.0.0.0/24", "10.5.0.0/16", "20.0.0.0/24", "30.0.0.0/24"],
            ),
            (
                "the IGP route goes",
                Box::new(move |rib| {
                    rib.kernel_route_deleted(&igp("192.0.2.9"));
                }),
                through_igp,
            ),
        ];
        for (name, change, expected) in steps {
            change(&mut rib);
            assert_eq!(take_to_write(&mut rib), expected, "{}", name);
            assert_consistent(&rib, name);
        }
    }

    #[test]
    fn test_our_route_in_the_kernel() {
        let prefix = "10.0.0.0/24";
        let other = |metric| kernel_route(prefix, metric, Some("192.0.2.9"), 1);
        type Change = Box<dyn Fn(&mut Rib)>;
        // (name, what the kernel does, whether we write again, our state)
        let cases: Vec<(&str, Change, bool, FibState)> = vec![
            (
                "same metric, another program's route",
                Box::new(move |rib| {
                    rib.kernel_route_added(other(20));
                }),
                true,
                FibState::NotInstalled,
            ),
            (
                "another metric",
                Box::new(move |rib| {
                    rib.kernel_route_added(other(0));
                }),
                false,
                FibState::Installed,
            ),
            (
                "ours with another gateway",
                Box::new(move |rib| {
                    rib.kernel_route_added(FibRoute {
                        ours: true,
                        ..other(20)
                    });
                }),
                true,
                FibState::Installed,
            ),
            (
                "ours deleted",
                Box::new(move |rib| {
                    rib.kernel_route_deleted(&our_route(rib, prefix));
                }),
                true,
                FibState::NotInstalled,
            ),
            (
                "a fresh read has ours",
                Box::new(move |rib| rib.replace_kernel_routes(vec![our_route(rib, prefix)])),
                false,
                FibState::Installed,
            ),
            (
                "a fresh read has another program's route in its place",
                Box::new(move |rib| rib.replace_kernel_routes(vec![other(20)])),
                true,
                FibState::NotInstalled,
            ),
            (
                "a fresh read misses it",
                Box::new(|rib| rib.replace_kernel_routes(vec![])),
                true,
                FibState::NotInstalled,
            ),
        ];
        for (name, change, written, state) in cases {
            let mut rib = rib();
            rib.apply(vec![set(Bgp, prefix, "192.0.2.1")]);
            take_to_write(&mut rib);
            rib.set_fib_state(&net(prefix), FibState::Installed);

            change(&mut rib);
            assert_eq!(rib.needs_writing(), written, "{}", name);
            assert_eq!(rib.fib_state(&net(prefix)), &state, "{}", name);

            // Ours replaces any other route at our metric.
            rib.set_fib_state(&net(prefix), FibState::Installed);
            rib.resolve_next_hops();
            let routes = rib.routes.get(&net(prefix)).unwrap().routes();
            let at_our_metric = |route: &&Route| match route {
                Route::Protocol { metric, .. } | Route::Kernel { metric, .. } => *metric == 20,
            };
            assert_eq!(routes.iter().filter(at_our_metric).count(), 1, "{}", name);
            assert_consistent(&rib, name);
        }
    }

    /// The gateways of our route for `prefix`, and their interfaces.
    fn gateways(rib: &Rib, prefix: &str) -> Vec<(String, u32)> {
        let route = rib.kernel_route(&net(prefix));
        let nhs = route.into_iter().flat_map(|route| route.nhs);
        nhs.map(|next_hop| next_hop.neighbor)
            .map(|neighbor| (neighbor.addr.to_string(), neighbor.ifindex.get()))
            .collect()
    }

    #[test]
    fn test_link_state() {
        use LinkState::{Down, Gone, NoCarrier, Up};
        let fe80 = |ifindex| kernel_route("fe80::/64", 256, None, ifindex);
        let gateway = |ifindex| kernel_route("10.1.0.0/16", 0, Some("192.0.2.9"), ifindex);
        let link_local_nh = || {
            KribChange::Set(ProtocolRoute {
                protocol: Bgp,
                prefix: net("20.0.0.0/24"),
                nhs: BTreeMap::from([(
                    NextHop::LinkLocal("fe80::2".parse().unwrap(), iface_index(2)),
                    Weight::ONE,
                )]),
            })
        };
        // (name, others' routes, our change, states of interface 2, whether we
        // know the routes left after each, interfaces with fe80::/64 left)
        let cases = [
            (
                "only its link-local subnet",
                vec![fe80(1), fe80(2), fe80(3)],
                None,
                vec![(Up, true), (NoCarrier, true), (Down, true), (Gone, true)],
                vec![1, 3],
            ),
            (
                "no carrier keeps the link-local subnet",
                vec![fe80(1), fe80(2)],
                None,
                vec![(NoCarrier, true)],
                vec![1, 2],
            ),
            (
                "a route through it, asked once per state",
                vec![gateway(2)],
                None,
                vec![
                    (Up, true),
                    (NoCarrier, false),
                    (NoCarrier, true),
                    (Down, false),
                    (Up, true),
                    (Down, false),
                    (Gone, false),
                ],
                vec![],
            ),
            (
                "a route through another interface",
                vec![gateway(1)],
                None,
                vec![(Down, true), (Gone, true)],
                vec![],
            ),
            (
                "ours through a link-local next hop",
                vec![],
                Some(link_local_nh()),
                vec![(Down, false)],
                vec![],
            ),
        ];
        for (name, routes, change, states, fe80_left) in cases {
            let mut rib = rib();
            for route in routes {
                assert!(rib.kernel_route_added(route), "{}", name);
            }
            rib.apply(change.into_iter().collect());
            for (state, known) in states {
                let found = rib.link_state_changed(iface_index(2), state);
                assert_eq!(found, known, "{} {:?}", name, state);
            }
            rib.resolve_next_hops();
            assert_consistent(&rib, name);
            let left = rib.kernel_routes_at(&net("fe80::/64"), 256);
            let expected: Vec<Route> = fe80_left
                .into_iter()
                .map(|ifindex| fe80(ifindex).into())
                .collect();
            assert_eq!(left, expected.iter().collect::<Vec<_>>(), "{}", name);
        }
    }

    /// Each interface has its own `fe80::/64`, with the same metric.
    #[test]
    fn test_link_local_subnet_events() {
        let fe80 = |ifindex| kernel_route("fe80::/64", 256, None, ifindex);
        let mut rib = rib();
        for ifindex in [1, 2, 3, 2] {
            assert!(rib.kernel_route_added(fe80(ifindex)), "added {}", ifindex);
        }
        // The second delete is late: a link going down already removed it.
        for ifindex in [2, 2] {
            assert!(
                rib.kernel_route_deleted(&fe80(ifindex)),
                "deleted {}",
                ifindex
            );
            let left: Vec<Route> = [1, 3].map(|ifindex| fe80(ifindex).into()).into();
            assert_eq!(
                rib.kernel_routes_at(&net("fe80::/64"), 256),
                left.iter().collect::<Vec<_>>()
            );
        }
        assert_consistent(&rib, "link-local subnets");
        // Others' routes with one prefix and metric stay unclear.
        let on = |ifindex| kernel_route("192.0.2.0/24", 0, None, ifindex);
        assert!(!rib.kernel_route_added(on(2)));
    }

    #[test]
    fn test_same_subnet_on_two_ifaces() {
        let on = |ifindex| kernel_route("192.0.2.0/24", 0, None, ifindex);
        // (name, interfaces up, interface we go through)
        let cases = [
            ("both up", vec![1, 2], Some(1)),
            ("second down", vec![1], Some(1)),
            ("first down", vec![2], Some(2)),
            ("both down", vec![], None),
        ];
        for (name, up, expected) in cases {
            let mut rib = rib();
            rib.replace_kernel_routes(vec![on(1), on(2)]);
            rib.set_up_ifaces(up.into_iter().map(iface_index).collect());
            rib.apply(vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")]);
            rib.resolve_next_hops();
            let expected: Vec<_> = expected
                .map(|ifindex| ("192.0.2.1".to_string(), ifindex))
                .into_iter()
                .collect();
            assert_eq!(gateways(&rib, "10.0.0.0/24"), expected, "{}", name);
            assert_consistent(&rib, name);
        }
    }

    #[test]
    fn test_refused_route_is_not_used_while_retried() {
        let refused = net("10.5.0.0/16");
        let kernel_routes = || {
            vec![
                kernel_route("192.0.2.0/24", 0, None, 1),
                kernel_route("10.0.0.0/8", 0, Some("192.0.2.254"), 1),
            ]
        };
        let mut rib = rib();
        rib.replace_kernel_routes(kernel_routes());
        rib.apply(vec![
            set(Bgp, "10.5.0.0/16", "192.0.2.5"),
            KribChange::Set(ProtocolRoute {
                protocol: Bgp,
                prefix: net("20.0.0.0/24"),
                nhs: BTreeMap::from([(recursive("10.5.0.1"), Weight::ONE)]),
            }),
        ]);
        rib.set_fib_state(&refused, FibState::Failed(KernelError::Unreachable));
        take_to_write(&mut rib);
        let broader = vec![("192.0.2.254".to_string(), 1)];
        assert_eq!(gateways(&rib, "20.0.0.0/24"), broader);

        rib.replace_kernel_routes(kernel_routes());
        assert_eq!(take_to_write(&mut rib), vec!["10.5.0.0/16"]);
        assert_eq!(gateways(&rib, "20.0.0.0/24"), broader);

        rib.set_fib_state(&refused, FibState::Installed);
        assert_eq!(take_to_write(&mut rib), vec!["20.0.0.0/24"]);
        let through_it = vec![("192.0.2.5".to_string(), 1)];
        assert_eq!(gateways(&rib, "20.0.0.0/24"), through_it);
    }

    /// Random changes on a few overlapping prefixes, with many loops: after
    /// each, what we kept must be what a fresh resolve of everything gives.
    #[test]
    fn test_random_changes_stay_consistent() {
        let mut random = StdRng::seed_from_u64(1);
        let mut rib = rib();
        // Others' routes in the kernel.
        let mut kernel = vec![kernel_route("192.0.2.0/24", 0, None, 1)];
        let prefix = |random: &mut StdRng| {
            let length = *[8, 14, 15, 16, 24, 32].choose(random).unwrap();
            let addr = Ipv4Addr::new(10, random.gen_range(0..4), 0, 1);
            let net = Ipv4Net {
                addr,
                prefix_length: 32,
            };
            IpNetwork::V4(net.masked(length))
        };
        let next_hop = |random: &mut StdRng| {
            let addr = IpAddr::V4(Ipv4Addr::new(10, random.gen_range(0..4), 0, 1));
            match random.gen_range(0..12) {
                0 => recursive("192.0.2.1"),
                1 => NextHop::Direct("192.0.2.2".parse().unwrap()),
                2 => {
                    let ifindex = iface_index(random.gen_range(1..3));
                    NextHop::LinkLocal("fe80::2".parse().unwrap(), ifindex)
                }
                3 => NextHop::Direct(addr),
                _ => NextHop::Recursive(addr),
            }
        };
        // What a protocol that tracks next hops knows.
        let mut tracked: HashMap<NextHop, NextHopState> = HashMap::new();
        for step in 0..20_000 {
            let prefix = prefix(&mut random);
            match random.gen_range(0..11) {
                10 => {
                    let nh = next_hop(&mut random);
                    if tracked.remove(&nh).is_some() {
                        rib.untrack_nhs(&[nh]);
                    } else {
                        rib.track_nhs(&[nh]);
                        tracked.insert(nh, NextHopState::Unreachable);
                    }
                }
                0..=3 => {
                    let count = random.gen_range(1..4);
                    let nhs = (0..count).map(|_| {
                        let weight = Weight::new(random.gen_range(1..4)).unwrap();
                        (next_hop(&mut random), weight)
                    });
                    rib.apply(vec![KribChange::Set(ProtocolRoute {
                        protocol: Bgp,
                        prefix,
                        nhs: nhs.collect(),
                    })]);
                }
                4 => rib.apply(vec![KribChange::Remove(Bgp, prefix)]),
                kind @ 5..=6 => {
                    let metric = *[0, 20, 50].choose(&mut random).unwrap();
                    let gateway = random.gen_bool(0.7).then_some("192.0.2.3");
                    let ifindex = random.gen_range(1..3);
                    let route = kernel_route(&prefix.to_string(), metric, gateway, ifindex);
                    let in_place = kernel
                        .iter()
                        .position(|other| other.prefix == prefix && other.metric == metric);
                    let known = match (kind, in_place) {
                        (5, _) if kernel.contains(&route) => true,
                        (5, Some(position)) if random.gen_bool(0.5) => {
                            kernel[position] = route.clone();
                            rib.kernel_route_replaced(route)
                        }
                        (5, _) => {
                            kernel.push(route.clone());
                            rib.kernel_route_added(route)
                        }
                        (_, Some(position)) => rib.kernel_route_deleted(&kernel.remove(position)),
                        (_, None) => true,
                    };
                    if !known {
                        rib.replace_kernel_routes(kernel.clone());
                    }
                }
                7 => {
                    let up = [1, 2].into_iter().filter(|_| random.gen_bool(0.7));
                    rib.set_up_ifaces(up.map(iface_index).collect());
                }
                _ if rib.kernel_route(&prefix).is_some() => {
                    let state = match random.gen_range(0..3) {
                        0 => FibState::NotInstalled,
                        1 => FibState::Installed,
                        _ => FibState::Failed(KernelError::Unreachable),
                    };
                    if state == FibState::Installed {
                        // Ours replaces them.
                        kernel.retain(|other| other.prefix != prefix || other.metric != 20);
                    }
                    rib.set_fib_state(&prefix, state);
                }
                _ => {}
            }
            // Often several changes are handled at once.
            if random.gen_bool(0.5) {
                rib.resolve_next_hops();
                assert_consistent(&rib, &format!("step {}", step));
                for NextHopUpdate { nh, state } in rib.take_changed_nhs() {
                    assert!(tracked.insert(nh, state).is_some(), "step {}", step);
                }
                for (nh, state) in &tracked {
                    let result = rib.next_hops.result(nh).unwrap();
                    assert_eq!(*state, result.state(), "step {} {:?}", step, nh);
                }
                let kept: usize = rib
                    .routes
                    .iter()
                    .map(|(_, dest)| dest.kernel_routes().count())
                    .sum();
                assert_eq!(kept, kernel.len(), "step {}", step);
                for other in &kernel {
                    let kept = rib.kernel_routes_at(&other.prefix, other.metric);
                    assert!(kept.contains(&&Route::from(other.clone())), "step {}", step);
                }
            }
        }

        for nh in tracked.keys() {
            rib.untrack_nhs(&[*nh]);
        }
        rib.remove_protocol(Bgp);
        for prefix in rib.take_to_write(usize::MAX) {
            rib.set_fib_state(&prefix, FibState::NotInstalled);
        }
        rib.replace_kernel_routes(vec![]);
        rib.resolve_next_hops();
        assert_consistent(&rib, "all removed");
        assert_eq!(rib.routes.iter().count(), 0);
        assert_eq!(rib.next_hops.len(), 0);
    }
}
