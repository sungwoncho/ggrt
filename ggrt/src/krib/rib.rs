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

use tracing::{debug, info};

use super::kernel::{
    FibSnapshot, IfaceChange, Kernel, KernelError, KernelEvent, NextHopGroupId, ObservedNextHop,
    ObservedRoute, ObservedRouteKind, RouteOutcome, Via,
};
use super::resolve::{split_weights, Gateways, ResolvedNextHop, Resolver};
use super::tbl_group::{GroupTable, GroupWrite, NextHopMode, ResolvedGroup};
use super::tbl_nh::NextHopTable;
use super::tbl_route::{
    Destination, InstallState, KernelRouteInfo, NextHopGroup, Route, RouteTable,
};
use super::{
    IfaceIndex, IntendedNextHop, IntendedNextHops, IntendedRoute, NextHop, NextHopInfo,
    NextHopUpdate, ProtocolRoute, RouteFamilies, RouteInfo, RouteProtocol, RouteState, Weight,
};
use crate::net::IpNetwork;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KribChange {
    /// A protocol's best route for a prefix.
    Set(ProtocolRoute),
    /// Removes a protocol's route for a prefix.
    Remove(RouteProtocol, IpNetwork),
}

/// What events that we haven't handled yet are about.
#[derive(Default)]
pub struct WaitingEvents {
    prefixes: HashSet<IpNetwork>,
    ifaces: HashSet<IfaceIndex>,
}

impl WaitingEvents {
    pub fn new(events: &[KernelEvent]) -> Self {
        let mut waiting = Self::default();
        for event in events {
            match event {
                KernelEvent::RouteAdded(route)
                | KernelEvent::RouteReplaced(route)
                | KernelEvent::RouteDeleted(route) => {
                    waiting.prefixes.insert(route.prefix);
                }
                KernelEvent::IfaceChanged(ifindex, change) => {
                    if change.needs_nh_update() {
                        waiting.ifaces.insert(*ifindex);
                    }
                }
                KernelEvent::EventsLost | KernelEvent::NextHopGroupsChanged => {}
            }
        }
        waiting
    }

    /// Whether a route for `prefix` through `ifaces` may have changed.
    pub fn explain(&self, prefix: &IpNetwork, ifaces: &HashSet<IfaceIndex>) -> bool {
        self.prefixes.contains(prefix) || !self.ifaces.is_disjoint(ifaces)
    }
}

/// What to write to the kernel next.
#[derive(Debug)]
pub enum KernelWrites {
    Groups(Vec<GroupWrite>),
    Routes(Vec<RouteWrite>),
    /// Groups that no route uses anymore.
    DeleteGroups(Vec<NextHopGroupId>),
}

#[derive(Debug, PartialEq)]
pub enum RouteWrite {
    Add(IntendedRoute),
    Delete(IpNetwork),
    /// Can't be written: the kernel refused its group.
    Refused(IpNetwork, KernelError),
}

#[derive(Default)]
pub struct Rib {
    /// Kernel metric of our routes.
    metric: u32,
    routes: RouteTable,
    next_hops: NextHopTable,
    groups: GroupTable,
    /// By interface index, prefixes of the kernel's routes and our stale ones
    /// through it.
    iface_routes: HashMap<IfaceIndex, HashSet<IpNetwork>>,
    up_ifaces: HashSet<IfaceIndex>,
    /// Prefixes whose routes changed, ours or others': next hops inside them
    /// have to be resolved again.
    to_resolve: HashSet<IpNetwork>,
    /// Prefixes whose route in the kernel may have to be written or deleted.
    changed_prefixes: HashSet<IpNetwork>,
    /// Prefixes whose route in the kernel is another one now, or gone: what was
    /// refused with a gateway inside them has to be written again.
    to_retry: HashSet<IpNetwork>,
}

impl Rib {
    pub fn new(metric: u32, mode: NextHopMode) -> Self {
        Rib {
            metric,
            groups: GroupTable::new(mode),
            ..Self::default()
        }
    }

    /// Keeps our next hop groups left from the last run until `delete_stale`.
    pub fn add_stale_groups(&mut self, groups: HashMap<NextHopGroupId, ResolvedGroup>) {
        self.groups.add_stale(groups);
    }

    /// Keeps our routes left from the last run until `delete_stale`. If a
    /// protocol sends the same route again, there is nothing to write.
    pub fn add_stale_routes(&mut self, routes: Vec<ObservedRoute>) {
        for route in routes {
            let prefix = route.prefix;
            self.routes.get_or_insert(prefix);
            let stale = self.stale_state(route);
            self.set_install_state(&prefix, stale);
        }
    }

    /// The state of a prefix with this route left from the last run.
    fn stale_state(&self, mut route: ObservedRoute) -> InstallState {
        if let Some(id) = route.nh_id {
            // The kernel's route has only the group's id, not its gateways.
            route.nhs = self.group_nhs(id.into());
        }
        InstallState::Stale(Box::new(route))
    }

    /// The next hops of a group in the kernel. Empty if we don't know it.
    fn group_nhs(&self, id: NextHopGroupId) -> Vec<ObservedNextHop> {
        let Some(resolved) = self.groups.resolved(id) else {
            return Vec::new();
        };
        let gateways = resolved.gateways.iter();
        gateways
            .map(|(gateway, weight)| ObservedNextHop::new(Via::Gateway(*gateway), *weight))
            .collect()
    }

    pub fn has_stale_routes(&self) -> bool {
        self.routes.iter().any(|(_, dest)| dest.has_stale_route())
    }

    /// Families of the stale routes.
    pub fn stale_families(&self) -> RouteFamilies {
        let mut families = RouteFamilies::default();
        for prefix in self.prefixes(Destination::has_stale_route) {
            match prefix {
                IpNetwork::V4(_) => families.ipv4 = true,
                IpNetwork::V6(_) => families.ipv6 = true,
            }
        }
        families
    }

    /// Deletes the stale routes that no protocol sent again. Everything else
    /// has to be written before. Returns how many there are.
    pub fn delete_stale(&mut self) -> usize {
        let stale = self.prefixes(Destination::has_stale_route);
        let mut unused = 0;
        for prefix in stale {
            let route = self.route_to_install(&prefix);
            let same = route.is_some_and(|route| self.matches_stale(&route));
            // From now on, it is like any other of ours.
            let nh_group = self.install_state(&prefix).nh_group();
            self.set_install_state(&prefix, InstallState::Installed(nh_group));
            if !same {
                self.changed_prefixes.insert(prefix);
                unused += 1;
            }
        }
        self.groups.release_stale();
        unused
    }

    pub fn nh_mode(&self) -> NextHopMode {
        self.groups.mode()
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
            self.changed_prefixes.insert(prefix);
        }
        self.groups.add_route(&group, prefix);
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
            self.changed_prefixes.insert(prefix);
        }
        self.unlink_group(group, &prefix);
        self.routes.remove_if_empty(&prefix);
    }

    /// The group for these next hops: the one in use, or a new one.
    fn group(&mut self, nhs: BTreeMap<NextHop, Weight>) -> Arc<NextHopGroup> {
        let group = NextHopGroup { nhs };
        if let Some(in_use) = self.groups.get(&group) {
            return Arc::clone(in_use);
        }
        let group = Arc::new(group);
        self.groups.insert(Arc::clone(&group));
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
        if !self.groups.remove_route(&group, prefix) {
            return;
        }
        for nh in group.nhs.keys() {
            self.next_hops.remove(nh, &group);
        }
    }

    /// Whether next hops have to be resolved again.
    fn needs_resolving(&self) -> bool {
        !self.to_resolve.is_empty() || self.next_hops.needs_resolving()
    }

    /// Resolves the next hops that changed routes can affect. The routes of
    /// one that resolves differently changed too.
    pub fn resolve_nhs(&mut self) {
        // The routes don't change in here, so its answers stay right.
        let mut resolver = Resolver::new(&self.routes, &self.up_ifaces);
        let mut changed_groups = Vec::new();
        let mut nhs = self.next_hops.take_to_resolve();
        for prefix in mem::take(&mut self.to_resolve) {
            nhs.extend(self.next_hops.inside(&prefix));
        }
        // If one changes, others may be reached through a route with it. There
        // are far fewer next hops than routes, so we resolve them all.
        if nhs.iter().any(|nh| {
            let before = self.next_hops.resolved(nh);
            before.is_some_and(|before| before != resolver.resolve(*nh))
        }) {
            nhs = self.next_hops.iter().copied().collect();
        }
        for nh in nhs {
            let resolved = resolver.resolve(nh);
            let Some(before) = self.next_hops.set_resolved(&nh, resolved) else {
                // The same, or new: a new one's routes are new too, so their
                // groups have to be written already.
                continue;
            };
            if before.gateways() != resolved.gateways() {
                changed_groups.extend(self.next_hops.groups(&nh).cloned());
            }
        }
        for group in &changed_groups {
            self.groups.set_changed(group);
        }
    }

    /// Starts to track next hops.
    pub fn track_nhs(&mut self, nhs: &[NextHop]) {
        for nh in nhs {
            self.next_hops.track(*nh);
        }
        self.resolve_nhs();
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

    /// Replaces the set of interfaces that are up. Our routes whose prefix
    /// becomes or stops being a connected subnet have to be written.
    pub fn replace_up_ifaces(&mut self, up_ifaces: HashSet<IfaceIndex>) {
        let before = mem::replace(&mut self.up_ifaces, up_ifaces);
        for ifindex in &before ^ &self.up_ifaces {
            if let Some(routes) = self.iface_routes.get(&ifindex) {
                self.to_resolve.extend(routes);
                let changed = routes.iter().filter(|prefix| {
                    self.routes.get(prefix).is_some_and(|dest| {
                        dest.has_our_route()
                            && dest.is_connected(&before) != dest.is_connected(&self.up_ifaces)
                    })
                });
                self.changed_prefixes.extend(changed);
            }
            self.next_hops.iface_changed(&ifindex);
        }
    }

    /// Does to the kernel's routes what the kernel does when an interface changes.
    /// It sends no event for them.
    pub fn iface_changed<K: Kernel>(&mut self, ifindex: IfaceIndex, change: IfaceChange) {
        if !change.needs_nh_update() {
            return;
        }
        let prefixes = self.iface_routes.get(&ifindex).cloned();
        for prefix in prefixes.unwrap_or_default() {
            self.update_kernel_routes(prefix, |dest| {
                dest.apply_iface_change::<K>(&prefix, ifindex, change)
            });
        }
        self.write_again_through::<K>(ifindex, change);
    }

    /// Finds our routes through an interface that the kernel may have deleted, or
    /// may accept now. Those it deleted stay installed until then: one that we
    /// got wrong is replaced or deleted like any other.
    fn write_again_through<K: Kernel>(&mut self, ifindex: IfaceIndex, change: IfaceChange) {
        // Routes with a group go with it: we read the groups again.
        let has_groups = self.nh_mode() == NextHopMode::Group;
        let nhs = self.next_hops.iter().filter(|nh| {
            let resolved = self.next_hops.resolved(nh);
            let gateways = resolved.and_then(ResolvedNextHop::gateways);
            gateways.is_some_and(|gateways| gateways.keys().any(|gw| gw.ifindex == ifindex))
        });
        let groups: HashSet<_> = nhs.flat_map(|nh| self.next_hops.groups(nh)).collect();
        let routes = groups
            .into_iter()
            .flat_map(|group| self.groups.routes(group));
        let affected = routes.filter(|prefix| {
            let state = self.install_state(prefix);
            match K::route_outcome(change, prefix, None) {
                RouteOutcome::None
                | RouteOutcome::NextHopsCarrierDown
                | RouteOutcome::NextHopsCarrierUp => false,
                RouteOutcome::NextHopsLive => matches!(state, InstallState::Failed(_)),
                RouteOutcome::NextHopsDead
                | RouteOutcome::NextHopsDeleted
                | RouteOutcome::RouteDeleted => {
                    !has_groups && matches!(state, InstallState::Installed(_))
                }
            }
        });
        let affected: Vec<IpNetwork> = affected.copied().collect();
        self.changed_prefixes.extend(affected);
    }

    /// A route was added to the kernel.
    pub fn kernel_route_added(&mut self, route: ObservedRoute) {
        self.kernel_route_changed(route, false);
    }

    /// A route in the kernel took the place of one with its prefix and metric.
    pub fn kernel_route_replaced(&mut self, route: ObservedRoute) {
        self.kernel_route_changed(route, true);
    }

    fn kernel_route_changed(&mut self, route: ObservedRoute, replaces: bool) {
        let prefix = route.prefix;
        let metric = route.metric;
        let at_our_metric = metric == self.metric;
        if !route.ours {
            let route = KernelRouteInfo::from(route);
            self.update_kernel_routes(prefix, |dest| {
                // With several, the event doesn't tell which one is gone.
                if replaces && dest.kernel_routes_at(metric).count() == 1 {
                    dest.replace_kernel_route(route)
                } else if matches!(prefix, IpNetwork::V6(_)) {
                    dest.insert_ipv6(route)
                } else {
                    dest.insert_kernel(route)
                }
            });
            if at_our_metric {
                self.write_again_if_lost(prefix, None);
            }
        } else if at_our_metric {
            self.update_kernel_routes(prefix, |dest| dest.remove_kernel(route.metric));
            self.write_again_if_lost(prefix, Some(&route));
        }
    }

    /// A route was deleted from the kernel, or for IPv6 some of its next hops.
    pub fn kernel_route_deleted(&mut self, route: &ObservedRoute) {
        if !route.ours {
            let deleted = KernelRouteInfo::from(route.clone());
            let is_ipv6 = matches!(route.prefix, IpNetwork::V6(_));
            self.update_kernel_routes(route.prefix, |dest| {
                dest.remove_kernel_route(&deleted)
                    || is_ipv6
                        && (dest.remove_ipv6_with_other_attrs(&deleted)
                            || dest.remove_nhs(&deleted))
            });
        }
        if route.metric == self.metric {
            self.write_again_if_lost(route.prefix, None);
        }
    }

    fn write_again_if_lost(&mut self, prefix: IpNetwork, in_kernel: Option<&ObservedRoute>) {
        if self.check_installed(prefix, in_kernel) {
            info!(%prefix, "our route is gone from the kernel or changed, writing it again");
        }
    }

    /// Compares our route with the one the kernel has in its place. If it is
    /// missing or different, returns true, and it has to be written again.
    fn check_installed(&mut self, prefix: IpNetwork, in_kernel: Option<&ObservedRoute>) -> bool {
        if !self.install_state(&prefix).is_installed() {
            return false;
        }
        if self.install_state(&prefix).stale().is_some() {
            let state = match in_kernel {
                Some(in_kernel) => self.stale_state(in_kernel.clone()),
                None => InstallState::NotInstalled,
            };
            self.set_install_state(&prefix, state);
            return false;
        }
        match in_kernel {
            Some(in_kernel) => {
                let same = self
                    .route_to_install(&prefix)
                    .is_some_and(|route| route.matches(in_kernel));
                if same {
                    return false;
                }
                // It is still our route, to replace or delete: stays
                // installed.
            }
            None => self.set_install_state(&prefix, InstallState::NotInstalled),
        }
        self.changed_prefixes.insert(prefix);
        true
    }

    /// Applies a fresh read of the kernel's routes. Ours that are different or
    /// refused have to be written. A route missing from a complete read is gone,
    /// but we keep one missing from an incomplete read. Returns the prefixes
    /// where we were wrong: they differ, and no event in `waiting` tells why.
    pub fn apply_snapshot(
        &mut self,
        snapshot: FibSnapshot,
        waiting: &WaitingEvents,
    ) -> Vec<IpNetwork> {
        let FibSnapshot { routes, complete } = snapshot;
        let mut wrong = Vec::new();
        let mut ours = HashSet::new();
        let mut others: HashMap<IpNetwork, Destination> = HashMap::new();
        for route in routes {
            if !route.ours {
                let dest = others.entry(route.prefix).or_default();
                dest.insert_kernel(KernelRouteInfo::from(route));
            } else if route.metric == self.metric {
                if self.check_installed(route.prefix, Some(&route)) {
                    wrong.push(route.prefix);
                }
                ours.insert(route.prefix);
            }
        }
        if complete {
            for prefix in self.installed_prefixes() {
                if !ours.contains(&prefix) && self.check_installed(prefix, None) {
                    wrong.push(prefix);
                }
            }
        }
        wrong.retain(|prefix| !waiting.explain(prefix, &self.route_ifaces(prefix)));
        // Still refused until the kernel accepts them.
        self.changed_prefixes
            .extend(self.prefixes(Destination::is_refused));
        for prefix in self.prefixes(|dest| dest.kernel_routes().next().is_some()) {
            others.entry(prefix).or_default();
        }
        for (prefix, mut read) in others {
            let dest = self.routes.get_or_insert(prefix);
            if !complete {
                // After those in the read with its metric: they are current.
                read.insert_missing(dest);
            }
            if matches!(prefix, IpNetwork::V6(_)) {
                read.keep_dead_nhs(dest);
            }
            if !dest.has_same_kernel_routes(&read) {
                let mut ifaces = dest.ifaces();
                ifaces.extend(read.ifaces());
                if !waiting.explain(&prefix, &ifaces) {
                    wrong.push(prefix);
                }
            }
            self.update_kernel_routes(prefix, |dest| dest.replace_kernel(read));
        }
        wrong
    }

    /// The interfaces that our route for `prefix` goes through.
    fn route_ifaces(&self, prefix: &IpNetwork) -> HashSet<IfaceIndex> {
        let nhs = self.route_nhs(prefix).unwrap_or_default();
        nhs.iter().map(|nh| nh.gateway.ifindex).collect()
    }

    /// Changes the kernel's routes for a prefix with `update`, which returns
    /// whether they changed.
    fn update_kernel_routes(
        &mut self,
        prefix: IpNetwork,
        update: impl FnOnce(&mut Destination) -> bool,
    ) {
        if self.update_dest(prefix, update) {
            self.retry_inside(prefix);
        }
    }

    /// Changes the kernel's routes or our stale one for a prefix with `update`.
    /// Both return whether next hops may resolve differently. If the prefix
    /// becomes or stops being a connected subnet, our route has to be written.
    fn update_dest(
        &mut self,
        prefix: IpNetwork,
        update: impl FnOnce(&mut Destination) -> bool,
    ) -> bool {
        let dest = self.routes.get_or_insert(prefix);
        let before = dest.ifaces();
        let was_connected = dest.is_connected(&self.up_ifaces);
        let updated = update(dest);
        let after = dest.ifaces();
        if dest.has_our_route() && dest.is_connected(&self.up_ifaces) != was_connected {
            self.changed_prefixes.insert(prefix);
        }
        self.routes.remove_if_empty(&prefix);
        if !updated {
            return false;
        }
        for ifindex in before.difference(&after) {
            unlink(&mut self.iface_routes, ifindex, &prefix);
        }
        for ifindex in after {
            let routes = self.iface_routes.entry(ifindex).or_default();
            routes.insert(prefix);
        }
        self.to_resolve.insert(prefix);
        true
    }

    /// The kernel's route for `prefix` is another one now, or gone.
    fn retry_inside(&mut self, prefix: IpNetwork) {
        if self.groups.has_unreachable() {
            self.to_retry.insert(prefix);
        }
    }

    /// Finds the refused groups and routes that have to be written again.
    fn retry_unreachable(&mut self) {
        for changed in mem::take(&mut self.to_retry) {
            for group in self.groups.retry_unreachable(&changed) {
                let refused = self.groups.routes(&group).filter(|prefix| {
                    let dest = self.routes.get(prefix);
                    dest.is_some_and(Destination::is_refused)
                });
                self.changed_prefixes.extend(refused);
            }
        }
    }

    /// The kernel refused our route for `prefix`.
    pub fn route_refused(&mut self, prefix: &IpNetwork, err: &KernelError) {
        if *err != KernelError::Unreachable {
            return;
        }
        let dest = self.routes.get(prefix);
        let Some((_, group)) = dest.and_then(Destination::selected) else {
            return;
        };
        if let Some(resolved) = resolve_group(&self.next_hops, group) {
            self.groups.set_unreachable(group, resolved);
        }
    }

    /// Our routes in the kernel that are withdrawn or for a connected subnet,
    /// and cover one of `gateways`. Linux refuses an IPv6 gateway behind
    /// another gateway, so these have to be deleted first.
    pub fn unwanted_covering(&self, gateways: impl Iterator<Item = IpAddr>) -> HashSet<IpNetwork> {
        let gateways: HashSet<IpAddr> = gateways.filter(IpAddr::is_ipv6).collect();
        gateways
            .into_iter()
            .flat_map(|gateway| self.routes.covering(gateway))
            .filter(|(prefix, dest)| match dest.install_state {
                InstallState::Installed(_) => {
                    dest.is_connected(&self.up_ifaces) || self.route_nhs(prefix).is_none()
                }
                InstallState::Stale(_) => dest.is_connected(&self.up_ifaces),
                InstallState::NotInstalled | InstallState::Failed(_) => false,
            })
            .map(|(prefix, _)| prefix)
            .collect()
    }

    /// The kernel's route `addr` goes through, skipping ours: longest match,
    /// then lowest metric.
    pub fn kernel_lookup(&self, addr: IpAddr) -> Option<ObservedRoute> {
        self.routes.kernel_lookup(addr)
    }

    /// Whether there are next hops to resolve, or groups or routes to write.
    pub fn has_work(&self) -> bool {
        self.needs_resolving() || self.needs_writing()
    }

    /// Whether there is anything to write to the kernel, or delete from it.
    pub fn needs_writing(&self) -> bool {
        self.groups.has_work() || !self.changed_prefixes.is_empty() || !self.to_retry.is_empty()
    }

    /// Takes what to write to the kernel next, up to `max` groups or routes.
    /// The results have to be reported before the next call: a route needs its
    /// group's id, and a group can go only after its routes.
    pub fn take_writes(&mut self, max: usize) -> Option<KernelWrites> {
        self.retry_unreachable();
        while self.groups.has_changed() {
            let groups = self.take_group_writes(max);
            if !groups.is_empty() {
                return Some(KernelWrites::Groups(groups));
            }
        }
        while !self.changed_prefixes.is_empty() {
            let routes = self.take_route_writes(max);
            if !routes.is_empty() {
                return Some(KernelWrites::Routes(routes));
            }
        }
        let unused = self.groups.take_to_delete();
        (!unused.is_empty()).then_some(KernelWrites::DeleteGroups(unused))
    }

    /// Handles up to `max` groups that are new or resolve differently. Returns
    /// what to write to the kernel for them.
    pub(super) fn take_group_writes(&mut self, max: usize) -> Vec<GroupWrite> {
        let nhs = &self.next_hops;
        let resolve = |group: &NextHopGroup| resolve_group(nhs, group);
        let (writes, moved) = self.groups.take_changed(max, resolve);
        self.write_routes_of(&moved);
        writes
    }

    /// Handles up to `max` changed prefixes. Returns what to write to the kernel
    /// for them.
    fn take_route_writes(&mut self, max: usize) -> Vec<RouteWrite> {
        let prefixes = self.take_changed_prefixes(max).into_iter();
        prefixes
            .filter_map(|prefix| self.route_write(prefix))
            .collect()
    }

    /// None if there is nothing to write: no route and none in the kernel, or
    /// a stale one that is the same or has to stay for now.
    fn route_write(&mut self, prefix: IpNetwork) -> Option<RouteWrite> {
        if let Some(route) = self.route_to_install(&prefix) {
            if self.matches_stale(&route) {
                let installed = InstallState::Installed(route.nhs.nh_group());
                self.set_install_state(&prefix, installed);
                return None;
            }
            return Some(RouteWrite::Add(route));
        }
        if !self.is_connected(&prefix) {
            if let Some(err) = self.group_error(&prefix).cloned() {
                return Some(RouteWrite::Refused(prefix, err));
            }
            if self.install_state(&prefix).stale().is_some() {
                return None;
            }
        }
        if self.install_state(&prefix).is_installed() {
            return Some(RouteWrite::Delete(prefix));
        }
        self.set_install_state(&prefix, InstallState::NotInstalled);
        None
    }

    /// Whether the kernel has the same route from the last run.
    fn matches_stale(&self, route: &IntendedRoute) -> bool {
        let stale = self.install_state(&route.prefix).stale();
        stale.is_some_and(|stale| route.matches(stale))
    }

    /// The kernel wrote a group, or refused it.
    pub fn group_written(
        &mut self,
        write: GroupWrite,
        result: Result<NextHopGroupId, KernelError>,
    ) {
        let groups = self.groups.written(write, result);
        self.write_routes_of(&groups);
    }

    /// Selected routes of these groups have to be written, unless they use the
    /// group's installed one already. If it has none, they have to be deleted,
    /// or fail.
    fn write_routes_of(&mut self, groups: &[Arc<NextHopGroup>]) {
        if self.nh_mode() == NextHopMode::Inline {
            // Each route has the gateways itself, so all of them change.
            for group in groups {
                self.changed_prefixes.extend(self.groups.routes(group));
            }
            return;
        }
        for group in groups {
            let installed = self.groups.installed_id(group);
            let routes = self.groups.routes(group).filter(|prefix| {
                self.routes.get(prefix).is_some_and(|dest| {
                    dest.selected().map(|(_, selected)| selected) == Some(group)
                        && (installed.is_none() || dest.install_state.nh_group() != installed)
                })
            });
            self.changed_prefixes.extend(routes);
        }
    }

    /// Whether the prefix is the subnet of an interface that is up.
    fn is_connected(&self, prefix: &IpNetwork) -> bool {
        let dest = self.routes.get(prefix);
        dest.is_some_and(|dest| dest.is_connected(&self.up_ifaces))
    }

    /// Why the kernel refused the group of our route for `prefix`.
    fn group_error(&self, prefix: &IpNetwork) -> Option<&KernelError> {
        let (_, group) = self.routes.get(prefix)?.selected()?;
        self.groups.error(group)
    }

    /// Compares our groups with a fresh read of them. Those that are missing,
    /// different or refused have to be written.
    pub fn check_nh_groups(&mut self, in_kernel: &HashMap<NextHopGroupId, ResolvedGroup>) {
        let has_stale = self.groups.has_stale();
        let lost_groups = self.groups.check_installed(in_kernel);
        let mut stale = Vec::new();
        if has_stale && !lost_groups.is_empty() {
            stale = self.prefixes(Destination::has_stale_route);
        }
        for (id, groups) in lost_groups {
            debug!(id = id.get(), "our next hop group is gone from the kernel");
            // The kernel deleted its routes too.
            let lost: Vec<IpNetwork> = groups
                .iter()
                .flat_map(|group| self.groups.routes(group))
                .chain(&stale)
                .filter(|prefix| {
                    let dest = self.routes.get(prefix);
                    dest.is_some_and(|dest| dest.install_state.nh_group() == Some(id))
                })
                .copied()
                .collect();
            for prefix in lost {
                self.set_install_state(&prefix, InstallState::NotInstalled);
                self.changed_prefixes.insert(prefix);
            }
        }
    }

    /// Takes up to `max` of the changed prefixes.
    pub(super) fn take_changed_prefixes(&mut self, max: usize) -> Vec<IpNetwork> {
        let prefixes: Vec<IpNetwork> = self.changed_prefixes.iter().take(max).copied().collect();
        for prefix in &prefixes {
            self.changed_prefixes.remove(prefix);
        }
        if self.changed_prefixes.is_empty() {
            // Emptied, it keeps its space, which slows each later take.
            self.changed_prefixes = HashSet::new();
        }
        prefixes
    }

    pub fn install_state(&self, prefix: &IpNetwork) -> &InstallState {
        match self.routes.get(prefix) {
            Some(dest) => &dest.install_state,
            None => &InstallState::NotInstalled,
        }
    }

    pub fn set_install_state(&mut self, prefix: &IpNetwork, state: InstallState) {
        if self.routes.get(prefix).is_none() {
            return;
        }
        let old_group = self.install_state(prefix).nh_group();
        let nh_group = state.nh_group();
        if old_group != nh_group {
            if let Some(id) = nh_group {
                self.groups.inc_routes(id);
            }
            if let Some(id) = old_group {
                self.groups.dec_routes(id);
            }
        }
        let was_installed = self.install_state(prefix).is_installed();
        let installed = state.is_installed();
        let metric = self.metric;
        self.update_dest(*prefix, |dest| {
            // Next hops resolve through a stale route, but not a refused one.
            let was_refused = dest.is_refused();
            let changed = dest.install_state.stale() != state.stale();
            dest.install_state = state;
            // Ours took the place of any other route at our metric.
            let replaced = installed && dest.remove_kernel(metric);
            changed || replaced || dest.is_refused() != was_refused
        });
        if was_installed && !installed {
            self.retry_inside(*prefix);
        }
    }

    /// Our route to install for `prefix`. None if there is no route, nothing
    /// resolves, the kernel refused its group, or the prefix is a connected
    /// subnet.
    pub fn route_to_install(&self, prefix: &IpNetwork) -> Option<IntendedRoute> {
        if self.is_connected(prefix) {
            return None;
        }
        let (_, group) = self.routes.get(prefix)?.selected()?;
        let nhs = match self.nh_mode() {
            NextHopMode::Group => IntendedNextHops::Group(self.groups.installed_id(group)?),
            NextHopMode::Inline => IntendedNextHops::Inline(self.route_nhs(prefix)?),
        };
        Some(IntendedRoute {
            prefix: *prefix,
            nhs,
        })
    }

    /// The gateways our route for `prefix` goes through. None if there is no
    /// route or nothing resolves.
    pub fn route_nhs(&self, prefix: &IpNetwork) -> Option<Vec<IntendedNextHop>> {
        let (_, group) = self.routes.get(prefix)?.selected()?;
        Some(resolve_group(&self.next_hops, group)?.into_nhs())
    }

    /// How many routes the kernel has from us.
    pub fn installed_count(&self) -> usize {
        self.routes
            .iter()
            .filter(|(_, dest)| dest.install_state.is_installed())
            .count()
    }

    /// Prefixes of the routes the kernel has from us.
    pub fn installed_prefixes(&self) -> Vec<IpNetwork> {
        self.prefixes(|dest| dest.install_state.is_installed())
    }

    /// Every prefix with a route, ours or the kernel's.
    pub fn all_prefixes(&self) -> Vec<IpNetwork> {
        self.prefixes(|_| true)
    }

    /// Every next hop in use.
    pub fn nh_infos(&self) -> Vec<NextHopInfo> {
        self.next_hops.infos()
    }

    /// The routes for `prefix`: ours, our stale one, then the kernel's by
    /// metric.
    pub fn route_infos(&self, prefix: &IpNetwork) -> Vec<RouteInfo> {
        let Some(dest) = self.routes.get(prefix) else {
            return Vec::new();
        };
        let mut infos = Vec::new();
        if let Some((protocol, group)) = dest.selected() {
            let nhs = self.route_nhs(prefix).unwrap_or_default();
            let gateways: Vec<ObservedNextHop> = nhs.iter().map(ObservedNextHop::from).collect();
            let state = if self.changed_prefixes.contains(prefix) {
                RouteState::Pending
            } else {
                self.route_state(dest, group, !gateways.is_empty())
            };
            infos.push(RouteInfo {
                prefix: *prefix,
                protocol: Some(protocol),
                metric: self.metric,
                kind: ObservedRouteKind::Unicast,
                nhs: group.nhs.keys().copied().collect(),
                gateways,
                state,
            });
        }
        let in_kernel = |metric, kind, gateways: Vec<ObservedNextHop>, state| RouteInfo {
            prefix: *prefix,
            protocol: None,
            metric,
            kind,
            nhs: Vec::new(),
            gateways,
            state,
        };
        if let Some(stale) = dest.install_state.stale() {
            let info = in_kernel(
                stale.metric,
                stale.kind,
                stale.nhs_not_dead().cloned().collect(),
                RouteState::Stale,
            );
            infos.push(info);
        }
        for route in dest.kernel_routes() {
            if let Route::Kernel(info) = route {
                infos.push(in_kernel(
                    info.metric,
                    info.kind,
                    info.nhs_not_dead().cloned().collect(),
                    RouteState::Kernel,
                ));
            }
        }
        infos
    }

    /// The state of our route through `group`, with nothing left to write for
    /// its prefix.
    fn route_state(&self, dest: &Destination, group: &NextHopGroup, reachable: bool) -> RouteState {
        match &dest.install_state {
            InstallState::Installed(_) => return RouteState::Installed,
            InstallState::Failed(err) => return RouteState::Failed(err.clone()),
            InstallState::NotInstalled | InstallState::Stale(_) => {}
        }
        if dest.is_connected(&self.up_ifaces) {
            return RouteState::Skipped;
        }
        let mut blackhole = false;
        for nh in group.nhs.keys() {
            match self.next_hops.resolved(nh) {
                None => return RouteState::Pending,
                Some(ResolvedNextHop::Blackhole { .. }) => blackhole = true,
                Some(_) => {}
            }
        }
        if reachable {
            RouteState::Pending
        } else if blackhole {
            RouteState::Blackhole
        } else {
            RouteState::Unreachable
        }
    }

    fn prefixes(&self, matches: impl Fn(&Destination) -> bool) -> Vec<IpNetwork> {
        self.routes
            .iter()
            .filter(|(_, dest)| matches(dest))
            .map(|(prefix, _)| prefix)
            .collect()
    }
}

/// What a group resolves to. None if nothing resolves.
fn resolve_group(nhs: &NextHopTable, group: &NextHopGroup) -> Option<ResolvedGroup> {
    let resolved: Vec<(Weight, &Gateways)> = group
        .nhs
        .iter()
        .filter_map(|(nh, weight)| Some((*weight, nhs.resolved(nh)?.gateways()?)))
        .collect();
    if resolved.is_empty() {
        return None;
    }
    Some(ResolvedGroup {
        gateways: split_weights(&resolved),
    })
}

/// Removes `value` from the set of an interface, and the set once empty.
pub(super) fn unlink<V: Eq + Hash>(
    links: &mut HashMap<IfaceIndex, HashSet<V>>,
    ifindex: &IfaceIndex,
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
    use crate::krib::kernel::{
        AddrChange, Gateway, KernelError, LinkChange, NextHopObjectId, ObservedNextHop,
        ObservedNextHopState, ObservedRouteKind, Via,
    };
    use crate::krib::{MemoryKernel, NextHopState};
    use crate::net::{Ipv4Net, Prefix};
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};
    use std::net::Ipv4Addr;
    use AddrChange::{Ipv4Added, NoIpv4Left};
    use IfaceChange::{Addr, Link};
    use LinkChange::{CarrierDown, CarrierUp, Deleted, Down, Up};
    use ObservedNextHopState::{Dead, Live, NoCarrier};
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

    /// Applies a complete read of the kernel's routes.
    fn read_all(rib: &mut Rib, routes: Vec<ObservedRoute>) {
        let snapshot = FibSnapshot {
            routes,
            complete: true,
        };
        rib.apply_snapshot(snapshot, &WaitingEvents::default());
    }

    /// A rib with interfaces 1 and 2 up, and 192.0.2.0/24 on 1.
    fn rib() -> Rib {
        let mut rib = Rib::new(20, NextHopMode::Inline);
        rib.replace_up_ifaces(HashSet::from([1, 2].map(iface_index)));
        rib.kernel_route_added(kernel_route("192.0.2.0/24", 0, None, 1));
        rib.resolve_nhs();
        rib
    }

    /// Another program's route, or the kernel's own.
    fn kernel_route(
        prefix: &str,
        metric: u32,
        gateway: Option<&str>,
        ifindex: u32,
    ) -> ObservedRoute {
        let ifindex = iface_index(ifindex);
        ObservedRoute {
            prefix: net(prefix),
            metric,
            ours: false,
            connected: gateway.is_none(),
            kind: ObservedRouteKind::Unicast,
            nhs: vec![ObservedNextHop::new(
                gateway.map_or(Via::Iface(ifindex), |gateway| {
                    Via::Gateway(Gateway {
                        addr: gateway.parse().unwrap(),
                        ifindex,
                        onlink: false,
                    })
                }),
                Weight::ONE,
            )],
            nh_id: None,
            other_attrs: Box::default(),
        }
    }

    /// Our route for `prefix`, as the kernel has it once written.
    fn our_route(rib: &Rib, prefix: &str) -> ObservedRoute {
        ObservedRoute::from_intended(&rib.route_to_install(&net(prefix)).unwrap(), 20)
    }

    fn recursive(addr: &str) -> NextHop {
        NextHop::Recursive(addr.parse().unwrap())
    }

    /// Prefixes to write, once next hops are resolved.
    fn take_changed_prefixes(rib: &mut Rib) -> Vec<String> {
        rib.resolve_nhs();
        assert!(rib.take_group_writes(usize::MAX).is_empty());
        let to_write = rib.take_changed_prefixes(usize::MAX);
        let mut to_write: Vec<String> = to_write.iter().map(IpNetwork::to_string).collect();
        to_write.sort();
        to_write
    }

    /// Asserts that the links are exactly those the routes call for, and
    /// that every next hop has the result a fresh resolve gives.
    fn assert_consistent(rib: &Rib, context: &str) {
        let mut group_routes: HashMap<Arc<NextHopGroup>, HashSet<IpNetwork>> = HashMap::new();
        let mut iface_routes: HashMap<IfaceIndex, HashSet<IpNetwork>> = HashMap::new();
        for (prefix, dest) in rib.routes.iter() {
            for (_, group) in dest.protocol_routes() {
                let routes = group_routes.entry(Arc::clone(group)).or_default();
                routes.insert(prefix);
            }
            for ifindex in dest.ifaces() {
                iface_routes.entry(ifindex).or_default().insert(prefix);
            }
        }
        let kept: HashMap<Arc<NextHopGroup>, HashSet<IpNetwork>> = rib
            .groups
            .iter()
            .map(|(group, routes)| (Arc::clone(group), routes.clone()))
            .collect();
        assert_eq!(kept, group_routes, "{}", context);
        assert_eq!(rib.iface_routes, iface_routes, "{}", context);

        rib.next_hops
            .assert_consistent(group_routes.keys(), context);
        for nh in rib.next_hops.iter() {
            let mut resolver = Resolver::new(&rib.routes, &rib.up_ifaces);
            assert_eq!(
                rib.next_hops.resolved(nh),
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
                    rib.take_changed_prefixes(usize::MAX),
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
        rib.take_changed_prefixes(usize::MAX);

        rib.remove_protocol(Bgp);
        let mut to_write = rib.take_changed_prefixes(usize::MAX);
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
    fn test_install_state() {
        let prefix = net("10.0.0.0/24");
        let mut rib = rib();
        rib.apply(vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")]);
        rib.set_install_state(&prefix, InstallState::Installed(None));
        assert_eq!(rib.installed_prefixes(), vec![prefix]);

        // The destination stays while the kernel still has the route.
        rib.apply(vec![remove(Bgp, "10.0.0.0/24")]);
        assert_eq!(selected(&rib, "10.0.0.0/24"), None);
        assert_eq!(rib.install_state(&prefix), &InstallState::Installed(None));

        rib.set_install_state(&prefix, InstallState::NotInstalled);
        assert!(rib.routes.get(&prefix).is_none());
        assert!(rib.installed_prefixes().is_empty());
    }

    #[test]
    fn test_nh_groups() {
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
            assert_eq!(take_changed_prefixes(&mut rib), to_write, "{}", name);
            assert_eq!(rib.groups.len(), groups, "{}", name);
            assert_eq!(rib.next_hops.len(), nhs, "{}", name);
            assert_consistent(&rib, name);
        }
    }

    /// The writes come one kind at a time, in the order the kernel needs them.
    #[test]
    fn test_take_writes() {
        let prefix = net("10.0.0.0/24");
        let id = NextHopGroupId::new(7).unwrap();
        // (how next hops are written, the group's id, writes for a new route,
        // writes once it is removed)
        let cases = [
            (
                NextHopMode::Group,
                Some(id),
                vec!["groups", "routes"],
                vec!["routes", "delete groups"],
            ),
            (NextHopMode::Inline, None, vec!["routes"], vec!["routes"]),
        ];
        for (mode, group, added, removed) in cases {
            let mut rib = Rib::new(20, mode);
            rib.replace_up_ifaces(HashSet::from([iface_index(1)]));
            rib.kernel_route_added(kernel_route("192.0.2.0/24", 0, None, 1));
            let steps = [
                (set(Bgp, "10.0.0.0/24", "192.0.2.1"), added),
                (remove(Bgp, "10.0.0.0/24"), removed),
            ];
            for (change, expected) in steps {
                rib.apply(vec![change]);
                rib.resolve_nhs();
                let mut kinds = Vec::new();
                while let Some(writes) = rib.take_writes(usize::MAX) {
                    kinds.push(match writes {
                        KernelWrites::Groups(groups) => {
                            for write in groups {
                                rib.group_written(write, Ok(id));
                            }
                            "groups"
                        }
                        KernelWrites::Routes(routes) => {
                            for route in routes {
                                let state = match route {
                                    RouteWrite::Add(route) => {
                                        assert_eq!(route.nhs.nh_group(), group, "{:?}", mode);
                                        InstallState::Installed(group)
                                    }
                                    _ => InstallState::NotInstalled,
                                };
                                rib.set_install_state(&prefix, state);
                            }
                            "routes"
                        }
                        KernelWrites::DeleteGroups(ids) => {
                            assert_eq!(ids, vec![id]);
                            "delete groups"
                        }
                    });
                }
                assert_eq!(kinds, expected, "{:?}", mode);
                assert!(!rib.needs_writing(), "{:?}", mode);
            }
        }
    }

    #[test]
    fn test_changed_routes() {
        let via = |prefix: &str, nh: &str| {
            KribChange::Set(ProtocolRoute {
                protocol: Bgp,
                prefix: net(prefix),
                nhs: BTreeMap::from([(recursive(nh), Weight::ONE)]),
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
        assert_eq!(take_changed_prefixes(&mut rib).len(), 4);

        type Change = Box<dyn Fn(&mut Rib)>;
        let through_igp = vec!["10.0.0.0/24", "10.5.0.0/16", "20.0.0.0/24"];
        let refused = || InstallState::Failed(KernelError::Unreachable);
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
                Box::new(move |rib| rib.set_install_state(&net("10.5.0.0/16"), refused())),
                vec!["20.0.0.0/24"],
            ),
            (
                "the kernel accepts it",
                Box::new(|rib| {
                    rib.set_install_state(&net("10.5.0.0/16"), InstallState::Installed(None))
                }),
                vec!["20.0.0.0/24"],
            ),
            (
                "the interface goes down",
                Box::new(|rib| rib.replace_up_ifaces(HashSet::from([iface_index(2)]))),
                vec!["10.0.0.0/24", "10.5.0.0/16", "20.0.0.0/24", "30.0.0.0/24"],
            ),
            (
                "the interface comes back up",
                Box::new(|rib| rib.replace_up_ifaces(HashSet::from([1, 2].map(iface_index)))),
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
            assert_eq!(take_changed_prefixes(&mut rib), expected, "{}", name);
            assert_consistent(&rib, name);
        }
    }

    #[test]
    fn test_our_route_in_the_kernel() {
        let prefix = "10.0.0.0/24";
        let other = |metric| kernel_route(prefix, metric, Some("192.0.2.9"), 1);
        type Change = Box<dyn Fn(&mut Rib)>;
        // (name, what the kernel does, whether we write again, our state)
        let cases: Vec<(&str, Change, bool, InstallState)> = vec![
            (
                "same metric, another program's route",
                Box::new(move |rib| {
                    rib.kernel_route_added(other(20));
                }),
                true,
                InstallState::NotInstalled,
            ),
            (
                "another metric",
                Box::new(move |rib| {
                    rib.kernel_route_added(other(0));
                }),
                false,
                InstallState::Installed(None),
            ),
            (
                "ours with another gateway",
                Box::new(move |rib| {
                    rib.kernel_route_added(ObservedRoute {
                        ours: true,
                        ..other(20)
                    });
                }),
                true,
                InstallState::Installed(None),
            ),
            (
                "ours deleted",
                Box::new(move |rib| {
                    rib.kernel_route_deleted(&our_route(rib, prefix));
                }),
                true,
                InstallState::NotInstalled,
            ),
            (
                "a fresh read has ours",
                Box::new(move |rib| {
                    let route = our_route(rib, prefix);
                    read_all(rib, vec![route])
                }),
                false,
                InstallState::Installed(None),
            ),
            (
                "a fresh read has another program's route in its place",
                Box::new(move |rib| read_all(rib, vec![other(20)])),
                true,
                InstallState::NotInstalled,
            ),
            (
                "a fresh read misses it",
                Box::new(|rib| read_all(rib, vec![])),
                true,
                InstallState::NotInstalled,
            ),
        ];
        for (name, change, written, state) in cases {
            let mut rib = rib();
            rib.apply(vec![set(Bgp, prefix, "192.0.2.1")]);
            take_changed_prefixes(&mut rib);
            rib.set_install_state(&net(prefix), InstallState::Installed(None));

            change(&mut rib);
            assert_eq!(rib.needs_writing(), written, "{}", name);
            assert_eq!(rib.install_state(&net(prefix)), &state, "{}", name);

            // Ours replaces any other route at our metric.
            rib.set_install_state(&net(prefix), InstallState::Installed(None));
            rib.resolve_nhs();
            let routes = rib.routes.get(&net(prefix)).unwrap().routes_to_resolve();
            let at_our_metric = routes.filter(|route| route.metric() == 20);
            assert_eq!(at_our_metric.count(), 1, "{}", name);
            assert_consistent(&rib, name);
        }
    }

    /// Next hops resolve through a stale route as the kernel has it, while no
    /// protocol has one for its prefix.
    #[test]
    fn test_resolve_through_stale() {
        let stale = |gateway| ObservedRoute {
            ours: true,
            ..kernel_route("10.255.0.0/24", 20, Some(gateway), 2)
        };
        let nh = recursive("10.255.0.5");
        let gateway_of = |rib: &mut Rib| {
            rib.resolve_nhs();
            let resolved = rib.next_hops.resolved(&nh).unwrap();
            let gateways = resolved.gateways().into_iter().flatten();
            let mut addrs = gateways.map(|(gateway, _)| gateway.addr.to_string());
            addrs.next()
        };
        let first = Some("192.0.2.1".to_string());
        let second = Some("192.0.2.2".to_string());

        let mut rib = Rib::new(20, NextHopMode::Inline);
        rib.replace_up_ifaces(HashSet::from([iface_index(2)]));
        rib.track_nhs(&[nh]);
        rib.add_stale_routes(vec![stale("192.0.2.1")]);
        assert_eq!(gateway_of(&mut rib), first);
        assert_consistent(&rib, "kept");

        // A fresh read, without and with a change.
        read_all(&mut rib, vec![stale("192.0.2.1")]);
        assert_eq!(gateway_of(&mut rib), first);
        read_all(&mut rib, vec![stale("192.0.2.2")]);
        assert_eq!(gateway_of(&mut rib), second);
        assert_consistent(&rib, "changed");

        rib.replace_up_ifaces(HashSet::new());
        assert_eq!(gateway_of(&mut rib), None);
        rib.replace_up_ifaces(HashSet::from([iface_index(2)]));
        assert_eq!(gateway_of(&mut rib), second);

        // A protocol's route takes its place, until it is removed.
        let prefix = net("10.255.0.0/24");
        let protocol = RouteProtocol::Bgp;
        let nhs = BTreeMap::from([(nh, Weight::ONE)]);
        rib.apply(vec![KribChange::Set(ProtocolRoute {
            protocol,
            prefix,
            nhs,
        })]);
        assert_eq!(gateway_of(&mut rib), None);
        assert_consistent(&rib, "sent again");
        rib.apply(vec![KribChange::Remove(protocol, prefix)]);
        assert_eq!(gateway_of(&mut rib), second);
        assert_eq!(rib.delete_stale(), 1);
        assert_eq!(gateway_of(&mut rib), None);
        assert_consistent(&rib, "deleted");
    }

    /// The gateways of our route for `prefix`, and their interfaces.
    fn gateways(rib: &Rib, prefix: &str) -> Vec<(String, u32)> {
        let nhs = rib.route_nhs(&net(prefix)).into_iter().flatten();
        nhs.map(|nh| nh.gateway)
            .map(|gateway| (gateway.addr.to_string(), gateway.ifindex.get()))
            .collect()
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
            read_all(&mut rib, vec![on(1), on(2)]);
            rib.replace_up_ifaces(up.into_iter().map(iface_index).collect());
            rib.apply(vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")]);
            rib.resolve_nhs();
            let expected: Vec<_> = expected
                .map(|ifindex| ("192.0.2.1".to_string(), ifindex))
                .into_iter()
                .collect();
            assert_eq!(gateways(&rib, "10.0.0.0/24"), expected, "{}", name);
            assert_consistent(&rib, name);
        }
    }

    #[test]
    fn test_connected_subnet_on_two_ifaces() {
        let subnet = "10.5.0.0/16";
        let on = |ifindex| kernel_route(subnet, 256, None, ifindex);
        let mut rib = rib();
        rib.apply(vec![
            set(Bgp, subnet, "192.0.2.5"),
            KribChange::Set(ProtocolRoute {
                protocol: Bgp,
                prefix: net("20.0.0.0/24"),
                nhs: BTreeMap::from([(recursive("10.5.0.1"), Weight::ONE)]),
            }),
        ]);
        take_changed_prefixes(&mut rib);

        let direct = |ifindex| Some(("10.5.0.1", ifindex));
        let ours = Some(("192.0.2.5", 1));
        // (name, interfaces with an address in the subnet, prefixes to write,
        // the gateway of our route for the subnet, and of the route with a
        // next hop inside it)
        let steps = [
            (
                "on both",
                vec![1, 2],
                vec!["10.5.0.0/16", "20.0.0.0/24"],
                None,
                direct(1),
            ),
            (
                "on the second",
                vec![2],
                vec!["20.0.0.0/24"],
                None,
                direct(2),
            ),
            (
                "on neither",
                vec![],
                vec!["10.5.0.0/16", "20.0.0.0/24"],
                ours,
                ours,
            ),
        ];
        for (name, ifindexes, to_write, subnet_gateway, inside_gateway) in steps {
            let mut kernel_routes = vec![kernel_route("192.0.2.0/24", 0, None, 1)];
            kernel_routes.extend(ifindexes.into_iter().map(on));
            read_all(&mut rib, kernel_routes);
            assert_eq!(take_changed_prefixes(&mut rib), to_write, "{}", name);
            for (prefix, expected) in [(subnet, subnet_gateway), ("20.0.0.0/24", inside_gateway)] {
                let expected: Vec<_> = expected
                    .map(|(addr, ifindex)| (addr.to_string(), ifindex))
                    .into_iter()
                    .collect();
                let written = match rib.route_to_install(&net(prefix)) {
                    Some(_) => gateways(&rib, prefix),
                    None => Vec::new(),
                };
                assert_eq!(written, expected, "{} {}", name, prefix);
            }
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
        read_all(&mut rib, kernel_routes());
        rib.apply(vec![
            set(Bgp, "10.5.0.0/16", "192.0.2.5"),
            KribChange::Set(ProtocolRoute {
                protocol: Bgp,
                prefix: net("20.0.0.0/24"),
                nhs: BTreeMap::from([(recursive("10.5.0.1"), Weight::ONE)]),
            }),
        ]);
        rib.set_install_state(&refused, InstallState::Failed(KernelError::Unreachable));
        take_changed_prefixes(&mut rib);
        let broader = vec![("192.0.2.254".to_string(), 1)];
        assert_eq!(gateways(&rib, "20.0.0.0/24"), broader);

        read_all(&mut rib, kernel_routes());
        assert_eq!(take_changed_prefixes(&mut rib), vec!["10.5.0.0/16"]);
        assert_eq!(gateways(&rib, "20.0.0.0/24"), broader);

        rib.set_install_state(&refused, InstallState::Installed(None));
        assert_eq!(take_changed_prefixes(&mut rib), vec!["20.0.0.0/24"]);
        let through_it = vec![("192.0.2.5".to_string(), 1)];
        assert_eq!(gateways(&rib, "20.0.0.0/24"), through_it);
    }

    /// Gateways and interfaces of others' routes for a prefix, one list per
    /// route.
    fn gateways_per_route(rib: &Rib, prefix: &str) -> Vec<Vec<(String, u32)>> {
        let infos = rib.route_infos(&net(prefix)).into_iter();
        let via = |nh: &ObservedNextHop| match nh.via {
            Via::Gateway(gateway) => (gateway.addr.to_string(), gateway.ifindex.get()),
            Via::Iface(ifindex) => ("-".to_string(), ifindex.get()),
        };
        infos
            .map(|info| info.gateways.iter().map(via).collect())
            .collect()
    }

    /// Another program's route through each of `gateways`, on interface 1, 2, ...
    fn multipath_route(prefix: &str, gateways: &[&str]) -> ObservedRoute {
        let nhs = gateways
            .iter()
            .zip(1..)
            .flat_map(|(gateway, ifindex)| kernel_route(prefix, 100, Some(gateway), ifindex).nhs);
        ObservedRoute {
            nhs: nhs.collect(),
            ..kernel_route(prefix, 100, Some(gateways[0]), 1)
        }
    }

    /// What Linux does to a route through interfaces 1 and 2, or only 1.
    #[test]
    fn test_iface_changes_delete_routes() {
        const V4: (&str, &[&str]) = ("10.1.0.0/16", &["192.0.2.1", "192.0.3.1"]);
        const V4_ONE: (&str, &[&str]) = ("10.1.0.0/16", &["192.0.2.1"]);
        // An IPv4 route can have IPv6 gateways, on links without IPv4.
        const V4_VIA_V6: (&str, &[&str]) = ("10.1.0.0/16", &["fe80::1"]);
        const V6: (&str, &[&str]) = ("2001:db8::/32", &["fe80::1", "fe80::2"]);
        const V6_ONE: (&str, &[&str]) = ("2001:db8::/32", &["fe80::1"]);

        // (route, whether it uses a next hop object, changes of an interface and
        // the interfaces of its next hops that aren't dead after each: None if it is gone)
        type Step = (u32, IfaceChange, Option<Vec<u32>>);
        type Case = ((&'static str, &'static [&'static str]), bool, Vec<Step>);
        let cases: Vec<Case> = vec![
            (V4_ONE, false, vec![(1, Link(CarrierDown), Some(vec![1]))]),
            (V4_ONE, false, vec![(2, Link(Down), Some(vec![1]))]),
            (
                V4_ONE,
                false,
                vec![(1, Link(Down), None), (1, Link(Up), None)],
            ),
            (V4_ONE, false, vec![(1, Addr(NoIpv4Left), None)]),
            (V4_VIA_V6, false, vec![(1, Link(Up), Some(vec![1]))]),
            (V4_VIA_V6, false, vec![(1, Addr(NoIpv4Left), None)]),
            (V6_ONE, false, vec![(1, Link(Down), None)]),
            (V6_ONE, false, vec![(1, Addr(NoIpv4Left), Some(vec![1]))]),
            (V6_ONE, false, vec![(1, Link(CarrierDown), Some(vec![1]))]),
            // Dead next hops come back.
            (
                V4,
                false,
                vec![
                    (2, Link(Down), Some(vec![1])),
                    (2, Link(Up), Some(vec![1, 2])),
                    (1, Addr(NoIpv4Left), Some(vec![2])),
                    (1, Addr(Ipv4Added), Some(vec![1, 2])),
                    (1, Link(Down), Some(vec![2])),
                    (2, Addr(NoIpv4Left), None),
                ],
            ),
            (
                V6,
                false,
                vec![
                    (2, Link(Down), Some(vec![1])),
                    (2, Addr(Ipv4Added), Some(vec![1])),
                    (2, Link(Up), Some(vec![1, 2])),
                    (1, Link(Down), Some(vec![2])),
                    (2, Link(Down), None),
                ],
            ),
            // A deleted interface takes the whole IPv4 route with it.
            (
                V4,
                false,
                vec![(2, Link(Down), Some(vec![1])), (2, Link(Deleted), None)],
            ),
            (
                V6,
                false,
                vec![
                    (2, Link(Deleted), Some(vec![1])),
                    (2, Link(Up), Some(vec![1])),
                ],
            ),
            // Next hop objects are gone for good, also without carrier.
            (
                V4,
                true,
                vec![
                    (1, Addr(NoIpv4Left), Some(vec![1, 2])),
                    (1, Link(CarrierDown), Some(vec![2])),
                    (1, Link(Up), Some(vec![2])),
                    (2, Link(Down), None),
                ],
            ),
            (V6, true, vec![(1, Link(Deleted), Some(vec![2]))]),
        ];
        for ((prefix, gateways_of_route), by_id, steps) in cases {
            let mut rib = rib();
            rib.kernel_route_added(ObservedRoute {
                nh_id: NextHopObjectId::new(by_id.into()),
                ..multipath_route(prefix, gateways_of_route)
            });
            for (step, (ifindex, change, expected)) in steps.into_iter().enumerate() {
                rib.iface_changed::<MemoryKernel>(iface_index(ifindex), change);
                rib.resolve_nhs();
                let context = format!("{} by id {} step {} {:?}", prefix, by_id, step, change);
                let found: Vec<Vec<u32>> = gateways_per_route(&rib, prefix)
                    .iter()
                    .map(|nhs| nhs.iter().map(|(_, ifindex)| *ifindex).collect())
                    .collect();
                let expected: Vec<Vec<u32>> = expected.into_iter().collect();
                assert_eq!(found, expected, "{}", context);
                assert_consistent(&rib, &context);
            }
        }
    }

    /// Without carrier we don't use a next hop, but the route stays.
    #[test]
    fn test_carrier_changes() {
        const V4: &str = "10.1.0.0/16";
        const V6: &str = "2001:db8::/32";
        // (gateways on interfaces 1 and 2, changes of an interface and the states of
        // the next hops after each: None if the route is gone)
        type Step = (u32, IfaceChange, Option<Vec<ObservedNextHopState>>);
        let one: &[&str] = &["fe80::1"];
        let two: &[&str] = &["fe80::1", "fe80::2"];
        let cases: Vec<(&[&str], Vec<Step>)> = vec![
            (
                one,
                vec![
                    (1, Link(CarrierDown), Some(vec![NoCarrier])),
                    (1, Link(CarrierUp), Some(vec![Live])),
                    (1, Link(CarrierDown), Some(vec![NoCarrier])),
                    (1, Link(Down), None),
                ],
            ),
            (
                two,
                vec![
                    (1, Link(CarrierDown), Some(vec![NoCarrier, Live])),
                    (2, Link(Down), Some(vec![NoCarrier, Dead])),
                    // It is dead, so only setting it up makes it live.
                    (2, Link(CarrierUp), Some(vec![NoCarrier, Dead])),
                    (1, Link(CarrierUp), Some(vec![Live, Dead])),
                    (2, Link(Up), Some(vec![Live, Live])),
                    (2, Link(CarrierDown), Some(vec![Live, NoCarrier])),
                    (1, Link(Down), Some(vec![Dead, NoCarrier])),
                    (2, Link(Down), None),
                ],
            ),
        ];
        for prefix in [V4, V6] {
            for (gateways, steps) in &cases {
                let mut rib = rib();
                rib.kernel_route_added(multipath_route(prefix, gateways));
                for (step, (ifindex, change, expected)) in steps.iter().enumerate() {
                    rib.iface_changed::<MemoryKernel>(iface_index(*ifindex), *change);
                    let dest = rib.routes.get(&net(prefix));
                    let info = dest.and_then(|dest| dest.kernel_infos().next());
                    let found: Option<Vec<ObservedNextHopState>> =
                        info.map(|info| info.nhs.iter().map(|nh| nh.state).collect());
                    assert_eq!(found, *expected, "{} step {} {:?}", prefix, step, change);
                }
            }
        }
    }

    /// The kernel sends an IPv6 multipath route with all its next hops when some
    /// are added, but only those deleted when it still has others.
    #[test]
    fn test_ipv6_multipath_events() {
        const PREFIX: &str = "2001:db8::/32";
        let nh = |gateway: &str, ifindex| {
            let route = kernel_route(PREFIX, 100, Some(gateway), ifindex);
            route.nhs[0].clone()
        };
        let route = |nhs: &[&ObservedNextHop]| ObservedRoute {
            nhs: nhs.iter().map(|&nh| nh.clone()).collect(),
            ..kernel_route(PREFIX, 100, Some("fe80::1"), 1)
        };
        let [nh1, nh2, nh3] = [nh("fe80::1", 1), nh("fe80::2", 2), nh("fe80::3", 2)];
        let vias = |nhs: &[&ObservedNextHop]| -> Vec<Vec<(String, u32)>> {
            let nhs = nhs.iter().map(|nh| match nh.via {
                Via::Gateway(gateway) => (gateway.addr.to_string(), gateway.ifindex.get()),
                Via::Iface(_) => unreachable!(),
            });
            let mut nhs: Vec<_> = nhs.collect();
            nhs.sort();
            vec![nhs]
        };
        let dead = |nh: &ObservedNextHop| ObservedNextHop {
            state: Dead,
            ..nh.clone()
        };
        let mut rib = rib();
        rib.kernel_route_added(route(&[&nh1]));
        // The new one comes first.
        rib.kernel_route_added(route(&[&nh2, &nh1]));
        assert_eq!(gateways_per_route(&rib, PREFIX), vias(&[&nh1, &nh2]));
        // Interface 2 goes down, then another next hop is added.
        rib.iface_changed::<MemoryKernel>(iface_index(2), Link(Down));
        rib.kernel_route_added(route(&[&nh("fe80::4", 1), &nh1]));
        rib.iface_changed::<MemoryKernel>(iface_index(2), Link(Up));
        assert_eq!(
            gateways_per_route(&rib, PREFIX),
            vias(&[&nh1, &nh("fe80::4", 1), &nh2])
        );
        rib.kernel_route_deleted(&route(&[&nh("fe80::4", 1)]));
        rib.kernel_route_added(route(&[&nh3, &nh1, &nh2]));
        assert_eq!(gateways_per_route(&rib, PREFIX), vias(&[&nh1, &nh2, &nh3]));
        // Not one we know.
        rib.kernel_route_deleted(&route(&[&nh("fe80::9", 1)]));
        rib.kernel_route_deleted(&route(&[&nh2]));
        assert_eq!(gateways_per_route(&rib, PREFIX), vias(&[&nh1, &nh3]));
        // Deleted while its interface is down, so it doesn't come back.
        rib.iface_changed::<MemoryKernel>(iface_index(2), Link(Down));
        rib.kernel_route_deleted(&route(&[&dead(&nh3)]));
        rib.iface_changed::<MemoryKernel>(iface_index(2), Link(Up));
        assert_eq!(gateways_per_route(&rib, PREFIX), vias(&[&nh1]));
        // Only a dead one is left. The route stays, but no lookup uses it.
        rib.kernel_route_added(route(&[&nh1, &nh2]));
        rib.iface_changed::<MemoryKernel>(iface_index(2), Link(Down));
        rib.kernel_route_deleted(&route(&[&nh1]));
        assert_eq!(rib.kernel_lookup("2001:db8::1".parse().unwrap()), None);
        rib.iface_changed::<MemoryKernel>(iface_index(2), Link(Up));
        assert_eq!(gateways_per_route(&rib, PREFIX), vias(&[&nh2]));
        rib.kernel_route_added(route(&[&nh1, &nh2]));
        rib.iface_changed::<MemoryKernel>(iface_index(2), Link(Down));
        rib.kernel_route_deleted(&route(&[&nh1]));
        rib.kernel_route_added(route(&[&nh1]));
        assert_eq!(gateways_per_route(&rib, PREFIX), vias(&[&nh1]));
        rib.iface_changed::<MemoryKernel>(iface_index(2), Link(Deleted));
        rib.kernel_route_deleted(&route(&[&nh1]));
        assert_eq!(rib.route_infos(&net(PREFIX)), []);
        assert_consistent(&rib, "deleted");
    }

    /// The kernel can call next hops dead in a delete event that are live for us, and
    /// an IPv6 route can have lost its source address by then.
    #[test]
    fn test_deleted_route_looks_different() {
        const V4: &str = "10.1.0.0/16";
        const V6: &str = "2001:db8::/32";
        let live = |prefix: &str| kernel_route(prefix, 100, Some("fe80::1"), 1);
        let dead = |prefix: &str| {
            let mut route = live(prefix);
            route.nhs[0].state = Dead;
            route
        };
        let with_src = |prefix: &str, src: u8| ObservedRoute {
            other_attrs: Box::new([src]),
            ..live(prefix)
        };
        let other_nh = kernel_route(V6, 100, Some("fe80::2"), 1);
        // (name, routes, the deleted one, how many are left)
        let cases = [
            ("no carrier", vec![live(V4)], dead(V4), 0),
            ("no carrier, IPv6", vec![live(V6)], dead(V6), 0),
            ("source gone", vec![with_src(V6, 1)], live(V6), 0),
            (
                "source gone, no carrier",
                vec![with_src(V6, 1)],
                dead(V6),
                0,
            ),
            (
                "source gone, several fit",
                vec![with_src(V6, 1), with_src(V6, 2)],
                live(V6),
                2,
            ),
            (
                "source gone, other next hop",
                vec![with_src(V6, 1)],
                other_nh,
                1,
            ),
            (
                "IPv4 routes keep their source",
                vec![with_src(V4, 1)],
                live(V4),
                1,
            ),
        ];
        for (name, routes, deleted, left) in cases {
            let mut rib = rib();
            for route in routes {
                let dest = rib.routes.get_or_insert(route.prefix);
                dest.insert(Route::from(route));
            }
            rib.kernel_route_deleted(&deleted);
            let infos = rib.route_infos(&deleted.prefix);
            assert_eq!(infos.len(), left, "{}", name);
        }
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
        let random_nh = |random: &mut StdRng| {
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
                    let nh = random_nh(&mut random);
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
                        (random_nh(&mut random), weight)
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
                    let route = ObservedRoute {
                        other_attrs: Box::new([random.gen_range(0..2)]),
                        ..kernel_route(&prefix.to_string(), metric, gateway, ifindex)
                    };
                    let in_place = kernel
                        .iter()
                        .position(|other| other.prefix == prefix && other.metric == metric);
                    let with_metric = kernel
                        .iter()
                        .filter(|other| other.prefix == prefix && other.metric == metric);
                    let ambiguous = with_metric.count() > 1;
                    match (kind, in_place) {
                        (5, _) if kernel.contains(&route) => {}
                        (5, Some(position)) if random.gen_bool(0.5) => {
                            kernel[position] = route.clone();
                            rib.kernel_route_replaced(route);
                            if ambiguous {
                                read_all(&mut rib, kernel.clone());
                            }
                        }
                        (5, _) => {
                            kernel.push(route.clone());
                            rib.kernel_route_added(route)
                        }
                        (_, Some(position)) => rib.kernel_route_deleted(&kernel.remove(position)),
                        (_, None) => {}
                    }
                }
                7 => {
                    let up = [1, 2].into_iter().filter(|_| random.gen_bool(0.7));
                    rib.replace_up_ifaces(up.map(iface_index).collect());
                }
                _ if rib.route_to_install(&prefix).is_some() => {
                    let state = match random.gen_range(0..3) {
                        0 => InstallState::NotInstalled,
                        1 => InstallState::Installed(None),
                        _ => InstallState::Failed(KernelError::Unreachable),
                    };
                    if state.is_installed() {
                        // Ours replaces them.
                        kernel.retain(|other| other.prefix != prefix || other.metric != 20);
                    }
                    rib.set_install_state(&prefix, state);
                }
                _ => {}
            }
            // Often several changes are handled at once.
            if random.gen_bool(0.5) {
                rib.resolve_nhs();
                assert_consistent(&rib, &format!("step {}", step));
                for NextHopUpdate { nh, state } in rib.take_changed_nhs() {
                    assert!(tracked.insert(nh, state).is_some(), "step {}", step);
                }
                for (nh, state) in &tracked {
                    let resolved = rib.next_hops.resolved(nh).unwrap();
                    assert_eq!(*state, resolved.state(), "step {} {:?}", step, nh);
                }
                let kept: usize = rib
                    .routes
                    .iter()
                    .map(|(_, dest)| dest.kernel_routes().count())
                    .sum();
                assert_eq!(kept, kernel.len(), "step {}", step);
                for other in &kernel {
                    let dest = rib.routes.get(&other.prefix).unwrap();
                    let mut kept = dest.kernel_routes();
                    let other = Route::from(other.clone());
                    assert!(kept.any(|route| *route == other), "step {}", step);
                }
            }
        }

        for nh in tracked.keys() {
            rib.untrack_nhs(&[*nh]);
        }
        rib.remove_protocol(Bgp);
        for prefix in rib.take_changed_prefixes(usize::MAX) {
            rib.set_install_state(&prefix, InstallState::NotInstalled);
        }
        read_all(&mut rib, vec![]);
        rib.resolve_nhs();
        assert_consistent(&rib, "all removed");
        assert_eq!(rib.routes.iter().count(), 0);
        assert_eq!(rib.next_hops.len(), 0);
    }
}
