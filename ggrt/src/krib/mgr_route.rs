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

//! The route manager: selects routes, and finds the ones to write to the kernel when
//! something changes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::mem;
use std::net::IpAddr;
use std::sync::Arc;

use tokio::time::Instant;
use tracing::debug;

use super::iface::IfaceTable;
use super::kernel::{
    FibSnapshot, Gateway, IfaceChange, Kernel, KernelError, ObservedNh, ObservedRoute,
    ObservedRouteKind, RouteOutcome,
};
use super::nh::{GroupEvent, GroupState, GroupStateChange, LostGroup, NhMode, ResolvedGroup};
use super::resolve::{split_weights, Gateways, ResolvedNh, Resolver};
use super::tbl_group::GroupTable;
use super::tbl_nh::NhTable;
use super::tbl_route::{
    Destination, KernelRouteInfo, NhGroup, ObservedInstall, Route, RouteCount, RouteTable,
};
use super::{
    IfaceIndex, IntendedNh, IntendedNhs, IntendedRoute, Nh, NhInfo, NhUpdate, ProtocolRoute,
    RouteFamilies, RouteInfo, RouteProtocol, RouteState, Weight, WorkQueue,
};
use crate::net::IpNetwork;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KribChange {
    /// A protocol's best route for a prefix.
    Set(ProtocolRoute),
    /// Removes a protocol's route for a prefix.
    Remove(RouteProtocol, IpNetwork),
}

#[derive(Debug, PartialEq)]
pub enum RouteWrite {
    Add(IntendedRoute),
    Delete(IpNetwork),
    /// Can't be written: the kernel refused its group, or it resolves through itself.
    Refused(IpNetwork, KernelError),
}

#[derive(Default)]
pub struct RouteManager {
    /// Kernel metric of our routes. None if we install none.
    metric: Option<u32>,
    nh_mode: NhMode,
    routes: RouteTable,
    nhs: NhTable,
    groups: GroupTable,
    ifaces: IfaceTable,
    /// Next hops to resolve: new ones, and those that a changed route or
    /// interface can affect.
    to_resolve: HashSet<Nh>,
    /// Whether the kernel's routes changed since the last `resolve_nhs`. Other routes of
    /// ours may resolve through themselves now.
    kernel_routes_changed: bool,
    /// Prefixes where the route we intend and the one in the kernel may differ. Here and
    /// not in `routes`, because the route we intend depends on all the tables.
    to_reconcile: WorkQueue<IpNetwork>,
}

impl RouteManager {
    pub fn new(metric: Option<u32>, nh_mode: NhMode) -> Self {
        RouteManager {
            metric,
            nh_mode,
            ..Self::default()
        }
    }

    /// Kernel metric of our routes. None if we install none.
    pub fn metric(&self) -> Option<u32> {
        self.metric
    }

    /// Adds our routes left from the last run. They stay until `delete_stale`. If a
    /// protocol sends the same route again, there is nothing to write.
    pub fn add_stale_routes(&mut self, routes: Vec<ObservedRoute>) {
        for route in routes {
            let prefix = route.prefix;
            self.update_observed(prefix, ObservedInstall::Stale(Box::new(route)));
        }
    }

    /// Adds our routes found in the kernel as installed. `apply_snapshot` finds
    /// those to replace or delete.
    pub fn add_installed_routes(&mut self, routes: Vec<ObservedRoute>) {
        for route in routes {
            self.update_observed(route.prefix, ObservedInstall::from(&route));
        }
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
            self.release_stale_route(&prefix);
            if !self.is_as_intended(&prefix) {
                self.to_reconcile.insert(prefix);
                unused += 1;
            }
        }
        unused
    }

    /// Treats the stale route for `prefix`, if there is one, like any other of ours.
    fn release_stale_route(&mut self, prefix: &IpNetwork) {
        if let Some(route) = self.observed(prefix).stale() {
            let observed = ObservedInstall::from(route);
            self.set_observed(prefix, observed);
        }
    }

    pub fn nh_mode(&self) -> NhMode {
        self.nh_mode
    }

    /// Applies changes. Prefixes whose selected route changed have to be
    /// written.
    pub fn apply_changes(&mut self, changes: Vec<KribChange>) {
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

    /// Adds a protocol's route, or replaces the one it has for the prefix.
    fn set_route(&mut self, route: ProtocolRoute) {
        let Some(metric) = self.metric else {
            return;
        };
        let ProtocolRoute {
            protocol,
            prefix,
            nhs,
        } = route;
        let group = self.group(nhs);
        let (replaced, is_selected) = self.routes.update(prefix, |dest| {
            let replaced = dest.remove_protocol(protocol);
            dest.insert(Route::Protocol {
                protocol,
                metric,
                group: Arc::clone(&group),
            });
            (replaced, dest.is_selected(protocol))
        });
        // The same route again.
        if replaced
            .as_ref()
            .is_some_and(|replaced| Arc::ptr_eq(replaced, &group))
        {
            return;
        }
        if is_selected {
            self.selected_route_changed(prefix);
        }
        self.groups.add_route(&group, prefix);
        if let Some(replaced) = replaced {
            self.unlink_group(replaced, &prefix);
        }
    }

    /// Removes a protocol's route for `prefix`, and its group if no other route
    /// has it.
    fn remove_route(&mut self, protocol: RouteProtocol, prefix: IpNetwork) {
        let was_selected = self
            .routes
            .get(&prefix)
            .is_some_and(|dest| dest.is_selected(protocol));
        let removed = self
            .routes
            .update(prefix, |dest| dest.remove_protocol(protocol));
        let Some(group) = removed else {
            return;
        };
        if was_selected {
            self.selected_route_changed(prefix);
        }
        self.unlink_group(group, &prefix);
    }

    /// The selected route of `prefix` changed: it has to be written, and next
    /// hops may resolve differently.
    fn selected_route_changed(&mut self, prefix: IpNetwork) {
        self.to_resolve.extend(self.nhs.inside(&prefix));
        self.to_reconcile.insert(prefix);
    }

    /// The group for these next hops: the one in use, or a new one.
    fn group(&mut self, nhs: BTreeMap<Nh, Weight>) -> Arc<NhGroup> {
        let group = NhGroup { nhs };
        if let Some(in_use) = self.groups.get(&group) {
            return Arc::clone(in_use);
        }
        let group = Arc::new(group);
        self.groups.insert(Arc::clone(&group));
        // Inline, only its routes are written, and they are new too.
        if self.nh_mode == NhMode::Group {
            self.groups.mark_changed(Arc::clone(&group));
        }
        for nh in group.nhs.keys() {
            if self.nhs.add(*nh, &group) {
                self.to_resolve.insert(*nh);
            }
        }
        group
    }

    /// A route for `prefix` no longer has `group`. Removes the group if it
    /// has no route left.
    fn unlink_group(&mut self, group: Arc<NhGroup>, prefix: &IpNetwork) {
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
            self.nhs.remove(nh, &group);
        }
        if self.nh_mode == NhMode::Group {
            self.groups.mark_removed(group);
        }
    }

    /// Resolves the next hops that changed routes can affect. The routes of
    /// one that resolves differently changed too.
    ///
    /// Returns the states to send to the protocol: of next hops that it just
    /// started to track, and of those that changed.
    pub fn resolve_nhs(&mut self) -> Vec<NhUpdate> {
        // The routes don't change in here, so its answers stay right.
        let mut resolver = Resolver::new(&self.routes, &self.ifaces);
        let mut changed_groups = Vec::new();
        let mut changed_gateways = HashSet::new();
        let mut nhs = mem::take(&mut self.to_resolve);
        // If one changes, others may be reached through a route with it. There
        // are far fewer next hops than routes, so we resolve them all.
        if nhs.iter().any(|nh| {
            let before = self.nhs.resolved(nh);
            before.is_some_and(|before| before != resolver.resolve(*nh))
        }) {
            nhs = self.nhs.iter().copied().collect();
        }
        for nh in nhs {
            let resolved = resolver.resolve(nh);
            let Some(before) = self.nhs.set_resolved(&nh, resolved) else {
                // The same, or new: a new one's routes are new too, so their
                // groups have to be written already.
                continue;
            };
            if before.gateways() != resolved.gateways() {
                changed_groups.extend(self.nhs.groups(&nh).cloned());
                let gateways = [before.gateways(), resolved.gateways()];
                changed_gateways.extend(gateways.into_iter().flatten().flat_map(BTreeMap::keys));
            }
        }
        match self.nh_mode {
            NhMode::Group => {
                for group in changed_groups {
                    self.groups.mark_changed(group);
                }
            }
            // Each route has the gateways itself, so all of them change.
            NhMode::Inline => {
                for group in &changed_groups {
                    self.to_reconcile.extend(self.groups.routes(group).copied());
                }
            }
        }
        if mem::take(&mut self.kernel_routes_changed) {
            changed_gateways.extend(self.nhs.gateways());
        }
        self.reconcile_routes_to(changed_gateways);
        self.nhs.take_changed()
    }

    /// Finds our routes that cover one of `gateways` and started or stopped resolving
    /// through themselves: they have to be deleted or written.
    fn reconcile_routes_to(&mut self, gateways: HashSet<Gateway>) {
        let addrs: HashSet<IpAddr> = gateways
            .iter()
            .filter(|gateway| needs_route(gateway))
            .map(|gateway| gateway.addr)
            .collect();
        let changed: Vec<IpNetwork> = addrs
            .into_iter()
            .flat_map(|addr| self.routes.covering(addr))
            .filter(|(prefix, dest)| {
                let left_out = dest.install_err == Some(KernelError::ResolvesItself);
                self.resolves_itself(prefix) != left_out
            })
            .map(|(prefix, _)| prefix)
            .collect();
        self.to_reconcile.extend(changed);
    }

    /// Takes what changed in the groups, for `NhGroupManager`. Next hops have to be
    /// resolved before.
    pub fn take_group_events(&mut self) -> Vec<GroupEvent> {
        let mut events = self.groups.take_events();
        for group in self.groups.take_changed() {
            events.push(GroupEvent::Resolved {
                resolved: resolve_group(&self.nhs, &group),
                route_count: self.groups.route_count(&group),
                group,
            });
        }
        events
    }

    /// Starts to track next hops. Returns the states to send to the protocol.
    pub fn track_nhs(&mut self, nhs: &[Nh]) -> Vec<NhUpdate> {
        for nh in nhs {
            if self.nhs.track(*nh) {
                self.to_resolve.insert(*nh);
            }
        }
        self.resolve_nhs()
    }

    pub fn untrack_nhs(&mut self, nhs: &[Nh]) {
        for nh in nhs {
            self.nhs.untrack(nh);
        }
    }

    pub fn ifaces(&self) -> &IfaceTable {
        &self.ifaces
    }

    /// Our routes whose prefix becomes or stops being a connected subnet have to
    /// be written.
    pub fn replace_ifaces(&mut self, ifaces: IfaceTable) {
        let before = mem::replace(&mut self.ifaces, ifaces);
        for ifindex in &before.up() ^ &self.ifaces.up() {
            for prefix in self.routes.through(ifindex) {
                self.to_resolve.extend(self.nhs.inside(prefix));
                let changed = self.routes.get(prefix).is_some_and(|dest| {
                    dest.has_our_route()
                        && dest.is_connected(&before) != dest.is_connected(&self.ifaces)
                });
                if changed {
                    self.to_reconcile.insert(*prefix);
                }
            }
            self.to_resolve.extend(self.nhs.link_local_on(&ifindex));
        }
    }

    /// Updates the next hops of the kernel's routes after an interface changed, and
    /// finds our routes to write again. The kernel sends no event for these: e.g.
    /// when eth0 goes down, Linux deletes the IPv4 routes through it.
    pub fn update_route_nhs<K: Kernel>(&mut self, ifindex: IfaceIndex, change: IfaceChange) {
        if !change.needs_nh_update() {
            return;
        }
        let prefixes: Vec<IpNetwork> = self.routes.through(ifindex).copied().collect();
        for prefix in prefixes {
            self.update_dest(prefix, |dest| {
                dest.update_route_nhs::<K>(&prefix, ifindex, change)
            });
        }
        self.mark_routes_to_rewrite::<K>(ifindex, change);
    }

    /// Marks our routes to be written again after an interface changed: those the
    /// kernel may have deleted.
    fn mark_routes_to_rewrite<K: Kernel>(&mut self, ifindex: IfaceIndex, change: IfaceChange) {
        let mut to_write = self.our_routes_through(ifindex);
        to_write.retain(|prefix| {
            let Some(dest) = self.routes.get(prefix) else {
                return false;
            };
            match K::route_outcome(change, prefix, None) {
                RouteOutcome::None
                | RouteOutcome::NhsCarrierDown
                | RouteOutcome::NhsCarrierUp
                | RouteOutcome::NhsLive => false,
                // It may have deleted them. With groups, we find out when we read
                // the groups.
                RouteOutcome::NhsDead | RouteOutcome::NhsDeleted | RouteOutcome::RouteDeleted => {
                    self.nh_mode() != NhMode::Group
                        && dest.observed.may_be_installed()
                        && !dest.has_stale_route()
                }
            }
        });
        for prefix in to_write {
            self.set_observed(&prefix, ObservedInstall::Unknown);
            self.to_reconcile.insert(prefix);
        }
    }

    /// Prefixes of our routes with a gateway on this interface.
    fn our_routes_through(&self, ifindex: IfaceIndex) -> HashSet<IpNetwork> {
        let nhs = self.nhs.iter().filter(|nh| {
            let resolved = self.nhs.resolved(nh);
            let gateways = resolved.and_then(ResolvedNh::gateways);
            gateways.is_some_and(|gateways| gateways.keys().any(|gw| gw.ifindex == ifindex))
        });
        let groups: HashSet<_> = nhs.flat_map(|nh| self.nhs.groups(nh)).collect();
        groups
            .into_iter()
            .flat_map(|group| self.groups.routes(group))
            .copied()
            .collect()
    }

    /// Adds a route to our copy of the kernel's routes, after the kernel got it.
    pub fn observed_route_added(&mut self, route: ObservedRoute) {
        self.update_observed_route(route, false);
    }

    /// Like `observed_route_added`, for a route that took the place of one with its
    /// prefix and metric.
    pub fn observed_route_replaced(&mut self, route: ObservedRoute) {
        self.update_observed_route(route, true);
    }

    /// Updates our copy of the kernel's routes with one that was added. With
    /// `replaces`, it took the place of one with its prefix and metric.
    fn update_observed_route(&mut self, route: ObservedRoute, replaces: bool) {
        let prefix = route.prefix;
        let metric = route.metric;
        let at_our_metric = Some(metric) == self.metric;
        if !route.ours {
            let route = KernelRouteInfo::from(route);
            self.update_dest(prefix, |dest| {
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
                // It may have replaced ours, so reconcile the prefix.
                self.reconcile_prefix(prefix);
            }
        } else if at_our_metric {
            self.update_dest(prefix, |dest| dest.remove_kernel(metric));
            self.our_route_changed(prefix, Some(&route));
        }
    }

    /// Removes a route, or for IPv6 some of its next hops, from our copy after the
    /// kernel deleted it.
    pub fn observed_route_deleted(&mut self, route: &ObservedRoute) {
        if !route.ours {
            let deleted = KernelRouteInfo::from(route.clone());
            let is_ipv6 = matches!(route.prefix, IpNetwork::V6(_));
            self.update_dest(route.prefix, |dest| {
                dest.remove_kernel_route(&deleted)
                    || is_ipv6
                        && (dest.remove_ipv6_with_other_attrs(&deleted)
                            || dest.remove_nhs(&deleted))
            });
        }
        if Some(route.metric) != self.metric {
            return;
        }
        if route.ours {
            self.our_route_changed(route.prefix, None);
        } else {
            self.reconcile_prefix(route.prefix);
        }
    }

    /// The kernel sent an event about our route for `prefix`. `observed_route` is the
    /// route that was added, or None if it was deleted.
    fn our_route_changed(&mut self, prefix: IpNetwork, observed_route: Option<&ObservedRoute>) {
        if self.observed(&prefix).stale().is_some() {
            // We haven't written it since the start, so the event isn't late.
            self.update_observed_install(prefix, observed_route);
        } else {
            // The event can be about a route we have replaced since, so reconcile the
            // prefix.
            self.reconcile_prefix(prefix);
        }
    }

    /// Has `reconcile` write or delete our route for `prefix`, as we don't know whether
    /// the kernel still has it.
    fn reconcile_prefix(&mut self, prefix: IpNetwork) {
        if self.observed(&prefix).may_be_installed() {
            self.set_observed(&prefix, ObservedInstall::Unknown);
        }
        self.to_reconcile.insert(prefix);
    }

    /// Updates what we know of our route in the kernel. `observed_route` is the route
    /// the kernel reported for it, or None if it has none. Returns whether the kernel
    /// lost or changed ours without us knowing: an `Unknown` one waits to be written
    /// already. We ignore a prefix where we have none installed: a read finds those.
    fn update_observed_install(
        &mut self,
        prefix: IpNetwork,
        observed_route: Option<&ObservedRoute>,
    ) -> bool {
        let before = self.observed(&prefix);
        if !before.may_be_installed() {
            return false;
        }
        let was_stale = before.stale().is_some();
        let was_unknown = *before == ObservedInstall::Unknown;
        let observed = match observed_route {
            None => ObservedInstall::Missing,
            Some(route) if was_stale => ObservedInstall::Stale(Box::new(route.clone())),
            Some(route) => ObservedInstall::from(route),
        };
        self.set_observed(&prefix, observed);
        !was_stale && !was_unknown && !self.is_as_intended(&prefix)
    }

    /// Whether the kernel has the route we intend for `prefix`.
    fn is_as_intended(&self, prefix: &IpNetwork) -> bool {
        let intended = self.intended_route(prefix);
        intended.is_some_and(|route| self.observed(prefix).matches(&route))
    }

    /// Applies a fresh read of the kernel's routes. A route missing from a
    /// complete read is gone, but we keep one missing from an incomplete read.
    /// Returns the prefixes where the kernel had other routes than we thought.
    pub fn apply_snapshot(&mut self, snapshot: FibSnapshot) -> Vec<IpNetwork> {
        let FibSnapshot { routes, complete } = snapshot;
        let lost = self.get_lost_routes(&routes, complete);
        self.to_reconcile.extend(lost.iter().copied());
        let mut mismatched = lost;
        mismatched.extend(self.replace_other_routes(routes, complete));
        mismatched
    }

    /// Returns the prefixes of our routes that are missing or different in a
    /// read.
    fn get_lost_routes(&mut self, routes: &[ObservedRoute], complete: bool) -> Vec<IpNetwork> {
        let mut lost = Vec::new();
        let mut in_kernel = HashSet::new();
        for route in routes {
            if !route.ours || Some(route.metric) != self.metric {
                continue;
            }
            in_kernel.insert(route.prefix);
            if self.update_observed_install(route.prefix, Some(route)) {
                lost.push(route.prefix);
            }
        }
        if complete {
            for prefix in self.installed_prefixes() {
                if !in_kernel.contains(&prefix) && self.update_observed_install(prefix, None) {
                    lost.push(prefix);
                }
            }
        }
        lost
    }

    /// Replaces the routes that aren't ours with those in a read. Returns the
    /// prefixes where they were different.
    fn replace_other_routes(
        &mut self,
        routes: Vec<ObservedRoute>,
        complete: bool,
    ) -> Vec<IpNetwork> {
        let mut dests: HashMap<IpNetwork, Destination> = HashMap::new();
        for route in routes.into_iter().filter(|route| !route.ours) {
            let dest = dests.entry(route.prefix).or_default();
            dest.insert_kernel(KernelRouteInfo::from(route));
        }
        // Prefixes that aren't in the read.
        for prefix in self.prefixes(|dest| dest.kernel_routes().next().is_some()) {
            dests.entry(prefix).or_default();
        }

        let mut changed = Vec::new();
        for (prefix, mut read) in dests {
            self.update_dest(prefix, |known| {
                if !complete {
                    // After those in the read with its metric: they are current.
                    read.insert_missing(known);
                }
                if matches!(prefix, IpNetwork::V6(_)) {
                    read.keep_dead_nhs(known);
                }
                if !known.has_same_kernel_routes(&read) {
                    changed.push(prefix);
                }
                known.replace_kernel(read)
            });
        }
        changed
    }

    /// Changes the kernel's routes or our stale one for a prefix with `update`.
    /// Both return whether next hops may resolve differently. If the prefix
    /// becomes or stops being a connected subnet, our route has to be written.
    fn update_dest(&mut self, prefix: IpNetwork, update: impl FnOnce(&mut Destination) -> bool) {
        let ifaces = &self.ifaces;
        let (updated, connected_changed) = self.routes.update(prefix, |dest| {
            let was_connected = dest.is_connected(ifaces);
            let updated = update(dest);
            let changed = dest.has_our_route() && dest.is_connected(ifaces) != was_connected;
            (updated, changed)
        });
        if connected_changed {
            self.to_reconcile.insert(prefix);
        }
        if updated {
            self.kernel_routes_changed = true;
            self.to_resolve.extend(self.nhs.inside(&prefix));
        }
    }

    /// The kernel refused to write or delete our route for `prefix`.
    pub fn route_failed(&mut self, prefix: IpNetwork) {
        self.to_reconcile.failed(prefix);
    }

    /// We wrote our route for `prefix`. It took the place of any other at our metric.
    pub fn route_added(&mut self, prefix: &IpNetwork, observed: ObservedInstall) {
        self.set_observed(prefix, observed);
        if let Some(metric) = self.metric {
            self.update_dest(*prefix, |dest| dest.remove_kernel(metric));
        }
        self.set_install_err(prefix, None);
        self.to_reconcile.done(prefix);
    }

    /// The kernel no longer has our route for `prefix`.
    pub fn route_deleted(&mut self, prefix: &IpNetwork) {
        self.set_observed(prefix, ObservedInstall::Missing);
        // Deleted after a refused replace, the route still has to be written.
        if self.to_reconcile.has_failed(prefix) && self.intended_route(prefix).is_none() {
            self.to_reconcile.done(prefix);
        }
    }

    /// When the next backoff is over. None if nothing failed.
    pub fn next_due(&self) -> Option<Instant> {
        self.to_reconcile.next_due()
    }

    /// Our routes in the kernel that we don't intend anymore, and that cover one of
    /// `gateways`: withdrawn, without a next hop that resolves, for a connected
    /// subnet, or resolving through themselves. Linux refuses an IPv6 gateway behind
    /// another gateway, so these have to be deleted first.
    pub fn unintended_covering(
        &self,
        gateways: impl Iterator<Item = IpAddr>,
    ) -> HashSet<IpNetwork> {
        let gateways: HashSet<IpAddr> = gateways.filter(IpAddr::is_ipv6).collect();
        gateways
            .into_iter()
            .flat_map(|gateway| self.routes.covering(gateway))
            .filter(|(prefix, dest)| match dest.observed {
                ObservedInstall::Unknown | ObservedInstall::Installed(_) => {
                    dest.is_connected(&self.ifaces)
                        || self.route_nhs(prefix).is_none()
                        || self.resolves_itself(prefix)
                }
                ObservedInstall::Stale(_) => {
                    dest.is_connected(&self.ifaces) || self.resolves_itself(prefix)
                }
                ObservedInstall::Missing => false,
            })
            .map(|(prefix, _)| prefix)
            .collect()
    }

    /// The kernel's route `addr` goes through, skipping ours: longest match,
    /// then lowest metric.
    pub fn kernel_lookup(&self, addr: IpAddr) -> Option<ObservedRoute> {
        self.routes.kernel_lookup(addr)
    }

    /// Whether there are next hops to resolve, group events to take, or routes to
    /// write.
    pub fn has_work(&self) -> bool {
        !self.to_resolve.is_empty()
            || self.kernel_routes_changed
            || self.groups.has_changes()
            || self.needs_writing()
    }

    /// Whether there are routes to write to the kernel, or delete from it.
    pub fn needs_writing(&self) -> bool {
        self.to_reconcile.has_ready()
    }

    /// Decides what to write to the kernel for up to `max` prefixes. What the kernel
    /// refused is left out until its backoff is over, unless it changed.
    pub fn plan_route_changes(&mut self, max: usize) -> Vec<RouteWrite> {
        let prefixes = self.take_to_reconcile(max).into_iter();
        prefixes
            .filter_map(|prefix| self.reconcile_route(prefix))
            .collect()
    }

    /// Compares the route we intend for `prefix` with the one the kernel has. Returns
    /// what to write to make them the same, if anything.
    fn reconcile_route(&mut self, prefix: IpNetwork) -> Option<RouteWrite> {
        let write = self.route_write(prefix);
        match write {
            Some(RouteWrite::Add(_) | RouteWrite::Refused(..)) => {}
            Some(RouteWrite::Delete(_)) => self.set_install_err(&prefix, None),
            None => {
                let is_stale = self.observed(&prefix).stale().is_some();
                if is_stale && self.is_as_intended(&prefix) {
                    self.release_stale_route(&prefix);
                }
                self.set_install_err(&prefix, None);
                self.to_reconcile.done(&prefix);
            }
        }
        write
    }

    /// The write that makes the kernel's route for `prefix` the one we intend. None if
    /// it is already, or if a stale one stays until `delete_stale`.
    fn route_write(&self, prefix: IpNetwork) -> Option<RouteWrite> {
        let observed = self.observed(&prefix);
        if let Some(intended) = self.intended_route(&prefix) {
            return (!observed.matches(&intended)).then_some(RouteWrite::Add(intended));
        }
        if !self.is_connected(&prefix) {
            if self.resolves_itself(&prefix) {
                return Some(RouteWrite::Refused(prefix, KernelError::ResolvesItself));
            }
            if let Some(err) = self.group_error(&prefix) {
                return Some(RouteWrite::Refused(prefix, err.clone()));
            }
            if observed.stale().is_some() {
                return None;
            }
        }
        observed
            .may_be_installed()
            .then_some(RouteWrite::Delete(prefix))
    }

    /// Applies the new states of groups. Their selected routes have to be written,
    /// unless they use the group in the kernel already. If it has none, they have to
    /// be deleted, or fail.
    pub fn update_groups(&mut self, changes: Vec<GroupStateChange>) {
        for GroupStateChange { group, state } in changes {
            self.groups.set_state(&group, state);
            let assigned = self.groups.assigned_id(&group);
            let routes = self.groups.routes(&group).filter(|prefix| {
                self.routes.get(prefix).is_some_and(|dest| {
                    dest.selected().map(|(_, selected)| selected) == Some(&group)
                        && (assigned.is_none() || dest.observed.nh_group() != assigned)
                })
            });
            self.to_reconcile.extend(routes.copied());
        }
    }

    /// Whether the prefix is the subnet of an interface that is up.
    fn is_connected(&self, prefix: &IpNetwork) -> bool {
        let dest = self.routes.get(prefix);
        dest.is_some_and(|dest| dest.is_connected(&self.ifaces))
    }

    /// Why the kernel refused the group of our route for `prefix`.
    fn group_error(&self, prefix: &IpNetwork) -> Option<&KernelError> {
        let (_, group) = self.routes.get(prefix)?.selected()?;
        self.groups.error(group)
    }

    /// The kernel deleted these groups, and their routes too: both have to be
    /// written again.
    pub fn groups_lost(&mut self, lost_groups: Vec<LostGroup>) {
        let mut stale = Vec::new();
        if lost_groups.iter().any(|lost| lost.stale) {
            stale = self.prefixes(Destination::has_stale_route);
        }
        for LostGroup { id, groups, .. } in lost_groups {
            debug!(id = id.get(), "our next hop group is gone from the kernel");
            let lost: Vec<IpNetwork> = groups
                .iter()
                .flat_map(|group| self.groups.routes(group))
                .chain(&stale)
                .filter(|prefix| {
                    let dest = self.routes.get(prefix);
                    dest.is_some_and(|dest| dest.observed.nh_group() == Some(id))
                })
                .copied()
                .collect();
            for group in &groups {
                self.groups.set_state(group, GroupState::Unassigned);
            }
            for prefix in lost {
                self.set_observed(&prefix, ObservedInstall::Missing);
                self.to_reconcile.insert(prefix);
            }
        }
    }

    /// Takes up to `max` of the prefixes to reconcile.
    pub(super) fn take_to_reconcile(&mut self, max: usize) -> Vec<IpNetwork> {
        self.to_reconcile.take(max)
    }

    /// Our route for `prefix` in the kernel.
    pub fn observed(&self, prefix: &IpNetwork) -> &ObservedInstall {
        match self.routes.get(prefix) {
            Some(dest) => &dest.observed,
            None => &ObservedInstall::Missing,
        }
    }

    pub fn set_observed(&mut self, prefix: &IpNetwork, observed: ObservedInstall) {
        if self.routes.get(prefix).is_some() {
            self.update_observed(*prefix, observed);
        }
    }

    fn update_observed(&mut self, prefix: IpNetwork, observed: ObservedInstall) {
        let before = self.observed(&prefix);
        let old_group = before.nh_group();
        let nh_group = observed.nh_group();
        if old_group != nh_group {
            if let Some(id) = nh_group {
                self.groups.mark_used(id);
            }
            if let Some(id) = old_group {
                self.groups.mark_unused(id);
            }
        }
        self.update_dest(prefix, |dest| {
            // Next hops resolve through a stale route.
            let changed = dest.observed.stale() != observed.stale();
            dest.observed = observed;
            changed
        });
    }

    /// Why the kernel refused our route for `prefix`, or that it resolves through itself.
    /// None if neither.
    pub fn install_err(&self, prefix: &IpNetwork) -> Option<&KernelError> {
        self.routes.get(prefix)?.install_err.as_ref()
    }

    /// Sets the error that `install_err` returns.
    pub fn set_install_err(&mut self, prefix: &IpNetwork, err: Option<KernelError>) {
        let Some(dest) = self.routes.get(prefix) else {
            return;
        };
        if dest.install_err == err {
            return;
        }
        self.update_dest(*prefix, |dest| {
            // Next hops don't resolve through a refused route.
            let changed = dest.is_refused() != err.is_some();
            dest.install_err = err;
            changed
        });
    }

    /// The route we intend for `prefix`. None if there is no route, nothing
    /// resolves, it resolves through itself, the kernel refused its group, or the
    /// prefix is a connected subnet.
    pub fn intended_route(&self, prefix: &IpNetwork) -> Option<IntendedRoute> {
        if self.is_connected(prefix) || self.resolves_itself(prefix) {
            return None;
        }
        let (_, group) = self.routes.get(prefix)?.selected()?;
        let nhs = match self.nh_mode() {
            NhMode::Group => IntendedNhs::Group(self.groups.assigned_id(group)?),
            NhMode::Inline => IntendedNhs::Inline(self.route_nhs(prefix)?),
        };
        Some(IntendedRoute {
            prefix: *prefix,
            nhs,
        })
    }

    /// The gateways our route for `prefix` goes through. None if there is no
    /// route or nothing resolves.
    pub fn route_nhs(&self, prefix: &IpNetwork) -> Option<Vec<IntendedNh>> {
        let (_, group) = self.routes.get(prefix)?.selected()?;
        Some(resolve_group(&self.nhs, group)?.into_nhs())
    }

    /// Whether one of the gateways of our route for `prefix` would be reached
    /// through the route itself (RFC 4271 Section 9.1.2.1).
    fn resolves_itself(&self, prefix: &IpNetwork) -> bool {
        let selected = self.routes.get(prefix).and_then(Destination::selected);
        selected.is_some_and(|(_, group)| {
            group
                .nhs
                .keys()
                .filter_map(|nh| self.nhs.resolved(nh)?.gateways())
                .flat_map(BTreeMap::keys)
                .any(|gateway| self.is_best_to(prefix, gateway))
        })
    }

    /// Whether the kernel would use our route for `prefix` to reach `gateway`.
    fn is_best_to(&self, prefix: &IpNetwork, gateway: &Gateway) -> bool {
        if !needs_route(gateway) || !prefix.contains(&IpNetwork::host(gateway.addr)) {
            return false;
        }
        // With no other route to the gateway, the kernel decides.
        self.kernel_lookup(gateway.addr).is_some_and(|other| {
            let (our_len, other_len) = (prefix.prefix_len(), other.prefix.prefix_len());
            let wins_tie = self.metric.is_some_and(|metric| metric <= other.metric);
            our_len > other_len || (our_len == other_len && wins_tie)
        })
    }

    /// How many prefixes with a route there are, ours or the kernel's.
    pub fn route_count(&self) -> RouteCount {
        self.routes.count()
    }

    /// How many routes the kernel has from us.
    pub fn installed_count(&self) -> usize {
        self.routes
            .iter()
            .filter(|(_, dest)| dest.observed.may_be_installed())
            .count()
    }

    /// Prefixes of the routes the kernel has from us.
    pub fn installed_prefixes(&self) -> Vec<IpNetwork> {
        self.prefixes(|dest| dest.observed.may_be_installed())
    }

    /// Every prefix with a route, ours or the kernel's.
    pub fn all_prefixes(&self) -> Vec<IpNetwork> {
        self.prefixes(|_| true)
    }

    /// Every next hop in use.
    pub fn nh_infos(&self) -> Vec<NhInfo> {
        self.nhs.infos()
    }

    /// The routes for `prefix`: ours, our stale one, then the kernel's by
    /// metric.
    pub fn route_infos(&self, prefix: &IpNetwork) -> Vec<RouteInfo> {
        let Some(dest) = self.routes.get(prefix) else {
            return Vec::new();
        };
        let mut infos = Vec::new();
        if let Some((metric, (protocol, group))) = self.metric.zip(dest.selected()) {
            let nhs = self.route_nhs(prefix).unwrap_or_default();
            let gateways: Vec<ObservedNh> = nhs.iter().map(ObservedNh::from).collect();
            let state = if self.to_reconcile.is_ready(prefix) {
                RouteState::Pending
            } else {
                self.route_state(dest, group, !gateways.is_empty())
            };
            infos.push(RouteInfo {
                prefix: *prefix,
                protocol: Some(protocol),
                metric,
                kind: ObservedRouteKind::Unicast,
                nhs: group.nhs.keys().copied().collect(),
                gateways,
                state,
            });
        }
        let in_kernel = |metric, kind, gateways: Vec<ObservedNh>, state| RouteInfo {
            prefix: *prefix,
            protocol: None,
            metric,
            kind,
            nhs: Vec::new(),
            gateways,
            state,
        };
        if let Some(stale) = dest.observed.stale() {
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
    fn route_state(&self, dest: &Destination, group: &NhGroup, reachable: bool) -> RouteState {
        if let Some(err) = &dest.install_err {
            return RouteState::Failed(err.clone());
        }
        if dest.observed.may_be_installed() && !dest.has_stale_route() {
            return RouteState::Installed;
        }
        if dest.is_connected(&self.ifaces) {
            return RouteState::Skipped;
        }
        let mut blackhole = false;
        for nh in group.nhs.keys() {
            match self.nhs.resolved(nh) {
                None => return RouteState::Pending,
                Some(ResolvedNh::Blackhole { .. }) => blackhole = true,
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
fn resolve_group(nhs: &NhTable, group: &NhGroup) -> Option<ResolvedGroup> {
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

/// Whether the kernel looks up a route to reach `gateway`.
fn needs_route(gateway: &Gateway) -> bool {
    let link_local = match gateway.addr {
        IpAddr::V4(_) => false,
        IpAddr::V6(addr) => addr.is_unicast_link_local(),
    };
    !gateway.onlink && !link_local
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
        AddrChange, KernelError, LinkChange, NhObjectId, ObservedNh, ObservedNhState,
        ObservedRouteKind, Via,
    };
    use crate::krib::{IfaceInfo, MemoryKernel, NhState};
    use crate::net::{Ipv4Net, Prefix};
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use tokio::time::advance;
    use AddrChange::{Ipv4Added, NoIpv4Left};
    use IfaceChange::{Addr, Link};
    use LinkChange::{CarrierDown, CarrierUp, Deleted, Down, Up};
    use ObservedNhState::{Dead, Live, NoCarrier};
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
                .map(|gateway| (Nh::Direct(gateway.parse().unwrap()), Weight::ONE))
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
            Nh::Direct(gateway.parse().unwrap()),
            Weight::new(weight).unwrap(),
        );
        route
    }

    /// The selected route, as its protocol gave it.
    fn selected(route_mgr: &RouteManager, prefix: &str) -> Option<ProtocolRoute> {
        let prefix = net(prefix);
        let (protocol, group) = route_mgr.routes.get(&prefix)?.selected()?;
        Some(ProtocolRoute {
            protocol,
            prefix,
            nhs: group.nhs.clone(),
        })
    }

    /// Applies a complete read of the kernel's routes.
    fn read_all(route_mgr: &mut RouteManager, routes: Vec<ObservedRoute>) {
        let snapshot = FibSnapshot {
            routes,
            complete: true,
        };
        route_mgr.apply_snapshot(snapshot);
    }

    /// A route manager with interfaces 1 and 2 up, and 192.0.2.0/24 on 1.
    fn route_mgr() -> RouteManager {
        let mut route_mgr = RouteManager::new(Some(20), NhMode::Inline);
        route_mgr.replace_ifaces(up_ifaces([1, 2]));
        route_mgr.observed_route_added(kernel_route("192.0.2.0/24", 0, None, 1));
        route_mgr.resolve_nhs();
        route_mgr
    }

    fn up_ifaces(indexes: impl IntoIterator<Item = u32>) -> IfaceTable {
        let ifaces = indexes.into_iter().map(|index| IfaceInfo {
            index: iface_index(index),
            name: format!("eth{}", index),
            addrs: Vec::new(),
            up: true,
        });
        IfaceTable::from(ifaces.collect::<Vec<_>>())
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
            nhs: vec![ObservedNh::new(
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
    fn our_route(route_mgr: &RouteManager, prefix: &str) -> ObservedRoute {
        ObservedRoute::from_intended(&route_mgr.intended_route(&net(prefix)).unwrap(), 20)
    }

    fn recursive(addr: &str) -> Nh {
        Nh::Recursive(addr.parse().unwrap())
    }

    /// Prefixes to write, once next hops are resolved.
    fn take_to_reconcile(route_mgr: &mut RouteManager) -> Vec<String> {
        route_mgr.resolve_nhs();
        let to_write = route_mgr.take_to_reconcile(usize::MAX);
        let mut to_write: Vec<String> = to_write.iter().map(IpNetwork::to_string).collect();
        to_write.sort();
        to_write
    }

    /// Asserts that the links are exactly those the routes call for, and
    /// that every next hop has the result a fresh resolve gives.
    fn assert_consistent(route_mgr: &RouteManager, context: &str) {
        let mut group_routes: HashMap<Arc<NhGroup>, HashSet<IpNetwork>> = HashMap::new();
        for (prefix, dest) in route_mgr.routes.iter() {
            for (_, group) in dest.protocol_routes() {
                let routes = group_routes.entry(Arc::clone(group)).or_default();
                routes.insert(prefix);
            }
        }
        let kept: HashMap<Arc<NhGroup>, HashSet<IpNetwork>> = route_mgr
            .groups
            .iter()
            .map(|(group, routes)| (Arc::clone(group), routes.clone()))
            .collect();
        assert_eq!(kept, group_routes, "{}", context);
        route_mgr.routes.assert_consistent(context);

        route_mgr
            .nhs
            .assert_consistent(group_routes.keys(), context);
        for nh in route_mgr.nhs.iter() {
            let mut resolver = Resolver::new(&route_mgr.routes, &route_mgr.ifaces);
            assert_eq!(
                route_mgr.nhs.resolved(nh),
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
            let mut route_mgr = route_mgr();
            for (step, (changes, expected)) in case.steps.into_iter().enumerate() {
                route_mgr.apply_changes(changes);
                let expected: Vec<IpNetwork> = expected.into_iter().map(net).collect();
                assert_eq!(
                    route_mgr.take_to_reconcile(usize::MAX),
                    expected,
                    "{} step {}",
                    case.name,
                    step
                );
            }
            for (prefix, expected) in case.selected {
                assert_eq!(
                    selected(&route_mgr, prefix),
                    expected,
                    "{} {}",
                    case.name,
                    prefix
                );
            }
        }
    }

    #[test]
    fn test_remove_protocol() {
        let mut route_mgr = route_mgr();
        route_mgr.apply_changes(vec![
            set(Bgp, "10.0.0.0/24", "192.0.2.1"),
            set(Bgp, "10.0.1.0/24", "192.0.2.1"),
            set(Bgp, "2001:db8::/32", "2001:db8:1::1"),
        ]);
        route_mgr.take_to_reconcile(usize::MAX);

        route_mgr.remove_protocol(Bgp);
        let mut to_write = route_mgr.take_to_reconcile(usize::MAX);
        to_write.sort_by_key(|prefix| prefix.to_string());
        assert_eq!(
            to_write,
            vec![net("10.0.0.0/24"), net("10.0.1.0/24"), net("2001:db8::/32")]
        );
        for prefix in ["10.0.0.0/24", "10.0.1.0/24", "2001:db8::/32"] {
            assert_eq!(selected(&route_mgr, prefix), None, "{}", prefix);
        }
        route_mgr.remove_protocol(Bgp);
        assert!(!route_mgr.needs_writing());
    }

    /// We write only if the kernel has another route than we intend.
    #[test]
    fn test_reconcile_route() {
        let prefix = "10.0.0.0/24";
        let ours = |gateway| ObservedRoute {
            ours: true,
            ..kernel_route(prefix, 20, Some(gateway), 1)
        };
        let inline = |gateway| ObservedInstall::from(&ours(gateway));
        let stale = |gateway| ObservedInstall::Stale(Box::new(ours(gateway)));
        let missing = ObservedInstall::Missing;
        // (name, our route in the kernel, write if we intend one via 192.0.2.1,
        // write if we intend none)
        let cases = [
            ("missing", missing, Some("add"), None),
            (
                "unknown",
                ObservedInstall::Unknown,
                Some("add"),
                Some("delete"),
            ),
            ("same", inline("192.0.2.1"), None, Some("delete")),
            (
                "other gateway",
                inline("192.0.2.9"),
                Some("add"),
                Some("delete"),
            ),
            ("stale, same", stale("192.0.2.1"), None, None),
            (
                "stale, other gateway",
                stale("192.0.2.9"),
                Some("add"),
                None,
            ),
        ];
        for (name, observed, with_route, without_route) in cases {
            for (has_route, expected) in [(true, with_route), (false, without_route)] {
                let mut route_mgr = route_mgr();
                if has_route {
                    route_mgr.apply_changes(vec![set(Bgp, prefix, "192.0.2.1")]);
                    route_mgr.resolve_nhs();
                }
                route_mgr.update_observed(net(prefix), observed.clone());
                route_mgr.set_install_err(&net(prefix), Some(KernelError::Unreachable));
                let write = route_mgr
                    .reconcile_route(net(prefix))
                    .map(|write| match write {
                        RouteWrite::Add(_) => "add",
                        RouteWrite::Delete(_) => "delete",
                        RouteWrite::Refused(..) => "refused",
                    });
                assert_eq!(write, expected, "{}, has route: {}", name, has_route);

                // An add keeps the last error until the kernel accepts it.
                let has_err = route_mgr.install_err(&net(prefix)).is_some();
                assert_eq!(has_err, expected == Some("add"), "{}", name);
                // A stale route that we intend is like any other of ours.
                let is_stale = route_mgr.observed(&net(prefix)).stale().is_some();
                let stays_stale = observed.stale().is_some() && expected.is_some() == has_route;
                assert_eq!(is_stale, stays_stale, "{}, has route: {}", name, has_route);
            }
        }
    }

    #[test]
    fn test_observed() {
        let prefix = net("10.0.0.0/24");
        let mut route_mgr = route_mgr();
        route_mgr.apply_changes(vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")]);
        route_mgr.set_observed(&prefix, ObservedInstall::Unknown);
        assert_eq!(route_mgr.installed_prefixes(), vec![prefix]);

        // The destination stays while the kernel still has the route.
        route_mgr.apply_changes(vec![remove(Bgp, "10.0.0.0/24")]);
        assert_eq!(selected(&route_mgr, "10.0.0.0/24"), None);
        assert!(route_mgr.observed(&prefix).may_be_installed());

        route_mgr.set_observed(&prefix, ObservedInstall::Missing);
        assert!(route_mgr.routes.get(&prefix).is_none());
        assert!(route_mgr.installed_prefixes().is_empty());
    }

    #[test]
    fn test_nh_groups() {
        let mut route_mgr = route_mgr();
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
            route_mgr.apply_changes(changes);
            assert_eq!(take_to_reconcile(&mut route_mgr), to_write, "{}", name);
            assert_eq!(route_mgr.groups.len(), groups, "{}", name);
            assert_eq!(route_mgr.nhs.len(), nhs, "{}", name);
            assert_consistent(&route_mgr, name);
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
        let mut route_mgr = route_mgr();
        route_mgr.observed_route_added(igp("192.0.2.1"));
        route_mgr.apply_changes(vec![
            via("10.0.0.0/24", "10.255.0.1"),
            via("10.5.0.0/16", "10.255.0.1"),
            via("20.0.0.0/24", "10.5.0.1"),
            via("30.0.0.0/24", "192.0.2.7"),
        ]);
        assert_eq!(take_to_reconcile(&mut route_mgr).len(), 4);

        type Change = Box<dyn Fn(&mut RouteManager)>;
        let through_igp = vec!["10.0.0.0/24", "10.5.0.0/16", "20.0.0.0/24"];
        // (name, what changes, prefixes to write)
        let steps: Vec<(&str, Change, Vec<&str>)> = vec![
            (
                "the IGP's gateway moves",
                Box::new(move |route_mgr| {
                    route_mgr.observed_route_replaced(igp("192.0.2.9"));
                }),
                through_igp.clone(),
            ),
            (
                "the same route again",
                Box::new(move |route_mgr| {
                    route_mgr.observed_route_added(igp("192.0.2.9"));
                }),
                vec![],
            ),
            (
                "a route that covers no next hop",
                Box::new(|route_mgr| {
                    route_mgr.observed_route_added(kernel_route(
                        "10.9.0.0/16",
                        0,
                        Some("192.0.2.1"),
                        1,
                    ));
                }),
                vec![],
            ),
            (
                "the kernel refuses our route that covers a next hop",
                Box::new(move |route_mgr| {
                    route_mgr.set_install_err(&net("10.5.0.0/16"), Some(KernelError::Unreachable))
                }),
                vec!["20.0.0.0/24"],
            ),
            (
                "the kernel accepts it",
                Box::new(|route_mgr| route_mgr.set_install_err(&net("10.5.0.0/16"), None)),
                vec!["20.0.0.0/24"],
            ),
            (
                "the interface goes down",
                Box::new(|route_mgr| route_mgr.replace_ifaces(up_ifaces([2]))),
                vec!["10.0.0.0/24", "10.5.0.0/16", "20.0.0.0/24", "30.0.0.0/24"],
            ),
            (
                "the interface comes back up",
                Box::new(|route_mgr| route_mgr.replace_ifaces(up_ifaces([1, 2]))),
                vec!["10.0.0.0/24", "10.5.0.0/16", "20.0.0.0/24", "30.0.0.0/24"],
            ),
            (
                "the IGP route goes",
                Box::new(move |route_mgr| {
                    route_mgr.observed_route_deleted(&igp("192.0.2.9"));
                }),
                through_igp,
            ),
        ];
        for (name, change, expected) in steps {
            change(&mut route_mgr);
            assert_eq!(take_to_reconcile(&mut route_mgr), expected, "{}", name);
            assert_consistent(&route_mgr, name);
        }
    }

    #[test]
    fn test_our_route_in_the_kernel() {
        let prefix = "10.0.0.0/24";
        let other = |metric| kernel_route(prefix, metric, Some("192.0.2.9"), 1);
        type Change = Box<dyn Fn(&mut RouteManager)>;
        // (name, what the kernel does, whether we write again, whether it has ours)
        let cases: Vec<(&str, Change, bool, bool)> = vec![
            (
                "same metric, another program's route",
                Box::new(move |route_mgr| {
                    route_mgr.observed_route_added(other(20));
                }),
                true,
                true,
            ),
            (
                "another metric",
                Box::new(move |route_mgr| {
                    route_mgr.observed_route_added(other(0));
                }),
                false,
                true,
            ),
            (
                "ours with another gateway",
                Box::new(move |route_mgr| {
                    route_mgr.observed_route_added(ObservedRoute {
                        ours: true,
                        ..other(20)
                    });
                }),
                true,
                true,
            ),
            (
                "ours deleted",
                Box::new(move |route_mgr| {
                    route_mgr.observed_route_deleted(&our_route(route_mgr, prefix));
                }),
                true,
                true,
            ),
            (
                "a fresh read has ours",
                Box::new(move |route_mgr| {
                    let route = our_route(route_mgr, prefix);
                    read_all(route_mgr, vec![route])
                }),
                false,
                true,
            ),
            (
                "a fresh read has another program's route in its place",
                Box::new(move |route_mgr| read_all(route_mgr, vec![other(20)])),
                true,
                false,
            ),
            (
                "a fresh read misses it",
                Box::new(|route_mgr| read_all(route_mgr, vec![])),
                true,
                false,
            ),
        ];
        for (name, change, written, has_ours) in cases {
            let mut route_mgr = route_mgr();
            route_mgr.apply_changes(vec![set(Bgp, prefix, "192.0.2.1")]);
            take_to_reconcile(&mut route_mgr);
            let ours = ObservedInstall::from(&our_route(&route_mgr, prefix));
            route_mgr.set_observed(&net(prefix), ours);

            change(&mut route_mgr);
            assert_eq!(route_mgr.needs_writing(), written, "{}", name);
            let observed = route_mgr.observed(&net(prefix));
            assert_eq!(observed.may_be_installed(), has_ours, "{}", name);

            // Ours replaces any other route at our metric.
            let ours = ObservedInstall::from(&our_route(&route_mgr, prefix));
            route_mgr.route_added(&net(prefix), ours);
            route_mgr.resolve_nhs();
            let routes = route_mgr
                .routes
                .get(&net(prefix))
                .unwrap()
                .routes_to_resolve();
            let at_our_metric = routes.filter(|route| route.metric() == 20);
            assert_eq!(at_our_metric.count(), 1, "{}", name);
            assert_consistent(&route_mgr, name);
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
        let gateway_of = |route_mgr: &mut RouteManager| {
            route_mgr.resolve_nhs();
            let resolved = route_mgr.nhs.resolved(&nh).unwrap();
            let gateways = resolved.gateways().into_iter().flatten();
            let mut addrs = gateways.map(|(gateway, _)| gateway.addr.to_string());
            addrs.next()
        };
        let first = Some("192.0.2.1".to_string());
        let second = Some("192.0.2.2".to_string());

        let mut route_mgr = RouteManager::new(Some(20), NhMode::Inline);
        route_mgr.replace_ifaces(up_ifaces([2]));
        route_mgr.track_nhs(&[nh]);
        route_mgr.add_stale_routes(vec![stale("192.0.2.1")]);
        assert_eq!(gateway_of(&mut route_mgr), first);
        assert_consistent(&route_mgr, "kept");

        // A fresh read, without and with a change.
        read_all(&mut route_mgr, vec![stale("192.0.2.1")]);
        assert_eq!(gateway_of(&mut route_mgr), first);
        read_all(&mut route_mgr, vec![stale("192.0.2.2")]);
        assert_eq!(gateway_of(&mut route_mgr), second);
        assert_consistent(&route_mgr, "changed");

        route_mgr.replace_ifaces(up_ifaces([]));
        assert_eq!(gateway_of(&mut route_mgr), None);
        route_mgr.replace_ifaces(up_ifaces([2]));
        assert_eq!(gateway_of(&mut route_mgr), second);

        // A protocol's route takes its place, until it is removed.
        let prefix = net("10.255.0.0/24");
        let protocol = RouteProtocol::Bgp;
        let nhs = BTreeMap::from([(nh, Weight::ONE)]);
        route_mgr.apply_changes(vec![KribChange::Set(ProtocolRoute {
            protocol,
            prefix,
            nhs,
        })]);
        assert_eq!(gateway_of(&mut route_mgr), None);
        assert_consistent(&route_mgr, "sent again");
        route_mgr.apply_changes(vec![KribChange::Remove(protocol, prefix)]);
        assert_eq!(gateway_of(&mut route_mgr), second);
        assert_eq!(route_mgr.delete_stale(), 1);
        assert_eq!(gateway_of(&mut route_mgr), None);
        assert_consistent(&route_mgr, "deleted");
    }

    /// The gateways of our route for `prefix`, and their interfaces.
    fn gateways(route_mgr: &RouteManager, prefix: &str) -> Vec<(String, u32)> {
        let nhs = route_mgr.route_nhs(&net(prefix)).into_iter().flatten();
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
            let mut route_mgr = route_mgr();
            read_all(&mut route_mgr, vec![on(1), on(2)]);
            route_mgr.replace_ifaces(up_ifaces(up));
            route_mgr.apply_changes(vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")]);
            route_mgr.resolve_nhs();
            let expected: Vec<_> = expected
                .map(|ifindex| ("192.0.2.1".to_string(), ifindex))
                .into_iter()
                .collect();
            assert_eq!(gateways(&route_mgr, "10.0.0.0/24"), expected, "{}", name);
            assert_consistent(&route_mgr, name);
        }
    }

    #[test]
    fn test_connected_subnet_on_two_ifaces() {
        let subnet = "10.5.0.0/16";
        let on = |ifindex| kernel_route(subnet, 256, None, ifindex);
        let mut route_mgr = route_mgr();
        route_mgr.apply_changes(vec![
            set(Bgp, subnet, "192.0.2.5"),
            KribChange::Set(ProtocolRoute {
                protocol: Bgp,
                prefix: net("20.0.0.0/24"),
                nhs: BTreeMap::from([(recursive("10.5.0.1"), Weight::ONE)]),
            }),
        ]);
        take_to_reconcile(&mut route_mgr);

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
            read_all(&mut route_mgr, kernel_routes);
            assert_eq!(take_to_reconcile(&mut route_mgr), to_write, "{}", name);
            for (prefix, expected) in [(subnet, subnet_gateway), ("20.0.0.0/24", inside_gateway)] {
                let expected: Vec<_> = expected
                    .map(|(addr, ifindex)| (addr.to_string(), ifindex))
                    .into_iter()
                    .collect();
                let written = match route_mgr.intended_route(&net(prefix)) {
                    Some(_) => gateways(&route_mgr, prefix),
                    None => Vec::new(),
                };
                assert_eq!(written, expected, "{} {}", name, prefix);
            }
            assert_consistent(&route_mgr, name);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_refused_route_is_not_used_while_retried() {
        let refused = net("10.5.0.0/16");
        let kernel_routes = || {
            vec![
                kernel_route("192.0.2.0/24", 0, None, 1),
                kernel_route("10.0.0.0/8", 0, Some("192.0.2.254"), 1),
            ]
        };
        let mut route_mgr = route_mgr();
        read_all(&mut route_mgr, kernel_routes());
        route_mgr.apply_changes(vec![
            set(Bgp, "10.5.0.0/16", "192.0.2.5"),
            KribChange::Set(ProtocolRoute {
                protocol: Bgp,
                prefix: net("20.0.0.0/24"),
                nhs: BTreeMap::from([(recursive("10.5.0.1"), Weight::ONE)]),
            }),
        ]);
        take_to_reconcile(&mut route_mgr);
        route_mgr.set_install_err(&refused, Some(KernelError::Unreachable));
        route_mgr.route_failed(refused);
        take_to_reconcile(&mut route_mgr);
        let broader = vec![("192.0.2.254".to_string(), 1)];
        assert_eq!(gateways(&route_mgr, "20.0.0.0/24"), broader);

        assert!(!route_mgr.has_work());
        advance(Duration::from_secs(1)).await;
        assert!(route_mgr.has_work());
        assert_eq!(take_to_reconcile(&mut route_mgr), vec!["10.5.0.0/16"]);
        assert_eq!(gateways(&route_mgr, "20.0.0.0/24"), broader);

        route_mgr.set_install_err(&refused, None);
        assert_eq!(take_to_reconcile(&mut route_mgr), vec!["20.0.0.0/24"]);
        let through_it = vec![("192.0.2.5".to_string(), 1)];
        assert_eq!(gateways(&route_mgr, "20.0.0.0/24"), through_it);
    }

    /// Gateways and interfaces of others' routes for a prefix, one list per
    /// route.
    fn gateways_per_route(route_mgr: &RouteManager, prefix: &str) -> Vec<Vec<(String, u32)>> {
        let infos = route_mgr.route_infos(&net(prefix)).into_iter();
        let via = |nh: &ObservedNh| match nh.via {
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
            let mut route_mgr = route_mgr();
            route_mgr.observed_route_added(ObservedRoute {
                nh_id: NhObjectId::new(by_id.into()),
                ..multipath_route(prefix, gateways_of_route)
            });
            for (step, (ifindex, change, expected)) in steps.into_iter().enumerate() {
                route_mgr.update_route_nhs::<MemoryKernel>(iface_index(ifindex), change);
                route_mgr.resolve_nhs();
                let context = format!("{} by id {} step {} {:?}", prefix, by_id, step, change);
                let found: Vec<Vec<u32>> = gateways_per_route(&route_mgr, prefix)
                    .iter()
                    .map(|nhs| nhs.iter().map(|(_, ifindex)| *ifindex).collect())
                    .collect();
                let expected: Vec<Vec<u32>> = expected.into_iter().collect();
                assert_eq!(found, expected, "{}", context);
                assert_consistent(&route_mgr, &context);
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
        type Step = (u32, IfaceChange, Option<Vec<ObservedNhState>>);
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
                let mut route_mgr = route_mgr();
                route_mgr.observed_route_added(multipath_route(prefix, gateways));
                for (step, (ifindex, change, expected)) in steps.iter().enumerate() {
                    route_mgr.update_route_nhs::<MemoryKernel>(iface_index(*ifindex), *change);
                    let dest = route_mgr.routes.get(&net(prefix));
                    let info = dest.and_then(|dest| dest.kernel_infos().next());
                    let found: Option<Vec<ObservedNhState>> =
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
        let route = |nhs: &[&ObservedNh]| ObservedRoute {
            nhs: nhs.iter().map(|&nh| nh.clone()).collect(),
            ..kernel_route(PREFIX, 100, Some("fe80::1"), 1)
        };
        let [nh1, nh2, nh3] = [nh("fe80::1", 1), nh("fe80::2", 2), nh("fe80::3", 2)];
        let vias = |nhs: &[&ObservedNh]| -> Vec<Vec<(String, u32)>> {
            let nhs = nhs.iter().map(|nh| match nh.via {
                Via::Gateway(gateway) => (gateway.addr.to_string(), gateway.ifindex.get()),
                Via::Iface(_) => unreachable!(),
            });
            let mut nhs: Vec<_> = nhs.collect();
            nhs.sort();
            vec![nhs]
        };
        let dead = |nh: &ObservedNh| ObservedNh {
            state: Dead,
            ..nh.clone()
        };
        let mut route_mgr = route_mgr();
        route_mgr.observed_route_added(route(&[&nh1]));
        // The new one comes first.
        route_mgr.observed_route_added(route(&[&nh2, &nh1]));
        assert_eq!(gateways_per_route(&route_mgr, PREFIX), vias(&[&nh1, &nh2]));
        // Interface 2 goes down, then another next hop is added.
        route_mgr.update_route_nhs::<MemoryKernel>(iface_index(2), Link(Down));
        route_mgr.observed_route_added(route(&[&nh("fe80::4", 1), &nh1]));
        route_mgr.update_route_nhs::<MemoryKernel>(iface_index(2), Link(Up));
        assert_eq!(
            gateways_per_route(&route_mgr, PREFIX),
            vias(&[&nh1, &nh("fe80::4", 1), &nh2])
        );
        route_mgr.observed_route_deleted(&route(&[&nh("fe80::4", 1)]));
        route_mgr.observed_route_added(route(&[&nh3, &nh1, &nh2]));
        assert_eq!(
            gateways_per_route(&route_mgr, PREFIX),
            vias(&[&nh1, &nh2, &nh3])
        );
        // Not one we know.
        route_mgr.observed_route_deleted(&route(&[&nh("fe80::9", 1)]));
        route_mgr.observed_route_deleted(&route(&[&nh2]));
        assert_eq!(gateways_per_route(&route_mgr, PREFIX), vias(&[&nh1, &nh3]));
        // Deleted while its interface is down, so it doesn't come back.
        route_mgr.update_route_nhs::<MemoryKernel>(iface_index(2), Link(Down));
        route_mgr.observed_route_deleted(&route(&[&dead(&nh3)]));
        route_mgr.update_route_nhs::<MemoryKernel>(iface_index(2), Link(Up));
        assert_eq!(gateways_per_route(&route_mgr, PREFIX), vias(&[&nh1]));
        // Only a dead one is left. The route stays, but no lookup uses it.
        route_mgr.observed_route_added(route(&[&nh1, &nh2]));
        route_mgr.update_route_nhs::<MemoryKernel>(iface_index(2), Link(Down));
        route_mgr.observed_route_deleted(&route(&[&nh1]));
        assert_eq!(
            route_mgr.kernel_lookup("2001:db8::1".parse().unwrap()),
            None
        );
        route_mgr.update_route_nhs::<MemoryKernel>(iface_index(2), Link(Up));
        assert_eq!(gateways_per_route(&route_mgr, PREFIX), vias(&[&nh2]));
        route_mgr.observed_route_added(route(&[&nh1, &nh2]));
        route_mgr.update_route_nhs::<MemoryKernel>(iface_index(2), Link(Down));
        route_mgr.observed_route_deleted(&route(&[&nh1]));
        route_mgr.observed_route_added(route(&[&nh1]));
        assert_eq!(gateways_per_route(&route_mgr, PREFIX), vias(&[&nh1]));
        route_mgr.update_route_nhs::<MemoryKernel>(iface_index(2), Link(Deleted));
        route_mgr.observed_route_deleted(&route(&[&nh1]));
        assert_eq!(route_mgr.route_infos(&net(PREFIX)), []);
        assert_consistent(&route_mgr, "deleted");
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
            let mut route_mgr = route_mgr();
            for route in routes {
                route_mgr
                    .routes
                    .update(route.prefix, |dest| dest.insert(Route::from(route)));
            }
            route_mgr.observed_route_deleted(&deleted);
            let infos = route_mgr.route_infos(&deleted.prefix);
            assert_eq!(infos.len(), left, "{}", name);
        }
    }

    /// Random changes on a few overlapping prefixes, with many loops: after
    /// each, what we kept must be what a fresh resolve of everything gives.
    #[test]
    fn test_random_changes_stay_consistent() {
        let mut random = StdRng::seed_from_u64(1);
        let mut route_mgr = route_mgr();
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
                1 => Nh::Direct("192.0.2.2".parse().unwrap()),
                2 => {
                    let ifindex = iface_index(random.gen_range(1..3));
                    Nh::LinkLocal("fe80::2".parse().unwrap(), ifindex)
                }
                3 => Nh::Direct(addr),
                _ => Nh::Recursive(addr),
            }
        };
        // What a protocol that tracks next hops knows.
        let mut tracked: HashMap<Nh, NhState> = HashMap::new();
        for step in 0..20_000 {
            let prefix = prefix(&mut random);
            match random.gen_range(0..11) {
                10 => {
                    let nh = random_nh(&mut random);
                    if tracked.remove(&nh).is_some() {
                        route_mgr.untrack_nhs(&[nh]);
                    } else {
                        tracked.insert(nh, NhState::Unreachable);
                        for NhUpdate { nh, state } in route_mgr.track_nhs(&[nh]) {
                            assert!(tracked.insert(nh, state).is_some(), "step {}", step);
                        }
                    }
                }
                0..=3 => {
                    let count = random.gen_range(1..4);
                    let nhs = (0..count).map(|_| {
                        let weight = Weight::new(random.gen_range(1..4)).unwrap();
                        (random_nh(&mut random), weight)
                    });
                    route_mgr.apply_changes(vec![KribChange::Set(ProtocolRoute {
                        protocol: Bgp,
                        prefix,
                        nhs: nhs.collect(),
                    })]);
                }
                4 => route_mgr.apply_changes(vec![KribChange::Remove(Bgp, prefix)]),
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
                            route_mgr.observed_route_replaced(route);
                            if ambiguous {
                                read_all(&mut route_mgr, kernel.clone());
                            }
                        }
                        (5, _) => {
                            kernel.push(route.clone());
                            route_mgr.observed_route_added(route)
                        }
                        (_, Some(position)) => {
                            route_mgr.observed_route_deleted(&kernel.remove(position))
                        }
                        (_, None) => {}
                    }
                }
                7 => {
                    let up = [1, 2].into_iter().filter(|_| random.gen_bool(0.7));
                    route_mgr.replace_ifaces(up_ifaces(up));
                }
                _ if route_mgr.intended_route(&prefix).is_some() => {
                    let intended = route_mgr.intended_route(&prefix).unwrap();
                    route_mgr.set_install_err(&prefix, None);
                    match random.gen_range(0..4) {
                        0 => route_mgr.set_observed(&prefix, ObservedInstall::Missing),
                        1 => route_mgr.set_observed(&prefix, ObservedInstall::Unknown),
                        2 => {
                            // Ours replaces them.
                            kernel.retain(|other| other.prefix != prefix || other.metric != 20);
                            route_mgr.route_added(&prefix, (&intended.nhs).into());
                        }
                        _ => {
                            route_mgr.set_observed(&prefix, ObservedInstall::Missing);
                            route_mgr.set_install_err(&prefix, Some(KernelError::Unreachable));
                        }
                    }
                }
                _ => {}
            }
            // Often several changes are handled at once.
            if random.gen_bool(0.5) {
                let updates = route_mgr.resolve_nhs();
                assert_consistent(&route_mgr, &format!("step {}", step));
                for NhUpdate { nh, state } in updates {
                    assert!(tracked.insert(nh, state).is_some(), "step {}", step);
                }
                for (nh, state) in &tracked {
                    let resolved = route_mgr.nhs.resolved(nh).unwrap();
                    assert_eq!(*state, resolved.state(), "step {} {:?}", step, nh);
                }
                let kept: usize = route_mgr
                    .routes
                    .iter()
                    .map(|(_, dest)| dest.kernel_routes().count())
                    .sum();
                assert_eq!(kept, kernel.len(), "step {}", step);
                for other in &kernel {
                    let dest = route_mgr.routes.get(&other.prefix).unwrap();
                    let mut kept = dest.kernel_routes();
                    let other = Route::from(other.clone());
                    assert!(kept.any(|route| *route == other), "step {}", step);
                }
            }
        }

        for nh in tracked.keys() {
            route_mgr.untrack_nhs(&[*nh]);
        }
        route_mgr.remove_protocol(Bgp);
        for prefix in route_mgr.take_to_reconcile(usize::MAX) {
            route_mgr.set_observed(&prefix, ObservedInstall::Missing);
            route_mgr.set_install_err(&prefix, None);
        }
        read_all(&mut route_mgr, vec![]);
        route_mgr.resolve_nhs();
        assert_consistent(&route_mgr, "all removed");
        assert_eq!(route_mgr.routes.iter().count(), 0);
        assert_eq!(route_mgr.nhs.len(), 0);
    }
}
