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

//! The route table: per prefix, the protocols' routes and the kernel's.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use super::iface::IfaceTable;
use super::kernel::ObservedNhState::{Dead, Live, NoCarrier};
use super::kernel::{
    IfaceChange, Kernel, KernelError, NhGroupId, NhObjectId, ObservedNh, ObservedRoute,
    ObservedRouteKind, RouteOutcome,
};
use super::mgr_route::unlink;
use super::{IfaceIndex, IntendedNhs, IntendedRoute, Nh, RouteProtocol, Weight};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net, PrefixMap};

/// Next hops shared by every route with the same ones.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NhGroup {
    /// Each next hop's weight. Several for ECMP.
    pub nhs: BTreeMap<Nh, Weight>,
}

/// A route for a prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// From a protocol. We select among these and install one.
    Protocol {
        protocol: RouteProtocol,
        metric: u32,
        group: Arc<NhGroup>,
        /// As in `ProtocolRoute`. Boxed to keep `Route` small.
        source: Option<Box<IpAddr>>,
    },
    /// Already in the kernel, from the OS or another program. Only used to
    /// resolve next hops. Boxed to keep `Route` small: there are few of these,
    /// and up to millions from protocols.
    Kernel(Box<KernelRouteInfo>),
}

/// A route of the OS or another program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelRouteInfo {
    pub metric: u32,
    /// As in `ObservedRoute`.
    pub connected: bool,
    pub kind: ObservedRouteKind,
    /// Sorted.
    pub nhs: Vec<ObservedNh>,
    /// As in `ObservedRoute`.
    pub nh_id: Option<NhObjectId>,
    /// As in `ObservedRoute`.
    pub other_attrs: Box<[u8]>,
}

impl KernelRouteInfo {
    /// Whether they are the same route, maybe with next hops in other states.
    fn is_same(&self, other: &Self) -> bool {
        let count = |info: &Self| info.nhs_not_dead().count();
        self.is_same_but_nhs(other)
            && count(self) == count(other)
            && self
                .nhs_not_dead()
                .zip(other.nhs_not_dead())
                .all(|(nh, other)| nh.is_same(other))
            && self.other_attrs == other.other_attrs
    }

    /// Whether they are the same apart from their next hops and `other_attrs`.
    fn is_same_but_nhs(&self, other: &Self) -> bool {
        self.metric == other.metric
            && self.connected == other.connected
            && self.kind == other.kind
            && self.nh_id == other.nh_id
    }

    /// Whether a delete event for `deleted` names all our next hops. It can have
    /// dead ones that we don't know, and call others dead than we do.
    fn has_nhs_of(&self, deleted: &Self) -> bool {
        self.nhs.iter().all(|nh| deleted.has_nh(nh))
            && deleted.nhs_not_dead().all(|nh| self.has_nh(nh))
    }

    /// The next hops that we can use.
    pub fn live_nhs(&self) -> impl Iterator<Item = &ObservedNh> {
        self.nhs.iter().filter(|nh| nh.is_live())
    }

    /// The next hops that are `Live` or `NoCarrier`. Not called live, because we don't
    /// use those without carrier.
    pub fn nhs_not_dead(&self) -> impl Iterator<Item = &ObservedNh> {
        self.nhs.iter().filter(|nh| !nh.is_dead())
    }

    /// Whether all its next hops are dead.
    fn is_dead(&self) -> bool {
        !self.nhs.is_empty() && self.nhs.iter().all(ObservedNh::is_dead)
    }

    /// Whether it has this next hop, in any state.
    fn has_nh(&self, wanted: &ObservedNh) -> bool {
        self.nhs.iter().any(|nh| nh.is_same(wanted))
    }

    /// Whether both can be the same IPv6 multipath route, with other next hops.
    fn is_same_multipath(&self, other: &Self) -> bool {
        let has_nhs = |info: &Self| info.nh_id.is_none() && !info.nhs.is_empty();
        self.metric == other.metric && has_nhs(self) && has_nhs(other)
    }
}

/// Does to a route's next hops on an interface what the kernel did. Returns false
/// if the route is gone.
fn update_nhs(nhs: &mut Vec<ObservedNh>, ifindex: IfaceIndex, outcome: RouteOutcome) -> bool {
    let on_iface = |nh: &ObservedNh| nh.via.ifindex() == ifindex;
    let all_dead = |nhs: &[ObservedNh]| nhs.iter().all(ObservedNh::is_dead);
    let (had_nhs, were_all_dead) = (!nhs.is_empty(), all_dead(nhs));
    let on_iface_mut = nhs.iter_mut().filter(|nh| on_iface(nh));
    match outcome {
        RouteOutcome::None => return true,
        RouteOutcome::NhsDead => on_iface_mut.for_each(|nh| nh.state = Dead),
        RouteOutcome::NhsLive => on_iface_mut.for_each(|nh| nh.state = Live),
        RouteOutcome::NhsCarrierDown => on_iface_mut
            .filter(|nh| nh.state == Live)
            .for_each(|nh| nh.state = NoCarrier),
        RouteOutcome::NhsCarrierUp => on_iface_mut
            .filter(|nh| nh.state == NoCarrier)
            .for_each(|nh| nh.state = Live),
        RouteOutcome::NhsDeleted => nhs.retain(|nh| !on_iface(nh)),
        RouteOutcome::RouteDeleted if nhs.iter().any(on_iface) => return false,
        RouteOutcome::RouteDeleted => {}
    }
    // It goes when its last next hop dies. A route can also have only dead ones,
    // if the others were deleted: it goes with the last of those.
    !all_dead(nhs) || were_all_dead && (!had_nhs || !nhs.is_empty())
}

impl Route {
    /// Lowest first: by metric, then protocols' routes before the kernel's.
    fn rank(&self) -> (u32, bool, Option<RouteProtocol>) {
        match self {
            Route::Protocol {
                protocol, metric, ..
            } => (*metric, false, Some(*protocol)),
            Route::Kernel(info) => (info.metric, true, None),
        }
    }

    pub fn metric(&self) -> u32 {
        match self {
            Route::Protocol { metric, .. } => *metric,
            Route::Kernel(info) => info.metric,
        }
    }

    fn kernel_info(&self) -> Option<&KernelRouteInfo> {
        match self {
            Route::Protocol { .. } => None,
            Route::Kernel(info) => Some(info),
        }
    }

    fn is_kernel(&self) -> bool {
        self.kernel_info().is_some()
    }
}

impl From<ObservedRoute> for KernelRouteInfo {
    fn from(mut route: ObservedRoute) -> Self {
        route.nhs.sort_unstable();
        KernelRouteInfo {
            metric: route.metric,
            connected: route.connected,
            kind: route.kind,
            nhs: route.nhs,
            nh_id: route.nh_id,
            other_attrs: route.other_attrs,
        }
    }
}

impl From<KernelRouteInfo> for Route {
    fn from(info: KernelRouteInfo) -> Self {
        Route::Kernel(Box::new(info))
    }
}

impl From<ObservedRoute> for Route {
    fn from(route: ObservedRoute) -> Self {
        KernelRouteInfo::from(route).into()
    }
}

/// The next hops of our route as the kernel has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservedNhs {
    /// The route points to this next hop group.
    Group(NhGroupId),
    /// The route has its own. Shared by the routes of one write.
    Inline(Arc<Vec<ObservedNh>>),
}

impl From<&ObservedRoute> for ObservedNhs {
    fn from(route: &ObservedRoute) -> Self {
        match route.nh_id {
            Some(id) => ObservedNhs::Group(id.into()),
            None => ObservedNhs::Inline(Arc::new(route.nhs.clone())),
        }
    }
}

impl From<&IntendedNhs> for ObservedNhs {
    fn from(nhs: &IntendedNhs) -> Self {
        match nhs {
            IntendedNhs::Group(id) => ObservedNhs::Group(*id),
            IntendedNhs::Inline(nhs) => {
                ObservedNhs::Inline(Arc::new(nhs.iter().map(ObservedNh::from).collect()))
            }
        }
    }
}

/// Our route for a prefix as the kernel has it, as far as we know.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ObservedInstall {
    #[default]
    Missing,
    /// The kernel may have deleted it.
    Unknown,
    Installed {
        nhs: ObservedNhs,
        /// As in `ObservedRoute`. Boxed to keep `Destination` small.
        source: Option<Box<IpAddr>>,
    },
    /// From before a restart. Stays until the protocols have sent their routes.
    Stale(Box<ObservedRoute>),
}

impl ObservedInstall {
    /// Whether the kernel has the route, or may have it.
    pub fn may_be_installed(&self) -> bool {
        *self != ObservedInstall::Missing
    }

    pub fn stale(&self) -> Option<&ObservedRoute> {
        match self {
            ObservedInstall::Stale(stale) => Some(stale),
            _ => None,
        }
    }

    /// The next hop group the route points to.
    pub fn nh_group(&self) -> Option<NhGroupId> {
        match self {
            ObservedInstall::Installed {
                nhs: ObservedNhs::Group(id),
                ..
            } => Some(*id),
            ObservedInstall::Stale(stale) => stale.nh_id.map(NhGroupId::from),
            ObservedInstall::Missing
            | ObservedInstall::Unknown
            | ObservedInstall::Installed {
                nhs: ObservedNhs::Inline(_),
                ..
            } => None,
        }
    }

    /// The source address of the route, if it has one.
    pub fn source(&self) -> Option<IpAddr> {
        match self {
            ObservedInstall::Installed { source, .. } => source.as_deref().copied(),
            ObservedInstall::Stale(stale) => stale.source,
            ObservedInstall::Missing | ObservedInstall::Unknown => None,
        }
    }

    /// Whether the kernel has the route we intend, so that there is nothing to
    /// write.
    pub fn matches(&self, intended: &IntendedRoute) -> bool {
        match self {
            ObservedInstall::Missing | ObservedInstall::Unknown => false,
            ObservedInstall::Installed { nhs, .. } => {
                intended.nhs.matches(nhs) && intended.source == self.source()
            }
            ObservedInstall::Stale(stale) => intended.matches(stale),
        }
    }
}

impl From<&ObservedRoute> for ObservedInstall {
    fn from(route: &ObservedRoute) -> Self {
        ObservedInstall::Installed {
            nhs: route.into(),
            source: route.source.map(Box::new),
        }
    }
}

/// Everything about a prefix.
#[derive(Default)]
pub struct Destination {
    /// Lowest metric first, ours before the kernel's when equal.
    routes: Vec<Route>,
    /// Our route in the kernel.
    pub observed: ObservedInstall,
    /// Why the kernel refused our route when we last wrote it.
    pub install_err: Option<KernelError>,
}

impl Destination {
    /// The routes that next hops may resolve through, lowest metric first. Has
    /// the stale one while no protocol has a route.
    pub fn routes_to_resolve(&self) -> impl Iterator<Item = Cow<'_, Route>> {
        let stale = self.observed.stale();
        let stale = stale.filter(|_| self.selected().is_none());
        let position = stale.map_or(0, |stale| {
            self.routes
                .partition_point(|route| route.metric() < stale.metric)
        });
        let (before, after) = self.routes.split_at(position);
        let stale = stale.map(|stale| Cow::Owned(Route::from(stale.clone())));
        let before = before.iter().map(Cow::Borrowed);
        before.chain(stale).chain(after.iter().map(Cow::Borrowed))
    }

    /// Whether we have a route for the prefix: from a protocol, or stale from
    /// before a restart.
    pub fn has_our_route(&self) -> bool {
        self.selected().is_some() || self.has_stale_route()
    }

    /// Whether the kernel still has our route from before a restart.
    pub fn has_stale_route(&self) -> bool {
        self.observed.stale().is_some()
    }

    /// Whether it has this same route.
    pub fn contains(&self, route: &Route) -> bool {
        self.routes.contains(route)
    }

    /// Adds a route. A protocol's replaces the one it had. The kernel can have
    /// several with one metric, e.g. a subnet on two interfaces. Returns false
    /// if it was there already.
    pub fn insert(&mut self, route: Route) -> bool {
        if self.contains(&route) {
            return false;
        }
        let rank = route.rank();
        if !route.is_kernel() {
            self.routes.retain(|existing| existing.rank() != rank);
        }
        let position = self
            .routes
            .partition_point(|existing| existing.rank() <= rank);
        // Most prefixes have one route.
        self.routes.reserve_exact(1);
        self.routes.insert(position, route);
        true
    }

    /// Removes a protocol's route. Returns its group.
    pub fn remove_protocol(&mut self, removed: RouteProtocol) -> Option<Arc<NhGroup>> {
        let position = self.routes.iter().position(
            |route| matches!(route, Route::Protocol { protocol, .. } if *protocol == removed),
        )?;
        match self.routes.remove(position) {
            Route::Protocol { group, .. } => Some(group),
            Route::Kernel(_) => None,
        }
    }

    /// Removes the kernel's routes with this metric. Returns false if there
    /// is none.
    pub fn remove_kernel(&mut self, removed: u32) -> bool {
        let before = self.routes.len();
        self.routes
            .retain(|route| !matches!(route, Route::Kernel(info) if info.metric == removed));
        self.routes.len() != before
    }

    /// Removes this route of the kernel. Returns false if it isn't there, or has a
    /// next hop that `removed` lacks.
    pub fn remove_kernel_route(&mut self, removed: &KernelRouteInfo) -> bool {
        let is_removed = |info: &KernelRouteInfo| {
            info.is_same_but_nhs(removed)
                && info.other_attrs == removed.other_attrs
                && info.has_nhs_of(removed)
        };
        let before = self.routes.len();
        self.routes
            .retain(|route| !route.kernel_info().is_some_and(is_removed));
        self.routes.len() != before
    }

    /// Like `remove_kernel_route`, for an IPv6 route whose `other_attrs` changed:
    /// when a source address is deleted, Linux takes it out of the routes that have
    /// it, without an event. Returns false if several fit.
    pub fn remove_ipv6_with_other_attrs(&mut self, removed: &KernelRouteInfo) -> bool {
        let fits = |route: &Route| {
            route.kernel_info().is_some_and(|info| {
                info.is_same_but_nhs(removed) && !info.nhs.is_empty() && info.has_nhs_of(removed)
            })
        };
        if self.routes.iter().filter(|route| fits(route)).count() != 1 {
            return false;
        }
        self.routes.retain(|route| !fits(route));
        true
    }

    /// Adds a route of the kernel. Returns false if it was there already.
    pub fn insert_kernel(&mut self, added: KernelRouteInfo) -> bool {
        let known = self.kernel_infos().any(|info| info.is_same(&added));
        !known && self.insert(added.into())
    }

    /// Like `insert_kernel`. After a next hop is added to an IPv6 multipath
    /// route, `added` has all that aren't dead, and takes the place of the route
    /// we have.
    pub fn insert_ipv6(&mut self, mut added: KernelRouteInfo) -> bool {
        if self.kernel_infos().any(|info| info.is_same(&added)) {
            return false;
        }
        let mut dead_nhs: Vec<ObservedNh> = Vec::new();
        self.routes.retain(|route| {
            let part = route.kernel_info().filter(|info| {
                info.is_same_multipath(&added) && info.nhs_not_dead().all(|nh| added.has_nh(nh))
            });
            let dead = part.into_iter().flat_map(|part| &part.nhs);
            dead_nhs.extend(dead.filter(|nh| nh.is_dead()).cloned());
            part.is_none()
        });
        dead_nhs.retain(|nh| !added.has_nh(nh));
        added.nhs.extend(dead_nhs);
        added.nhs.sort_unstable();
        self.insert(added.into())
    }

    /// Replaces the kernel's routes with the metric of `new`. Returns false if
    /// nothing changed.
    pub fn replace_kernel_route(&mut self, new: KernelRouteInfo) -> bool {
        if self.kernel_infos().any(|info| *info == new) {
            return false;
        }
        self.remove_kernel(new.metric);
        self.insert(new.into())
    }

    /// Adds the kernel's routes of `other` that aren't here.
    pub fn insert_missing(&mut self, other: &Destination) {
        for info in other.kernel_infos() {
            self.insert_kernel(info.clone());
        }
    }

    /// Reads don't show dead IPv6 next hops, so we keep those that `known` has.
    pub fn keep_dead_nhs(&mut self, known: &Destination) {
        for route in &mut self.routes {
            let Route::Kernel(info) = route else {
                continue;
            };
            let same = known.kernel_infos().find(|known| known.is_same(info));
            let dead = same.into_iter().flat_map(|same| &same.nhs);
            let dead: Vec<ObservedNh> = dead
                .filter(|nh| nh.is_dead() && !info.has_nh(nh))
                .cloned()
                .collect();
            info.nhs.extend(dead);
            info.nhs.sort_unstable();
        }
    }

    /// The kernel deleted the next hops of `deleted` from a multipath route.
    /// Returns false if we have no route with those and others.
    pub fn remove_nhs(&mut self, deleted: &KernelRouteInfo) -> bool {
        let mut infos = self.routes.iter_mut().filter_map(|route| match route {
            Route::Kernel(info) => Some(info),
            Route::Protocol { .. } => None,
        });
        let Some(info) = infos.find(|info| {
            info.is_same_multipath(deleted)
                && info.nhs.len() > deleted.nhs.len()
                && deleted.nhs.iter().all(|nh| info.has_nh(nh))
        }) else {
            return false;
        };
        info.nhs.retain(|nh| !deleted.has_nh(nh));
        true
    }

    /// Updates the next hops of the kernel's routes, and of our stale one, after an
    /// interface changed. Removes routes that the kernel deletes. Returns false if
    /// they stay the same.
    pub fn update_route_nhs<K: Kernel>(
        &mut self,
        prefix: &IpNetwork,
        ifindex: IfaceIndex,
        change: IfaceChange,
    ) -> bool {
        let mut changed = false;
        let mut apply = |nhs: &mut Vec<ObservedNh>, nh_id| {
            let outcome = K::route_outcome(change, prefix, nh_id);
            let before = nhs.clone();
            let kept = update_nhs(nhs, ifindex, outcome);
            changed |= !kept || before != *nhs;
            kept
        };
        self.routes.retain_mut(|route| match route {
            Route::Kernel(info) => apply(&mut info.nhs, info.nh_id),
            Route::Protocol { .. } => true,
        });
        // With a group, we find out when we read the groups.
        if let ObservedInstall::Stale(stale) = &mut self.observed {
            if stale.nh_id.is_none() && !apply(&mut stale.nhs, None) {
                self.observed = ObservedInstall::Missing;
            }
        }
        changed
    }

    /// Whether the kernel's routes are those of `other`, in any order.
    pub fn has_same_kernel_routes(&self, other: &Destination) -> bool {
        self.kernel_routes().count() == other.kernel_routes().count()
            && self
                .kernel_routes()
                .all(|route| other.routes.contains(route))
    }

    /// Replaces the kernel's routes with those of `other`. Returns false if
    /// they are the same.
    pub fn replace_kernel(&mut self, other: Destination) -> bool {
        if self.kernel_routes().eq(other.kernel_routes()) {
            return false;
        }
        self.routes.retain(|route| !route.is_kernel());
        for route in other.routes {
            self.insert(route);
        }
        true
    }

    /// The kernel's routes with this metric.
    pub fn kernel_routes_at(&self, wanted: u32) -> impl Iterator<Item = &KernelRouteInfo> {
        self.kernel_infos()
            .filter(move |info| info.metric == wanted)
    }

    pub fn kernel_infos(&self) -> impl Iterator<Item = &KernelRouteInfo> {
        self.routes.iter().filter_map(Route::kernel_info)
    }

    pub fn kernel_routes(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter().filter(|route| route.is_kernel())
    }

    /// Protocols' routes, the selected one first.
    pub fn protocol_routes(&self) -> impl Iterator<Item = (RouteProtocol, &Arc<NhGroup>)> {
        self.routes.iter().filter_map(|route| match route {
            Route::Protocol {
                protocol, group, ..
            } => Some((*protocol, group)),
            Route::Kernel(_) => None,
        })
    }

    /// The protocol and group of the route we install.
    pub fn selected(&self) -> Option<(RouteProtocol, &Arc<NhGroup>)> {
        self.protocol_routes().next()
    }

    /// Whether the route we install is this protocol's.
    pub fn is_selected(&self, protocol: RouteProtocol) -> bool {
        self.selected()
            .is_some_and(|(selected, _)| selected == protocol)
    }

    /// The source address of the route we install, if it has its own.
    pub fn selected_source(&self) -> Option<IpAddr> {
        self.routes.iter().find_map(|route| match route {
            Route::Protocol { source, .. } => Some(source.as_deref().copied()),
            Route::Kernel(_) => None,
        })?
    }

    /// The kernel refused our route.
    pub fn is_refused(&self) -> bool {
        self.install_err.is_some()
    }

    /// Whether the prefix is the subnet of an interface that is up.
    pub fn is_connected(&self, ifaces: &IfaceTable) -> bool {
        self.kernel_infos()
            .filter(|info| info.connected)
            .flat_map(KernelRouteInfo::live_nhs)
            .any(|nh| ifaces.is_up(nh.via.ifindex()))
    }

    /// Interfaces the kernel's routes and our stale one go through.
    pub fn ifaces(&self) -> HashSet<IfaceIndex> {
        let stale = self.observed.stale();
        self.kernel_infos()
            .flat_map(|info| &info.nhs)
            .chain(stale.into_iter().flat_map(|stale| &stale.nhs))
            .map(|nh| nh.via.ifindex())
            .collect()
    }

    fn is_empty(&self) -> bool {
        self.routes.is_empty() && !self.observed.may_be_installed() && !self.is_refused()
    }
}

/// How many routes there are of each family.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteCount {
    pub ipv4: usize,
    pub ipv6: usize,
}

impl RouteCount {
    pub fn total(&self) -> usize {
        self.ipv4 + self.ipv6
    }

    pub fn inc(&mut self, prefix: &IpNetwork) {
        match prefix {
            IpNetwork::V4(_) => self.ipv4 += 1,
            IpNetwork::V6(_) => self.ipv6 += 1,
        }
    }
}

/// Every route, ours and the kernel's, by prefix.
#[derive(Default)]
pub struct RouteTable {
    ipv4: PrefixMap<Ipv4Net, Destination>,
    ipv6: PrefixMap<Ipv6Net, Destination>,
    /// By interface index, prefixes of the kernel's routes and our stale ones
    /// through it.
    iface_routes: HashMap<IfaceIndex, HashSet<IpNetwork>>,
}

impl RouteTable {
    pub fn get(&self, prefix: &IpNetwork) -> Option<&Destination> {
        match prefix {
            IpNetwork::V4(net) => self.ipv4.get(net),
            IpNetwork::V6(net) => self.ipv6.get(net),
        }
    }

    /// Prefixes of the kernel's routes and our stale ones through an interface.
    pub fn through(&self, ifindex: IfaceIndex) -> impl Iterator<Item = &IpNetwork> {
        self.iface_routes.get(&ifindex).into_iter().flatten()
    }

    /// Changes the routes for a prefix with `update`, and returns its result.
    /// Adds the prefix if it is new, and removes it if nothing is left in it.
    pub fn update<R>(
        &mut self,
        prefix: IpNetwork,
        update: impl FnOnce(&mut Destination) -> R,
    ) -> R {
        let dest = self.get_or_insert(prefix);
        let before = dest.ifaces();
        let result = update(dest);
        let after = dest.ifaces();
        if dest.is_empty() {
            self.remove(&prefix);
        }
        for ifindex in before.difference(&after) {
            unlink(&mut self.iface_routes, ifindex, &prefix);
        }
        for ifindex in after.difference(&before) {
            let routes = self.iface_routes.entry(*ifindex).or_default();
            routes.insert(prefix);
        }
        result
    }

    fn get_or_insert(&mut self, prefix: IpNetwork) -> &mut Destination {
        match prefix {
            IpNetwork::V4(net) => self.ipv4.get_or_insert_with(net, Destination::default),
            IpNetwork::V6(net) => self.ipv6.get_or_insert_with(net, Destination::default),
        }
    }

    /// How many prefixes there are.
    pub fn count(&self) -> RouteCount {
        RouteCount {
            ipv4: self.ipv4.len(),
            ipv6: self.ipv6.len(),
        }
    }

    fn remove(&mut self, prefix: &IpNetwork) {
        match prefix {
            IpNetwork::V4(net) => {
                self.ipv4.remove(net);
            }
            IpNetwork::V6(net) => {
                self.ipv6.remove(net);
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (IpNetwork, &Destination)> {
        let ipv4 = self
            .ipv4
            .iter()
            .map(|(net, dest)| (IpNetwork::V4(*net), dest));
        let ipv6 = self
            .ipv6
            .iter()
            .map(|(net, dest)| (IpNetwork::V6(*net), dest));
        ipv4.chain(ipv6)
    }

    /// Every prefix that covers `addr`, longest first.
    pub fn covering(&self, addr: IpAddr) -> impl Iterator<Item = (IpNetwork, &Destination)> {
        let prefixes: Vec<_> = match IpNetwork::host(addr) {
            IpNetwork::V4(host) => {
                let found = self.ipv4.covering(&host).into_iter();
                found
                    .map(|(net, dest)| (IpNetwork::V4(*net), dest))
                    .collect()
            }
            IpNetwork::V6(host) => {
                let found = self.ipv6.covering(&host).into_iter();
                found
                    .map(|(net, dest)| (IpNetwork::V6(*net), dest))
                    .collect()
            }
        };
        prefixes.into_iter().rev()
    }

    /// The kernel's route `addr` goes through, skipping ours: longest match,
    /// then lowest metric.
    pub fn kernel_lookup(&self, addr: IpAddr) -> Option<ObservedRoute> {
        self.covering(addr).find_map(|(prefix, dest)| {
            let info = dest.kernel_infos().find(|info| !info.is_dead())?;
            Some(ObservedRoute {
                prefix,
                metric: info.metric,
                ours: false,
                connected: info.connected,
                kind: info.kind,
                nhs: info.nhs.clone(),
                nh_id: info.nh_id,
                source: None,
                other_attrs: info.other_attrs.clone(),
            })
        })
    }
}

#[cfg(test)]
impl RouteTable {
    /// Asserts that `iface_routes` is what the routes call for.
    pub fn assert_consistent(&self, context: &str) {
        let mut iface_routes: HashMap<IfaceIndex, HashSet<IpNetwork>> = HashMap::new();
        for (prefix, dest) in self.iter() {
            for ifindex in dest.ifaces() {
                iface_routes.entry(ifindex).or_default().insert(prefix);
            }
        }
        assert_eq!(self.iface_routes, iface_routes, "{}", context);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::iface::iface_index;
    use crate::krib::kernel::{Gateway, Via};

    fn kernel_route(metric: u32, gateway: &str) -> Route {
        Route::Kernel(Box::new(KernelRouteInfo {
            metric,
            connected: false,
            kind: ObservedRouteKind::Unicast,
            nhs: vec![ObservedNh::new(
                Via::Gateway(Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex: iface_index(1),
                    onlink: false,
                }),
                Weight::ONE,
            )],
            nh_id: None,
            other_attrs: Box::default(),
        }))
    }

    fn protocol_route(metric: u32, gateway: &str) -> Route {
        Route::Protocol {
            protocol: RouteProtocol::Bgp,
            metric,
            group: Arc::new(NhGroup {
                nhs: BTreeMap::from([(Nh::Direct(gateway.parse().unwrap()), Weight::ONE)]),
            }),
            source: None,
        }
    }

    #[test]
    fn test_route_order() {
        let mut dest = Destination::default();
        // (route, whether it changed anything)
        let inserts = [
            (kernel_route(20, "192.0.2.1"), true),
            (kernel_route(50, "192.0.2.2"), true),
            (protocol_route(20, "192.0.2.3"), true),
            (kernel_route(0, "192.0.2.4"), true),
            (kernel_route(50, "192.0.2.2"), false),
            (kernel_route(50, "192.0.2.5"), true),
            (protocol_route(20, "192.0.2.6"), true),
        ];
        for (step, (route, changed)) in inserts.into_iter().enumerate() {
            assert_eq!(dest.insert(route), changed, "step {}", step);
        }
        assert_eq!(
            dest.routes,
            [
                kernel_route(0, "192.0.2.4"),
                protocol_route(20, "192.0.2.6"),
                kernel_route(20, "192.0.2.1"),
                kernel_route(50, "192.0.2.2"),
                kernel_route(50, "192.0.2.5"),
            ]
        );

        assert!(dest.remove_kernel(20));
        assert!(!dest.remove_kernel(20));
        assert!(dest.remove_protocol(RouteProtocol::Bgp).is_some());
        assert!(dest.remove_protocol(RouteProtocol::Bgp).is_none());
        assert_eq!(
            dest.routes,
            [
                kernel_route(0, "192.0.2.4"),
                kernel_route(50, "192.0.2.2"),
                kernel_route(50, "192.0.2.5"),
            ]
        );
    }

    #[test]
    fn test_kernel_lookup() {
        let mut table = RouteTable::default();
        let routes = [
            ("0.0.0.0/0", kernel_route(0, "192.0.2.1")),
            ("10.0.0.0/8", kernel_route(100, "192.0.2.2")),
            ("10.0.0.0/8", kernel_route(10, "192.0.2.3")),
            ("10.1.0.0/16", kernel_route(0, "192.0.2.4")),
            ("2001:db8::/32", kernel_route(0, "fe80::1")),
            ("10.1.2.0/24", protocol_route(20, "192.0.2.5")),
            (
                "10.9.0.0/16",
                Route::Kernel(Box::new(KernelRouteInfo {
                    metric: 0,
                    connected: false,
                    kind: ObservedRouteKind::Blackhole,
                    nhs: Vec::new(),
                    nh_id: None,
                    other_attrs: Box::default(),
                })),
            ),
        ];
        for (prefix, route) in routes {
            table.get_or_insert(prefix.parse().unwrap()).insert(route);
        }
        let cases = [
            ("default route", "198.51.100.1", Some("192.0.2.1")),
            ("lowest metric", "10.2.0.1", Some("192.0.2.3")),
            ("longest match", "10.1.0.1", Some("192.0.2.4")),
            ("ours skipped", "10.1.2.1", Some("192.0.2.4")),
            ("IPv6", "2001:db8::5", Some("fe80::1")),
            ("no route", "2001:db9::5", None),
            ("blackhole", "10.9.0.1", Some("blackhole")),
        ];
        for (name, addr, expected) in cases {
            let found = table
                .kernel_lookup(addr.parse().unwrap())
                .map(|route| match route.kind {
                    ObservedRouteKind::Blackhole => "blackhole".to_string(),
                    _ => match route.nhs[0].via {
                        Via::Gateway(gateway) => gateway.addr.to_string(),
                        Via::Iface(_) => "interface".to_string(),
                    },
                });
            assert_eq!(found.as_deref(), expected, "{}", name);
        }
    }
}
