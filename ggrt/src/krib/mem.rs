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

//! In-memory kernel, for tests and dry runs.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::mem;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::mpsc;

use super::iface::{IfaceIndex, IfaceInfo};
use super::kernel::{
    linux_route_outcome, AddrChange, FibSnapshot, Gateway, IfaceChange, Kernel, KernelError,
    KernelEvent, LinkChange, NhGroupId, NhId, NhObject, NhObjectId, ObservedNhState, ObservedRoute,
    RouteOutcome, Via,
};
use super::{IntendedNh, IntendedNhs, IntendedRoute, Weight};
use crate::channel::{Inbox, UnboundedChannel};
use crate::net::IpNetwork;

#[derive(Default)]
struct MemoryState {
    /// Our routes and their metrics.
    routes: HashMap<IpNetwork, (IntendedRoute, u32)>,
    /// Other programs' routes, by prefix and metric.
    others: HashMap<(IpNetwork, u32), ObservedRoute>,
    errors: HashMap<IpNetwork, KernelError>,
    ifaces: Vec<IfaceInfo>,
    subscribers: Vec<mpsc::UnboundedSender<KernelEvent>>,
    /// Our next hops and groups. None if not supported.
    nh_objects: Option<MemoryNhs>,
    /// Ids of other programs' next hops and groups.
    taken_nh_ids: HashSet<NonZeroU32>,
    /// By gateway, why its next hop is refused.
    gateway_errors: HashMap<IpAddr, KernelError>,
    nh_group_error: Option<KernelError>,
    /// Routes written since the start.
    route_writes: usize,
    /// While reads are incomplete, the prefixes they skip.
    skipped: Option<Vec<IpNetwork>>,
    /// Alive while a clone holds the install lock.
    install_lock: Weak<()>,
}

#[derive(Default)]
struct MemoryNhs {
    nhs: HashMap<NhId, Gateway>,
    groups: HashMap<NhGroupId, Vec<(NhId, Weight)>>,
}

/// Kernel routes kept in memory. Clones share the same state, but not the
/// install lock, and each gets every event from when it was created.
pub struct MemoryKernel {
    state: Arc<Mutex<MemoryState>>,
    kernel_events: Inbox<KernelEvent>,
    install_lock: Option<Arc<()>>,
}

impl Default for MemoryKernel {
    fn default() -> Self {
        Self::with_state(Arc::default())
    }
}

impl Clone for MemoryKernel {
    fn clone(&self) -> Self {
        Self::with_state(Arc::clone(&self.state))
    }
}

impl MemoryKernel {
    pub fn new() -> Self {
        Self::default()
    }

    fn with_state(state: Arc<Mutex<MemoryState>>) -> Self {
        let kernel_events = UnboundedChannel::new();
        let kernel = MemoryKernel {
            state,
            kernel_events: Inbox::new(kernel_events.rx),
            install_lock: None,
        };
        kernel.lock().subscribers.push(kernel_events.tx);
        kernel
    }

    /// A kernel that has next hop groups.
    pub fn with_nh_groups() -> Self {
        let kernel = Self::default();
        kernel.lock().nh_objects = Some(MemoryNhs::default());
        kernel
    }

    /// The next hop groups we wrote.
    pub fn nh_groups(&self) -> HashMap<NhGroupId, Vec<IntendedNh>> {
        let state = self.lock();
        let Some(MemoryNhs { nhs, groups }) = &state.nh_objects else {
            return HashMap::new();
        };
        let groups = groups.iter().map(|(id, members)| {
            let members = members.iter().filter_map(|(nh_id, weight)| {
                let gateway = *nhs.get(nh_id)?;
                let weight = *weight;
                Some(IntendedNh { gateway, weight })
            });
            (*id, members.collect())
        });
        groups.collect()
    }

    /// The gateway of each next hop we wrote.
    pub fn nh_gateways(&self) -> Vec<Gateway> {
        let state = self.lock();
        let nhs = state.nh_objects.iter().flat_map(|objects| &objects.nhs);
        nhs.map(|(_, gateway)| *gateway).collect()
    }

    /// Another program takes an id for a next hop or group.
    pub fn take_nh_id(&self, id: NonZeroU32) {
        self.lock().taken_nh_ids.insert(id);
    }

    /// Refuses next hops for a gateway with `error`, or stops refusing them
    /// with `None`.
    pub fn set_gateway_error(&self, addr: IpAddr, error: Option<KernelError>) {
        let mut state = self.lock();
        match error {
            Some(error) => state.gateway_errors.insert(addr, error),
            None => state.gateway_errors.remove(&addr),
        };
    }

    /// How many routes were written since the start.
    pub fn route_writes(&self) -> usize {
        self.lock().route_writes
    }

    /// Fails every write of a next hop group with `error`, or stops failing
    /// with `None`.
    pub fn set_nh_group_error(&self, error: Option<KernelError>) {
        self.lock().nh_group_error = error;
    }

    /// Deletes the next hops for a gateway, as the kernel does when its link
    /// goes down: with no event.
    pub fn remove_gateway(&self, addr: IpAddr) {
        self.lock().delete_nhs(|_, gateway| gateway.addr == addr);
    }

    /// Installed routes.
    pub fn routes(&self) -> HashMap<IpNetwork, IntendedRoute> {
        let state = self.lock();
        let routes = state.routes.iter();
        routes
            .map(|(prefix, (route, _))| (*prefix, route.clone()))
            .collect()
    }

    /// The next hops of each installed route, from its group if it has one.
    pub fn route_nhs(&self) -> HashMap<IpNetwork, Vec<IntendedNh>> {
        let groups = self.nh_groups();
        let routes = self.routes().into_iter();
        routes
            .map(|(prefix, route)| match route.nhs {
                IntendedNhs::Group(id) => (prefix, groups.get(&id).cloned().unwrap_or_default()),
                IntendedNhs::Inline(nhs) => (prefix, nhs),
            })
            .collect()
    }

    /// The metric of the installed route for `prefix`.
    pub fn metric(&self, prefix: &IpNetwork) -> Option<u32> {
        self.lock().routes.get(prefix).map(|(_, metric)| *metric)
    }

    /// Removes our route, as the kernel does when a link goes down: with no
    /// event.
    pub fn remove_route(&self, prefix: &IpNetwork) {
        self.lock().routes.remove(prefix);
    }

    /// Deletes our route as another program does, with an event.
    pub fn delete_route_by_other(&self, prefix: &IpNetwork) {
        let mut state = self.lock();
        if let Some((route, metric)) = state.routes.remove(prefix) {
            let deleted = ObservedRoute::from_intended(&route, metric);
            state.notify(KernelEvent::RouteDeleted(deleted));
        }
    }

    /// Adds or replaces another program's route, with an event if `notify`.
    pub fn add_other_route(&self, route: ObservedRoute, notify: bool) {
        let mut state = self.lock();
        let replaced = state
            .others
            .insert((route.prefix, route.metric), route.clone());
        if notify {
            state.notify(match replaced {
                Some(_) => KernelEvent::RouteReplaced(route),
                None => KernelEvent::RouteAdded(route),
            });
        }
    }

    /// Deletes another program's route, with an event if `notify`.
    pub fn delete_other_route(&self, prefix: IpNetwork, metric: u32, notify: bool) {
        let mut state = self.lock();
        if let Some(route) = state.others.remove(&(prefix, metric)) {
            if notify {
                state.notify(KernelEvent::RouteDeleted(route));
            }
        }
    }

    /// Makes reads of the routes incomplete and skip these prefixes, or complete
    /// again with `None`.
    pub fn skip_in_reads(&self, prefixes: Option<Vec<IpNetwork>>) {
        self.lock().skipped = prefixes;
    }

    /// Tells subscribers that another program changed our next hop groups.
    pub fn nh_groups_changed(&self) {
        self.lock().notify(KernelEvent::NhGroupsChanged);
    }

    /// Tells subscribers that events were lost, as on `ENOBUFS`.
    pub fn lose_events(&self) {
        self.lock().notify(KernelEvent::EventsLost);
    }

    /// Fails every add of `prefix` with `error`, or stops failing with `None`.
    /// `Permission` also fails deletes.
    pub fn set_error(&self, prefix: IpNetwork, error: Option<KernelError>) {
        let mut state = self.lock();
        match error {
            Some(error) => state.errors.insert(prefix, error),
            None => state.errors.remove(&prefix),
        };
    }

    /// Tells subscribers that an address became usable.
    pub fn addr_usable(&self, addr: IpAddr) {
        self.lock().notify(KernelEvent::AddrAdded(addr));
    }

    /// Replaces the interfaces and tells subscribers. One that isn't up has lost
    /// its carrier. Like Linux, deletes IPv4 routes whose source address is gone, and
    /// clears it on IPv6 routes with their own gateways.
    pub fn set_ifaces(&self, ifaces: Vec<IfaceInfo>) {
        let mut state = self.lock();
        let before = mem::replace(&mut state.ifaces, ifaces.clone());
        state.routes.retain(|_, (route, _)| {
            if has_source(&ifaces, route) {
                return true;
            }
            if route.nhs.nh_group().is_none() {
                route.source = None;
            }
            matches!(route.prefix, IpNetwork::V6(_))
        });
        let has_ipv4 = |iface: &IfaceInfo| iface.addrs.iter().any(IpAddr::is_ipv4);
        for old in &before {
            let Some(new) = ifaces.iter().find(|iface| iface.index == old.index) else {
                state.iface_changed(old.index, IfaceChange::Link(LinkChange::Deleted));
                continue;
            };
            if old.up && !new.up {
                state.iface_changed(old.index, IfaceChange::Link(LinkChange::CarrierDown));
            } else if !old.up && new.up {
                state.iface_changed(old.index, IfaceChange::Link(LinkChange::CarrierUp));
            } else if old.name != new.name {
                state.iface_changed(old.index, IfaceChange::Link(LinkChange::Other));
            }
            if has_ipv4(old) && !has_ipv4(new) {
                state.iface_changed(old.index, IfaceChange::Addr(AddrChange::NoIpv4Left));
            } else if !has_ipv4(old) && has_ipv4(new) {
                state.iface_changed(old.index, IfaceChange::Addr(AddrChange::Ipv4Added));
            } else if old.addrs != new.addrs {
                state.iface_changed(old.index, IfaceChange::Addr(AddrChange::Other));
            }
        }
        for new in &ifaces {
            if !before.iter().any(|iface| iface.index == new.index) {
                state.iface_changed(new.index, IfaceChange::Link(LinkChange::Other));
            }
        }
        let addrs = |ifaces: &[IfaceInfo]| -> HashSet<(IfaceIndex, IpAddr)> {
            let ifaces = ifaces.iter();
            ifaces
                .flat_map(|iface| iface.addrs.iter().map(|addr| (iface.index, *addr)))
                .collect()
        };
        let (before, after) = (addrs(&before), addrs(&ifaces));
        for (_, addr) in before.difference(&after) {
            state.notify(KernelEvent::AddrDeleted(*addr));
        }
        for (_, addr) in after.difference(&before) {
            state.notify(KernelEvent::AddrAdded(*addr));
        }
    }

    /// Tells subscribers that an interface went through `changes` and is again as
    /// it was.
    pub fn flap_iface(&self, ifindex: IfaceIndex, changes: &[IfaceChange]) {
        let mut state = self.lock();
        for change in changes {
            state.iface_changed(ifindex, *change);
        }
    }

    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether an interface has the route's source address, if it names one.
fn has_source(ifaces: &[IfaceInfo], route: &IntendedRoute) -> bool {
    route
        .source
        .is_none_or(|source| ifaces.iter().any(|iface| iface.addrs.contains(&source)))
}

impl MemoryState {
    /// Fails for an IPv6 gateway that is itself reached through a gateway, like
    /// Linux.
    fn check_gateway(&self, gateway: &Gateway) -> Result<(), KernelError> {
        let IpAddr::V6(addr) = gateway.addr else {
            return Ok(());
        };
        if gateway.onlink || addr.is_unicast_link_local() {
            return Ok(());
        }
        // Ours always have a gateway.
        let ours = self
            .routes
            .iter()
            .map(|(prefix, (_, metric))| (*prefix, *metric, true));
        let others = self.others.values().map(|route| {
            let mut nhs = route.nhs.iter();
            let via_gateway = nhs.any(|nh| matches!(nh.via, Via::Gateway(_)));
            (route.prefix, route.metric, via_gateway)
        });
        let host = IpNetwork::host(gateway.addr);
        let route = ours
            .chain(others)
            .filter(|(prefix, ..)| prefix.contains(&host))
            .max_by_key(|(prefix, metric, _)| (prefix.prefix_len(), Reverse(*metric)));
        match route {
            Some((_, _, true)) => Err(KernelError::Unreachable),
            _ => Ok(()),
        }
    }

    fn iface_changed(&mut self, ifindex: IfaceIndex, change: IfaceChange) {
        self.notify(KernelEvent::IfaceChanged(ifindex, change));
    }

    fn notify(&mut self, event: KernelEvent) {
        self.subscribers
            .retain(|kernel_event_tx| kernel_event_tx.send(event.clone()).is_ok());
    }

    /// Fails if another next hop or group has the id.
    fn check_nh_id(&self, id: NonZeroU32) -> Result<(), KernelError> {
        let ours = self.nh_objects.as_ref().is_some_and(|objects| {
            objects.nhs.contains_key(&NhId::from(id))
                || objects.groups.contains_key(&NhGroupId::from(id))
        });
        if ours || self.taken_nh_ids.contains(&id) {
            return Err(KernelError::Exists);
        }
        Ok(())
    }

    fn write_nh_group(
        &mut self,
        id: NhGroupId,
        members: &[(NhId, Weight)],
    ) -> Result<(), KernelError> {
        if let Some(error) = &self.nh_group_error {
            return Err(error.clone());
        }
        let objects = self.nh_objects.as_mut().ok_or(KernelError::Unsupported)?;
        let known = members
            .iter()
            .all(|(nh_id, _)| objects.nhs.contains_key(nh_id));
        if members.is_empty() || !known {
            return Err(KernelError::Io(libc::EINVAL));
        }
        objects.groups.insert(id, members.to_vec());
        Ok(())
    }

    /// Deletes next hops, also from the groups that have them, like Linux. A
    /// group left empty goes away, and the routes that use it.
    fn delete_nhs(&mut self, delete: impl Fn(&NhId, &Gateway) -> bool) {
        let Some(MemoryNhs { nhs, groups }) = &mut self.nh_objects else {
            return;
        };
        nhs.retain(|id, gateway| !delete(id, gateway));
        groups.retain(|_, members| {
            members.retain(|(nh_id, _)| nhs.contains_key(nh_id));
            !members.is_empty()
        });
        self.delete_routes_without_group();
    }

    fn delete_routes_without_group(&mut self) {
        let Some(MemoryNhs { groups, .. }) = &self.nh_objects else {
            return;
        };
        self.routes.retain(|_, (route, _)| {
            route
                .nhs
                .nh_group()
                .is_none_or(|id| groups.contains_key(&id))
        });
    }
}

impl Kernel for MemoryKernel {
    fn acquire_install_lock(&mut self) -> Result<(), KernelError> {
        if self.install_lock.is_some() {
            return Ok(());
        }
        let lock = Arc::new(());
        let mut state = self.lock();
        if state.install_lock.strong_count() > 0 {
            return Err(KernelError::InUse);
        }
        state.install_lock = Arc::downgrade(&lock);
        drop(state);
        self.install_lock = Some(lock);
        Ok(())
    }

    fn release_install_lock(&mut self) {
        self.install_lock = None;
    }

    async fn add_routes(
        &mut self,
        metric: u32,
        routes: &[IntendedRoute],
    ) -> Vec<Result<(), KernelError>> {
        let mut state = self.lock();
        routes
            .iter()
            .map(|route| {
                if let Some(error) = state.errors.get(&route.prefix) {
                    return Err(error.clone());
                }
                if !has_source(&state.ifaces, route) {
                    return Err(KernelError::Io(libc::EINVAL));
                }
                let objects = state.nh_objects.as_ref();
                match &route.nhs {
                    IntendedNhs::Group(id) => {
                        if !objects.is_some_and(|objects| objects.groups.contains_key(id)) {
                            return Err(KernelError::Io(libc::EINVAL));
                        }
                    }
                    IntendedNhs::Inline(nhs) => {
                        for nh in nhs {
                            state.check_gateway(&nh.gateway)?;
                        }
                    }
                }
                state.route_writes += 1;
                state.routes.insert(route.prefix, (route.clone(), metric));
                Ok(())
            })
            .collect()
    }

    /// A route with another metric is not ours to delete: `NotFound`.
    async fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        let mut state = self.lock();
        prefixes
            .iter()
            .map(|prefix| {
                if state.errors.get(prefix) == Some(&KernelError::Permission) {
                    return Err(KernelError::Permission);
                }
                match state.routes.get(prefix) {
                    Some((_, installed)) if *installed == metric => {
                        state.routes.remove(prefix);
                        Ok(())
                    }
                    _ => Err(KernelError::NotFound),
                }
            })
            .collect()
    }

    async fn fib_snapshot(&mut self) -> Result<FibSnapshot, KernelError> {
        let state = self.lock();
        let ours = state
            .routes
            .values()
            .map(|(route, metric)| ObservedRoute::from_intended(route, *metric));
        let mut routes: Vec<ObservedRoute> = ours.chain(state.others.values().cloned()).collect();
        let no_carrier = |ifindex: IfaceIndex| {
            let mut ifaces = state.ifaces.iter();
            ifaces.any(|iface| iface.index == ifindex && !iface.up)
        };
        for nh in routes.iter_mut().flat_map(|route| &mut route.nhs) {
            if nh.is_live() && no_carrier(nh.via.ifindex()) {
                nh.state = ObservedNhState::NoCarrier;
            }
        }
        let skipped = state.skipped.as_deref().unwrap_or_default();
        Ok(FibSnapshot {
            routes: routes
                .into_iter()
                .filter(|route| !skipped.contains(&route.prefix))
                .collect(),
            complete: state.skipped.is_none(),
        })
    }

    async fn nh_objects(&mut self) -> Result<Vec<NhObject>, KernelError> {
        let state = self.lock();
        let objects = state.nh_objects.as_ref().ok_or(KernelError::Unsupported)?;
        let nhs = objects
            .nhs
            .iter()
            .map(|(id, gateway)| NhObject::Nh(*id, *gateway));
        let groups = objects
            .groups
            .iter()
            .map(|(id, members)| NhObject::Group(*id, members.clone()));
        Ok(nhs.chain(groups).collect())
    }

    async fn create_nh(&mut self, id: NhId, gateway: &Gateway) -> Result<(), KernelError> {
        let mut state = self.lock();
        state.check_nh_id(id.into())?;
        if let Some(error) = state.gateway_errors.get(&gateway.addr) {
            return Err(error.clone());
        }
        state.check_gateway(gateway)?;
        let objects = state.nh_objects.as_mut().ok_or(KernelError::Unsupported)?;
        objects.nhs.insert(id, *gateway);
        Ok(())
    }

    async fn create_nh_group(
        &mut self,
        id: NhGroupId,
        members: &[(NhId, Weight)],
    ) -> Result<(), KernelError> {
        let mut state = self.lock();
        state.check_nh_id(id.into())?;
        state.write_nh_group(id, members)
    }

    async fn replace_nh_group(
        &mut self,
        id: NhGroupId,
        members: &[(NhId, Weight)],
    ) -> Result<(), KernelError> {
        let mut state = self.lock();
        let objects = state.nh_objects.as_ref().ok_or(KernelError::Unsupported)?;
        if !objects.groups.contains_key(&id) {
            return Err(KernelError::NotFound);
        }
        state.write_nh_group(id, members)
    }

    async fn delete_nh(&mut self, id: NhId) -> Result<(), KernelError> {
        let mut state = self.lock();
        let objects = state.nh_objects.as_ref().ok_or(KernelError::Unsupported)?;
        if !objects.nhs.contains_key(&id) {
            return Err(KernelError::NotFound);
        }
        state.delete_nhs(|nh_id, _| *nh_id == id);
        Ok(())
    }

    /// Deletes the routes that use it too, like Linux.
    async fn delete_nh_group(&mut self, id: NhGroupId) -> Result<(), KernelError> {
        let mut state = self.lock();
        let objects = state.nh_objects.as_mut().ok_or(KernelError::Unsupported)?;
        objects.groups.remove(&id).ok_or(KernelError::NotFound)?;
        state.delete_routes_without_group();
        Ok(())
    }

    fn route_outcome(
        iface_change: IfaceChange,
        prefix: &IpNetwork,
        nh_id: Option<NhObjectId>,
    ) -> RouteOutcome {
        linux_route_outcome(iface_change, prefix, nh_id)
    }

    async fn ifaces(&mut self) -> Result<Vec<IfaceInfo>, KernelError> {
        Ok(self.lock().ifaces.clone())
    }

    async fn wait_for_events(&mut self) {
        self.kernel_events.wait().await;
    }

    async fn take_events(&mut self) -> Vec<KernelEvent> {
        self.kernel_events.take()
    }
}
