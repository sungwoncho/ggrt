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

//! The krib task: applies ops to the rib and writes selected routes to
//! the kernel.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use super::fib::Fib;
use super::interface::InterfaceInfo;
use super::kernel::{fib_route, Kernel, KernelError, KernelEvent};
use super::rib::{FibState, Rib, RibRoute};
use super::{
    KernelNextHop, KernelRoute, KribClient, KribOp, KribStats, ProtocolNextHop, RunMode,
    WeightedNextHop,
};
use crate::net::prefix::Prefix;
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

/// Most pending prefixes written to the kernel between channel drains.
const WRITE_CHUNK: usize = 1000;

/// Starts the krib task. To install routes, krib first deletes our routes
/// left in the kernel. Then it reads interfaces and routes, and follows
/// their changes.
pub async fn start<B: Kernel>(mut kernel: B, run_mode: RunMode) -> Result<KribClient, KernelError> {
    if let RunMode::InstallRoutes { .. } = run_mode {
        kernel.delete_all_routes().await?;
    }
    let (tx, rx) = mpsc::unbounded_channel();
    let (events_tx, events) = mpsc::unbounded_channel();
    kernel.subscribe(events_tx)?;
    let interfaces = kernel.interfaces().await?;

    let task = KribTask {
        rib: Rib::new(),
        fib: Fib::default(),
        kernel,
        run_mode,
        events,
        interfaces,
        install_failures: BTreeMap::new(),
        over_next_hop: HashSet::new(),
    };
    tokio::spawn(task.run(rx));
    Ok(KribClient { tx })
}

struct KribTask<B: Kernel> {
    /// Our routing table: the routes our daemons want.
    rib: Rib,
    /// The kernel's routing table: the routes in its main table.
    fib: Fib,
    kernel: B,
    run_mode: RunMode,
    events: mpsc::UnboundedReceiver<KernelEvent>,
    interfaces: Vec<InterfaceInfo>,
    /// Failed installs since start, per error reason.
    install_failures: BTreeMap<&'static str, u64>,
    /// Prefixes whose selected route covers a next hop of its own, e.g. a
    /// default route.
    over_next_hop: HashSet<IpNetwork>,
}

impl<B: Kernel> KribTask<B> {
    async fn run(mut self, mut ops: mpsc::UnboundedReceiver<KribOp>) {
        self.resync_fib().await;
        loop {
            // Nothing to write: wait for an op or a kernel event.
            if !self.rib.has_pending() {
                tokio::select! {
                    op = ops.recv() => {
                        let Some(op) = op else {
                            break;
                        };
                        if self.handle_op(op).await {
                            return;
                        }
                    }
                    Some(event) = self.events.recv() => self.handle_kernel_event(event).await,
                }
            }
            // Handle everything queued, so a burst costs one write, then
            // write one chunk.
            self.handle_queued_kernel_events().await;
            while let Ok(op) = ops.try_recv() {
                if self.handle_op(op).await {
                    return;
                }
            }
            self.write_pending().await;
        }
        // Every client is gone.
        self.delete_installed().await;
    }

    /// Handles an op. Returns true after a shutdown.
    async fn handle_op(&mut self, op: KribOp) -> bool {
        match op {
            KribOp::InterfaceByName(name, reply) => {
                let found = self
                    .current_interfaces()
                    .await
                    .iter()
                    .find(|interface| interface.name == name);
                let _ = reply.send(found.cloned());
            }
            KribOp::InterfaceWithAddr(addr, reply) => {
                let found = self
                    .current_interfaces()
                    .await
                    .iter()
                    .find(|interface| interface.addrs.contains(&addr));
                let _ = reply.send(found.cloned());
            }
            KribOp::FibLookup(addr, reply) => {
                self.handle_queued_kernel_events().await;
                let _ = reply.send(self.fib.lookup(addr).cloned());
            }
            KribOp::Stats(reply) => {
                let stats = match self.run_mode {
                    RunMode::InterfacesOnly => None,
                    RunMode::InstallRoutes { .. } => Some(KribStats {
                        routes_installed: self.rib.installed_count(),
                        install_failures: self
                            .install_failures
                            .iter()
                            .map(|(reason, count)| (*reason, *count))
                            .collect(),
                    }),
                };
                let _ = reply.send(stats);
            }
            KribOp::Shutdown(reply) => {
                self.delete_installed().await;
                let _ = reply.send(());
                return true;
            }
            // We install nothing, so we keep no routes.
            KribOp::BestRouteChange(_) | KribOp::RemoveProtocol(_)
                if self.run_mode == RunMode::InterfacesOnly => {}
            KribOp::BestRouteChange(changes) => self.rib.apply(changes),
            KribOp::RemoveProtocol(protocol) => self.rib.remove_protocol(protocol),
        }
        false
    }

    async fn handle_kernel_event(&mut self, event: KernelEvent) {
        match event {
            KernelEvent::InterfacesChanged => self.read_interfaces().await,
            KernelEvent::RouteAdded(route) => {
                let prefix = route.prefix;
                self.fib.add(route);
                self.repair_route(&prefix);
                self.recheck_over_next_hop(&prefix);
            }
            KernelEvent::RouteDeleted(route) => {
                self.fib.delete(&route.prefix, route.metric);
                self.repair_route(&route.prefix);
                self.recheck_over_next_hop(&route.prefix);
            }
            KernelEvent::RoutesLost => {
                if self.resync_fib().await {
                    self.repair_routes();
                }
            }
        }
    }

    /// Handles the kernel events waiting in the channel.
    async fn handle_queued_kernel_events(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            self.handle_kernel_event(event).await;
        }
    }

    /// The interfaces, with every kernel event that has arrived applied.
    async fn current_interfaces(&mut self) -> &[InterfaceInfo] {
        self.handle_queued_kernel_events().await;
        &self.interfaces
    }

    /// Reads the kernel's interfaces again, and rewrites routes through
    /// links that came, went, or went up or down. When anything changed,
    /// also resyncs the fib. On failure, keeps the old interfaces.
    async fn read_interfaces(&mut self) {
        let interfaces = match self.kernel.interfaces().await {
            Ok(interfaces) => interfaces,
            Err(err) => {
                warn!(%err, "failed to read interfaces");
                return;
            }
        };
        if self.interfaces == interfaces {
            return;
        }
        let links = changed_links(&self.interfaces, &interfaces);
        self.interfaces = interfaces;
        for prefix in self.rib.prefixes_via_link_local(&links) {
            self.rib.mark_pending(prefix);
        }
        if self.resync_fib().await {
            self.repair_routes();
        }
    }

    /// Replaces the fib with the kernel's routes. A link going down, or its
    /// last address going away, deletes routes through it without a route
    /// message. False if the read failed.
    async fn resync_fib(&mut self) -> bool {
        match self.kernel.routes().await {
            Ok(routes) => {
                self.fib.replace_all(routes);
                true
            }
            Err(KernelError::Unsupported) => false,
            Err(err) => {
                warn!(%err, "failed to read kernel routes");
                false
            }
        }
    }

    /// Marks pending our routes missing from the fib and those that failed,
    /// so the next write installs them again. Also those that cover their
    /// own next hop, which may resolve differently now.
    fn repair_routes(&mut self) {
        for prefix in &self.over_next_hop {
            self.rib.mark_pending(*prefix);
        }
        for prefix in self.rib.written_prefixes() {
            let lost = match self.rib.fib_state(&prefix) {
                FibState::Installed(installed) => !self.in_fib(installed),
                FibState::Failed(..) => true,
                FibState::NotInstalled => false,
            };
            if lost {
                self.rib.set_fib_state(&prefix, FibState::NotInstalled);
                self.rib.mark_pending(prefix);
            }
        }
    }

    /// If the fib no longer has the route we installed for `prefix`, e.g.
    /// another process deleted or changed it, marks ours pending.
    fn repair_route(&mut self, prefix: &IpNetwork) {
        let FibState::Installed(installed) = self.rib.fib_state(prefix) else {
            return;
        };
        if self.in_fib(installed) {
            return;
        }
        info!(%prefix, "our route is gone from the kernel, writing it again");
        self.rib.set_fib_state(prefix, FibState::NotInstalled);
        self.rib.mark_pending(*prefix);
    }

    /// Marks pending the routes that cover their own next hop and overlap
    /// `changed`, a prefix whose kernel route changed.
    fn recheck_over_next_hop(&mut self, changed: &IpNetwork) {
        for prefix in &self.over_next_hop {
            if overlap(prefix, changed) {
                self.rib.mark_pending(*prefix);
            }
        }
    }

    /// Whether `next_hop` would resolve through our route for `prefix` once
    /// that is installed (RFC 4271 Section 9.1.2.1). With no other route to
    /// the next hop, the kernel decides.
    fn resolves_itself(&self, prefix: &IpNetwork, next_hop: &KernelNextHop, metric: u32) -> bool {
        if !covers(prefix, next_hop) {
            return false;
        }
        self.fib.lookup(next_hop.gateway).is_some_and(|other| {
            let (ours, others) = (prefix.prefix_len(), other.prefix.prefix_len());
            ours > others || (ours == others && metric < other.metric)
        })
    }

    /// Whether the fib has `route` as we wrote it: our marking and metric,
    /// and exactly our next hops, in any order.
    fn in_fib(&self, route: &KernelRoute) -> bool {
        let RunMode::InstallRoutes { metric } = self.run_mode else {
            return false;
        };
        let Some(in_kernel) = self.fib.get(&route.prefix, metric) else {
            return false;
        };
        in_kernel.ours
            && in_kernel.next_hops.len() == route.next_hops.len()
            && route.next_hops.iter().all(|ours| {
                in_kernel
                    .next_hops
                    .iter()
                    .any(|theirs| ours.matches(theirs))
            })
    }

    /// Writes up to `WRITE_CHUNK` pending prefixes to the kernel.
    async fn write_pending(&mut self) {
        let RunMode::InstallRoutes { metric } = self.run_mode else {
            return;
        };
        // Each add, and whether it replaces a route of ours.
        let mut adds = Vec::new();
        // The same for routes left with no next hop but through themselves.
        let mut self_resolving = Vec::new();
        let mut deletes = Vec::new();
        for prefix in self.rib.take_pending(WRITE_CHUNK) {
            let fib = self.rib.fib_state(&prefix);
            let resolved = self
                .rib
                .selected_route(&prefix)
                .and_then(|selected| resolve(selected, &self.interfaces));
            let over_next_hop = resolved.as_ref().is_some_and(|route| {
                route
                    .next_hops
                    .iter()
                    .any(|next_hop| covers(&prefix, next_hop))
            });
            if over_next_hop {
                self.over_next_hop.insert(prefix);
            } else {
                self.over_next_hop.remove(&prefix);
            }
            match resolved {
                Some(mut route) => {
                    let replaces = matches!(fib, FibState::Installed(_));
                    let usable: Vec<KernelNextHop> = route
                        .next_hops
                        .iter()
                        .filter(|next_hop| !self.resolves_itself(&prefix, next_hop, metric))
                        .cloned()
                        .collect();
                    if usable.is_empty() {
                        let failed = FibState::Failed(route.clone(), KernelError::ResolvesItself);
                        if *fib != failed {
                            self_resolving.push((route, replaces));
                        }
                        continue;
                    }
                    route.next_hops = usable;
                    let unchanged = match fib {
                        FibState::Installed(installed) => *installed == route,
                        FibState::Failed(_, KernelError::ResolvesItself) => false,
                        FibState::Failed(failed, _) => *failed == route,
                        FibState::NotInstalled => false,
                    };
                    if !unchanged {
                        adds.push((route, replaces));
                    }
                }
                None => match fib {
                    FibState::Installed(_) => deletes.push((prefix, FibState::NotInstalled)),
                    _ => self.rib.set_fib_state(&prefix, FibState::NotInstalled),
                },
            }
        }

        let routes: Vec<KernelRoute> = adds.iter().map(|(route, _)| route.clone()).collect();
        let results = self.kernel.add_routes(metric, &routes).await;
        let mut failed_installs = FailedInstalls::default();
        let refused = self_resolving
            .into_iter()
            .map(|route| (route, Err(KernelError::ResolvesItself)));
        for ((route, replaces), result) in adds.into_iter().zip(results).chain(refused) {
            let prefix = route.prefix;
            match result {
                Ok(()) => {
                    self.fib.add(fib_route(&route, metric));
                    self.rib.set_fib_state(&prefix, FibState::Installed(route));
                }
                Err(err) => {
                    failed_installs.add(&route, &err);
                    *self.install_failures.entry(err.reason()).or_default() += 1;
                    // A failed replace leaves the old route in the kernel.
                    let failed = FibState::Failed(route, err);
                    if replaces {
                        deletes.push((prefix, failed));
                    } else {
                        self.rib.set_fib_state(&prefix, failed);
                    }
                }
            }
        }
        failed_installs.log();
        self.delete(deletes).await;
    }

    /// Deletes our routes for these prefixes, each then set to its state. A
    /// route that fails stays installed.
    async fn delete(&mut self, deletes: Vec<(IpNetwork, FibState)>) {
        let RunMode::InstallRoutes { metric } = self.run_mode else {
            return;
        };
        let prefixes: Vec<IpNetwork> = deletes.iter().map(|(prefix, _)| *prefix).collect();
        let results = self.kernel.delete_routes(metric, &prefixes).await;
        for ((prefix, state), result) in deletes.into_iter().zip(results) {
            match result {
                Ok(()) | Err(KernelError::NotFound) => {
                    self.fib.delete(&prefix, metric);
                    self.rib.set_fib_state(&prefix, state);
                }
                Err(err) => warn!(%prefix, %err, "failed to delete route"),
            }
        }
    }

    /// Deletes every installed route.
    async fn delete_installed(&mut self) {
        let installed = self
            .rib
            .installed_prefixes()
            .into_iter()
            .map(|prefix| (prefix, FibState::NotInstalled))
            .collect();
        self.delete(installed).await;
    }
}

/// Indexes of the links that came, went, or went up or down.
fn changed_links(old: &[InterfaceInfo], new: &[InterfaceInfo]) -> HashSet<u32> {
    let up = |interfaces: &[InterfaceInfo]| -> HashMap<u32, bool> {
        interfaces
            .iter()
            .map(|interface| (interface.index, interface.up))
            .collect()
    };
    let (old, new) = (up(old), up(new));
    old.keys()
        .chain(new.keys())
        .filter(|index| old.get(index) != new.get(index))
        .copied()
        .collect()
}

/// What to write to the kernel for `route`: its next hops, without the
/// link-local ones whose interface is gone or down. None if none is left.
fn resolve(route: &RibRoute, interfaces: &[InterfaceInfo]) -> Option<KernelRoute> {
    let next_hops: Vec<KernelNextHop> = route
        .next_hop_group
        .next_hops
        .iter()
        .filter_map(|weighted| resolve_next_hop(weighted, interfaces))
        .collect();
    if next_hops.is_empty() {
        return None;
    }
    Some(KernelRoute {
        prefix: route.prefix,
        next_hops,
    })
}

/// None if a link-local next hop's interface is gone or down.
fn resolve_next_hop(
    weighted: &WeightedNextHop,
    interfaces: &[InterfaceInfo],
) -> Option<KernelNextHop> {
    let weight = weighted.weight;
    match &weighted.next_hop {
        ProtocolNextHop::Global(addr) => Some(KernelNextHop {
            gateway: *addr,
            ifindex: None,
            weight,
        }),
        ProtocolNextHop::LinkLocal(addr, ifindex) => {
            let up = interfaces
                .iter()
                .any(|interface| interface.index == *ifindex && interface.up);
            if !up {
                debug!(gateway = %addr, ifindex, "interface of next hop not found or down");
                return None;
            }
            Some(KernelNextHop {
                gateway: IpAddr::V6(*addr),
                ifindex: Some(*ifindex),
                weight,
            })
        }
    }
}

/// Whether `prefix` covers the gateway of `next_hop`. Never for one on a
/// named interface, which needs no route to its gateway.
fn covers(prefix: &IpNetwork, next_hop: &KernelNextHop) -> bool {
    next_hop.ifindex.is_none()
        && match (prefix, next_hop.gateway) {
            (IpNetwork::V4(net), IpAddr::V4(addr)) => {
                let host = Ipv4Net {
                    addr,
                    prefix_length: 32,
                };
                net.common_prefix_len(&host) == net.prefix_length
            }
            (IpNetwork::V6(net), IpAddr::V6(addr)) => {
                let host = Ipv6Net {
                    addr,
                    prefix_length: 128,
                };
                net.common_prefix_len(&host) == net.prefix_length
            }
            _ => false,
        }
}

/// Whether one of the prefixes covers the other.
fn overlap(left: &IpNetwork, right: &IpNetwork) -> bool {
    let common = match (left, right) {
        (IpNetwork::V4(left), IpNetwork::V4(right)) => left.common_prefix_len(right),
        (IpNetwork::V6(left), IpNetwork::V6(right)) => left.common_prefix_len(right),
        _ => return false,
    };
    common == left.prefix_len().min(right.prefix_len())
}

/// Failed installs of one write: per error, how many and the first route.
#[derive(Debug, Default, PartialEq)]
struct FailedInstalls(Vec<(KernelError, usize, KernelRoute)>);

impl FailedInstalls {
    fn add(&mut self, route: &KernelRoute, err: &KernelError) {
        match self.0.iter_mut().find(|(seen, ..)| seen == err) {
            Some((_, count, _)) => *count += 1,
            None => self.0.push((err.clone(), 1, route.clone())),
        }
    }

    /// One line per error, so a dead next hop under a full table doesn't
    /// log every route.
    fn log(&self) {
        for (err, count, route) in &self.0 {
            match err {
                KernelError::Permission => error!(
                    count,
                    prefix = %route.prefix,
                    %err,
                    "failed to install routes; installing routes needs CAP_NET_ADMIN or root"
                ),
                _ => warn!(
                    count,
                    prefix = %route.prefix,
                    gateways = ?route
                        .next_hops
                        .iter()
                        .map(|next_hop| next_hop.gateway)
                        .collect::<Vec<_>>(),
                    %err,
                    "failed to install routes"
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::slice;

    use tokio::sync::oneshot;

    use crate::krib::{
        FibNextHop, FibRoute, FibRouteKind, KribChange, MemoryKernel, ProtocolRoute, RouteProtocol,
    };

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(prefix: &str, gateway: &str) -> ProtocolRoute {
        ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: net(prefix),
            next_hops: vec![WeightedNextHop::new(ProtocolNextHop::Global(
                gateway.parse().unwrap(),
            ))],
        }
    }

    fn installed(prefix: &str, gateway: &str) -> KernelRoute {
        installed_ecmp(prefix, &[gateway])
    }

    /// A route through each of `gateways`.
    fn installed_ecmp(prefix: &str, gateways: &[&str]) -> KernelRoute {
        KernelRoute {
            prefix: net(prefix),
            next_hops: gateways
                .iter()
                .map(|gateway| KernelNextHop {
                    gateway: gateway.parse().unwrap(),
                    ifindex: None,
                    weight: 1,
                })
                .collect(),
        }
    }

    /// A route through `gateway` on the interface with index `ifindex`.
    fn installed_on(prefix: &str, gateway: &str, ifindex: u32) -> KernelRoute {
        KernelRoute {
            prefix: net(prefix),
            next_hops: vec![KernelNextHop {
                gateway: gateway.parse().unwrap(),
                ifindex: Some(ifindex),
                weight: 1,
            }],
        }
    }

    fn set(prefix: &str, gateway: &str) -> KribChange {
        KribChange::Set(route(prefix, gateway))
    }

    /// A link-local next hop on the interface with index `ifindex`.
    fn link_local(ifindex: u32) -> WeightedNextHop {
        WeightedNextHop::new(ProtocolNextHop::LinkLocal(
            "fe80::2".parse().unwrap(),
            ifindex,
        ))
    }

    fn remove(prefix: &str) -> KribChange {
        KribChange::Remove(RouteProtocol::Bgp, net(prefix))
    }

    fn new_task(kernel: &MemoryKernel) -> KribTask<MemoryKernel> {
        let (events_tx, events) = mpsc::unbounded_channel();
        kernel.clone().subscribe(events_tx).unwrap();
        KribTask {
            rib: Rib::new(),
            fib: Fib::default(),
            kernel: kernel.clone(),
            run_mode: RunMode::InstallRoutes { metric: 20 },
            events,
            interfaces: Vec::new(),
            install_failures: BTreeMap::new(),
            over_next_hop: HashSet::new(),
        }
    }

    /// Another program's route through `gateway`.
    fn other(prefix: &str, metric: u32, gateway: &str) -> FibRoute {
        FibRoute {
            prefix: net(prefix),
            metric,
            ours: false,
            kind: FibRouteKind::Unicast,
            next_hops: vec![FibNextHop {
                gateway: Some(gateway.parse().unwrap()),
                ifindex: None,
                weight: 1,
            }],
        }
    }

    fn interface(index: u32, name: &str, addrs: &[&str]) -> InterfaceInfo {
        InterfaceInfo {
            index,
            name: name.to_string(),
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            up: true,
        }
    }

    #[test]
    fn test_changed_links() {
        let eth0 = interface(2, "eth0", &["192.0.2.10"]);
        let eth1 = interface(3, "eth1", &[]);
        let eth1_down = InterfaceInfo {
            up: false,
            ..eth1.clone()
        };
        let renamed = interface(3, "lnkb", &["fe80::1"]);
        // (name, old, new, changed links)
        let cases = [
            ("same", vec![eth0.clone()], vec![eth0.clone()], vec![]),
            (
                "link appears",
                vec![eth0.clone()],
                vec![eth0.clone(), eth1.clone()],
                vec![3],
            ),
            (
                "link goes away",
                vec![eth0.clone(), eth1.clone()],
                vec![eth0.clone()],
                vec![3],
            ),
            (
                "link goes down",
                vec![eth1.clone()],
                vec![eth1_down],
                vec![3],
            ),
            (
                "rename and address",
                vec![eth1.clone()],
                vec![renamed],
                vec![],
            ),
        ];
        for (name, old, new, expected) in cases {
            let expected: HashSet<u32> = expected.into_iter().collect();
            assert_eq!(changed_links(&old, &new), expected, "{}", name);
        }
    }

    #[test]
    fn test_failed_installs() {
        let routes = [
            installed("10.0.0.0/24", "192.0.2.1"),
            installed("10.0.1.0/24", "192.0.2.1"),
            installed("10.0.2.0/24", "192.0.2.2"),
        ];
        let mut failed = FailedInstalls::default();
        failed.add(&routes[0], &KernelError::Unreachable);
        failed.add(&routes[1], &KernelError::Exists);
        failed.add(&routes[2], &KernelError::Unreachable);
        assert_eq!(
            failed,
            FailedInstalls(vec![
                (KernelError::Unreachable, 2, routes[0].clone()),
                (KernelError::Exists, 1, routes[1].clone()),
            ])
        );
    }

    #[tokio::test]
    async fn test_kernel_writes() {
        struct Case {
            name: &'static str,
            /// Prefixes whose writes fail, and how.
            errors: Vec<(&'static str, KernelError)>,
            /// Each batch is handled, then written.
            batches: Vec<Vec<KribChange>>,
            kernel: Vec<(&'static str, &'static str)>,
            fib: Vec<(&'static str, FibState)>,
        }

        let cases = vec![
            Case {
                name: "add",
                errors: vec![],
                batches: vec![vec![set("10.0.0.0/24", "192.0.2.1")]],
                kernel: vec![("10.0.0.0/24", "192.0.2.1")],
                fib: vec![(
                    "10.0.0.0/24",
                    FibState::Installed(installed("10.0.0.0/24", "192.0.2.1")),
                )],
            },
            Case {
                name: "replace next hop",
                errors: vec![],
                batches: vec![
                    vec![set("10.0.0.0/24", "192.0.2.1")],
                    vec![set("10.0.0.0/24", "192.0.2.2")],
                ],
                kernel: vec![("10.0.0.0/24", "192.0.2.2")],
                fib: vec![(
                    "10.0.0.0/24",
                    FibState::Installed(installed("10.0.0.0/24", "192.0.2.2")),
                )],
            },
            Case {
                name: "remove",
                errors: vec![],
                batches: vec![
                    vec![set("10.0.0.0/24", "192.0.2.1")],
                    vec![remove("10.0.0.0/24")],
                ],
                kernel: vec![],
                fib: vec![("10.0.0.0/24", FibState::NotInstalled)],
            },
            Case {
                name: "unreachable fails, others stay installed",
                errors: vec![("10.0.1.0/24", KernelError::Unreachable)],
                batches: vec![vec![
                    set("10.0.0.0/24", "192.0.2.1"),
                    set("10.0.1.0/24", "198.51.100.1"),
                ]],
                kernel: vec![("10.0.0.0/24", "192.0.2.1")],
                fib: vec![
                    (
                        "10.0.0.0/24",
                        FibState::Installed(installed("10.0.0.0/24", "192.0.2.1")),
                    ),
                    (
                        "10.0.1.0/24",
                        FibState::Failed(
                            installed("10.0.1.0/24", "198.51.100.1"),
                            KernelError::Unreachable,
                        ),
                    ),
                ],
            },
            Case {
                name: "exists fails",
                errors: vec![("10.0.0.0/24", KernelError::Exists)],
                batches: vec![vec![set("10.0.0.0/24", "192.0.2.1")]],
                kernel: vec![],
                fib: vec![(
                    "10.0.0.0/24",
                    FibState::Failed(installed("10.0.0.0/24", "192.0.2.1"), KernelError::Exists),
                )],
            },
            Case {
                name: "removing a failed route clears it",
                errors: vec![("10.0.0.0/24", KernelError::Unreachable)],
                batches: vec![
                    vec![set("10.0.0.0/24", "198.51.100.1")],
                    vec![remove("10.0.0.0/24")],
                ],
                kernel: vec![],
                fib: vec![("10.0.0.0/24", FibState::NotInstalled)],
            },
        ];

        for case in cases {
            let kernel = MemoryKernel::new();
            for (prefix, error) in case.errors {
                kernel.set_error(net(prefix), Some(error));
            }
            let mut task = new_task(&kernel);
            for batch in case.batches {
                task.handle_op(KribOp::BestRouteChange(batch)).await;
                task.write_pending().await;
            }
            let expected: HashMap<IpNetwork, KernelRoute> = case
                .kernel
                .into_iter()
                .map(|(prefix, gateway)| (net(prefix), installed(prefix, gateway)))
                .collect();
            assert_eq!(kernel.routes(), expected, "{}", case.name);
            for (prefix, fib) in case.fib {
                assert_eq!(
                    task.rib.fib_state(&net(prefix)),
                    &fib,
                    "{} {}",
                    case.name,
                    prefix
                );
            }
        }
    }

    #[tokio::test]
    async fn test_link_local_next_hop() {
        let cases = [("interface up", 3, Some(3)), ("no such interface", 9, None)];
        for (name, key, expected) in cases {
            let kernel = MemoryKernel::new();
            kernel.set_interfaces(vec![
                interface(2, "eth0", &["fe80::1"]),
                interface(3, "eth1", &["fe80::1", "2001:db8:1::1"]),
            ]);
            let mut task = new_task(&kernel);
            task.read_interfaces().await;
            let change = KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net("2001:db8:100::/48"),
                next_hops: vec![link_local(key)],
            });
            task.handle_op(KribOp::BestRouteChange(vec![change])).await;
            task.write_pending().await;
            assert_eq!(
                kernel.routes().remove(&net("2001:db8:100::/48")),
                expected.map(|ifindex| installed_on("2001:db8:100::/48", "fe80::2", ifindex)),
                "{}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_link_local_route_follows_its_interface() {
        let prefix = net("2001:db8:100::/48");
        let kernel = MemoryKernel::new();
        let mut task = new_task(&kernel);
        task.read_interfaces().await;
        let change = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix,
            next_hops: vec![link_local(3)],
        });
        task.handle_op(KribOp::BestRouteChange(vec![change])).await;
        task.write_pending().await;
        assert_eq!(kernel.routes().get(&prefix), None);

        // (name, the interface: index, name and whether it is up, whether
        // the route is in the kernel)
        let cases = [
            ("interface appears", Some((3, "eth1", true)), true),
            ("interface renamed", Some((3, "lnkb", true)), true),
            ("interface goes down", Some((3, "lnkb", false)), false),
            ("interface comes back up", Some((3, "lnkb", true)), true),
            ("interface created again", Some((4, "lnkb", true)), false),
            ("interface goes away", None, false),
        ];
        for (name, link, expected) in cases {
            let interfaces = link
                .map(|(ifindex, ifname, up)| InterfaceInfo {
                    up,
                    ..interface(ifindex, ifname, &["fe80::1"])
                })
                .into_iter()
                .collect();
            kernel.set_interfaces(interfaces);
            task.read_interfaces().await;
            task.write_pending().await;
            let installed_route = installed_on("2001:db8:100::/48", "fe80::2", 3);
            assert_eq!(
                kernel.routes().remove(&prefix),
                expected.then_some(installed_route),
                "{}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_interface_change_reinstalls_lost_routes() {
        let lost = net("10.0.0.0/24");
        let kept = net("10.0.1.0/24");
        let eth0 = interface(2, "eth0", &["192.0.2.10"]);
        let cases = [
            (
                "link down and up",
                InterfaceInfo {
                    up: false,
                    ..eth0.clone()
                },
            ),
            ("last address removed and added", interface(2, "eth0", &[])),
        ];
        for (name, broken) in cases {
            let kernel = MemoryKernel::new();
            kernel.set_interfaces(vec![eth0.clone()]);
            let mut task = new_task(&kernel);
            task.read_interfaces().await;
            task.handle_op(KribOp::BestRouteChange(vec![
                set("10.0.0.0/24", "192.0.2.1"),
                set("10.0.1.0/24", "198.51.100.1"),
            ]))
            .await;
            task.write_pending().await;

            // The kernel deletes the route through eth0 and refuses it
            // until eth0 is back.
            kernel.remove_route(&lost);
            kernel.set_error(lost, Some(KernelError::Unreachable));
            kernel.set_interfaces(vec![broken]);
            task.read_interfaces().await;
            task.write_pending().await;
            assert!(
                matches!(task.rib.fib_state(&lost), FibState::Failed(..)),
                "{}",
                name
            );
            assert!(
                matches!(task.rib.fib_state(&kept), FibState::Installed(_)),
                "{}",
                name
            );

            kernel.set_error(lost, None);
            kernel.set_interfaces(vec![eth0.clone()]);
            task.read_interfaces().await;
            task.write_pending().await;
            assert_eq!(
                kernel.routes(),
                HashMap::from([
                    (lost, installed("10.0.0.0/24", "192.0.2.1")),
                    (kept, installed("10.0.1.0/24", "198.51.100.1")),
                ]),
                "{}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_route_changed_by_other_is_installed_again() {
        let prefix = net("10.0.0.0/24");
        let kernel = MemoryKernel::new();
        let mut task = new_task(&kernel);
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        task.write_pending().await;

        kernel.delete_route_by_other(&prefix);
        assert!(kernel.routes().is_empty());
        task.handle_queued_kernel_events().await;
        task.write_pending().await;
        assert_eq!(
            kernel.routes(),
            HashMap::from([(prefix, installed("10.0.0.0/24", "192.0.2.1"))])
        );

        // (name, event, whether we write our route again)
        let ours = |metric: u32, gateway: &str| FibRoute {
            ours: true,
            ..other("10.0.0.0/24", metric, gateway)
        };
        let mut extra_next_hop = ours(20, "192.0.2.1");
        extra_next_hop.next_hops.push(FibNextHop {
            gateway: Some("192.0.2.9".parse().unwrap()),
            ifindex: None,
            weight: 1,
        });
        let mut other_weight = ours(20, "192.0.2.1");
        other_weight.next_hops[0].weight = 2;
        let cases = [
            (
                "echo of our own write",
                KernelEvent::RouteAdded(ours(20, "192.0.2.1")),
                false,
            ),
            (
                "our route with another weight",
                KernelEvent::RouteAdded(other_weight),
                true,
            ),
            (
                "our route with another next hop added",
                KernelEvent::RouteAdded(extra_next_hop),
                true,
            ),
            (
                "our route replaced with another gateway",
                KernelEvent::RouteAdded(ours(20, "192.0.2.9")),
                true,
            ),
            (
                "our marking with another metric",
                KernelEvent::RouteDeleted(ours(30, "192.0.2.9")),
                false,
            ),
            (
                "another route for the prefix",
                KernelEvent::RouteAdded(other("10.0.0.0/24", 0, "192.0.2.9")),
                false,
            ),
        ];
        for (name, event, rewritten) in cases {
            task.handle_kernel_event(event).await;
            assert_eq!(task.rib.has_pending(), rewritten, "{}", name);
            task.write_pending().await;
        }
    }

    /// A route that would become the route to its own next hop stays out of
    /// the kernel (RFC 4271 Section 9.1.2.1).
    #[tokio::test]
    async fn test_route_through_itself_not_installed() {
        let lan = || vec![other("2001:db8:1::/64", 256, "::")];
        let ipv4_lan = || vec![other("192.0.2.0/24", 0, "0.0.0.0")];
        // (name, others' routes, prefix, gateways, gateways in the kernel)
        let cases = [
            (
                "own address",
                lan(),
                "2001:db8:1::2/128",
                vec!["2001:db8:1::2"],
                vec![],
            ),
            (
                "half of the LAN",
                lan(),
                "2001:db8:1::/65",
                vec!["2001:db8:1::2"],
                vec![],
            ),
            (
                "the LAN, with a better metric",
                lan(),
                "2001:db8:1::/64",
                vec!["2001:db8:1::2"],
                vec![],
            ),
            (
                "own IPv4 address",
                ipv4_lan(),
                "192.0.2.2/32",
                vec!["192.0.2.2"],
                vec![],
            ),
            (
                "the IPv4 LAN, with a worse metric",
                ipv4_lan(),
                "192.0.2.0/24",
                vec!["192.0.2.2"],
                vec!["192.0.2.2"],
            ),
            (
                "another neighbor's address",
                lan(),
                "2001:db8:1::3/128",
                vec!["2001:db8:1::2"],
                vec!["2001:db8:1::2"],
            ),
            (
                "one of two next hops",
                lan(),
                "2001:db8:1::2/128",
                vec!["2001:db8:1::2", "2001:db8:1::3"],
                vec!["2001:db8:1::3"],
            ),
            (
                "default route",
                lan(),
                "::/0",
                vec!["2001:db8:1::2"],
                vec!["2001:db8:1::2"],
            ),
            (
                "IPv4 default route",
                ipv4_lan(),
                "0.0.0.0/0",
                vec!["192.0.2.2"],
                vec!["192.0.2.2"],
            ),
            (
                "no other route to the next hop: up to the kernel",
                vec![],
                "2001:db8:1::2/128",
                vec!["2001:db8:1::2"],
                vec!["2001:db8:1::2"],
            ),
        ];
        for (name, others, prefix, gateways, expected) in cases {
            let kernel = MemoryKernel::new();
            for route in others {
                kernel.add_other_route(route, false);
            }
            let mut task = new_task(&kernel);
            task.resync_fib().await;
            let change = KribChange::Set(ProtocolRoute {
                next_hops: gateways
                    .iter()
                    .map(|gateway| {
                        WeightedNextHop::new(ProtocolNextHop::Global(gateway.parse().unwrap()))
                    })
                    .collect(),
                ..route(prefix, gateways[0])
            });
            task.handle_op(KribOp::BestRouteChange(vec![change])).await;
            task.write_pending().await;
            let in_kernel = kernel.routes().remove(&net(prefix));
            if expected.is_empty() {
                assert_eq!(in_kernel, None, "{}", name);
                assert_eq!(
                    task.rib.fib_state(&net(prefix)),
                    &FibState::Failed(
                        installed_ecmp(prefix, &gateways),
                        KernelError::ResolvesItself
                    ),
                    "{}",
                    name
                );
            } else {
                assert_eq!(
                    in_kernel,
                    Some(installed_ecmp(prefix, &expected)),
                    "{}",
                    name
                );
            }
        }
    }

    #[tokio::test]
    async fn test_route_through_itself_follows_changes() {
        type Step = fn(&MemoryKernel) -> Option<KribChange>;
        const HOST: &str = "2001:db8:1::2/128";
        // (name, step, the host route's gateway in the kernel)
        let steps: [(&str, Step, Option<&str>); 9] = [
            (
                "through another neighbor",
                |_| Some(set(HOST, "2001:db8:1::3")),
                Some("2001:db8:1::3"),
            ),
            (
                "moves to itself",
                |_| Some(set(HOST, "2001:db8:1::2")),
                None,
            ),
            (
                "other route to the next hop added",
                |kernel| {
                    kernel.add_other_route(other(HOST, 10, "2001:db8:1::9"), true);
                    None
                },
                Some("2001:db8:1::2"),
            ),
            (
                "and deleted",
                |kernel| {
                    kernel.delete_other_route(net(HOST), 10, true);
                    None
                },
                None,
            ),
            (
                "added, event lost",
                |kernel| {
                    kernel.add_other_route(other(HOST, 10, "2001:db8:1::9"), false);
                    kernel.lose_route_events();
                    None
                },
                Some("2001:db8:1::2"),
            ),
            (
                "deleted, event lost",
                |kernel| {
                    kernel.delete_other_route(net(HOST), 10, false);
                    kernel.lose_route_events();
                    None
                },
                None,
            ),
            (
                "back through another neighbor",
                |_| Some(set(HOST, "2001:db8:1::3")),
                Some("2001:db8:1::3"),
            ),
            (
                "to itself again",
                |_| Some(set(HOST, "2001:db8:1::2")),
                None,
            ),
            ("withdrawn", |_| Some(remove(HOST)), None),
        ];
        let kernel = MemoryKernel::new();
        kernel.add_other_route(other("2001:db8:1::/64", 256, "::"), false);
        let mut task = new_task(&kernel);
        task.resync_fib().await;
        for (name, step, expected) in steps {
            if let Some(change) = step(&kernel) {
                task.handle_op(KribOp::BestRouteChange(vec![change])).await;
            }
            task.handle_queued_kernel_events().await;
            task.write_pending().await;
            assert_eq!(
                kernel.routes().remove(&net(HOST)),
                expected.map(|gateway| installed(HOST, gateway)),
                "{}",
                name
            );
        }
        assert!(task.over_next_hop.is_empty());
        assert_eq!(task.rib.fib_state(&net(HOST)), &FibState::NotInstalled);
    }

    #[tokio::test]
    async fn test_ecmp_route() {
        let prefix = net("2001:db8:100::/48");
        let kernel = MemoryKernel::new();
        let link = |index: u32, up: bool| InterfaceInfo {
            up,
            ..interface(index, &format!("eth{}", index), &["fe80::1"])
        };
        kernel.set_interfaces(vec![link(3, true), link(4, true)]);
        let mut task = new_task(&kernel);
        task.read_interfaces().await;
        let change = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix,
            next_hops: vec![
                link_local(4),
                WeightedNextHop {
                    next_hop: ProtocolNextHop::Global("2001:db8::1".parse().unwrap()),
                    weight: 2,
                },
                link_local(3),
            ],
        });
        task.handle_op(KribOp::BestRouteChange(vec![change])).await;
        task.write_pending().await;

        let global = KernelNextHop {
            gateway: "2001:db8::1".parse().unwrap(),
            ifindex: None,
            weight: 2,
        };
        let on = |ifindex: u32| KernelNextHop {
            gateway: "fe80::2".parse().unwrap(),
            ifindex: Some(ifindex),
            weight: 1,
        };
        // (name, whether eth3 and eth4 are up, next hops in the kernel)
        let cases = [
            ("all up", (true, true), vec![global.clone(), on(3), on(4)]),
            ("eth3 down", (false, true), vec![global.clone(), on(4)]),
            ("both down", (false, false), vec![global.clone()]),
            ("both up", (true, true), vec![global.clone(), on(3), on(4)]),
        ];
        for (name, (eth3, eth4), expected) in cases {
            kernel.set_interfaces(vec![link(3, eth3), link(4, eth4)]);
            task.read_interfaces().await;
            task.write_pending().await;
            assert_eq!(
                kernel.routes().remove(&prefix).map(|route| route.next_hops),
                Some(expected),
                "{}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_kernel_routes() {
        let addr: IpAddr = "10.1.2.3".parse().unwrap();
        let kernel = MemoryKernel::new();
        kernel.add_other_route(other("0.0.0.0/0", 0, "192.0.2.1"), false);
        let krib = start(kernel.clone(), RunMode::InstallRoutes { metric: 20 })
            .await
            .unwrap();
        // Ours don't count.
        krib.update(vec![set("10.1.0.0/16", "192.0.2.5")]);

        type Step = Box<dyn Fn(&MemoryKernel)>;
        let steps: Vec<(&str, Step, &str)> = vec![
            ("read at startup", Box::new(|_| {}), "192.0.2.1"),
            (
                "added",
                Box::new(|kernel| {
                    kernel.add_other_route(other("10.0.0.0/8", 0, "192.0.2.2"), true)
                }),
                "192.0.2.2",
            ),
            (
                "replaced",
                Box::new(|kernel| {
                    kernel.add_other_route(other("10.0.0.0/8", 0, "192.0.2.3"), true)
                }),
                "192.0.2.3",
            ),
            (
                "deleted",
                Box::new(|kernel| kernel.delete_other_route(net("10.0.0.0/8"), 0, true)),
                "192.0.2.1",
            ),
            (
                "read again after lost events",
                Box::new(|kernel| {
                    kernel.add_other_route(other("10.1.2.0/24", 0, "192.0.2.4"), false);
                    kernel.lose_route_events();
                }),
                "192.0.2.4",
            ),
            (
                "read again when interfaces change, as a link down deletes routes silently",
                Box::new(|kernel| {
                    kernel.delete_other_route(net("10.1.2.0/24"), 0, false);
                    kernel.set_interfaces(vec![interface(2, "eth0", &["192.0.2.10"])]);
                }),
                "192.0.2.1",
            ),
        ];
        for (name, step, expected) in steps {
            step(&kernel);
            let found = krib
                .fib_lookup(addr)
                .await
                .and_then(|route| route.next_hops[0].gateway);
            assert_eq!(found, Some(expected.parse().unwrap()), "{}", name);
        }
        krib.shutdown().await;
        assert_eq!(KribClient::disconnected().fib_lookup(addr).await, None);
    }

    #[tokio::test]
    async fn test_failed_replace_deletes_old_route() {
        let prefix = net("10.0.0.0/24");
        let kernel = MemoryKernel::new();
        let mut task = new_task(&kernel);
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        task.write_pending().await;

        // The kernel keeps the old route when a replace fails.
        kernel.set_error(prefix, Some(KernelError::Unreachable));
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "198.51.100.1",
        )]))
        .await;
        task.write_pending().await;
        assert!(kernel.routes().is_empty());
        assert_eq!(
            task.rib.fib_state(&prefix),
            &FibState::Failed(
                installed("10.0.0.0/24", "198.51.100.1"),
                KernelError::Unreachable
            )
        );
    }

    #[tokio::test]
    async fn test_stats() {
        let kernel = MemoryKernel::new();
        kernel.set_error(net("10.0.1.0/24"), Some(KernelError::Unreachable));
        kernel.set_error(net("10.0.2.0/24"), Some(KernelError::Unreachable));
        kernel.set_error(net("10.0.3.0/24"), Some(KernelError::Exists));
        let mut task = new_task(&kernel);
        task.handle_op(KribOp::BestRouteChange(vec![
            set("10.0.0.0/24", "192.0.2.1"),
            set("10.0.1.0/24", "192.0.2.1"),
            set("10.0.2.0/24", "192.0.2.1"),
            set("10.0.3.0/24", "192.0.2.1"),
        ]))
        .await;
        task.write_pending().await;

        let (reply_tx, reply_rx) = oneshot::channel();
        task.handle_op(KribOp::Stats(reply_tx)).await;
        assert_eq!(
            reply_rx.await.unwrap(),
            Some(KribStats {
                routes_installed: 1,
                install_failures: vec![("Exists", 1), ("Unreachable", 2)],
            })
        );
    }

    #[tokio::test]
    async fn test_coalesced_flap_writes_last_route() {
        let kernel = MemoryKernel::new();
        let mut task = new_task(&kernel);
        for batch in [
            vec![set("10.0.0.0/24", "192.0.2.1")],
            vec![remove("10.0.0.0/24")],
            vec![set("10.0.0.0/24", "192.0.2.2")],
        ] {
            task.handle_op(KribOp::BestRouteChange(batch)).await;
        }
        // The failed write shows which route reached the kernel.
        kernel.set_error(net("10.0.0.0/24"), Some(KernelError::Io(libc::EIO)));
        task.write_pending().await;
        assert_eq!(
            task.rib.fib_state(&net("10.0.0.0/24")),
            &FibState::Failed(
                installed("10.0.0.0/24", "192.0.2.2"),
                KernelError::Io(libc::EIO)
            )
        );
        assert!(!task.rib.has_pending());
    }

    #[tokio::test]
    async fn test_remove_protocol_deletes_its_routes() {
        let kernel = MemoryKernel::new();
        let mut task = new_task(&kernel);
        task.handle_op(KribOp::BestRouteChange(vec![
            set("10.0.0.0/24", "192.0.2.1"),
            set("10.0.1.0/24", "192.0.2.1"),
        ]))
        .await;
        task.write_pending().await;
        assert_eq!(kernel.routes().len(), 2);

        task.handle_op(KribOp::RemoveProtocol(RouteProtocol::Bgp))
            .await;
        task.write_pending().await;
        assert!(kernel.routes().is_empty());
    }

    #[tokio::test]
    async fn test_start_and_shutdown_clean_the_kernel() {
        let mut kernel = MemoryKernel::new();
        let leftover = installed("10.9.0.0/24", "192.0.2.9");
        assert_eq!(kernel.add_routes(30, &[leftover]).await, vec![Ok(())]);

        let krib = start(kernel.clone(), RunMode::InstallRoutes { metric: 20 })
            .await
            .unwrap();
        assert!(kernel.routes().is_empty());
        krib.shutdown().await;

        let mut task = new_task(&kernel);
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        task.write_pending().await;
        assert_eq!(kernel.metric(&net("10.0.0.0/24")), Some(20));
        task.delete_installed().await;
        assert!(kernel.routes().is_empty());
    }

    #[tokio::test]
    async fn test_start_fails_without_permission() {
        let mut kernel = MemoryKernel::new();
        let leftover = installed("10.9.0.0/24", "192.0.2.9");
        assert_eq!(kernel.add_routes(20, &[leftover]).await, vec![Ok(())]);
        kernel.set_error(net("10.9.0.0/24"), Some(KernelError::Permission));

        let result = start(kernel, RunMode::InstallRoutes { metric: 20 }).await;
        assert!(matches!(result, Err(KernelError::Permission)));
    }

    #[tokio::test]
    async fn test_without_table_leaves_the_kernel_alone() {
        let mut kernel = MemoryKernel::new();
        let leftover = installed("10.9.0.0/24", "192.0.2.9");
        assert_eq!(
            kernel.add_routes(20, slice::from_ref(&leftover)).await,
            vec![Ok(())]
        );

        let krib = start(kernel.clone(), RunMode::InterfacesOnly)
            .await
            .unwrap();
        krib.update(vec![set("10.0.0.0/24", "192.0.2.1")]);
        assert_eq!(krib.stats().await, None);
        krib.shutdown().await;
        assert_eq!(
            kernel.routes(),
            HashMap::from([(leftover.prefix, leftover)])
        );
    }

    #[tokio::test]
    async fn test_interface_lookup() {
        let kernel = MemoryKernel::new();
        kernel.set_interfaces(vec![
            interface(1, "lo", &["127.0.0.1"]),
            interface(2, "eth0", &["10.0.0.1", "fe80::1"]),
        ]);
        let krib = start(kernel.clone(), RunMode::InterfacesOnly)
            .await
            .unwrap();

        let by_name = [("eth0", Some(2)), ("eth1", None)];
        for (name, expected) in by_name {
            let found = krib.interface(name).await.map(|interface| interface.index);
            assert_eq!(found, expected, "{}", name);
        }
        let with_addr = [("127.0.0.1", Some(1)), ("10.0.0.9", None)];
        for (addr, expected) in with_addr {
            let found = krib
                .interface_with_addr(addr.parse().unwrap())
                .await
                .map(|interface| interface.index);
            assert_eq!(found, expected, "{}", addr);
        }

        // A change is read again before the next lookup.
        kernel.set_interfaces(vec![interface(3, "eth0", &["10.0.0.2"])]);
        assert_eq!(
            krib.interface("eth0").await,
            Some(interface(3, "eth0", &["10.0.0.2"]))
        );

        let disconnected = KribClient::disconnected();
        assert!(!disconnected.is_connected());
        assert_eq!(disconnected.interface("eth0").await, None);
    }
}
