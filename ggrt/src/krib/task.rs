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

use std::collections::{BTreeMap, HashSet};

use tokio::sync::mpsc;
use tracing::{error, warn};

use super::interface::{InterfaceIndex, InterfaceInfo};
use super::kernel::{Kernel, KernelError, KernelEvent, KernelEventSender};
use super::rib::Rib;
use super::table_route::FibState;
use super::{KernelRoute, KribClient, KribOp, KribStats, RunMode};
use crate::net::IpNetwork;

/// Most prefixes written to the kernel at once. Ops are handled between
/// chunks.
const WRITE_CHUNK: usize = 1000;

/// Starts the krib task. To install routes, krib first deletes our routes
/// left in the kernel. Then it reads interfaces and routes, and follows
/// their changes.
pub async fn start<B: Kernel>(mut kernel: B, run_mode: RunMode) -> Result<KribClient, KernelError> {
    if let RunMode::InstallRoutes { .. } = run_mode {
        kernel.delete_all_routes().await?;
    }
    let (tx, ops) = mpsc::unbounded_channel();
    kernel.subscribe(KernelEventSender::new(tx.downgrade()))?;
    let interfaces = kernel.interfaces().await?;

    let mut task = KribTask {
        rib: Rib::new(run_mode.metric()),
        kernel,
        run_mode,
        ops,
        interfaces,
        install_failures: BTreeMap::new(),
    };
    task.rib.set_up_interfaces(up_interfaces(&task.interfaces));
    tokio::spawn(task.run());
    Ok(KribClient { tx })
}

struct KribTask<B: Kernel> {
    rib: Rib,
    kernel: B,
    run_mode: RunMode,
    /// From clients, and the kernel's events.
    ops: mpsc::UnboundedReceiver<KribOp>,
    interfaces: Vec<InterfaceInfo>,
    /// Failed installs since start, per error reason.
    install_failures: BTreeMap<&'static str, u64>,
}

impl<B: Kernel> KribTask<B> {
    /// Handles every op in the queue before each write, so a burst costs one
    /// write.
    async fn run(mut self) {
        self.read_routes().await;
        loop {
            if self.rib.has_work() && self.ops.is_empty() {
                self.write_routes().await;
                continue;
            }
            let Some(op) = self.ops.recv().await else {
                break;
            };
            if self.handle_op(op).await {
                break;
            }
        }
        self.delete_installed().await;
    }

    /// Handles an op. Returns true after a shutdown.
    async fn handle_op(&mut self, op: KribOp) -> bool {
        match op {
            KribOp::InterfaceByName(name, reply) => {
                let found = self
                    .interfaces
                    .iter()
                    .find(|interface| interface.name == name);
                let _ = reply.send(found.cloned());
            }
            KribOp::InterfaceWithAddr(addr, reply) => {
                let found = self
                    .interfaces
                    .iter()
                    .find(|interface| interface.addrs.contains(&addr));
                let _ = reply.send(found.cloned());
            }
            KribOp::FibLookup(addr, reply) => {
                let _ = reply.send(self.rib.kernel_lookup(addr));
            }
            KribOp::KernelEvent(event) => self.handle_kernel_event(event).await,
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
        let known_routes = match event {
            KernelEvent::InterfacesChanged => {
                match self.read_interfaces().await {
                    // A link going down, or its last address going away,
                    // deletes its routes without an event.
                    Ok(true) => self.read_routes().await,
                    Ok(false) => {}
                    Err(err) => warn!(%err, "failed to read interfaces"),
                }
                true
            }
            KernelEvent::RouteAdded(route) => self.rib.kernel_route_added(route),
            KernelEvent::RouteReplaced(route) => self.rib.kernel_route_replaced(route),
            KernelEvent::RouteDeleted(route) => self.rib.kernel_route_deleted(&route),
            KernelEvent::RoutesLost => false,
        };
        if !known_routes {
            self.read_routes().await;
        }
    }

    /// Reads the kernel's interfaces again. Returns true if they changed. On
    /// failure, keeps the old ones.
    async fn read_interfaces(&mut self) -> Result<bool, KernelError> {
        let interfaces = self.kernel.interfaces().await?;
        if self.interfaces == interfaces {
            return Ok(false);
        }
        self.interfaces = interfaces;
        self.rib.set_up_interfaces(up_interfaces(&self.interfaces));
        Ok(true)
    }

    /// Reads all the kernel's routes.
    async fn read_routes(&mut self) {
        match self.kernel.routes().await {
            Ok(routes) => self.rib.replace_kernel_routes(routes),
            Err(KernelError::Unsupported) => {}
            Err(err) => warn!(%err, "failed to read kernel routes"),
        }
    }

    /// Resolves next hops, then writes up to `WRITE_CHUNK` prefixes to
    /// the kernel.
    async fn write_routes(&mut self) {
        self.rib.resolve_next_hops();
        let RunMode::InstallRoutes { metric } = self.run_mode else {
            return;
        };
        let mut adds = Vec::new();
        let mut withdrawn = Vec::new();
        for prefix in self.rib.take_to_write(WRITE_CHUNK) {
            match self.rib.kernel_route(&prefix) {
                Some(route) => adds.push(route),
                None => withdrawn.push(prefix),
            }
        }

        let covering = self.rib.withdrawn_covering(&adds).into_iter();
        self.delete(
            covering
                .map(|prefix| (prefix, FibState::NotInstalled))
                .collect(),
        )
        .await;
        let mut deletes = Vec::new();
        for prefix in withdrawn {
            if self.rib.fib_state(&prefix) == &FibState::Installed {
                deletes.push((prefix, FibState::NotInstalled));
            } else {
                self.rib.set_fib_state(&prefix, FibState::NotInstalled);
            }
        }

        let results = self.kernel.add_routes(metric, &adds).await;
        let mut failed_installs = FailedInstalls::default();
        for (route, result) in adds.iter().zip(results) {
            let prefix = route.prefix;
            match result {
                Ok(()) => self.rib.set_fib_state(&prefix, FibState::Installed),
                Err(err) => {
                    failed_installs.add(route, &err);
                    *self.install_failures.entry(err.reason()).or_default() += 1;
                    // A failed replace leaves the old route in the kernel.
                    let failed = FibState::Failed(err);
                    if self.rib.fib_state(&prefix) == &FibState::Installed {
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
                        .nhs
                        .iter()
                        .map(|next_hop| next_hop.neighbor.addr)
                        .collect::<Vec<_>>(),
                    %err,
                    "failed to install routes"
                ),
            }
        }
    }
}

/// Indexes of the interfaces that are up.
fn up_interfaces(interfaces: &[InterfaceInfo]) -> HashSet<InterfaceIndex> {
    interfaces
        .iter()
        .filter(|interface| interface.up)
        .map(|interface| interface.index)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::slice;

    use tokio::sync::oneshot;

    use crate::krib::interface::interface_index;
    use crate::krib::{
        FibNextHop, FibRoute, FibRouteKind, KernelNextHop, KribChange, MemoryKernel, Neighbor,
        NextHop, ProtocolRoute, RouteProtocol, Via, Weight,
    };

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(prefix: &str, gateway: &str) -> ProtocolRoute {
        ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: net(prefix),
            nhs: BTreeMap::from([(NextHop::Direct(gateway.parse().unwrap()), Weight::ONE)]),
        }
    }

    fn installed(prefix: &str, gateway: &str) -> KernelRoute {
        installed_ecmp(prefix, &[gateway])
    }

    /// A route through each of `gateways` on eth0.
    fn installed_ecmp(prefix: &str, gateways: &[&str]) -> KernelRoute {
        KernelRoute {
            prefix: net(prefix),
            nhs: gateways
                .iter()
                .map(|gateway| KernelNextHop {
                    neighbor: Neighbor {
                        addr: gateway.parse().unwrap(),
                        ifindex: interface_index(2),
                        onlink: false,
                    },
                    weight: Weight::ONE,
                })
                .collect(),
        }
    }

    /// A route through `gateway` on the interface with index `ifindex`.
    fn installed_on(prefix: &str, gateway: &str, ifindex: u32) -> KernelRoute {
        KernelRoute {
            prefix: net(prefix),
            nhs: vec![KernelNextHop {
                neighbor: Neighbor {
                    addr: gateway.parse().unwrap(),
                    ifindex: interface_index(ifindex),
                    onlink: false,
                },
                weight: Weight::ONE,
            }],
        }
    }

    fn set(prefix: &str, gateway: &str) -> KribChange {
        KribChange::Set(route(prefix, gateway))
    }

    /// A link-local next hop on the interface with index `ifindex`.
    fn link_local(ifindex: u32) -> NextHop {
        NextHop::LinkLocal("fe80::2".parse().unwrap(), interface_index(ifindex))
    }

    fn remove(prefix: &str) -> KribChange {
        KribChange::Remove(RouteProtocol::Bgp, net(prefix))
    }

    /// A kernel with eth0 up, on 192.0.2.0/24 and 198.51.100.0/24.
    fn connected_kernel() -> MemoryKernel {
        let kernel = MemoryKernel::new();
        kernel.set_interfaces(vec![interface(2, "eth0", &["192.0.2.10"])]);
        kernel.add_other_route(connected_route("192.0.2.0/24", 2), false);
        kernel.add_other_route(connected_route("198.51.100.0/24", 2), false);
        kernel
    }

    async fn new_task(kernel: &MemoryKernel) -> KribTask<MemoryKernel> {
        new_task_with_client(kernel).await.0
    }

    async fn handle_queued_ops(task: &mut KribTask<MemoryKernel>) {
        while let Ok(op) = task.ops.try_recv() {
            task.handle_op(op).await;
        }
    }

    /// Kernel events reach the task only while the client is kept.
    async fn new_task_with_client(kernel: &MemoryKernel) -> (KribTask<MemoryKernel>, KribClient) {
        let (tx, ops) = mpsc::unbounded_channel();
        let events_tx = KernelEventSender::new(tx.downgrade());
        kernel.clone().subscribe(events_tx).unwrap();
        let mut task = KribTask {
            rib: Rib::new(20),
            kernel: kernel.clone(),
            run_mode: RunMode::InstallRoutes { metric: 20 },
            ops,
            interfaces: Vec::new(),
            install_failures: BTreeMap::new(),
        };
        task.read_interfaces().await.unwrap();
        task.read_routes().await;
        (task, KribClient { tx })
    }

    /// Another program's route through `gateway` on eth0.
    fn other_route(prefix: &str, metric: u32, gateway: &str) -> FibRoute {
        FibRoute {
            prefix: net(prefix),
            metric,
            ours: false,
            kind: FibRouteKind::Unicast,
            nhs: vec![FibNextHop {
                via: Via::Gateway(Neighbor {
                    addr: gateway.parse().unwrap(),
                    ifindex: interface_index(2),
                    onlink: false,
                }),
                weight: Weight::ONE,
            }],
        }
    }

    /// The kernel's route for a subnet of the interface with index `ifindex`.
    fn connected_route(prefix: &str, ifindex: u32) -> FibRoute {
        FibRoute {
            prefix: net(prefix),
            metric: 0,
            ours: false,
            kind: FibRouteKind::Unicast,
            nhs: vec![FibNextHop {
                via: Via::Interface(interface_index(ifindex)),
                weight: Weight::ONE,
            }],
        }
    }

    fn interface(index: u32, name: &str, addrs: &[&str]) -> InterfaceInfo {
        InterfaceInfo {
            index: interface_index(index),
            name: name.to_string(),
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            up: true,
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
                fib: vec![("10.0.0.0/24", FibState::Installed)],
            },
            Case {
                name: "replace next hop",
                errors: vec![],
                batches: vec![
                    vec![set("10.0.0.0/24", "192.0.2.1")],
                    vec![set("10.0.0.0/24", "192.0.2.2")],
                ],
                kernel: vec![("10.0.0.0/24", "192.0.2.2")],
                fib: vec![("10.0.0.0/24", FibState::Installed)],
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
                    ("10.0.0.0/24", FibState::Installed),
                    ("10.0.1.0/24", FibState::Failed(KernelError::Unreachable)),
                ],
            },
            Case {
                name: "exists fails",
                errors: vec![("10.0.0.0/24", KernelError::Exists)],
                batches: vec![vec![set("10.0.0.0/24", "192.0.2.1")]],
                kernel: vec![],
                fib: vec![("10.0.0.0/24", FibState::Failed(KernelError::Exists))],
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
            let kernel = connected_kernel();
            for (prefix, error) in case.errors {
                kernel.set_error(net(prefix), Some(error));
            }
            let mut task = new_task(&kernel).await;
            for batch in case.batches {
                task.handle_op(KribOp::BestRouteChange(batch)).await;
                task.write_routes().await;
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
            let mut task = new_task(&kernel).await;
            task.handle_kernel_event(KernelEvent::InterfacesChanged)
                .await;
            let change = KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net("2001:db8:100::/48"),
                nhs: BTreeMap::from([(link_local(key), Weight::ONE)]),
            });
            task.handle_op(KribOp::BestRouteChange(vec![change])).await;
            task.write_routes().await;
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
        let mut task = new_task(&kernel).await;
        task.handle_kernel_event(KernelEvent::InterfacesChanged)
            .await;
        let change = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix,
            nhs: BTreeMap::from([(link_local(3), Weight::ONE)]),
        });
        task.handle_op(KribOp::BestRouteChange(vec![change])).await;
        task.write_routes().await;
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
            task.handle_kernel_event(KernelEvent::InterfacesChanged)
                .await;
            task.write_routes().await;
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
        let eth1 = interface(3, "eth1", &["198.51.100.10"]);
        let subnet = connected_route("192.0.2.0/24", 2);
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
            let kernel = connected_kernel();
            kernel.set_interfaces(vec![eth0.clone(), eth1.clone()]);
            kernel.add_other_route(connected_route("198.51.100.0/24", 3), false);
            let mut task = new_task(&kernel).await;
            task.handle_op(KribOp::BestRouteChange(vec![
                set("10.0.0.0/24", "192.0.2.1"),
                set("10.0.1.0/24", "198.51.100.1"),
            ]))
            .await;
            task.write_routes().await;

            // The kernel deletes the routes through eth0.
            kernel.remove_route(&lost);
            kernel.delete_other_route(subnet.prefix, subnet.metric, false);
            kernel.set_interfaces(vec![broken, eth1.clone()]);
            task.handle_kernel_event(KernelEvent::InterfacesChanged)
                .await;
            task.write_routes().await;
            let kept_route = installed_on("10.0.1.0/24", "198.51.100.1", 3);
            assert_eq!(
                kernel.routes(),
                HashMap::from([(kept, kept_route.clone())]),
                "{}",
                name
            );

            kernel.add_other_route(subnet.clone(), false);
            kernel.set_interfaces(vec![eth0.clone(), eth1.clone()]);
            task.handle_kernel_event(KernelEvent::InterfacesChanged)
                .await;
            task.write_routes().await;
            assert_eq!(
                kernel.routes(),
                HashMap::from([
                    (lost, installed("10.0.0.0/24", "192.0.2.1")),
                    (kept, kept_route),
                ]),
                "{}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_recursive_route_follows_its_next_hop() {
        let kernel = connected_kernel();
        let (mut task, _client) = new_task_with_client(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![KribChange::Set(
            ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net("10.0.0.0/24"),
                nhs: BTreeMap::from([(
                    NextHop::Recursive("10.255.0.1".parse().unwrap()),
                    Weight::ONE,
                )]),
            },
        )]))
        .await;
        task.write_routes().await;
        assert!(kernel.routes().is_empty(), "no route to the next hop");

        // (name, another's route added, or deleted with None, gateway we install)
        let steps = [
            (
                "IGP route appears",
                other_route("10.255.0.0/16", 0, "192.0.2.254"),
                true,
                Some("192.0.2.254"),
            ),
            (
                "more specific IGP route",
                other_route("10.255.0.1/32", 0, "192.0.2.253"),
                true,
                Some("192.0.2.253"),
            ),
            (
                "more specific IGP route goes",
                other_route("10.255.0.1/32", 0, "192.0.2.253"),
                false,
                Some("192.0.2.254"),
            ),
            (
                "IGP route goes",
                other_route("10.255.0.0/16", 0, "192.0.2.254"),
                false,
                None,
            ),
        ];
        for (name, route, added, gateway) in steps {
            if added {
                kernel.add_other_route(route, true);
            } else {
                kernel.delete_other_route(route.prefix, route.metric, true);
            }
            handle_queued_ops(&mut task).await;
            task.write_routes().await;
            let expected: HashMap<IpNetwork, KernelRoute> = gateway
                .map(|gateway| (net("10.0.0.0/24"), installed("10.0.0.0/24", gateway)))
                .into_iter()
                .collect();
            assert_eq!(kernel.routes(), expected, "{}", name);
        }
    }

    #[tokio::test]
    async fn test_unclear_event_reads_routes_again() {
        let addr = "10.255.0.1".parse().unwrap();
        let kernel = connected_kernel();
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.1"), false);
        let mut task = new_task(&kernel).await;

        // Another route at the same metric: we can't tell what is left.
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.2"), false);
        let added = other_route("10.255.0.0/16", 0, "192.0.2.3");
        task.handle_kernel_event(KernelEvent::RouteAdded(added))
            .await;
        assert_eq!(
            task.rib.kernel_lookup(addr),
            Some(other_route("10.255.0.0/16", 0, "192.0.2.2"))
        );
    }

    #[tokio::test]
    async fn test_looping_routes_stay_uninstalled() {
        let kernel = connected_kernel();
        kernel.add_other_route(other_route("172.16.0.0/12", 0, "192.0.2.250"), false);
        let mut task = new_task(&kernel).await;
        task.read_routes().await;
        let looping = |prefix: &str, next_hop: &str| {
            KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net(prefix),
                nhs: BTreeMap::from([(NextHop::Recursive(next_hop.parse().unwrap()), Weight::ONE)]),
            })
        };
        task.handle_op(KribOp::BestRouteChange(vec![
            looping("172.18.0.0/16", "172.19.0.1"),
            looping("172.19.0.0/16", "172.18.0.1"),
        ]))
        .await;
        for round in 0..3 {
            task.write_routes().await;
            assert!(kernel.routes().is_empty(), "round {}", round);
        }
    }

    #[tokio::test]
    async fn test_route_changed_by_other_is_installed_again() {
        let prefix = net("10.0.0.0/24");
        let kernel = connected_kernel();
        let (mut task, _client) = new_task_with_client(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        task.write_routes().await;

        kernel.delete_route_by_other(&prefix);
        assert!(kernel.routes().is_empty());
        handle_queued_ops(&mut task).await;
        task.write_routes().await;
        assert_eq!(
            kernel.routes(),
            HashMap::from([(prefix, installed("10.0.0.0/24", "192.0.2.1"))])
        );

        // (name, event, whether we write our route again)
        let ours = |metric: u32, gateway: &str| FibRoute {
            ours: true,
            ..other_route("10.0.0.0/24", metric, gateway)
        };
        let mut extra_next_hop = ours(20, "192.0.2.1");
        extra_next_hop.nhs.push(FibNextHop {
            via: Via::Gateway(Neighbor {
                addr: "192.0.2.9".parse().unwrap(),
                ifindex: interface_index(2),
                onlink: false,
            }),
            weight: Weight::ONE,
        });
        let mut other_weight = ours(20, "192.0.2.1");
        other_weight.nhs[0].weight = Weight::new(2).unwrap();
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
                KernelEvent::RouteAdded(other_route("10.0.0.0/24", 0, "192.0.2.9")),
                false,
            ),
        ];
        for (name, event, rewritten) in cases {
            task.handle_kernel_event(event).await;
            assert_eq!(task.rib.needs_writing(), rewritten, "{}", name);
            task.write_routes().await;
        }
    }

    #[tokio::test]
    async fn test_ecmp_route() {
        let prefix = net("2001:db8:100::/48");
        let kernel = MemoryKernel::new();
        let link = |index: u32, up: bool| InterfaceInfo {
            up,
            ..interface(index, &format!("eth{}", index), &["fe80::1"])
        };
        kernel.set_interfaces(vec![link(3, true), link(4, true), link(5, true)]);
        kernel.add_other_route(connected_route("2001:db8::/64", 5), false);
        let mut task = new_task(&kernel).await;
        let change = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix,
            nhs: BTreeMap::from([
                (link_local(4), Weight::ONE),
                (
                    NextHop::Direct("2001:db8::1".parse().unwrap()),
                    Weight::new(2).unwrap(),
                ),
                (link_local(3), Weight::ONE),
            ]),
        });
        task.handle_op(KribOp::BestRouteChange(vec![change])).await;
        task.write_routes().await;

        let global = KernelNextHop {
            neighbor: Neighbor {
                addr: "2001:db8::1".parse().unwrap(),
                ifindex: interface_index(5),
                onlink: false,
            },
            weight: Weight::new(2).unwrap(),
        };
        let on = |ifindex: u32| KernelNextHop {
            neighbor: Neighbor {
                addr: "fe80::2".parse().unwrap(),
                ifindex: interface_index(ifindex),
                onlink: false,
            },
            weight: Weight::ONE,
        };
        // (name, whether eth3 and eth4 are up, next hops in the kernel)
        let cases = [
            ("all up", (true, true), vec![global.clone(), on(3), on(4)]),
            ("eth3 down", (false, true), vec![global.clone(), on(4)]),
            (
                "both down",
                (false, false),
                vec![KernelNextHop {
                    weight: Weight::ONE,
                    ..global.clone()
                }],
            ),
            ("both up", (true, true), vec![global.clone(), on(3), on(4)]),
        ];
        for (name, (eth3, eth4), expected) in cases {
            kernel.set_interfaces(vec![link(3, eth3), link(4, eth4), link(5, true)]);
            task.handle_kernel_event(KernelEvent::InterfacesChanged)
                .await;
            task.write_routes().await;
            assert_eq!(
                kernel.routes().remove(&prefix).map(|route| route.nhs),
                Some(expected),
                "{}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_kernel_routes() {
        let addr: IpAddr = "10.1.2.3".parse().unwrap();
        let kernel = connected_kernel();
        kernel.add_other_route(other_route("0.0.0.0/0", 0, "192.0.2.1"), false);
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
                    kernel.add_other_route(other_route("10.0.0.0/8", 0, "192.0.2.2"), true)
                }),
                "192.0.2.2",
            ),
            (
                "replaced",
                Box::new(|kernel| {
                    kernel.add_other_route(other_route("10.0.0.0/8", 0, "192.0.2.3"), true)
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
                    kernel.add_other_route(other_route("10.1.2.0/24", 0, "192.0.2.4"), false);
                    kernel.lose_route_events();
                }),
                "192.0.2.4",
            ),
            (
                "read again when interfaces change, as a link down deletes routes silently",
                Box::new(|kernel| {
                    kernel.delete_other_route(net("10.1.2.0/24"), 0, false);
                    kernel.set_interfaces(vec![interface(2, "eth0", &["192.0.2.11"])]);
                }),
                "192.0.2.1",
            ),
        ];
        for (name, step, expected) in steps {
            step(&kernel);
            let found = krib.fib_lookup(addr).await.map(|route| route.nhs[0].via);
            let expected = Via::Gateway(Neighbor {
                addr: expected.parse().unwrap(),
                ifindex: interface_index(2),
                onlink: false,
            });
            assert_eq!(found, Some(expected), "{}", name);
        }
        krib.shutdown().await;
        assert_eq!(KribClient::disconnected().fib_lookup(addr).await, None);
    }

    #[tokio::test]
    async fn test_failed_replace_deletes_old_route() {
        let prefix = net("10.0.0.0/24");
        let kernel = connected_kernel();
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        task.write_routes().await;

        // The kernel keeps the old route when a replace fails.
        kernel.set_error(prefix, Some(KernelError::Unreachable));
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "198.51.100.1",
        )]))
        .await;
        task.write_routes().await;
        assert!(kernel.routes().is_empty());
        assert_eq!(
            task.rib.fib_state(&prefix),
            &FibState::Failed(KernelError::Unreachable)
        );
    }

    /// A route blocks the ones with a gateway inside its prefix, as Linux
    /// refuses an IPv6 gateway that is behind a gateway.
    #[tokio::test]
    async fn test_route_installed_once_its_gateway_is_reachable() {
        let leaf = |next_hop: NextHop| {
            KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net("2001:db8:100::/48"),
                nhs: BTreeMap::from([(next_hop, Weight::ONE)]),
            })
        };
        let gateway: IpAddr = "2001:db8:1::13".parse().unwrap();
        type Step = Box<dyn Fn(&MemoryKernel) -> Vec<KribChange>>;
        struct Case {
            name: &'static str,
            /// Each with the gateway in the kernel after it.
            steps: Vec<(Step, Option<&'static str>)>,
            failed_installs: u64,
        }

        let cases = vec![
            Case {
                name: "our route to the next hop is withdrawn",
                steps: vec![
                    (
                        Box::new(move |_| {
                            vec![
                                leaf(NextHop::Recursive(gateway)),
                                set("2001:db8:1::13/128", "2001:db8:1::2"),
                            ]
                        }),
                        Some("2001:db8:1::2"),
                    ),
                    (
                        Box::new(|_| vec![remove("2001:db8:1::13/128")]),
                        Some("2001:db8:1::13"),
                    ),
                ],
                failed_installs: 0,
            },
            Case {
                name: "our route to a refused gateway is withdrawn",
                steps: vec![
                    (
                        Box::new(|_| vec![set("2001:db8:1::13/128", "2001:db8:1::2")]),
                        None,
                    ),
                    (
                        Box::new(move |_| vec![leaf(NextHop::Direct(gateway))]),
                        None,
                    ),
                    (
                        Box::new(|_| vec![remove("2001:db8:1::13/128")]),
                        Some("2001:db8:1::13"),
                    ),
                ],
                failed_installs: 1,
            },
            Case {
                name: "another program's route to a refused gateway is deleted",
                steps: vec![
                    (
                        Box::new(move |kernel| {
                            let blocking = other_route("2001:db8:1::13/128", 0, "2001:db8:1::2");
                            kernel.add_other_route(blocking, true);
                            vec![leaf(NextHop::Direct(gateway))]
                        }),
                        None,
                    ),
                    (
                        Box::new(|kernel| {
                            kernel.delete_other_route(net("2001:db8:1::13/128"), 0, true);
                            vec![]
                        }),
                        Some("2001:db8:1::13"),
                    ),
                ],
                failed_installs: 1,
            },
            Case {
                name: "the old route covers the new gateway",
                steps: vec![
                    (
                        Box::new(|_| vec![set("2001:db8:1::/65", "2001:db8:1:0:8000::1")]),
                        None,
                    ),
                    (
                        Box::new(|_| {
                            vec![
                                set("2001:db8:1::/65", "2001:db8:1::13"),
                                set("2001:db8:100::/48", "2001:db8:1:0:8000::1"),
                            ]
                        }),
                        Some("2001:db8:1:0:8000::1"),
                    ),
                ],
                failed_installs: 1,
            },
        ];
        for Case {
            name,
            steps,
            failed_installs,
        } in cases
        {
            let kernel = connected_kernel();
            kernel.add_other_route(connected_route("2001:db8:1::/64", 2), false);
            let (mut task, _client) = new_task_with_client(&kernel).await;
            for (index, (step, expected)) in steps.iter().enumerate() {
                let changes = step(&kernel);
                task.handle_op(KribOp::BestRouteChange(changes)).await;
                handle_queued_ops(&mut task).await;
                for _ in 0..3 {
                    task.write_routes().await;
                }
                assert!(!task.rib.has_work(), "{} step {}", name, index);
                assert_eq!(
                    kernel.routes().remove(&net("2001:db8:100::/48")),
                    expected.map(|gateway| installed("2001:db8:100::/48", gateway)),
                    "{} step {}",
                    name,
                    index
                );
            }
            let total: u64 = task.install_failures.values().sum();
            assert_eq!(total, failed_installs, "{}", name);
            let own = net("2001:db8:1::/65");
            assert_eq!(
                kernel.routes().remove(&own),
                task.rib.kernel_route(&own),
                "{}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_stats() {
        let kernel = connected_kernel();
        kernel.set_error(net("10.0.1.0/24"), Some(KernelError::Unreachable));
        kernel.set_error(net("10.0.2.0/24"), Some(KernelError::Unreachable));
        kernel.set_error(net("10.0.3.0/24"), Some(KernelError::Exists));
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![
            set("10.0.0.0/24", "192.0.2.1"),
            set("10.0.1.0/24", "192.0.2.1"),
            set("10.0.2.0/24", "192.0.2.1"),
            set("10.0.3.0/24", "192.0.2.1"),
        ]))
        .await;
        task.write_routes().await;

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
        let kernel = connected_kernel();
        let mut task = new_task(&kernel).await;
        for batch in [
            vec![set("10.0.0.0/24", "192.0.2.1")],
            vec![remove("10.0.0.0/24")],
            vec![set("10.0.0.0/24", "192.0.2.2")],
        ] {
            task.handle_op(KribOp::BestRouteChange(batch)).await;
        }
        // The failed write shows which route reached the kernel.
        kernel.set_error(net("10.0.0.0/24"), Some(KernelError::Io(libc::EIO)));
        task.write_routes().await;
        assert_eq!(
            task.rib.fib_state(&net("10.0.0.0/24")),
            &FibState::Failed(KernelError::Io(libc::EIO))
        );
        assert!(!task.rib.needs_writing());
    }

    #[tokio::test]
    async fn test_remove_protocol_deletes_its_routes() {
        let kernel = connected_kernel();
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![
            set("10.0.0.0/24", "192.0.2.1"),
            set("10.0.1.0/24", "192.0.2.1"),
        ]))
        .await;
        task.write_routes().await;
        assert_eq!(kernel.routes().len(), 2);

        task.handle_op(KribOp::RemoveProtocol(RouteProtocol::Bgp))
            .await;
        task.write_routes().await;
        assert!(kernel.routes().is_empty());
    }

    #[tokio::test]
    async fn test_start_and_shutdown_clean_the_kernel() {
        let mut kernel = connected_kernel();
        let leftover = installed("10.9.0.0/24", "192.0.2.9");
        assert_eq!(kernel.add_routes(30, &[leftover]).await, vec![Ok(())]);

        let krib = start(kernel.clone(), RunMode::InstallRoutes { metric: 20 })
            .await
            .unwrap();
        assert!(kernel.routes().is_empty());
        krib.shutdown().await;

        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        task.write_routes().await;
        assert_eq!(kernel.metric(&net("10.0.0.0/24")), Some(20));
        task.delete_installed().await;
        assert!(kernel.routes().is_empty());
    }

    #[tokio::test]
    async fn test_start_fails_without_permission() {
        let mut kernel = connected_kernel();
        let leftover = installed("10.9.0.0/24", "192.0.2.9");
        assert_eq!(kernel.add_routes(20, &[leftover]).await, vec![Ok(())]);
        kernel.set_error(net("10.9.0.0/24"), Some(KernelError::Permission));

        let result = start(kernel, RunMode::InstallRoutes { metric: 20 }).await;
        assert!(matches!(result, Err(KernelError::Permission)));
    }

    #[tokio::test]
    async fn test_without_table_leaves_the_kernel_alone() {
        let mut kernel = connected_kernel();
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
        let kernel = connected_kernel();
        kernel.set_interfaces(vec![
            interface(1, "lo", &["127.0.0.1"]),
            interface(2, "eth0", &["10.0.0.1", "fe80::1"]),
        ]);
        let krib = start(kernel.clone(), RunMode::InterfacesOnly)
            .await
            .unwrap();

        let by_name = [("eth0", Some(2)), ("eth1", None)];
        for (name, expected) in by_name {
            let found = krib
                .interface(name)
                .await
                .map(|interface| interface.index.get());
            assert_eq!(found, expected, "{}", name);
        }
        let with_addr = [("127.0.0.1", Some(1)), ("10.0.0.9", None)];
        for (addr, expected) in with_addr {
            let found = krib
                .interface_with_addr(addr.parse().unwrap())
                .await
                .map(|interface| interface.index.get());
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
