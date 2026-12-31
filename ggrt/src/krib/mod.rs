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

//! krib: the kernel's interfaces, routes from every protocol, selection
//! between them, and route installs in the kernel.

#[cfg(any(target_os = "freebsd", target_os = "macos"))]
mod bsd;
pub mod config;
#[cfg(feature = "grpc")]
pub mod grpc;
mod iface;
mod kernel;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_bpf;
#[cfg(target_os = "linux")]
mod linux_iface;
#[cfg(target_os = "linux")]
mod linux_netlink;
#[cfg(target_os = "linux")]
mod linux_nh;
mod mem;
mod metrics;
mod nh;
mod resolve;
mod rib;
mod task;
mod tbl_group;
mod tbl_nh;
mod tbl_route;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub use bsd::BsdKernel;
pub use iface::{IfaceIndex, IfaceInfo, IfaceName};
pub use kernel::{
    AddrChange, FibSnapshot, Gateway, IfaceChange, Kernel, KernelError, KernelEvent, LinkChange,
    NextHopGroupId, NextHopId, NextHopObject, NextHopObjectId, ObservedNextHop,
    ObservedNextHopState, ObservedRoute, ObservedRouteKind, RouteOutcome, Via,
};
#[cfg(target_os = "linux")]
pub use linux::LinuxKernel;
pub use mem::MemoryKernel;
pub use resolve::{Gateways, ResolvedNextHop};
pub use rib::KribChange;
pub use task::start;

use crate::conf::lang_krib::DEFAULT_FIB_SYNC_INTERVAL;
use crate::net::IpNetwork;

/// Source of a route. Earlier variants win full ties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteProtocol {
    Bgp,
}

/// A next hop's share of traffic against the others, 1 to 256: the range
/// Linux accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Weight(u16);

impl Weight {
    pub const ONE: Weight = Weight(1);
    pub const MAX: Weight = Weight(256);

    /// None if `weight` isn't 1 to 256.
    pub fn new(weight: u16) -> Option<Self> {
        (Self::ONE.0..=Self::MAX.0)
            .contains(&weight)
            .then_some(Weight(weight))
    }

    pub fn get(self) -> u16 {
        self.0
    }

    /// The closest weight to `weight`.
    pub(crate) fn clamped(weight: u64) -> Self {
        Weight(weight.clamp(Self::ONE.0.into(), Self::MAX.0.into()) as u16)
    }

    /// From the kernel's encoding: the weight minus one.
    #[cfg(target_os = "linux")]
    pub(crate) fn from_kernel(hops: u8) -> Self {
        Weight(u16::from(hops) + 1)
    }

    /// The kernel's encoding: the weight minus one.
    #[cfg(target_os = "linux")]
    pub(crate) fn to_kernel(self) -> u8 {
        (self.0 - 1) as u8
    }
}

/// A next hop as a protocol gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NextHop {
    /// On a connected subnet, e.g. a single-hop eBGP peer's `192.0.2.1`.
    /// Dropped if it isn't directly connected.
    Direct(IpAddr),
    /// Reached through other routes. Resolved through the longest
    /// match among the kernel's routes and ours, never a default route.
    Recursive(IpAddr),
    /// `fe80::2` on `eth1`. A link-local address names a neighbor only on
    /// its link.
    LinkLocal(Ipv6Addr, IfaceIndex),
}

/// What krib knows about a next hop that a protocol tracks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextHopState {
    /// No route to it can be used.
    Unreachable,
    /// The routes to it need each other.
    Loop,
    Reachable {
        /// 0 if directly connected, else the metric of the kernel route that
        /// the last lookup matched. The lowest if there are several.
        metric: u32,
        /// Each address we looked up to resolve it, and the route it matched.
        ///
        /// Say the next hop is 10.0.0.1, and we have these routes:
        /// - 10.0.0.0/24 via 10.1.0.1 metric 20, from BGP
        /// - 10.1.0.0/16 via 192.0.2.1 metric 10, from the kernel
        ///
        /// ```text
        /// lookups = [
        ///     { addr: 10.0.0.1, prefix: 10.0.0.0/24, metric: 20 },
        ///     { addr: 10.1.0.1, prefix: 10.1.0.0/16, metric: 10 },
        /// ]
        /// ```
        ///
        /// Empty for a direct or link-local next hop.
        lookups: Vec<RouteLookup>,
    },
}

/// Events from krib to the protocols.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KribEvent {
    /// New states of tracked next hops. Sent when a protocol starts to track a
    /// next hop, and each time its state changes. If there are several updates
    /// for the same next hop, the last one is the current state.
    NextHopUpdates(Vec<NextHopUpdate>),
    /// A link or address changed. Has every interface.
    IfacesChanged(Vec<IfaceInfo>),
}

/// The state of a tracked next hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHopUpdate {
    pub nh: NextHop,
    pub state: NextHopState,
}

/// An address we looked up, and the route it matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteLookup {
    pub addr: IpAddr,
    /// Prefix of the route.
    pub prefix: IpNetwork,
    /// Kernel metric of the route.
    pub metric: u32,
}

/// A protocol's route, as it gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolRoute {
    pub protocol: RouteProtocol,
    pub prefix: IpNetwork,
    /// Several for ECMP. None removes the route.
    pub nhs: BTreeMap<NextHop, Weight>,
}

/// A route as we write it to the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntendedRoute {
    pub prefix: IpNetwork,
    pub nhs: IntendedNextHops,
}

/// The next hops of a route we write to the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntendedNextHops {
    /// The id of a next hop group in the kernel.
    Group(NextHopGroupId),
    /// The next hops themselves, written in the route. Several for ECMP.
    Inline(Vec<IntendedNextHop>),
}

impl IntendedNextHops {
    pub fn nh_group(&self) -> Option<NextHopGroupId> {
        match self {
            IntendedNextHops::Group(id) => Some(*id),
            IntendedNextHops::Inline(_) => None,
        }
    }
}

/// A next hop as we write it to the kernel.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntendedNextHop {
    pub gateway: Gateway,
    pub weight: Weight,
}

impl IntendedRoute {
    /// Whether the kernel's route is ours, with the same group or the same next
    /// hops in any order.
    fn matches(&self, in_kernel: &ObservedRoute) -> bool {
        if !in_kernel.ours {
            return false;
        }
        match &self.nhs {
            IntendedNextHops::Group(id) => in_kernel.nh_id == Some((*id).into()),
            IntendedNextHops::Inline(_) => {
                let mut ours = ObservedRoute::from_intended(self, in_kernel.metric).nhs;
                let mut theirs: Vec<ObservedNextHop> = in_kernel.nhs_not_dead().cloned().collect();
                ours.sort_unstable();
                theirs.sort_unstable();
                let same_nhs = ours.len() == theirs.len()
                    && ours
                        .iter()
                        .zip(&theirs)
                        .all(|(nh, other)| nh.is_same(other));
                in_kernel.nh_id.is_none() && same_nhs
            }
        }
    }
}

/// Whether krib installs routes in the kernel. When off, routes from protocols
/// are dropped and the kernel's routes are left alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteInstall {
    Off,
    On {
        /// Kernel metric of our routes.
        metric: u32,
        /// Whether our routes stay in the kernel when krib stops. The next
        /// start keeps them.
        retain_fib: bool,
        /// How often to compare our copy of the kernel's routes with the kernel.
        /// None for never.
        fib_sync_interval: Option<Duration>,
    },
}

impl RouteInstall {
    /// Whether we install routes.
    fn is_on(self) -> bool {
        self != RouteInstall::Off
    }

    /// Kernel metric of our routes. None if we install none.
    fn metric(self) -> Option<u32> {
        match self {
            RouteInstall::Off => None,
            RouteInstall::On { metric, .. } => Some(metric),
        }
    }

    /// Whether our routes stay in the kernel when krib stops.
    fn retain_fib(self) -> bool {
        match self {
            RouteInstall::Off => false,
            RouteInstall::On { retain_fib, .. } => retain_fib,
        }
    }

    /// How often to compare our copy of the kernel's routes with the kernel. None
    /// for never.
    fn fib_sync_interval(self) -> Option<Duration> {
        match self {
            RouteInstall::Off => Some(DEFAULT_FIB_SYNC_INTERVAL),
            RouteInstall::On {
                fib_sync_interval, ..
            } => fib_sync_interval,
        }
    }
}

/// The addresses of a session: ours and the peer's.
#[derive(Debug, Clone, Copy)]
pub struct SessionAddrs {
    pub local: IpAddr,
    pub peer: IpAddr,
}

/// Ops for krib.
#[derive(Debug)]
pub enum KribOp {
    /// Changes to a protocol's best routes.
    BestRouteChange(Vec<KribChange>),
    /// Removes all routes of a protocol.
    RemoveProtocol(RouteProtocol),
    /// Families of our routes left in the kernel from the last run.
    StaleFamilies(oneshot::Sender<RouteFamilies>),
    /// The protocols sent all their routes after a start.
    Converged,
    /// The interface with this name, if any.
    IfaceByName(IfaceName, oneshot::Sender<Option<IfaceInfo>>),
    /// See `KribClient::get_session_iface`.
    GetSessionIface(SessionAddrs, oneshot::Sender<Option<IfaceInfo>>),
    /// See `KribClient::get_nh_iface`.
    GetNextHopIface(SessionAddrs, oneshot::Sender<Option<IfaceInfo>>),
    /// The route in the kernel this address goes through, skipping ours.
    FibLookup(IpAddr, oneshot::Sender<Option<ObservedRoute>>),
    /// Tracks next hops, and sends their states as an event.
    TrackNextHops(Vec<NextHop>),
    UntrackNextHops(Vec<NextHop>),
    /// Send events to this channel.
    Watch(mpsc::UnboundedSender<KribEvent>),
    /// Every interface.
    ListIfaces(oneshot::Sender<Vec<IfaceInfo>>),
    /// Every prefix with a route, ours or the kernel's.
    ListPrefixes(oneshot::Sender<Vec<IpNetwork>>),
    /// The routes for these prefixes.
    ListRoutes(Vec<IpNetwork>, oneshot::Sender<Vec<RouteInfo>>),
    /// Every next hop in use.
    ListNextHops(oneshot::Sender<Vec<NextHopInfo>>),
    /// Whether our routes stay in the kernel when krib stops.
    GetRetainFib(oneshot::Sender<bool>),
    SetRetainFib(bool),
    /// How often to read all the kernel's routes. None for never.
    SetFibSyncInterval(Option<Duration>),
    /// Counts for metrics. None without installs.
    Stats(oneshot::Sender<Option<KribStats>>),
    /// Stops krib. Deletes every installed route, unless it retains the FIB.
    Shutdown(oneshot::Sender<()>),
}

/// Counts for metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KribStats {
    /// Routes the kernel has from us.
    pub routes_installed: usize,
    /// Failed installs since start, per error reason, sorted by reason.
    pub install_failures: Vec<(&'static str, u64)>,
    /// Reads of the kernel's routes since start, per result, sorted by result.
    pub route_reads: Vec<(&'static str, u64)>,
    /// Prefixes for which we had other routes than the kernel, since start.
    pub route_repairs: u64,
}

/// Where a route stands with the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteState {
    /// The kernel has it.
    Installed,
    /// Not written yet, or about to change.
    Pending,
    /// No next hop can be reached.
    Unreachable,
    /// The route to its next hop is a blackhole.
    Blackhole,
    /// The kernel refused it.
    Failed(KernelError),
    /// Ours from the last run. Still in the kernel.
    Stale,
    /// From the OS or another program.
    Kernel,
    /// Not installed: one of our interfaces is on this subnet.
    Skipped,
}

/// A route krib has, and its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteInfo {
    pub prefix: IpNetwork,
    /// None for a stale route or the kernel's.
    pub protocol: Option<RouteProtocol>,
    /// Kernel metric.
    pub metric: u32,
    pub kind: ObservedRouteKind,
    /// As the protocol gave them. Empty for a stale route or the kernel's.
    pub nhs: Vec<NextHop>,
    /// Where it sends traffic. Empty if no next hop can be reached.
    pub gateways: Vec<ObservedNextHop>,
    pub state: RouteState,
}

/// A next hop in use, and what it resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHopInfo {
    pub nh: NextHop,
    /// None until it is resolved.
    pub resolved: Option<ResolvedNextHop>,
}

/// The kernel for this OS.
#[cfg(target_os = "linux")]
pub type SystemKernel = LinuxKernel;
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub type SystemKernel = BsdKernel;

/// Address families of routes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteFamilies {
    pub ipv4: bool,
    pub ipv6: bool,
}

/// Handle to krib. Cheap to clone.
#[derive(Clone, Debug)]
pub struct KribClient {
    tx: mpsc::UnboundedSender<KribOp>,
    /// Kernel metric of our routes. None if krib installs none.
    metric: Option<u32>,
}

impl KribClient {
    /// A client with no krib behind it: it finds no interfaces.
    pub fn disconnected() -> Self {
        let (tx, _) = mpsc::unbounded_channel();
        KribClient { tx, metric: None }
    }

    /// Applies changes to protocols' best routes. Does nothing if krib has stopped.
    pub fn update(&self, changes: Vec<KribChange>) {
        let _ = self.tx.send(KribOp::BestRouteChange(changes));
    }

    /// Removes all routes of a protocol. Does nothing if krib has stopped.
    pub fn remove_protocol(&self, protocol: RouteProtocol) {
        let _ = self.tx.send(KribOp::RemoveProtocol(protocol));
    }

    /// Tells krib that the protocols have sent all their routes after a start.
    /// It then deletes the routes left from before that none of them sent.
    pub fn converged(&self) {
        let _ = self.tx.send(KribOp::Converged);
    }

    /// Families of our routes left in the kernel from the last run. krib keeps
    /// the routes until `converged`. None if krib has stopped.
    pub async fn stale_families(&self) -> Option<RouteFamilies> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::StaleFamilies(reply_tx)).ok()?;
        reply_rx.await.ok()
    }

    /// Whether our routes stay in the kernel when krib stops. None if krib has
    /// stopped.
    pub async fn retains_fib(&self) -> Option<bool> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::GetRetainFib(reply_tx)).ok()?;
        reply_rx.await.ok()
    }

    /// Sets whether our routes stay in the kernel when krib stops. Does nothing
    /// without installs or if krib has stopped.
    pub fn set_retain_fib(&self, retain_fib: bool) {
        let _ = self.tx.send(KribOp::SetRetainFib(retain_fib));
    }

    /// Sets how often krib reads all the kernel's routes. None for never. Does
    /// nothing without installs or if krib has stopped.
    pub fn set_fib_sync_interval(&self, interval: Option<Duration>) {
        let _ = self.tx.send(KribOp::SetFibSyncInterval(interval));
    }

    pub fn is_connected(&self) -> bool {
        !self.tx.is_closed()
    }

    /// The interface with this name. None if there is none or krib has
    /// stopped.
    pub async fn iface(&self, name: &str) -> Option<IfaceInfo> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let op = KribOp::IfaceByName(name.to_string(), reply_tx);
        self.tx.send(op).ok()?;
        reply_rx.await.ok()?
    }

    /// Returns the interface that a session runs on, from our address and the
    /// peer's. We use it for the peer's link-local next hops.
    ///
    /// Example: our address 172.20.0.1 is on both wg0 and wg1. The peer is
    /// 172.20.0.30, and the kernel's route to 172.20.0.30 uses wg1. So this
    /// returns wg1.
    ///
    /// None if we can't tell: no interface has our address, the kernel's route to
    /// the peer uses none that has it, or several have it and there is no route.
    pub async fn get_session_iface(&self, addrs: SessionAddrs) -> Option<IfaceInfo> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(KribOp::GetSessionIface(addrs, reply_tx))
            .ok()?;
        reply_rx.await.ok()?
    }

    /// Returns the interface whose addresses we send the peer as next hops: the
    /// one that the session runs on, or else the first one with our address.
    ///
    /// Example: our address 172.20.0.1 is on both lo and wg0. The peer is
    /// 172.20.0.2, and the kernel's route to 172.20.0.2 uses eth0. So this
    /// returns lo.
    ///
    /// None if no interface has our address, or several have it and the kernel
    /// has no route to the peer. A default route or a blackhole doesn't count.
    pub async fn get_nh_iface(&self, addrs: SessionAddrs) -> Option<IfaceInfo> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(KribOp::GetNextHopIface(addrs, reply_tx))
            .ok()?;
        reply_rx.await.ok()?
    }

    /// The route in the kernel's main table that `addr` goes through,
    /// skipping ours: longest match, then lowest metric. None if there is
    /// none or krib has stopped.
    pub async fn fib_lookup(&self, addr: IpAddr) -> Option<ObservedRoute> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::FibLookup(addr, reply_tx)).ok()?;
        reply_rx.await.ok()?
    }

    /// Whether krib installs routes. If not, it doesn't resolve next hops.
    pub fn installs_routes(&self) -> bool {
        self.metric.is_some()
    }

    /// Kernel metric of the routes krib installs. 0 if it installs none.
    pub fn metric(&self) -> u32 {
        self.metric.unwrap_or(0)
    }

    /// Tracks next hops. Their states come as an event, also of those that
    /// are already tracked.
    pub fn track_nhs(&self, nhs: Vec<NextHop>) {
        let _ = self.tx.send(KribOp::TrackNextHops(nhs));
    }

    pub fn untrack_nhs(&self, nhs: Vec<NextHop>) {
        let _ = self.tx.send(KribOp::UntrackNextHops(nhs));
    }

    /// Receives what changes in krib from now on.
    pub fn watch(&self) -> mpsc::UnboundedReceiver<KribEvent> {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let _ = self.tx.send(KribOp::Watch(events_tx));
        events_rx
    }

    /// Every interface. None if krib has stopped.
    pub async fn ifaces(&self) -> Option<Vec<IfaceInfo>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::ListIfaces(reply_tx)).ok()?;
        reply_rx.await.ok()
    }

    /// Every prefix with a route, ours or the kernel's, in no order. None if
    /// krib has stopped.
    pub async fn prefixes(&self) -> Option<Vec<IpNetwork>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::ListPrefixes(reply_tx)).ok()?;
        reply_rx.await.ok()
    }

    /// The routes for these prefixes, in the same order. Per prefix: ours, our
    /// stale one, then the kernel's by metric. None if krib has stopped.
    pub async fn routes(&self, prefixes: Vec<IpNetwork>) -> Option<Vec<RouteInfo>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::ListRoutes(prefixes, reply_tx)).ok()?;
        reply_rx.await.ok()
    }

    /// Every next hop in use, in no order. None if krib has stopped.
    pub async fn nhs(&self) -> Option<Vec<NextHopInfo>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::ListNextHops(reply_tx)).ok()?;
        reply_rx.await.ok()
    }

    /// Counts for metrics. None without installs or if krib has stopped.
    pub async fn stats(&self) -> Option<KribStats> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::Stats(reply_tx)).ok()?;
        reply_rx.await.ok()?
    }

    /// Stops krib. Deletes every installed route, unless it retains the FIB.
    pub async fn shutdown(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(KribOp::Shutdown(reply_tx)).is_ok() {
            let _ = reply_rx.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::iface::iface_index;

    #[test]
    fn test_route_matches_kernel() {
        // A route through each gateway: its last octet, interface and weight.
        let route = |nhs: &[(u8, u32, u16)]| IntendedRoute {
            prefix: "10.0.0.0/24".parse().unwrap(),
            nhs: IntendedNextHops::Inline(
                nhs.iter()
                    .map(|(host, ifindex, weight)| IntendedNextHop {
                        gateway: Gateway {
                            addr: IpAddr::from([192, 0, 2, *host]),
                            ifindex: iface_index(*ifindex),
                            onlink: false,
                        },
                        weight: Weight::new(*weight).unwrap(),
                    })
                    .collect(),
            ),
        };
        let ours = route(&[(1, 2, 1), (2, 2, 3), (3, 3, 1)]);
        // (name, next hops in the kernel, whether they match)
        let cases = [
            ("same", route(&[(1, 2, 1), (2, 2, 3), (3, 3, 1)]), true),
            (
                "another order",
                route(&[(3, 3, 1), (1, 2, 1), (2, 2, 3)]),
                true,
            ),
            (
                "another gateway",
                route(&[(1, 2, 1), (2, 2, 3), (4, 3, 1)]),
                false,
            ),
            (
                "another interface",
                route(&[(1, 2, 1), (2, 2, 3), (3, 2, 1)]),
                false,
            ),
            (
                "weights swapped",
                route(&[(1, 2, 3), (2, 2, 1), (3, 3, 1)]),
                false,
            ),
            ("one missing", route(&[(1, 2, 1), (2, 2, 3)]), false),
            (
                "one twice",
                route(&[(1, 2, 1), (2, 2, 3), (2, 2, 3)]),
                false,
            ),
        ];
        for (name, in_kernel, expected) in cases {
            let in_kernel = ObservedRoute::from_intended(&in_kernel, 20);
            assert_eq!(ours.matches(&in_kernel), expected, "{}", name);
        }
        let other = ObservedRoute {
            ours: false,
            ..ObservedRoute::from_intended(&ours, 20)
        };
        assert!(!ours.matches(&other), "another program's");

        let in_group = |id: u32| IntendedRoute {
            nhs: IntendedNextHops::Group(NextHopGroupId::new(id).unwrap()),
            ..ours.clone()
        };
        // (name, route in the kernel, whether it matches)
        let cases = [
            ("same group", in_group(7), true),
            ("another group", in_group(8), false),
            ("no group", ours.clone(), false),
        ];
        let ours = in_group(7);
        for (name, in_kernel, expected) in cases {
            let in_kernel = ObservedRoute::from_intended(&in_kernel, 20);
            assert_eq!(ours.matches(&in_kernel), expected, "{}", name);
        }
    }

    #[test]
    fn test_weight() {
        let cases = [(0, false), (1, true), (256, true), (257, false)];
        for (weight, valid) in cases {
            assert_eq!(Weight::new(weight).is_some(), valid, "{}", weight);
        }
        let weight = |weight: u16| Weight::new(weight).unwrap();
        assert_eq!(weight(3).get(), 3);
        assert_eq!(Weight::clamped(0), Weight::ONE);
        assert_eq!(Weight::clamped(5), weight(5));
        assert_eq!(Weight::clamped(300), Weight::MAX);
    }
}
