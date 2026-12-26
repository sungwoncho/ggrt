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

//! The trait that reads interfaces and writes routes to the kernel.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use tokio::sync::mpsc::WeakUnboundedSender;

use super::iface::{InterfaceIndex, InterfaceInfo};
use super::{KernelRoute, KribOp, Weight};
use crate::net::IpNetwork;

/// Wait before opening a new watch socket after an error.
pub(super) const WATCH_RETRY: Duration = Duration::from_secs(1);

/// Something that changed in the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent {
    /// Interfaces or their addresses changed. Read them again.
    InterfacesChanged,
    /// A link's state, sent on each change to it. The kernel can delete the
    /// routes through a link that isn't up without an event.
    LinkState(InterfaceIndex, LinkState),
    /// Another process added or replaced a route in the main table. Our
    /// writes are filtered out.
    RouteAdded(FibRoute),
    /// It took the place of a route with its prefix and metric.
    RouteReplaced(FibRoute),
    /// Another process deleted a route in the main table, or the kernel did.
    RouteDeleted(FibRoute),
    /// Route events were lost, or the kernel may have deleted routes without
    /// one. Read routes again.
    RoutesLost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Admin up, with carrier.
    Up,
    NoCarrier,
    /// Admin down.
    Down,
    /// The interface was deleted.
    Gone,
}

/// Sends kernel events to krib, in the same queue as its clients' ops. Doesn't
/// keep krib running once every client is gone.
#[derive(Debug, Clone)]
pub struct KernelEventSender(WeakUnboundedSender<KribOp>);

impl KernelEventSender {
    pub(super) fn new(ops_tx: WeakUnboundedSender<KribOp>) -> Self {
        KernelEventSender(ops_tx)
    }

    /// Returns false if krib has stopped.
    pub fn send(&self, event: KernelEvent) -> bool {
        self.0
            .upgrade()
            .is_some_and(|ops_tx| ops_tx.send(KribOp::KernelEvent(event)).is_ok())
    }

    pub fn is_closed(&self) -> bool {
        self.0.upgrade().is_none_or(|ops_tx| ops_tx.is_closed())
    }
}

/// A neighbor on an interface, e.g. `192.0.2.1 dev eth0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Neighbor {
    pub addr: IpAddr,
    pub ifindex: InterfaceIndex,
    /// On the link even if no connected subnet covers it.
    pub onlink: bool,
}

/// How a route in the kernel's table sends traffic, and out of which
/// interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Via {
    /// To a router, e.g. `via 192.0.2.1 dev eth0`.
    Gateway(Neighbor),
    /// Straight out of the interface, e.g. a connected subnet.
    Interface(InterfaceIndex),
}

impl Via {
    pub fn ifindex(self) -> InterfaceIndex {
        match self {
            Via::Gateway(neighbor) => neighbor.ifindex,
            Via::Interface(ifindex) => ifindex,
        }
    }
}

/// A next hop of a route in the kernel's table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FibNextHop {
    pub via: Via,
    /// Share of the route's traffic: 1 unless multipath.
    pub weight: Weight,
}

/// What a route in the kernel's table does with traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FibRouteKind {
    /// Forwards it through its next hops.
    Unicast,
    /// Drops it.
    Blackhole,
    /// Drops it and sends ICMP unreachable.
    Unreachable,
    /// Drops it and sends ICMP administratively prohibited.
    Prohibit,
}

/// A route in the kernel's main table, ours or another's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibRoute {
    pub prefix: IpNetwork,
    pub metric: u32,
    /// Installed by us, with our marking.
    pub ours: bool,
    pub kind: FibRouteKind,
    /// Several with ECMP. None unless unicast.
    pub nhs: Vec<FibNextHop>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelError {
    /// Gateway not on a connected subnet (ENETUNREACH).
    Unreachable,
    /// Someone else's route is in the way (EEXIST).
    Exists,
    /// No such route on delete (ESRCH, ENOENT).
    NotFound,
    /// Not allowed to write routes (EPERM).
    Permission,
    /// Not supported on this OS.
    Unsupported,
    /// Any other errno.
    Io(i32),
}

/// Our route as the kernel's table has it.
pub(super) fn fib_route(route: &KernelRoute, metric: u32) -> FibRoute {
    FibRoute {
        prefix: route.prefix,
        metric,
        ours: true,
        kind: FibRouteKind::Unicast,
        nhs: route
            .nhs
            .iter()
            .map(|next_hop| FibNextHop {
                via: Via::Gateway(next_hop.neighbor),
                weight: next_hop.weight,
            })
            .collect(),
    }
}

impl KernelError {
    /// The error as a metric dimension value.
    pub fn reason(&self) -> &'static str {
        match self {
            KernelError::Unreachable => "Unreachable",
            KernelError::Exists => "Exists",
            KernelError::NotFound => "NotFound",
            KernelError::Permission => "Permission",
            KernelError::Unsupported => "Unsupported",
            KernelError::Io(_) => "Io",
        }
    }
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KernelError::Unreachable => write!(f, "next hop unreachable"),
            KernelError::Exists => write!(f, "route exists"),
            KernelError::NotFound => write!(f, "route not found"),
            KernelError::Permission => write!(f, "permission denied"),
            KernelError::Unsupported => write!(f, "not supported on this OS"),
            KernelError::Io(errno) => write!(f, "{}", io::Error::from_raw_os_error(*errno)),
        }
    }
}

impl Error for KernelError {}

/// Reads interfaces, and writes routes to the kernel's main table, marked
/// as ours.
pub trait Kernel: Send + 'static {
    /// Adds or replaces routes with kernel metric `metric`. One result per
    /// route, in order.
    fn add_routes(
        &mut self,
        metric: u32,
        routes: &[KernelRoute],
    ) -> impl Future<Output = Vec<Result<(), KernelError>>> + Send;

    /// Deletes our routes for these prefixes with kernel metric `metric`.
    /// One result per prefix, in order.
    fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> impl Future<Output = Vec<Result<(), KernelError>>> + Send;

    /// Deletes every route in the main table that we installed, by our
    /// protocol ID, whatever its metric.
    fn delete_all_routes(&mut self) -> impl Future<Output = Result<(), KernelError>> + Send;

    /// Every route in the main table, ours and others'.
    fn routes(&mut self) -> impl Future<Output = Result<Vec<FibRoute>, KernelError>> + Send;

    /// Every interface and its addresses.
    fn ifaces(&mut self) -> impl Future<Output = Result<Vec<InterfaceInfo>, KernelError>> + Send;

    /// Sends `events` each change in the kernel, until krib is gone: to
    /// interfaces, and to routes others make. If the kernel can delete routes
    /// without an event, a `LinkState` or `RoutesLost` has to tell krib.
    fn subscribe(&mut self, events_tx: KernelEventSender) -> Result<(), KernelError>;
}
