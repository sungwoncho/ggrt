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

use tokio::sync::mpsc::UnboundedSender;

use super::interface::InterfaceInfo;
use super::KernelRoute;
use crate::net::IpNetwork;

/// Wait before opening a new watch socket after an error.
pub(super) const WATCH_RETRY: Duration = Duration::from_secs(1);

/// Something that changed in the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent {
    /// Interfaces or their addresses changed. Read them again.
    InterfacesChanged,
    /// Another process added or replaced a route in the main table. Our
    /// writes are filtered out.
    RouteAdded(FibRoute),
    /// Another process deleted a route in the main table, or the kernel did.
    RouteDeleted(FibRoute),
    /// Route events were lost. Read routes again.
    RoutesLost,
}

/// A next hop of a route in the kernel's table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibNextHop {
    /// None for a route straight out of an interface, e.g. a connected
    /// subnet.
    pub gateway: Option<IpAddr>,
    pub ifindex: Option<u32>,
    /// Share of the route's traffic: 1 unless multipath.
    pub weight: u16,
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
    pub next_hops: Vec<FibNextHop>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelError {
    /// Gateway not on a connected subnet (ENETUNREACH).
    Unreachable,
    /// The route covers its own next hop and would be the route to it. Never
    /// sent to the kernel.
    ResolvesItself,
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
        next_hops: route
            .next_hops
            .iter()
            .map(|next_hop| FibNextHop {
                gateway: Some(next_hop.gateway),
                ifindex: next_hop.ifindex,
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
            KernelError::ResolvesItself => "ResolvesItself",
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
            KernelError::ResolvesItself => write!(f, "next hop resolves through the route itself"),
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
    fn interfaces(
        &mut self,
    ) -> impl Future<Output = Result<Vec<InterfaceInfo>, KernelError>> + Send;

    /// Sends `events` each change in the kernel, until krib is gone: to
    /// interfaces, and to routes others make.
    fn subscribe(&mut self, events_tx: UnboundedSender<KernelEvent>) -> Result<(), KernelError>;
}
