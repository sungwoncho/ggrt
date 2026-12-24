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

mod fib;
mod interface;
mod kernel;
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
mod kernel_bsd;
#[cfg(target_os = "linux")]
mod kernel_linux;
mod kernel_memory;
#[cfg(target_os = "linux")]
mod netlink;
mod rib;
mod task;

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr};

use tokio::sync::{mpsc, oneshot};

pub use interface::{InterfaceInfo, InterfaceName};
pub use kernel::{FibNextHop, FibRoute, FibRouteKind, Kernel, KernelError, KernelEvent};
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub use kernel_bsd::BsdKernel;
#[cfg(target_os = "linux")]
pub use kernel_linux::LinuxKernel;
pub use kernel_memory::MemoryKernel;
pub use rib::{FibState, KribChange, NextHopGroup, Rib, RibRoute};
pub use task::start;

use crate::net::IpNetwork;

/// Source of a route. Earlier variants win full ties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteProtocol {
    Bgp,
}

/// A next hop as a protocol gives it: a gateway.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolNextHop {
    /// Not link-local, e.g. `192.0.2.1`. The kernel finds the interface.
    Global(IpAddr),
    /// `fe80::2` on `eth1`. A link-local address names a neighbor only on
    /// its link. The interface is a kernel index, which a rename keeps.
    LinkLocal(Ipv6Addr, u32),
}

/// A next hop of a protocol's route, with its share of the traffic.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WeightedNextHop {
    pub next_hop: ProtocolNextHop,
    /// 1 to 256, against the route's other next hops.
    pub weight: u16,
}

impl WeightedNextHop {
    /// A next hop with weight 1.
    pub fn new(next_hop: ProtocolNextHop) -> Self {
        WeightedNextHop {
            next_hop,
            weight: 1,
        }
    }
}

/// A protocol's route, as it gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolRoute {
    pub protocol: RouteProtocol,
    pub prefix: IpNetwork,
    /// Several for ECMP. None removes the route.
    pub next_hops: Vec<WeightedNextHop>,
}

/// A route as we write it to the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelRoute {
    pub prefix: IpNetwork,
    /// Several for ECMP.
    pub next_hops: Vec<KernelNextHop>,
}

/// A next hop as we write it to the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelNextHop {
    pub gateway: IpAddr,
    /// Kernel index of a link-local gateway's interface.
    pub ifindex: Option<u32>,
    /// 1 to 256.
    pub weight: u16,
}

impl KernelNextHop {
    /// Whether the kernel's next hop is this one. The kernel adds the
    /// interface to a next hop we wrote without one.
    fn matches(&self, in_kernel: &FibNextHop) -> bool {
        in_kernel.gateway == Some(self.gateway)
            && (self.ifindex.is_none() || in_kernel.ifindex == self.ifindex)
            && in_kernel.weight == self.weight
    }
}

/// What krib does besides keeping interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    /// Interfaces only. Routes from protocols are dropped, and the
    /// kernel's routes are left alone.
    InterfacesOnly,
    /// Also selects routes and installs them with this kernel metric.
    InstallRoutes { metric: u32 },
}

/// An operation on krib.
#[derive(Debug)]
pub enum KribOp {
    /// Changes to a protocol's best routes.
    BestRouteChange(Vec<KribChange>),
    /// Removes all routes of a protocol.
    RemoveProtocol(RouteProtocol),
    /// The interface with this name, if any.
    InterfaceByName(InterfaceName, oneshot::Sender<Option<InterfaceInfo>>),
    /// The interface that has this address of ours, if any.
    InterfaceWithAddr(IpAddr, oneshot::Sender<Option<InterfaceInfo>>),
    /// Which of these addresses are ours, on any interface.
    OwnAddrs(HashSet<IpAddr>, oneshot::Sender<HashSet<IpAddr>>),
    /// The route in the kernel this address goes through, skipping ours.
    FibLookup(IpAddr, oneshot::Sender<Option<FibRoute>>),
    /// Counts for metrics. None without installs.
    Stats(oneshot::Sender<Option<KribStats>>),
    /// Deletes every installed route and stops krib.
    Shutdown(oneshot::Sender<()>),
}

/// Counts for metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KribStats {
    /// Routes the kernel has from us.
    pub routes_installed: usize,
    /// Failed installs since start, per error reason, sorted by reason.
    pub install_failures: Vec<(&'static str, u64)>,
}

/// The kernel for this OS.
#[cfg(target_os = "linux")]
pub type SystemKernel = LinuxKernel;
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub type SystemKernel = BsdKernel;

/// Handle to krib. Cheap to clone.
#[derive(Clone, Debug)]
pub struct KribClient {
    tx: mpsc::UnboundedSender<KribOp>,
}

impl KribClient {
    /// A client with no krib behind it: it finds no interfaces.
    pub fn disconnected() -> Self {
        let (tx, _) = mpsc::unbounded_channel();
        KribClient { tx }
    }

    /// Applies changes to protocols' best routes. Does nothing if krib has stopped.
    pub fn update(&self, changes: Vec<KribChange>) {
        let _ = self.tx.send(KribOp::BestRouteChange(changes));
    }

    /// Removes all routes of a protocol. Does nothing if krib has stopped.
    pub fn remove_protocol(&self, protocol: RouteProtocol) {
        let _ = self.tx.send(KribOp::RemoveProtocol(protocol));
    }

    pub fn is_connected(&self) -> bool {
        !self.tx.is_closed()
    }

    /// The interface with this name. None if there is none or krib has
    /// stopped.
    pub async fn interface(&self, name: &str) -> Option<InterfaceInfo> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let op = KribOp::InterfaceByName(name.to_string(), reply_tx);
        self.tx.send(op).ok()?;
        reply_rx.await.ok()?
    }

    /// The interface that has this address of ours. None if there is none
    /// or krib has stopped.
    pub async fn interface_with_addr(&self, addr: IpAddr) -> Option<InterfaceInfo> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(KribOp::InterfaceWithAddr(addr, reply_tx))
            .ok()?;
        reply_rx.await.ok()?
    }

    /// Which of `addrs` are ours, on any interface. Empty if krib has
    /// stopped.
    pub async fn own_addrs(&self, addrs: HashSet<IpAddr>) -> HashSet<IpAddr> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(KribOp::OwnAddrs(addrs, reply_tx)).is_err() {
            return HashSet::new();
        }
        reply_rx.await.unwrap_or_default()
    }

    /// The route in the kernel's main table that `addr` goes through,
    /// skipping ours: longest match, then lowest metric. None if there is
    /// none or krib has stopped.
    pub async fn fib_lookup(&self, addr: IpAddr) -> Option<FibRoute> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::FibLookup(addr, reply_tx)).ok()?;
        reply_rx.await.ok()?
    }

    /// Counts for metrics. None without installs or if krib has stopped.
    pub async fn stats(&self) -> Option<KribStats> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(KribOp::Stats(reply_tx)).ok()?;
        reply_rx.await.ok()?
    }

    /// Deletes every installed route and stops krib.
    pub async fn shutdown(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(KribOp::Shutdown(reply_tx)).is_ok() {
            let _ = reply_rx.await;
        }
    }
}
