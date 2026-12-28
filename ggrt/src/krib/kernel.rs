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
use std::future::{self, Future};
use std::io;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use self::AddrChange::{Ipv4Added, NoIpv4Left};
use self::IfaceChange::{Addr, Link};
use self::LinkChange::{CarrierDown, CarrierUp, Deleted, Down, Up};
use super::iface::{IfaceIndex, IfaceInfo};
use super::{IntendedNh, IntendedNhs, IntendedRoute, Weight};
use crate::net::IpNetwork::{self, V4, V6};

/// Wait before opening a new watch socket after an error.
pub(super) const WATCH_RETRY: Duration = Duration::from_secs(1);

/// Something that changed in the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent {
    /// An interface or its addresses changed.
    IfaceChanged(IfaceIndex, IfaceChange),
    /// An interface got this address, or it became usable, e.g. after duplicate
    /// address detection.
    AddrAdded(IpAddr),
    /// This address was deleted from an interface.
    AddrDeleted(IpAddr),
    /// Another process added or replaced a route in the main table. Our
    /// writes are filtered out.
    RouteAdded(ObservedRoute),
    /// It took the place of a route with its prefix and metric.
    RouteReplaced(ObservedRoute),
    /// Another process deleted a route in the main table, or the kernel did.
    RouteDeleted(ObservedRoute),
    /// We missed some events, e.g. because the socket's buffer was full.
    EventsLost,
    /// Another process changed or deleted next hop groups of ours.
    NhGroupsChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfaceChange {
    Link(LinkChange),
    Addr(AddrChange),
}

impl IfaceChange {
    /// Whether our next hops may need an update. If not, `route_outcome` is
    /// `None` for every route.
    pub fn needs_nh_update(self) -> bool {
        !matches!(
            self,
            IfaceChange::Link(LinkChange::Other) | IfaceChange::Addr(AddrChange::Other)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkChange {
    /// Set up, with or without carrier.
    Up,
    /// Set down.
    Down,
    /// Has carrier again, e.g. its cable was plugged in.
    CarrierUp,
    /// Set up, but without carrier, e.g. its cable was pulled.
    CarrierDown,
    /// Deleted, or moved out of our network namespace. Reading the interfaces
    /// again may not show it: another one may have its index by now.
    Deleted,
    /// Doesn't affect next hops, e.g. it was renamed.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrChange {
    /// Got an IPv4 address while up.
    Ipv4Added,
    /// Its only remaining IPv4 address was deleted.
    NoIpv4Left,
    /// E.g. an IPv6 address was added.
    Other,
}

/// What the kernel did to a route when an interface it uses changed. `Nhs*`
/// is about all its next hops on that interface, and no others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOutcome {
    /// Nothing.
    None,
    /// They are dead: not used, but still in the route if it has others that aren't.
    NhsDead,
    /// They are live again.
    NhsLive,
    /// Those that were live have no carrier now.
    NhsCarrierDown,
    /// Those that had no carrier are live again.
    NhsCarrierUp,
    /// They are gone for good. The route stays if it has others that aren't dead.
    NhsDeleted,
    /// The whole route was deleted, even if it has next hops on other interfaces.
    RouteDeleted,
}

/// `Kernel::route_outcome` on Linux. Also used by the in-memory kernel.
pub(super) fn linux_route_outcome(
    iface_change: IfaceChange,
    prefix: &IpNetwork,
    nh_id: Option<NhObjectId>,
) -> RouteOutcome {
    match (iface_change, prefix, nh_id) {
        (Link(Down | CarrierDown | Deleted), _, Some(_)) => RouteOutcome::NhsDeleted,
        (_, _, Some(_)) => RouteOutcome::None,
        (Link(Down), _, None) => RouteOutcome::NhsDead,
        (Link(Up), _, None) => RouteOutcome::NhsLive,
        (Link(CarrierDown), _, None) => RouteOutcome::NhsCarrierDown,
        (Link(CarrierUp), _, None) => RouteOutcome::NhsCarrierUp,
        (Link(Deleted), V4(_), None) => RouteOutcome::RouteDeleted,
        (Link(Deleted), V6(_), None) => RouteOutcome::NhsDeleted,
        (Addr(NoIpv4Left), V4(_), None) => RouteOutcome::NhsDead,
        (Addr(Ipv4Added), V4(_), None) => RouteOutcome::NhsLive,
        (Link(LinkChange::Other) | Addr(_), _, None) => RouteOutcome::None,
    }
}

/// A gateway on an interface, e.g. `via 192.0.2.1 dev eth0`. For a directly
/// connected next hop, it is the next hop itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gateway {
    pub addr: IpAddr,
    pub ifindex: IfaceIndex,
    /// On the link even if no connected subnet covers it.
    pub onlink: bool,
}

/// The kernel's id of a next hop, e.g. `ip nexthop add id 9 via 192.0.2.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NhId(NonZeroU32);

impl From<NonZeroU32> for NhId {
    fn from(id: NonZeroU32) -> Self {
        NhId(id)
    }
}

impl From<NhId> for NonZeroU32 {
    fn from(id: NhId) -> Self {
        id.0
    }
}

/// The kernel's id of a next hop group, e.g. `ip route add 10.0.0.0/24 nhid 10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NhGroupId(NonZeroU32);

impl NhGroupId {
    /// None if `id` is 0.
    pub fn new(id: u32) -> Option<Self> {
        NonZeroU32::new(id).map(NhGroupId)
    }

    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl From<NonZeroU32> for NhGroupId {
    fn from(id: NonZeroU32) -> Self {
        NhGroupId(id)
    }
}

impl From<NhGroupId> for NonZeroU32 {
    fn from(id: NhGroupId) -> Self {
        id.0
    }
}

/// The kernel's id of a next hop object: a group or a single next hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NhObjectId(NonZeroU32);

impl NhObjectId {
    /// None if `id` is 0.
    pub fn new(id: u32) -> Option<Self> {
        NonZeroU32::new(id).map(NhObjectId)
    }
}

impl From<NhGroupId> for NhObjectId {
    fn from(id: NhGroupId) -> Self {
        NhObjectId(id.0)
    }
}

impl From<NhObjectId> for NhGroupId {
    fn from(id: NhObjectId) -> Self {
        NhGroupId(id.0)
    }
}

/// A next hop or group of ours in the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NhObject {
    Nh(NhId, Gateway),
    Group(NhGroupId, Vec<(NhId, Weight)>),
}

/// How a route in the kernel's table sends traffic, and out of which
/// interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Via {
    /// To a router, e.g. `via 192.0.2.1 dev eth0`.
    Gateway(Gateway),
    /// Straight out of the interface, e.g. a connected subnet.
    Iface(IfaceIndex),
}

impl Via {
    pub fn ifindex(self) -> IfaceIndex {
        match self {
            Via::Gateway(gateway) => gateway.ifindex,
            Via::Iface(ifindex) => ifindex,
        }
    }
}

/// Whether a next hop can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservedNhState {
    Live,
    /// Its interface is up, but has no carrier. We don't use it. The kernel keeps
    /// the route, even if it has no other next hops.
    NoCarrier,
    /// Its interface is down or, for an IPv4 route, has no IPv4 address. The kernel
    /// deletes the route once all its next hops are dead.
    Dead,
}

/// A next hop of a route in the kernel's table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservedNh {
    pub via: Via,
    /// Share of the route's traffic: 1 unless multipath.
    pub weight: Weight,
    pub state: ObservedNhState,
}

impl ObservedNh {
    /// A live next hop.
    pub fn new(via: Via, weight: Weight) -> Self {
        Self {
            via,
            weight,
            state: ObservedNhState::Live,
        }
    }

    /// Whether they are the same next hop, in any state.
    pub fn is_same(&self, other: &Self) -> bool {
        self.via == other.via && self.weight == other.weight
    }

    pub fn is_live(&self) -> bool {
        self.state == ObservedNhState::Live
    }

    pub fn is_dead(&self) -> bool {
        self.state == ObservedNhState::Dead
    }
}

/// What a route in the kernel's table does with traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedRouteKind {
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
pub struct ObservedRoute {
    pub prefix: IpNetwork,
    pub metric: u32,
    /// Installed by us, with our marking.
    pub ours: bool,
    /// The subnet is directly on one of our links: the kernel or a router
    /// advertisement added the route, and it has no gateway.
    pub connected: bool,
    pub kind: ObservedRouteKind,
    /// Several with ECMP. None unless unicast.
    pub nhs: Vec<ObservedNh>,
    /// The next hop object it points to, if any: a group or a single next hop.
    pub nh_id: Option<NhObjectId>,
    /// Its source address, if it is ours.
    pub source: Option<IpAddr>,
    /// The attributes we don't use, e.g. the source address, as the kernel sent
    /// them. They tell apart others' routes that are the same in all else.
    /// Empty for ours.
    pub other_attrs: Box<[u8]>,
}

impl ObservedRoute {
    /// Our route as the kernel's table has it. One with a group has no next hops
    /// of its own.
    pub(super) fn from_intended(route: &IntendedRoute, metric: u32) -> Self {
        let nhs = match &route.nhs {
            IntendedNhs::Group(_) => &[],
            IntendedNhs::Inline(nhs) => nhs.as_slice(),
        };
        Self {
            prefix: route.prefix,
            metric,
            ours: true,
            connected: false,
            kind: ObservedRouteKind::Unicast,
            nhs: nhs.iter().map(ObservedNh::from).collect(),
            nh_id: route.nhs.nh_group().map(NhObjectId::from),
            source: route.source,
            other_attrs: Box::default(),
        }
    }

    pub fn is_ipv4(&self) -> bool {
        matches!(self.prefix, IpNetwork::V4(_))
    }

    /// The next hops that are `Live` or `NoCarrier`. Not called live, because we don't
    /// use those without carrier.
    pub fn nhs_not_dead(&self) -> impl Iterator<Item = &ObservedNh> {
        self.nhs.iter().filter(|nh| !nh.is_dead())
    }
}

/// Every route in the main table when we read it, ours and others'.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibSnapshot {
    pub routes: Vec<ObservedRoute>,
    /// No route was deleted and no interface changed during the read. If not,
    /// routes that are in the kernel may be missing from it.
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum KernelError {
    /// Gateway not on a connected subnet (ENETUNREACH).
    Unreachable,
    /// The prefix or next hop id is already in use (EEXIST).
    Exists,
    /// No such route on delete (ESRCH, ENOENT).
    NotFound,
    /// Not allowed to write routes (EPERM).
    Permission,
    /// Another daemon installs routes on this host.
    InUse,
    /// Not supported on this OS.
    Unsupported,
    /// No interface has the route's source address.
    NoSourceAddress,
    /// Any other errno.
    Io(i32),
}

impl From<&IntendedNh> for ObservedNh {
    fn from(nh: &IntendedNh) -> Self {
        ObservedNh::new(Via::Gateway(nh.gateway), nh.weight)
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
            KernelError::InUse => "InUse",
            KernelError::Unsupported => "Unsupported",
            KernelError::NoSourceAddress => "NoSourceAddress",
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
            KernelError::InUse => write!(f, "another daemon already installs routes on this host"),
            KernelError::Unsupported => write!(f, "not supported on this OS"),
            KernelError::NoSourceAddress => {
                write!(f, "no interface has the source address")
            }
            KernelError::Io(errno) => write!(f, "{}", io::Error::from_raw_os_error(*errno)),
        }
    }
}

impl Error for KernelError {}

/// Reads interfaces, and writes routes to the kernel's main table, marked
/// as ours.
pub trait Kernel: Send + 'static {
    /// Takes the lock that lets one daemon per host install routes. `InUse` if
    /// another daemon has it.
    fn acquire_install_lock(&mut self) -> Result<(), KernelError>;

    /// Releases the install lock. Dropping the kernel does too.
    fn release_install_lock(&mut self);

    /// Adds or replaces routes with kernel metric `metric`. One result per
    /// route, in order.
    fn add_routes(
        &mut self,
        metric: u32,
        routes: &[IntendedRoute],
    ) -> impl Future<Output = Vec<Result<(), KernelError>>> + Send;

    /// Deletes our routes for these prefixes with kernel metric `metric`.
    /// One result per prefix, in order.
    fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> impl Future<Output = Vec<Result<(), KernelError>>> + Send;

    /// Every route in the main table, ours and others'.
    fn fib_snapshot(&mut self) -> impl Future<Output = Result<FibSnapshot, KernelError>> + Send;

    /// Every next hop and group of ours. A kernel supports all the next hop
    /// calls or none: with `Unsupported`, we write each route's gateways with it.
    fn nh_objects(&mut self) -> impl Future<Output = Result<Vec<NhObject>, KernelError>> + Send {
        future::ready(Err(KernelError::Unsupported))
    }

    /// Creates a next hop. `Exists` if the id is taken, also by a group or
    /// another program.
    fn create_nh(
        &mut self,
        _id: NhId,
        _gateway: &Gateway,
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        future::ready(Err(KernelError::Unsupported))
    }

    /// Creates a group that routes can use by its id. `Exists` like `create_nh`.
    fn create_nh_group(
        &mut self,
        _id: NhGroupId,
        _members: &[(NhId, Weight)],
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        future::ready(Err(KernelError::Unsupported))
    }

    /// Replaces the next hops of a group. That moves every route that uses it.
    fn replace_nh_group(
        &mut self,
        _id: NhGroupId,
        _members: &[(NhId, Weight)],
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        future::ready(Err(KernelError::Unsupported))
    }

    /// Deletes a next hop that no group has. `NotFound` if it is gone.
    fn delete_nh(&mut self, _id: NhId) -> impl Future<Output = Result<(), KernelError>> + Send {
        future::ready(Err(KernelError::Unsupported))
    }

    /// Deletes a group that no route uses. `NotFound` if it is gone.
    fn delete_nh_group(
        &mut self,
        _id: NhGroupId,
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        future::ready(Err(KernelError::Unsupported))
    }

    /// What happened to a route when an interface it uses changed. The kernel
    /// sends no event for it, and the outcome depends on the OS.
    fn route_outcome(
        iface_change: IfaceChange,
        prefix: &IpNetwork,
        nh_id: Option<NhObjectId>,
    ) -> RouteOutcome;

    /// Every interface and its addresses.
    fn ifaces(&mut self) -> impl Future<Output = Result<Vec<IfaceInfo>, KernelError>> + Send;

    /// Waits until there may be events to take. None is lost if this is cancelled.
    fn wait_for_events(&mut self) -> impl Future<Output = ()> + Send;

    /// Takes the changes since the last call, or since the kernel was created: to
    /// interfaces, and to routes others make. Doesn't wait for more.
    fn take_events(&mut self) -> impl Future<Output = Vec<KernelEvent>> + Send;
}
