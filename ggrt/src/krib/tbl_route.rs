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
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use super::kernel::{FibNextHop, FibRoute, FibRouteKind, KernelError, NextHopGroupId};
use super::{InterfaceIndex, NextHop, RouteProtocol, Weight};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net, PrefixMap};

/// Next hops shared by every route with the same ones.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct NextHopGroup {
    /// Each next hop's weight. Several for ECMP.
    pub nhs: BTreeMap<NextHop, Weight>,
}

/// A route for a prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// From a protocol. We select among these and install one.
    Protocol {
        protocol: RouteProtocol,
        metric: u32,
        group: Arc<NextHopGroup>,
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
    /// As in `FibRoute`.
    pub connected: bool,
    pub kind: FibRouteKind,
    pub nhs: Vec<FibNextHop>,
    /// As in `FibRoute`.
    pub skipped_ifaces: Vec<InterfaceIndex>,
    /// As in `FibRoute`.
    pub other_attrs: Box<[u8]>,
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

    fn is_kernel(&self) -> bool {
        matches!(self, Route::Kernel(_))
    }
}

impl From<FibRoute> for Route {
    fn from(route: FibRoute) -> Self {
        Route::Kernel(Box::new(KernelRouteInfo {
            metric: route.metric,
            connected: route.connected,
            kind: route.kind,
            nhs: route.nhs,
            skipped_ifaces: route.skipped_ifaces,
            other_attrs: route.other_attrs,
        }))
    }
}

/// Where our route for a prefix stands in the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum InstallState {
    #[default]
    NotInstalled,
    /// The kernel still has this route from before a restart.
    Stale(Box<FibRoute>),
    /// With the next hop group it points to, if any.
    Installed(Option<NextHopGroupId>),
    /// The kernel refused it.
    Failed(KernelError),
}

impl InstallState {
    pub fn is_installed(&self) -> bool {
        matches!(self, InstallState::Installed(_) | InstallState::Stale(_))
    }

    pub fn stale(&self) -> Option<&FibRoute> {
        match self {
            InstallState::Stale(stale) => Some(stale),
            InstallState::NotInstalled | InstallState::Installed(_) | InstallState::Failed(_) => {
                None
            }
        }
    }

    /// The next hop group our route in the kernel points to.
    pub fn nh_group(&self) -> Option<NextHopGroupId> {
        match self {
            InstallState::Installed(id) => *id,
            InstallState::Stale(stale) => stale.nh_group,
            InstallState::NotInstalled | InstallState::Failed(_) => None,
        }
    }
}

/// Everything about a prefix.
#[derive(Default)]
pub struct Destination {
    /// Lowest metric first, ours before the kernel's when equal.
    routes: Vec<Route>,
    pub install_state: InstallState,
}

impl Destination {
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The routes that next hops may resolve through, lowest metric first. Has
    /// the stale one while no protocol has a route.
    pub fn routes_to_resolve(&self) -> impl Iterator<Item = Cow<'_, Route>> {
        let stale = self.install_state.stale();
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
        self.install_state.stale().is_some()
    }

    /// Adds a route. A protocol's replaces the one it had. The kernel can have
    /// several with one metric, e.g. a subnet on two interfaces. Returns false
    /// if it was there already.
    pub fn insert(&mut self, route: Route) -> bool {
        if self.routes.contains(&route) {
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
    pub fn remove_protocol(&mut self, removed: RouteProtocol) -> Option<Arc<NextHopGroup>> {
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

    /// Removes the kernel's routes that go only through an interface. Returns
    /// false if there is none.
    pub fn remove_kernel_through(&mut self, ifindex: InterfaceIndex) -> bool {
        let before = self.routes.len();
        self.routes.retain(|route| match route {
            Route::Kernel(info) => {
                info.nhs.is_empty() || info.nhs.iter().any(|nh| nh.via.ifindex() != ifindex)
            }
            Route::Protocol { .. } => true,
        });
        self.routes.len() != before
    }

    /// Removes one of the kernel's routes. Returns false if it isn't there.
    pub fn remove_kernel_route(&mut self, removed: &Route) -> bool {
        let before = self.routes.len();
        self.routes.retain(|route| route != removed);
        self.routes.len() != before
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
    pub fn kernel_routes_at(&self, wanted: u32) -> Vec<&Route> {
        self.kernel_routes()
            .filter(|route| matches!(route, Route::Kernel(info) if info.metric == wanted))
            .collect()
    }

    pub fn kernel_routes(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter().filter(|route| route.is_kernel())
    }

    /// Protocols' routes, the selected one first.
    pub fn protocol_routes(&self) -> impl Iterator<Item = (RouteProtocol, &Arc<NextHopGroup>)> {
        self.routes.iter().filter_map(|route| match route {
            Route::Protocol {
                protocol, group, ..
            } => Some((*protocol, group)),
            Route::Kernel(_) => None,
        })
    }

    /// The protocol and group of the route we install.
    pub fn selected(&self) -> Option<(RouteProtocol, &Arc<NextHopGroup>)> {
        self.protocol_routes().next()
    }

    /// The kernel refused our route.
    pub fn is_refused(&self) -> bool {
        matches!(self.install_state, InstallState::Failed(_))
    }

    /// Whether the prefix is the subnet of an interface that is up.
    pub fn is_connected(&self, up_ifaces: &HashSet<InterfaceIndex>) -> bool {
        self.routes
            .iter()
            .flat_map(|route| match route {
                Route::Kernel(info) if info.connected => info.nhs.as_slice(),
                Route::Kernel(_) | Route::Protocol { .. } => &[],
            })
            .any(|nh| up_ifaces.contains(&nh.via.ifindex()))
    }

    /// Interfaces the kernel's routes and our stale one go through, also those
    /// of next hops we skipped.
    pub fn ifaces(&self) -> HashSet<InterfaceIndex> {
        let stale = self.install_state.stale();
        let stale_nhs = stale.into_iter().flat_map(|stale| &stale.nhs);
        self.kernel_infos()
            .flat_map(|info| &info.nhs)
            .chain(stale_nhs)
            .map(|nh| nh.via.ifindex())
            .chain(
                self.kernel_infos()
                    .flat_map(|info| &info.skipped_ifaces)
                    .copied(),
            )
            .collect()
    }

    /// Whether one of the kernel's routes has a next hop on an interface that we
    /// skipped.
    pub fn has_skipped_nhs_on(&self, ifindex: InterfaceIndex) -> bool {
        self.kernel_infos()
            .any(|info| info.skipped_ifaces.contains(&ifindex))
    }

    fn kernel_infos(&self) -> impl Iterator<Item = &KernelRouteInfo> {
        self.routes.iter().filter_map(|route| match route {
            Route::Kernel(info) => Some(info.as_ref()),
            Route::Protocol { .. } => None,
        })
    }

    fn is_empty(&self) -> bool {
        self.routes.is_empty() && self.install_state == InstallState::NotInstalled
    }
}

/// Every route, ours and the kernel's, by prefix.
#[derive(Default)]
pub struct RouteTable {
    ipv4: PrefixMap<Ipv4Net, Destination>,
    ipv6: PrefixMap<Ipv6Net, Destination>,
}

impl RouteTable {
    pub fn get(&self, prefix: &IpNetwork) -> Option<&Destination> {
        match prefix {
            IpNetwork::V4(net) => self.ipv4.get(net),
            IpNetwork::V6(net) => self.ipv6.get(net),
        }
    }

    pub fn get_mut(&mut self, prefix: &IpNetwork) -> Option<&mut Destination> {
        match prefix {
            IpNetwork::V4(net) => self.ipv4.get_mut(net),
            IpNetwork::V6(net) => self.ipv6.get_mut(net),
        }
    }

    pub fn get_or_insert(&mut self, prefix: IpNetwork) -> &mut Destination {
        match prefix {
            IpNetwork::V4(net) => self.ipv4.get_or_insert_with(net, Destination::default),
            IpNetwork::V6(net) => self.ipv6.get_or_insert_with(net, Destination::default),
        }
    }

    /// Removes a prefix with nothing left in it.
    pub fn remove_if_empty(&mut self, prefix: &IpNetwork) {
        if !self.get(prefix).is_some_and(Destination::is_empty) {
            return;
        }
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
    pub fn kernel_lookup(&self, addr: IpAddr) -> Option<FibRoute> {
        self.covering(addr)
            .find_map(|(prefix, dest)| match dest.kernel_routes().next()? {
                Route::Kernel(info) => Some(FibRoute {
                    prefix,
                    metric: info.metric,
                    ours: false,
                    connected: info.connected,
                    kind: info.kind,
                    nhs: info.nhs.clone(),
                    skipped_ifaces: info.skipped_ifaces.clone(),
                    nh_group: None,
                    other_attrs: info.other_attrs.clone(),
                }),
                Route::Protocol { .. } => None,
            })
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
            kind: FibRouteKind::Unicast,
            nhs: vec![FibNextHop {
                via: Via::Gateway(Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex: iface_index(1),
                    onlink: false,
                }),
                weight: Weight::ONE,
            }],
            skipped_ifaces: Vec::new(),
            other_attrs: Box::default(),
        }))
    }

    fn protocol_route(metric: u32, gateway: &str) -> Route {
        Route::Protocol {
            protocol: RouteProtocol::Bgp,
            metric,
            group: Arc::new(NextHopGroup {
                nhs: BTreeMap::from([(NextHop::Direct(gateway.parse().unwrap()), Weight::ONE)]),
            }),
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
            dest.routes(),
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
            dest.routes(),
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
                    kind: FibRouteKind::Blackhole,
                    nhs: Vec::new(),
                    skipped_ifaces: Vec::new(),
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
                    FibRouteKind::Blackhole => "blackhole".to_string(),
                    _ => match route.nhs[0].via {
                        Via::Gateway(gateway) => gateway.addr.to_string(),
                        Via::Interface(_) => "interface".to_string(),
                    },
                });
            assert_eq!(found.as_deref(), expected, "{}", name);
        }
    }
}
