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

//! Next hop resolution: the gateways a next hop is reached through.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use super::kernel::{FibNextHop, FibRouteKind, Gateway, Via};
use super::tbl_route::{Destination, NextHopGroup, Route, RouteTable};
use super::{InterfaceIndex, NextHop, NextHopState, RouteLookup, Weight};

/// Most gateways of a route. The kernel has no limit of its own, but a route
/// must fit in one netlink message: about 1000 IPv6 gateways.
pub const MAX_GATEWAYS: usize = 256;

/// Largest common denominator of the gateways' shares, e.g. 6 for 1/2 and
/// 1/3. Keeps the math within a u64. Past it, shares are rounded.
const MAX_SHARE_DENOMINATOR: u64 = 1 << 32;

/// Most lookups to resolve a tracked next hop. A peer picks how long the
/// chain is.
const MAX_LOOKUPS: usize = 32;

/// Gateways, each with its weight against the others.
pub type Gateways = BTreeMap<Gateway, Weight>;

/// What a next hop resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedNextHop {
    Reachable {
        /// Several if the route to it is ECMP. Never empty.
        gateways: Gateways,
        /// 0 if directly connected, else the metric of the kernel's route at
        /// the end.
        metric: u32,
        /// The route lookups that resolved it, its own first. Cut one past
        /// `MAX_LOOKUPS`.
        lookups: Vec<RouteLookup>,
    },
    /// The route to it is a blackhole.
    Blackhole {
        /// Metric of the blackhole route.
        metric: u32,
        /// As in `Reachable`.
        lookups: Vec<RouteLookup>,
    },
    /// No route to it can be used.
    Unreachable,
    /// It is in a loop, or needs a next hop that is.
    Loop,
}

impl ResolvedNextHop {
    /// The gateways to send packets to. None if there are none.
    pub fn gateways(&self) -> Option<&Gateways> {
        match self {
            ResolvedNextHop::Reachable { gateways, .. } => Some(gateways),
            ResolvedNextHop::Blackhole { .. }
            | ResolvedNextHop::Unreachable
            | ResolvedNextHop::Loop => None,
        }
    }

    /// What we tell a protocol that tracks the next hop.
    pub fn state(&self) -> NextHopState {
        match self {
            ResolvedNextHop::Reachable {
                metric, lookups, ..
            }
            | ResolvedNextHop::Blackhole { metric, lookups }
                if lookups.len() <= MAX_LOOKUPS =>
            {
                NextHopState::Reachable {
                    metric: *metric,
                    lookups: lookups.clone(),
                }
            }
            ResolvedNextHop::Reachable { .. }
            | ResolvedNextHop::Blackhole { .. }
            | ResolvedNextHop::Unreachable => NextHopState::Unreachable,
            ResolvedNextHop::Loop => NextHopState::Loop,
        }
    }
}

/// Resolves next hops during one round, then is dropped: its answers hold only
/// for as long as the routes and interfaces stay the same.
pub struct Resolver<'a> {
    routes: &'a RouteTable,
    up_ifaces: &'a HashSet<InterfaceIndex>,
    answers: HashMap<NextHop, ResolvedNextHop>,
}

impl<'a> Resolver<'a> {
    pub fn new(routes: &'a RouteTable, up_ifaces: &'a HashSet<InterfaceIndex>) -> Self {
        Resolver {
            routes,
            up_ifaces,
            answers: HashMap::new(),
        }
    }

    /// Not recursive: a peer picks how long a chain of next hops is.
    pub fn resolve(&mut self, nh: NextHop) -> &ResolvedNextHop {
        if !self.answers.contains_key(&nh) {
            // Each one needs the next one.
            let mut waiting = vec![nh];
            let mut seen = HashSet::from([nh]);
            while let Some(current) = waiting.last().copied() {
                match self.look_up(current) {
                    Ok(resolved) => {
                        self.answers.insert(current, resolved);
                        waiting.pop();
                    }
                    // Resolve it first, then come back to `current`.
                    Err(needed) if seen.insert(needed) => waiting.push(needed),
                    // We already wait for it: a loop. Every next hop we wait
                    // for is in it, or needs one that is.
                    Err(_) => {
                        let looping = waiting.drain(..);
                        self.answers
                            .extend(looping.map(|nh| (nh, ResolvedNextHop::Loop)));
                    }
                }
            }
        }
        self.answers
            .entry(nh)
            .or_insert(ResolvedNextHop::Unreachable)
    }

    /// What `nh` resolves to. The error is a next hop that has to be
    /// resolved first.
    fn look_up(&self, nh: NextHop) -> Result<ResolvedNextHop, NextHop> {
        let nh_addr = match nh {
            NextHop::Recursive(nh_addr) => nh_addr,
            NextHop::Direct(nh_addr) => {
                let gateway = connected_gateway(self.routes, self.up_ifaces, nh_addr);
                return Ok(through_gateway(gateway));
            }
            NextHop::LinkLocal(nh_addr, ifindex) => {
                let gateway = Gateway {
                    addr: IpAddr::V6(nh_addr),
                    ifindex,
                    onlink: false,
                };
                let is_up = self.up_ifaces.contains(&ifindex);
                return Ok(through_gateway(is_up.then_some(gateway)));
            }
        };
        // Never the default route: it would hide a next hop that is gone.
        let nh_prefixes = self.routes.covering(nh_addr);
        for (prefix, dest) in nh_prefixes.filter(|(prefix, _)| prefix.prefix_len() > 0) {
            for route in dest.routes_to_resolve() {
                if !can_resolve(dest, &route, &nh) {
                    continue;
                }
                let lookup = RouteLookup {
                    addr: nh_addr,
                    prefix,
                    metric: route.metric(),
                };
                let resolved = match route.as_ref() {
                    Route::Protocol { group, .. } => self.through_group(lookup, group)?,
                    Route::Kernel(info) => match info.kind {
                        FibRouteKind::Unicast => self.through_kernel_route(lookup, dest, &info.nhs),
                        FibRouteKind::Blackhole => ResolvedNextHop::Blackhole {
                            metric: lookup.metric,
                            lookups: vec![lookup],
                        },
                        // Not through a less specific route either.
                        FibRouteKind::Unreachable | FibRouteKind::Prohibit => {
                            return Ok(ResolvedNextHop::Unreachable)
                        }
                    },
                };
                match resolved {
                    // Try the next route.
                    ResolvedNextHop::Unreachable => {}
                    _ => return Ok(resolved),
                }
            }
        }
        Ok(ResolvedNextHop::Unreachable)
    }

    /// What a next hop resolves to if `lookup` matched our route with `group`.
    /// The error is a next hop of `group` that has no answer yet.
    fn through_group(
        &self,
        lookup: RouteLookup,
        group: &NextHopGroup,
    ) -> Result<ResolvedNextHop, NextHop> {
        let mut weighted: Vec<(Weight, &Gateways)> = Vec::new();
        let mut metrics = Vec::new();
        let mut lookups = vec![lookup];
        for (nh, weight) in &group.nhs {
            let resolved = self.answers.get(nh).ok_or(*nh)?;
            match resolved {
                ResolvedNextHop::Reachable {
                    metric,
                    lookups: nh_lookups,
                    ..
                }
                | ResolvedNextHop::Blackhole {
                    metric,
                    lookups: nh_lookups,
                } => {
                    weighted.extend(resolved.gateways().map(|gateways| (*weight, gateways)));
                    metrics.push(*metric);
                    for lookup in nh_lookups {
                        if lookups.len() <= MAX_LOOKUPS && !lookups.contains(lookup) {
                            lookups.push(*lookup);
                        }
                    }
                }
                ResolvedNextHop::Unreachable => {}
                ResolvedNextHop::Loop => return Ok(ResolvedNextHop::Loop),
            }
        }
        let Some(metric) = metrics.into_iter().min() else {
            return Ok(ResolvedNextHop::Unreachable);
        };
        if weighted.is_empty() {
            return Ok(ResolvedNextHop::Blackhole { metric, lookups });
        }
        Ok(ResolvedNextHop::Reachable {
            gateways: split_weights(&weighted),
            metric,
            lookups,
        })
    }

    /// What a next hop resolves to if `lookup` matched a kernel route of
    /// `dest` with `nhs`.
    fn through_kernel_route(
        &self,
        lookup: RouteLookup,
        dest: &Destination,
        nhs: &[FibNextHop],
    ) -> ResolvedNextHop {
        let mut shares = BTreeMap::new();
        for nh in nhs {
            let gateway = match nh.via {
                Via::Gateway(gateway) => gateway,
                Via::Interface(ifindex) => Gateway {
                    addr: lookup.addr,
                    ifindex,
                    onlink: needs_onlink(dest, lookup.addr, ifindex, lookup.metric),
                },
            };
            if self.up_ifaces.contains(&gateway.ifindex) {
                *shares.entry(gateway).or_default() += u64::from(nh.weight.get());
            }
        }
        if shares.is_empty() {
            return ResolvedNextHop::Unreachable;
        }
        let connected = nhs.iter().all(|nh| matches!(nh.via, Via::Interface(_)));
        ResolvedNextHop::Reachable {
            gateways: to_weights(shares),
            metric: if connected { 0 } else { lookup.metric },
            lookups: vec![lookup],
        }
    }
}

/// Of our routes, only the selected one, unless the kernel refused it or it
/// has `nh` itself: a route can't be used to reach its own next hop.
fn can_resolve(dest: &Destination, route: &Route, nh: &NextHop) -> bool {
    match route {
        Route::Kernel(_) => true,
        Route::Protocol { group, .. } => {
            let selected = dest
                .selected()
                .is_some_and(|(_, selected)| Arc::ptr_eq(selected, group));
            selected && !dest.is_refused() && !group.nhs.contains_key(nh)
        }
    }
}

/// The gateways of several next hops together. Each next hop's weight is
/// split between its gateways, by their weights.
pub fn split_weights(nhs: &[(Weight, &Gateways)]) -> Gateways {
    let totals: Vec<u64> = nhs
        .iter()
        .map(|(_, gateways)| total_weight(gateways))
        .collect();
    let denominator = totals.iter().fold(1, |denominator, total| {
        lcm(denominator, *total).min(MAX_SHARE_DENOMINATOR)
    });
    let mut shares = BTreeMap::new();
    for ((weight, gateways), total) in nhs.iter().zip(totals) {
        for (gateway, part) in *gateways {
            let share = u64::from(weight.get()) * u64::from(part.get()) * denominator / total;
            *shares.entry(*gateway).or_default() += share;
        }
    }
    to_weights(shares)
}

fn total_weight(gateways: &Gateways) -> u64 {
    gateways
        .values()
        .map(|weight| u64::from(weight.get()))
        .sum()
}

/// The smallest weights with the same proportions, rounded if they don't fit
/// in 1 to 256. Keeps the lowest `MAX_GATEWAYS`, so it's always the same ones.
fn to_weights(mut shares: BTreeMap<Gateway, u64>) -> Gateways {
    while shares.len() > MAX_GATEWAYS {
        shares.pop_last();
    }
    reduce(&mut shares);
    let largest = shares.values().copied().max().unwrap_or(1);
    let limit = u64::from(Weight::MAX.get());
    if largest > limit {
        for share in shares.values_mut() {
            let scaled = u128::from(*share) * u128::from(limit) + u128::from(largest / 2);
            *share = ((scaled / u128::from(largest)) as u64).max(1);
        }
        reduce(&mut shares);
    }
    shares
        .into_iter()
        .map(|(gateway, share)| (gateway, Weight::clamped(share)))
        .collect()
}

/// Divides the shares by their greatest common divisor.
fn reduce(shares: &mut BTreeMap<Gateway, u64>) {
    let divisor = shares.values().copied().fold(0, gcd).max(1);
    for share in shares.values_mut() {
        *share /= divisor;
    }
}

/// Greatest common divisor, e.g. 2 for 4 and 6.
fn gcd(mut left: u64, mut right: u64) -> u64 {
    while right != 0 {
        (left, right) = (right, left % right);
    }
    left
}

/// Least common multiple, e.g. 6 for 2 and 3.
fn lcm(left: u64, right: u64) -> u64 {
    left / gcd(left, right) * right
}

fn through_gateway(gateway: Option<Gateway>) -> ResolvedNextHop {
    match gateway {
        Some(gateway) => ResolvedNextHop::Reachable {
            gateways: BTreeMap::from([(gateway, Weight::ONE)]),
            metric: 0,
            lookups: Vec::new(),
        },
        None => ResolvedNextHop::Unreachable,
    }
}

/// `addr` as a gateway, on the interface it is directly connected on: that of
/// the longest match with no gateway and its interface up, never the default
/// route.
fn connected_gateway(
    routes: &RouteTable,
    up_ifaces: &HashSet<InterfaceIndex>,
    addr: IpAddr,
) -> Option<Gateway> {
    let nh_prefixes = routes.covering(addr);
    let mut specific = nh_prefixes.filter(|(prefix, _)| prefix.prefix_len() > 0);
    specific.find_map(|(_, dest)| {
        // Never through ours.
        let (metric, ifindex) = kernel_nhs(dest)
            .filter_map(|(metric, via)| match via {
                Via::Interface(ifindex) => Some((metric, ifindex)),
                Via::Gateway(..) => None,
            })
            .find(|(_, ifindex)| up_ifaces.contains(ifindex))?;
        Some(Gateway {
            addr,
            ifindex,
            onlink: needs_onlink(dest, addr, ifindex, metric),
        })
    })
}

/// Whether Linux may refuse `addr` as a gateway on `ifindex`, where a route of
/// `dest` with `metric` connects it, unless it is `onlink`. It does if it
/// prefers another route of `dest`, through a gateway on `ifindex`. With one
/// metric it can prefer either, e.g. by router preference (RFC 4191).
fn needs_onlink(dest: &Destination, addr: IpAddr, ifindex: InterfaceIndex, metric: u32) -> bool {
    addr.is_ipv6()
        && kernel_nhs(dest).any(|(other_metric, via)| {
            other_metric <= metric
                && matches!(via, Via::Gateway(gateway) if gateway.ifindex == ifindex)
        })
}

/// The next hops of the kernel's routes, each with its route's metric.
fn kernel_nhs(dest: &Destination) -> impl Iterator<Item = (u32, Via)> + '_ {
    dest.routes().iter().flat_map(|route| {
        let nhs = match route {
            Route::Kernel(info) => info.nhs.as_slice(),
            Route::Protocol { .. } => &[],
        };
        nhs.iter().map(|nh| (route.metric(), nh.via))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::iface::iface_index;
    use crate::krib::kernel::{FibRoute, KernelError};
    use crate::krib::rib::Rib;
    use crate::krib::tbl_group::NextHopMode;
    use crate::krib::tbl_route::FibState;
    use crate::krib::{KribChange, ProtocolRoute, RouteProtocol};

    fn recursive(addr: &str) -> NextHop {
        NextHop::Recursive(addr.parse().unwrap())
    }

    fn set(prefix: &str, nhs: Vec<NextHop>) -> KribChange {
        KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: prefix.parse().unwrap(),
            nhs: nhs.into_iter().map(|nh| (nh, Weight::ONE)).collect(),
        })
    }

    /// A route in the kernel, through `gateway` on `ifindex`, or straight
    /// out of `ifindex` without a gateway.
    fn fib_route(prefix: &str, gateway: Option<&str>, ifindex: u32) -> FibRoute {
        let ifindex = iface_index(ifindex);
        FibRoute {
            prefix: prefix.parse().unwrap(),
            metric: 0,
            ours: false,
            kind: FibRouteKind::Unicast,
            nhs: vec![FibNextHop {
                via: gateway.map_or(Via::Interface(ifindex), |gateway| {
                    Via::Gateway(Gateway {
                        addr: gateway.parse().unwrap(),
                        ifindex,
                        onlink: false,
                    })
                }),
                weight: Weight::ONE,
            }],
            nh_group: None,
            other_attrs: Box::default(),
        }
    }

    /// A rib with these routes in the kernel, and interfaces 1 and 3 up.
    fn rib(kernel_routes: Vec<FibRoute>) -> Rib {
        let mut rib = Rib::new(20, NextHopMode::Inline);
        rib.set_up_ifaces(HashSet::from([1, 3].map(iface_index)));
        rib.replace_kernel_routes(kernel_routes);
        rib
    }

    /// What a protocol that tracks `nh` is told.
    fn state(rib: &mut Rib, nh: NextHop) -> NextHopState {
        rib.track_nhs(&[nh]);
        let mut changed = rib.take_changed_nhs().into_iter();
        changed.find(|update| update.nh == nh).unwrap().state
    }

    /// The gateway and interface of each kernel next hop of the selected
    /// route for `prefix`.
    fn resolved(rib: &mut Rib, prefix: &str) -> Vec<(String, u32)> {
        rib.resolve_nhs();
        rib.route_nhs(&prefix.parse().unwrap())
            .into_iter()
            .flatten()
            .map(|nh| (nh.gateway.addr.to_string(), nh.gateway.ifindex.get()))
            .collect()
    }

    #[test]
    fn test_resolve() {
        let mut rib = rib(vec![
            fib_route("192.0.2.0/24", None, 1),
            fib_route("198.51.100.0/24", None, 2),
            fib_route("10.255.0.0/16", Some("192.0.2.254"), 1),
            fib_route("10.255.9.0/24", Some("198.51.100.1"), 2),
            fib_route("0.0.0.0/0", Some("192.0.2.1"), 1),
            FibRoute {
                metric: 50,
                ..fib_route("0.0.0.0/0", None, 3)
            },
            FibRoute {
                kind: FibRouteKind::Blackhole,
                nhs: Vec::new(),
                ..fib_route("10.66.0.0/16", None, 1)
            },
            fib_route("172.16.0.0/12", Some("192.0.2.250"), 1),
            fib_route("172.20.0.0/16", Some("192.0.2.251"), 1),
            FibRoute {
                metric: 50,
                ..fib_route("172.21.0.0/16", Some("192.0.2.252"), 1)
            },
        ]);
        let direct = |addr: &str| NextHop::Direct(addr.parse().unwrap());
        let link_local =
            |ifindex| NextHop::LinkLocal("fe80::2".parse().unwrap(), iface_index(ifindex));
        rib.apply(vec![
            set("172.16.0.0/16", vec![recursive("10.255.0.1")]),
            set("172.17.0.0/16", vec![recursive("172.17.0.1")]),
            set("172.18.0.0/16", vec![recursive("172.19.0.1")]),
            set("172.19.0.0/16", vec![recursive("172.18.0.1")]),
            set("172.20.0.0/16", vec![recursive("10.255.0.2")]),
            set("172.21.0.0/16", vec![recursive("10.255.0.3")]),
            set("172.22.0.0/16", vec![recursive("203.0.113.1")]),
            set("172.23.0.0/16", vec![recursive("10.255.0.4")]),
        ]);
        let refused = "172.23.0.0/16".parse().unwrap();
        rib.set_fib_state(&refused, FibState::Failed(KernelError::Unreachable));
        // (name, next hops of the route, kernel next hops)
        let cases = vec![
            ("direct", vec![direct("192.0.2.1")], vec![("192.0.2.1", 1)]),
            (
                "direct, not through a gateway",
                vec![direct("10.255.0.1")],
                vec![],
            ),
            (
                "direct, not through a default route without a gateway",
                vec![direct("203.0.113.1")],
                vec![],
            ),
            (
                "direct, interface down",
                vec![direct("198.51.100.1")],
                vec![],
            ),
            (
                "ECMP, one direct next hop not connected",
                vec![direct("192.0.2.1"), direct("203.0.113.1")],
                vec![("192.0.2.1", 1)],
            ),
            (
                "link-local on an interface that is up",
                vec![link_local(3)],
                vec![("fe80::2", 3)],
            ),
            (
                "link-local on an interface that is down",
                vec![link_local(2)],
                vec![],
            ),
            (
                "through a connected route",
                vec![recursive("192.0.2.7")],
                vec![("192.0.2.7", 1)],
            ),
            (
                "through another's route",
                vec![recursive("10.255.1.1")],
                vec![("192.0.2.254", 1)],
            ),
            (
                "interface down, through a less specific route",
                vec![recursive("10.255.9.1")],
                vec![("192.0.2.254", 1)],
            ),
            (
                "through our route",
                vec![recursive("172.16.5.5")],
                vec![("192.0.2.254", 1)],
            ),
            (
                "through another's route with a lower metric than ours",
                vec![recursive("172.20.0.1")],
                vec![("192.0.2.251", 1)],
            ),
            (
                "through our route with a lower metric than another's",
                vec![recursive("172.21.0.1")],
                vec![("192.0.2.254", 1)],
            ),
            ("in a loop", vec![recursive("172.18.0.1")], vec![]),
            (
                "through a looping route, not a less specific one",
                vec![recursive("172.18.5.5")],
                vec![],
            ),
            (
                "not through our route that doesn't resolve, through a less specific one",
                vec![recursive("172.22.0.1")],
                vec![("192.0.2.250", 1)],
            ),
            (
                "not through our route that the kernel refused",
                vec![recursive("172.23.0.1")],
                vec![("192.0.2.250", 1)],
            ),
            (
                "not through the default route",
                vec![recursive("203.0.113.1")],
                vec![],
            ),
            (
                "not through a blackhole",
                vec![recursive("10.66.0.1")],
                vec![],
            ),
            (
                "ECMP",
                vec![recursive("192.0.2.7"), recursive("10.255.1.1")],
                vec![("192.0.2.7", 1), ("192.0.2.254", 1)],
            ),
            (
                "ECMP, one next hop in a loop",
                vec![recursive("192.0.2.7"), recursive("172.18.0.1")],
                vec![("192.0.2.7", 1)],
            ),
        ];
        for (name, nhs, expected) in cases {
            rib.apply(vec![set("10.99.0.0/24", nhs)]);
            let expected: Vec<_> = expected
                .into_iter()
                .map(|(gateway, ifindex)| (gateway.to_string(), ifindex))
                .collect();
            assert_eq!(resolved(&mut rib, "10.99.0.0/24"), expected, "{}", name);
        }

        // A route that covers its own next hop resolves through the less
        // specific 172.16.0.0/12.
        assert_eq!(
            resolved(&mut rib, "172.17.0.0/16"),
            vec![("192.0.2.250".to_string(), 1)]
        );
        assert!(resolved(&mut rib, "172.18.0.0/16").is_empty());
    }

    /// A connected subnet that a router on the link also has a route to.
    #[test]
    fn test_connected_and_through_router() {
        let at = |metric, route: FibRoute| FibRoute { metric, ..route };
        let connected = || at(1024, fib_route("2001:db8:5::/48", None, 1));
        let router = |metric, ifindex| {
            at(
                metric,
                fib_route("2001:db8:5::/48", Some("fe80::9"), ifindex),
            )
        };
        let ipv4 = |gateway| fib_route("192.0.2.0/24", gateway, 1);
        let direct = |addr: &str| NextHop::Direct(addr.parse().unwrap());
        let addr = "2001:db8:5::1";
        // (name, next hops, kernel routes, onlink)
        let cases = [
            (
                "no router",
                vec![recursive(addr), direct(addr)],
                vec![connected()],
                false,
            ),
            (
                "router with the same metric",
                vec![recursive(addr), direct(addr)],
                vec![connected(), router(1024, 1)],
                true,
            ),
            // A recursive next hop goes through the router.
            (
                "router with a lower metric",
                vec![direct(addr)],
                vec![connected(), router(100, 1)],
                true,
            ),
            (
                "router with a higher metric",
                vec![recursive(addr), direct(addr)],
                vec![connected(), router(2000, 1)],
                false,
            ),
            (
                "router on another interface",
                vec![recursive(addr), direct(addr)],
                vec![connected(), router(1024, 3)],
                false,
            ),
            (
                "IPv4",
                vec![recursive("192.0.2.7"), direct("192.0.2.7")],
                vec![ipv4(None), ipv4(Some("192.0.2.1"))],
                false,
            ),
        ];
        let prefix = "2001:db8:99::/48";
        for (name, nhs, kernel_routes, onlink) in cases {
            let mut rib = rib(kernel_routes);
            for nh in nhs {
                let (NextHop::Recursive(addr) | NextHop::Direct(addr)) = nh else {
                    panic!("{}: unexpected {:?}", name, nh);
                };
                rib.apply(vec![set(prefix, vec![nh])]);
                rib.resolve_nhs();
                let kernel_nhs = rib.route_nhs(&prefix.parse().unwrap());
                let gateways: Vec<_> = kernel_nhs
                    .into_iter()
                    .flatten()
                    .map(|nh| nh.gateway)
                    .collect();
                let expected = Gateway {
                    addr,
                    ifindex: iface_index(1),
                    onlink,
                };
                assert_eq!(gateways, [expected], "{}, {:?}", name, nh);
            }
        }
    }

    #[test]
    fn test_nh_state() {
        let mut rib = rib(vec![
            FibRoute {
                metric: 100,
                ..fib_route("192.0.2.0/24", None, 1)
            },
            FibRoute {
                metric: 15,
                ..fib_route("10.255.0.0/16", Some("192.0.2.254"), 1)
            },
            FibRoute {
                kind: FibRouteKind::Blackhole,
                nhs: Vec::new(),
                ..fib_route("10.66.0.0/16", None, 1)
            },
            FibRoute {
                kind: FibRouteKind::Unreachable,
                nhs: Vec::new(),
                ..fib_route("10.255.9.0/24", None, 1)
            },
            fib_route("0.0.0.0/0", Some("192.0.2.1"), 1),
        ]);
        rib.apply(vec![
            set("172.16.0.0/16", vec![recursive("10.255.0.1")]),
            set("172.18.0.0/16", vec![recursive("172.19.0.1")]),
            set("172.19.0.0/16", vec![recursive("172.18.0.1")]),
        ]);
        let lookup = |addr: &str, prefix: &str, metric| RouteLookup {
            addr: addr.parse().unwrap(),
            prefix: prefix.parse().unwrap(),
            metric,
        };
        let reachable = |metric, lookups| NextHopState::Reachable { metric, lookups };
        let cases = [
            (
                "direct",
                NextHop::Direct("192.0.2.1".parse().unwrap()),
                reachable(0, vec![]),
            ),
            (
                "connected: metric 0",
                recursive("192.0.2.7"),
                reachable(0, vec![lookup("192.0.2.7", "192.0.2.0/24", 100)]),
            ),
            (
                "through a gateway: the route's metric",
                recursive("10.255.0.1"),
                reachable(15, vec![lookup("10.255.0.1", "10.255.0.0/16", 15)]),
            ),
            (
                "through our route: the metric of the route it goes through",
                recursive("172.16.0.1"),
                reachable(
                    15,
                    vec![
                        lookup("172.16.0.1", "172.16.0.0/16", 20),
                        lookup("10.255.0.1", "10.255.0.0/16", 15),
                    ],
                ),
            ),
            (
                "blackhole",
                recursive("10.66.0.1"),
                reachable(0, vec![lookup("10.66.0.1", "10.66.0.0/16", 0)]),
            ),
            (
                "an unreachable route, with a less specific one",
                recursive("10.255.9.1"),
                NextHopState::Unreachable,
            ),
            ("in a loop", recursive("172.18.0.1"), NextHopState::Loop),
            (
                "only a default route",
                recursive("203.0.113.1"),
                NextHopState::Unreachable,
            ),
        ];
        for (name, nh, expected) in cases {
            assert_eq!(state(&mut rib, nh), expected, "{}", name);
        }
    }

    #[test]
    fn test_resolve_chain() {
        let mut rib = rib(vec![fib_route("192.0.2.0/24", None, 1)]);
        let addr = |index: u32, host: u32| format!("10.{}.{}.{}", index / 256, index % 256, host);
        // Each route through the next, the last one through 192.0.2.7.
        let length = 10_000;
        rib.apply(
            (0..length)
                .map(|index| {
                    let nh = if index + 1 < length {
                        recursive(&addr(index + 1, 1))
                    } else {
                        recursive("192.0.2.7")
                    };
                    set(&format!("{}/24", addr(index, 0)), vec![nh])
                })
                .collect(),
        );
        assert_eq!(
            resolved(&mut rib, "10.0.0.0/24"),
            vec![("192.0.2.7".to_string(), 1)]
        );

        // The last lookup is the kernel's route. (lookups, reachable)
        for (lookups, reachable) in [(MAX_LOOKUPS, true), (MAX_LOOKUPS + 1, false)] {
            let index = length + 1 - lookups as u32;
            let state = state(&mut rib, recursive(&addr(index, 1)));
            let is_reachable = matches!(state, NextHopState::Reachable { .. });
            assert_eq!(is_reachable, reachable, "{} lookups", lookups);
        }
    }

    #[test]
    fn test_resolve_backtracks() {
        let mut rib = rib(vec![
            fib_route("192.168.1.0/24", None, 1),
            fib_route("10.0.0.0/8", Some("192.168.1.1"), 1),
        ]);
        rib.apply(vec![
            set("10.5.0.0/16", vec![recursive("172.16.9.9")]),
            set("20.0.0.0/24", vec![recursive("10.5.0.1")]),
        ]);
        assert!(resolved(&mut rib, "10.5.0.0/16").is_empty());
        assert_eq!(
            resolved(&mut rib, "20.0.0.0/24"),
            vec![("192.168.1.1".to_string(), 1)]
        );
    }

    #[test]
    fn test_resolve_loop_keeps_other_nhs() {
        let mut rib = rib(vec![fib_route("192.168.1.0/24", None, 1)]);
        rib.apply(vec![
            set(
                "10.1.0.0/16",
                vec![recursive("10.2.0.1"), recursive("192.168.1.1")],
            ),
            set("10.2.0.0/16", vec![recursive("10.1.0.1")]),
        ]);
        assert_eq!(
            resolved(&mut rib, "10.1.0.0/16"),
            vec![("192.168.1.1".to_string(), 1)]
        );
        assert!(resolved(&mut rib, "10.2.0.0/16").is_empty());
    }

    #[test]
    fn test_resolve_nested_loops() {
        // 10.0.0.0/8 to 10.0.0.0/31, each next hop covered by all of them.
        let mut rib = rib(vec![fib_route("192.0.2.0/24", None, 1)]);
        rib.apply(
            (8..32)
                .map(|length| {
                    let nhs = vec![
                        recursive("10.0.0.1"),
                        recursive(&format!("10.0.0.{}", length)),
                    ];
                    set(&format!("10.0.0.0/{}", length), nhs)
                })
                .collect(),
        );
        for length in 8..32 {
            let prefix = format!("10.0.0.0/{}", length);
            assert!(resolved(&mut rib, &prefix).is_empty(), "{}", prefix);
        }

        // The loop goes once the longest route leads out of it, and is back
        // once it doesn't.
        for (nh, expected) in [
            ("192.0.2.7", vec![("192.0.2.7".to_string(), 1)]),
            ("10.0.0.1", vec![]),
        ] {
            rib.apply(vec![
                set("10.0.0.0/31", vec![recursive(nh)]),
                set("10.0.0.0/30", vec![recursive("10.0.0.1")]),
            ]);
            assert_eq!(resolved(&mut rib, "10.0.0.0/30"), expected, "{}", nh);
        }
    }

    #[test]
    fn test_resolve_nested_loops_after_underlying_route_goes() {
        // 10.1.0.1 and 10.2.0.1 need each other. 10.3.0.1 needs 10.1.0.1.
        let mut rib = rib(vec![
            fib_route("192.0.2.0/24", None, 1),
            fib_route("10.0.0.0/8", Some("192.0.2.1"), 1),
        ]);
        rib.apply(vec![
            set("10.1.0.0/16", vec![recursive("10.2.0.1")]),
            set("10.2.0.0/16", vec![recursive("10.1.0.1")]),
            set("10.3.0.0/16", vec![recursive("10.1.0.1")]),
            set("20.0.0.0/24", vec![recursive("10.3.0.1")]),
        ]);
        let via = |gateway: &str| vec![(gateway.to_string(), 1)];
        assert!(resolved(&mut rib, "20.0.0.0/24").is_empty(), "in a loop");

        // 10.2.0.1 goes from a loop to unreachable: neither has a gateway,
        // but now a broader route may be tried.
        rib.apply(vec![set("10.2.0.0/16", vec![recursive("172.16.0.1")])]);
        assert_eq!(resolved(&mut rib, "20.0.0.0/24"), via("192.0.2.1"));
        rib.kernel_route_deleted(&fib_route("10.0.0.0/8", Some("192.0.2.1"), 1));
        assert!(resolved(&mut rib, "20.0.0.0/24").is_empty(), "unreachable");
        rib.kernel_route_added(fib_route("172.16.0.0/16", Some("192.0.2.2"), 1));
        assert_eq!(resolved(&mut rib, "20.0.0.0/24"), via("192.0.2.2"));
    }

    #[test]
    fn test_weights() {
        // Gateways and their weights.
        type Weighted<'a> = &'a [(&'a str, u16)];
        let weight = |weight: u16| Weight::new(weight).unwrap();
        // (name, gateways of the route to 10.255.0.1, next hops of ours,
        // kernel next hops)
        let cases: Vec<(&str, Weighted, Weighted, Weighted)> = vec![
            (
                "a next hop's weight is split between its gateways",
                &[("192.0.2.1", 1), ("192.0.2.2", 1)],
                &[("10.255.0.1", 3), ("192.0.2.7", 1)],
                &[("192.0.2.1", 3), ("192.0.2.2", 3), ("192.0.2.7", 2)],
            ),
            (
                "by the weights of the route it goes through",
                &[("192.0.2.1", 3), ("192.0.2.2", 1)],
                &[("10.255.0.1", 1)],
                &[("192.0.2.1", 3), ("192.0.2.2", 1)],
            ),
            (
                "through a chain of routes",
                &[("192.0.2.1", 3), ("192.0.2.2", 1)],
                &[("10.254.0.1", 1), ("192.0.2.7", 1)],
                &[("192.0.2.1", 3), ("192.0.2.2", 1), ("192.0.2.7", 4)],
            ),
            (
                "a gateway of two next hops gets both shares",
                &[("192.0.2.1", 1), ("192.0.2.2", 1)],
                &[("10.255.0.1", 2), ("192.0.2.1", 1)],
                &[("192.0.2.1", 2), ("192.0.2.2", 1)],
            ),
            (
                "an unresolved next hop has no share",
                &[("192.0.2.1", 1), ("192.0.2.2", 1)],
                &[("10.255.0.1", 3), ("192.0.2.7", 1), ("203.0.113.1", 9)],
                &[("192.0.2.1", 3), ("192.0.2.2", 3), ("192.0.2.7", 2)],
            ),
            (
                "rounded to fit, at least 1",
                &[("192.0.2.1", 256), ("192.0.2.2", 1)],
                &[("10.255.0.1", 256), ("192.0.2.7", 1)],
                &[("192.0.2.1", 256), ("192.0.2.2", 1), ("192.0.2.7", 1)],
            ),
        ];
        let mut rib = rib(vec![fib_route("192.0.2.0/24", None, 1)]);
        rib.apply(vec![set("10.254.0.0/16", vec![recursive("10.255.0.1")])]);
        for (name, gateways, nhs, expected) in cases {
            // Replaces the route of the last case.
            rib.kernel_route_replaced(FibRoute {
                nhs: gateways
                    .iter()
                    .map(|(gateway, share)| FibNextHop {
                        via: Via::Gateway(Gateway {
                            addr: gateway.parse().unwrap(),
                            ifindex: iface_index(1),
                            onlink: false,
                        }),
                        weight: weight(*share),
                    })
                    .collect(),
                ..fib_route("10.255.0.0/16", None, 1)
            });
            rib.apply(vec![KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: "20.0.0.0/24".parse().unwrap(),
                nhs: nhs
                    .iter()
                    .map(|(addr, share)| (recursive(addr), weight(*share)))
                    .collect(),
            })]);
            rib.resolve_nhs();
            let nhs = rib.route_nhs(&"20.0.0.0/24".parse().unwrap()).unwrap();
            let written: Vec<(String, u16)> = nhs
                .iter()
                .map(|nh| (nh.gateway.addr.to_string(), nh.weight.get()))
                .collect();
            let expected: Vec<(String, u16)> = expected
                .iter()
                .map(|(gateway, share)| (gateway.to_string(), *share))
                .collect();
            assert_eq!(written, expected, "{}", name);
        }

        // Only the weights of the route it goes through change.
        rib.take_group_writes(usize::MAX);
        rib.take_changed_prefixes(usize::MAX);
        let mut other_weights = fib_route("10.255.0.0/16", Some("192.0.2.1"), 1);
        other_weights.nhs.push(FibNextHop {
            via: Via::Gateway(Gateway {
                addr: "192.0.2.2".parse().unwrap(),
                ifindex: iface_index(1),
                onlink: false,
            }),
            weight: weight(2),
        });
        rib.kernel_route_replaced(other_weights);
        rib.resolve_nhs();
        rib.take_group_writes(usize::MAX);
        let mut to_write = rib.take_changed_prefixes(usize::MAX);
        to_write.sort_by_key(|prefix| prefix.to_string());
        let expected = ["10.254.0.0/16", "20.0.0.0/24"].map(|prefix| prefix.parse().unwrap());
        assert_eq!(to_write, expected);
    }

    /// Many next hops whose gateways have no small common denominator.
    #[test]
    fn test_weights_with_large_denominator() {
        let gateway = |host: u8| Gateway {
            addr: IpAddr::from([192, 0, 2, host]),
            ifindex: iface_index(1),
            onlink: false,
        };
        // Next hop `index` goes half through 192.0.2.1, or nearly.
        let resolved: Vec<Gateways> = (100..200)
            .map(|index| {
                BTreeMap::from([
                    (gateway(1), Weight::new(index).unwrap()),
                    (gateway(2), Weight::new(index + 1).unwrap()),
                ])
            })
            .collect();
        let nhs: Vec<(Weight, &Gateways)> = resolved
            .iter()
            .map(|gateways| (Weight::MAX, gateways))
            .collect();
        let weights: Vec<u16> = split_weights(&nhs)
            .values()
            .map(|weight| weight.get())
            .collect();
        assert_eq!(weights, vec![127, 128]);
    }

    #[test]
    fn test_gateway_limit() {
        let subnet = fib_route("192.168.0.0/16", None, 1);
        let mut rib = rib(vec![subnet]);
        let gateway = |index: usize| format!("192.168.{}.{}", index / 256, index % 256);
        let nhs = (0..MAX_GATEWAYS + 50).map(|index| recursive(&gateway(index)));
        rib.apply(vec![
            set("10.0.0.0/16", nhs.collect()),
            set("20.0.0.0/24", vec![recursive("10.0.0.1")]),
        ]);
        let expected: Vec<_> = (0..MAX_GATEWAYS).map(|index| (gateway(index), 1)).collect();
        for prefix in ["10.0.0.0/16", "20.0.0.0/24"] {
            assert_eq!(resolved(&mut rib, prefix), expected, "{}", prefix);
        }
    }
}
