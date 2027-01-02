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

use super::iface::IfaceTable;
use super::kernel::{Gateway, ObservedNh, ObservedRouteKind, Via};
use super::tbl_route::{Destination, NhGroup, Route, RouteTable};
use super::{IfaceIndex, Nh, NhState, RouteLookup, Weight};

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
pub enum ResolvedNh {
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
    Loop {
        /// The lowest next hop of the loop itself.
        lowest: Nh,
    },
}

impl ResolvedNh {
    /// The gateways to send packets to. None if there are none.
    pub fn gateways(&self) -> Option<&Gateways> {
        match self {
            ResolvedNh::Reachable { gateways, .. } => Some(gateways),
            ResolvedNh::Blackhole { .. } | ResolvedNh::Unreachable | ResolvedNh::Loop { .. } => {
                None
            }
        }
    }

    /// What we tell a protocol that tracks the next hop.
    pub fn state(&self) -> NhState {
        match self {
            ResolvedNh::Reachable {
                metric, lookups, ..
            }
            | ResolvedNh::Blackhole { metric, lookups }
                if lookups.len() <= MAX_LOOKUPS =>
            {
                NhState::Reachable {
                    metric: *metric,
                    lookups: lookups.clone(),
                }
            }
            ResolvedNh::Reachable { .. }
            | ResolvedNh::Blackhole { .. }
            | ResolvedNh::Unreachable => NhState::Unreachable,
            ResolvedNh::Loop { lowest } => NhState::Loop { lowest: *lowest },
        }
    }
}

/// Resolves next hops during one round, then is dropped: its answers hold only
/// for as long as the routes and interfaces stay the same.
pub struct Resolver<'a> {
    routes: &'a RouteTable,
    ifaces: &'a IfaceTable,
    answers: HashMap<Nh, ResolvedNh>,
}

impl<'a> Resolver<'a> {
    pub fn new(routes: &'a RouteTable, ifaces: &'a IfaceTable) -> Self {
        Resolver {
            routes,
            ifaces,
            answers: HashMap::new(),
        }
    }

    /// Not recursive: a peer picks how long a chain of next hops is.
    pub fn resolve(&mut self, nh: Nh) -> &ResolvedNh {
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
                    // We already wait for it: a loop, from `needed` on. The
                    // ones before only need it.
                    Err(needed) => {
                        let in_loop = waiting.iter().rev().take_while(|nh| **nh != needed);
                        let lowest = in_loop.copied().fold(needed, Nh::min);
                        let looping = waiting.drain(..);
                        self.answers
                            .extend(looping.map(|nh| (nh, ResolvedNh::Loop { lowest })));
                    }
                }
            }
        }
        self.answers.entry(nh).or_insert(ResolvedNh::Unreachable)
    }

    /// What `nh` resolves to. The error is a next hop that has to be
    /// resolved first.
    fn look_up(&self, nh: Nh) -> Result<ResolvedNh, Nh> {
        let nh_addr = match nh {
            Nh::Recursive(nh_addr) => nh_addr,
            Nh::Direct(nh_addr) => {
                let ifindex = connected_iface(self.routes, self.ifaces, nh_addr);
                return Ok(on_iface(nh_addr, ifindex));
            }
            Nh::LinkLocal(nh_addr, ifindex) => {
                let ifindex = Some(ifindex).filter(|ifindex| self.ifaces.is_up(*ifindex));
                return Ok(on_iface(IpAddr::V6(nh_addr), ifindex));
            }
        };
        // Never the default route: it would hide a next hop that is gone.
        let nh_prefixes = self.routes.covering(nh_addr);
        for (prefix, dest) in nh_prefixes.filter(|(prefix, _)| prefix.prefix_len() > 0) {
            for route in dest.routes_to_resolve() {
                if !can_resolve(dest, &route, &nh, self.ifaces) {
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
                        ObservedRouteKind::Unicast => {
                            let nhs: Vec<&ObservedNh> = info.live_nhs().collect();
                            self.through_kernel_route(lookup, &nhs)
                        }
                        ObservedRouteKind::Blackhole => ResolvedNh::Blackhole {
                            metric: lookup.metric,
                            lookups: vec![lookup],
                        },
                        // Not through a less specific route either.
                        ObservedRouteKind::Unreachable | ObservedRouteKind::Prohibit => {
                            return Ok(ResolvedNh::Unreachable)
                        }
                    },
                };
                match resolved {
                    // Try the next route.
                    ResolvedNh::Unreachable => {}
                    _ => return Ok(resolved),
                }
            }
        }
        Ok(ResolvedNh::Unreachable)
    }

    /// What a next hop resolves to if `lookup` matched our route with `group`.
    /// The error is a next hop of `group` that has no answer yet.
    fn through_group(&self, lookup: RouteLookup, group: &NhGroup) -> Result<ResolvedNh, Nh> {
        let mut weighted: Vec<(Weight, &Gateways)> = Vec::new();
        let mut metrics = Vec::new();
        let mut lookups = vec![lookup];
        for (nh, weight) in &group.nhs {
            let resolved = self.answers.get(nh).ok_or(*nh)?;
            match resolved {
                ResolvedNh::Reachable {
                    metric,
                    lookups: nh_lookups,
                    ..
                }
                | ResolvedNh::Blackhole {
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
                ResolvedNh::Unreachable => {}
                ResolvedNh::Loop { .. } => return Ok(resolved.clone()),
            }
        }
        let Some(metric) = metrics.into_iter().min() else {
            return Ok(ResolvedNh::Unreachable);
        };
        if weighted.is_empty() {
            return Ok(ResolvedNh::Blackhole { metric, lookups });
        }
        Ok(ResolvedNh::Reachable {
            gateways: split_weights(&weighted),
            metric,
            lookups,
        })
    }

    /// What a next hop resolves to if `lookup` matched a kernel route with
    /// `nhs`.
    fn through_kernel_route(&self, lookup: RouteLookup, nhs: &[&ObservedNh]) -> ResolvedNh {
        let mut shares = BTreeMap::new();
        for nh in nhs {
            let gateway = match nh.via {
                Via::Gateway(gateway) => gateway,
                Via::Iface(ifindex) => Gateway {
                    addr: lookup.addr,
                    ifindex,
                    onlink: false,
                },
            };
            if self.ifaces.is_up(gateway.ifindex) {
                *shares.entry(gateway).or_default() += u64::from(nh.weight.get());
            }
        }
        if shares.is_empty() {
            return ResolvedNh::Unreachable;
        }
        let connected = nhs.iter().all(|nh| matches!(nh.via, Via::Iface(_)));
        ResolvedNh::Reachable {
            gateways: to_weights(shares),
            metric: if connected { 0 } else { lookup.metric },
            lookups: vec![lookup],
        }
    }
}

/// Of our routes, only the selected one, unless the kernel refused it, its
/// prefix is a connected subnet or it has `nh` itself: a route can't be used to
/// reach its own next hop.
fn can_resolve(dest: &Destination, route: &Route, nh: &Nh, ifaces: &IfaceTable) -> bool {
    match route {
        Route::Kernel(_) => true,
        Route::Protocol { group, .. } => {
            let selected = dest
                .selected()
                .is_some_and(|(_, selected)| Arc::ptr_eq(selected, group));
            selected
                && !dest.is_refused()
                && !dest.is_connected(ifaces)
                && !group.nhs.contains_key(nh)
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

fn on_iface(addr: IpAddr, ifindex: Option<IfaceIndex>) -> ResolvedNh {
    match ifindex {
        Some(ifindex) => {
            let gateway = Gateway {
                addr,
                ifindex,
                onlink: false,
            };
            ResolvedNh::Reachable {
                gateways: BTreeMap::from([(gateway, Weight::ONE)]),
                metric: 0,
                lookups: Vec::new(),
            }
        }
        None => ResolvedNh::Unreachable,
    }
}

/// The interface `addr` is directly connected on: that of the longest match
/// with no gateway and its interface up, never the default route.
fn connected_iface(routes: &RouteTable, ifaces: &IfaceTable, addr: IpAddr) -> Option<IfaceIndex> {
    let nh_prefixes = routes.covering(addr);
    let mut specific = nh_prefixes.filter(|(prefix, _)| prefix.prefix_len() > 0);
    specific.find_map(|(_, dest)| {
        // Never through ours.
        dest.kernel_infos()
            .flat_map(|info| info.live_nhs())
            .filter_map(|nh| match nh.via {
                Via::Iface(ifindex) => Some(ifindex),
                Via::Gateway(..) => None,
            })
            .find(|ifindex| ifaces.is_up(*ifindex))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::iface::{iface_index, IfaceInfo};
    use crate::krib::kernel::{KernelError, ObservedRoute};
    use crate::krib::mgr_route::RouteManager;
    use crate::krib::nh::NhMode;
    use crate::krib::{FibSnapshot, KribChange, ProtocolRoute, RouteProtocol};

    fn recursive(addr: &str) -> Nh {
        Nh::Recursive(addr.parse().unwrap())
    }

    fn set(prefix: &str, nhs: Vec<Nh>) -> KribChange {
        KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: prefix.parse().unwrap(),
            nhs: nhs.into_iter().map(|nh| (nh, Weight::ONE)).collect(),
            source: None,
        })
    }

    /// A route in the kernel, through `gateway` on `ifindex`, or straight
    /// out of `ifindex` without a gateway.
    fn observed_route(prefix: &str, gateway: Option<&str>, ifindex: u32) -> ObservedRoute {
        let ifindex = iface_index(ifindex);
        ObservedRoute {
            prefix: prefix.parse().unwrap(),
            metric: 0,
            ours: false,
            connected: gateway.is_none(),
            kind: ObservedRouteKind::Unicast,
            nhs: vec![ObservedNh::new(
                gateway.map_or(Via::Iface(ifindex), |gateway| {
                    Via::Gateway(Gateway {
                        addr: gateway.parse().unwrap(),
                        ifindex,
                        onlink: false,
                    })
                }),
                Weight::ONE,
            )],
            nh_id: None,
            source: None,
            other_attrs: Box::default(),
        }
    }

    /// A route manager with these routes in the kernel, and interfaces 1 and 3 up.
    fn route_mgr(kernel_routes: Vec<ObservedRoute>) -> RouteManager {
        let mut route_mgr = RouteManager::new(Some(20), NhMode::Inline);
        let ifaces = [1, 3].map(|index| IfaceInfo {
            index: iface_index(index),
            name: format!("eth{}", index),
            addrs: Vec::new(),
            up: true,
        });
        route_mgr.replace_ifaces(ifaces.to_vec().into());
        let snapshot = FibSnapshot {
            routes: kernel_routes,
            complete: true,
        };
        route_mgr.apply_snapshot(snapshot);
        route_mgr
    }

    /// What a protocol that tracks `nh` is told.
    fn state(route_mgr: &mut RouteManager, nh: Nh) -> NhState {
        let mut updates = route_mgr.track_nhs(&[nh]).into_iter();
        updates.find(|update| update.nh == nh).unwrap().state
    }

    /// The gateway and interface of each kernel next hop of the selected
    /// route for `prefix`.
    fn resolved(route_mgr: &mut RouteManager, prefix: &str) -> Vec<(String, u32)> {
        route_mgr.resolve_nhs();
        route_mgr
            .route_nhs(&prefix.parse().unwrap())
            .into_iter()
            .flatten()
            .map(|nh| (nh.gateway.addr.to_string(), nh.gateway.ifindex.get()))
            .collect()
    }

    #[test]
    fn test_resolve() {
        let mut route_mgr = route_mgr(vec![
            observed_route("192.0.2.0/24", None, 1),
            observed_route("198.51.100.0/24", None, 2),
            observed_route("10.255.0.0/16", Some("192.0.2.254"), 1),
            observed_route("10.255.9.0/24", Some("198.51.100.1"), 2),
            observed_route("0.0.0.0/0", Some("192.0.2.1"), 1),
            ObservedRoute {
                metric: 50,
                ..observed_route("0.0.0.0/0", None, 3)
            },
            ObservedRoute {
                kind: ObservedRouteKind::Blackhole,
                nhs: Vec::new(),
                ..observed_route("10.66.0.0/16", None, 1)
            },
            observed_route("172.16.0.0/12", Some("192.0.2.250"), 1),
            observed_route("172.20.0.0/16", Some("192.0.2.251"), 1),
            ObservedRoute {
                metric: 50,
                ..observed_route("172.21.0.0/16", Some("192.0.2.252"), 1)
            },
        ]);
        let direct = |addr: &str| Nh::Direct(addr.parse().unwrap());
        let link_local = |ifindex| Nh::LinkLocal("fe80::2".parse().unwrap(), iface_index(ifindex));
        route_mgr.apply_changes(vec![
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
        route_mgr.set_install_err(&refused, Some(KernelError::Unreachable));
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
            route_mgr.apply_changes(vec![set("10.99.0.0/24", nhs)]);
            let expected: Vec<_> = expected
                .into_iter()
                .map(|(gateway, ifindex)| (gateway.to_string(), ifindex))
                .collect();
            assert_eq!(
                resolved(&mut route_mgr, "10.99.0.0/24"),
                expected,
                "{}",
                name
            );
        }

        // A route that covers its own next hop resolves through the less
        // specific 172.16.0.0/12.
        assert_eq!(
            resolved(&mut route_mgr, "172.17.0.0/16"),
            vec![("192.0.2.250".to_string(), 1)]
        );
        assert!(resolved(&mut route_mgr, "172.18.0.0/16").is_empty());
    }

    #[test]
    fn test_nh_state() {
        let mut route_mgr = route_mgr(vec![
            ObservedRoute {
                metric: 100,
                ..observed_route("192.0.2.0/24", None, 1)
            },
            ObservedRoute {
                metric: 15,
                ..observed_route("10.255.0.0/16", Some("192.0.2.254"), 1)
            },
            ObservedRoute {
                kind: ObservedRouteKind::Blackhole,
                nhs: Vec::new(),
                ..observed_route("10.66.0.0/16", None, 1)
            },
            ObservedRoute {
                kind: ObservedRouteKind::Unreachable,
                nhs: Vec::new(),
                ..observed_route("10.255.9.0/24", None, 1)
            },
            observed_route("0.0.0.0/0", Some("192.0.2.1"), 1),
        ]);
        route_mgr.apply_changes(vec![
            set("172.16.0.0/16", vec![recursive("10.255.0.1")]),
            set("172.18.0.0/16", vec![recursive("172.19.0.1")]),
            set("172.19.0.0/16", vec![recursive("172.18.0.1")]),
            set("172.17.0.0/16", vec![recursive("172.18.0.1")]),
        ]);
        let in_loop = NhState::Loop {
            lowest: recursive("172.18.0.1"),
        };
        let lookup = |addr: &str, prefix: &str, metric| RouteLookup {
            addr: addr.parse().unwrap(),
            prefix: prefix.parse().unwrap(),
            metric,
        };
        let reachable = |metric, lookups| NhState::Reachable { metric, lookups };
        let cases = [
            (
                "direct",
                Nh::Direct("192.0.2.1".parse().unwrap()),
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
                NhState::Unreachable,
            ),
            ("lowest in a loop", recursive("172.18.0.1"), in_loop.clone()),
            (
                "highest in a loop",
                recursive("172.19.0.1"),
                in_loop.clone(),
            ),
            (
                "reached through a loop, lower than those in it",
                recursive("172.17.0.1"),
                in_loop,
            ),
            (
                "only a default route",
                recursive("203.0.113.1"),
                NhState::Unreachable,
            ),
        ];
        for (name, nh, expected) in cases {
            assert_eq!(state(&mut route_mgr, nh), expected, "{}", name);
        }
    }

    #[test]
    fn test_resolve_chain() {
        let mut route_mgr = route_mgr(vec![observed_route("192.0.2.0/24", None, 1)]);
        let addr = |index: u32, host: u32| format!("10.{}.{}.{}", index / 256, index % 256, host);
        // Each route through the next, the last one through 192.0.2.7.
        let length = 10_000;
        route_mgr.apply_changes(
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
            resolved(&mut route_mgr, "10.0.0.0/24"),
            vec![("192.0.2.7".to_string(), 1)]
        );

        // The last lookup is the kernel's route. (lookups, reachable)
        for (lookups, reachable) in [(MAX_LOOKUPS, true), (MAX_LOOKUPS + 1, false)] {
            let index = length + 1 - lookups as u32;
            let state = state(&mut route_mgr, recursive(&addr(index, 1)));
            let is_reachable = matches!(state, NhState::Reachable { .. });
            assert_eq!(is_reachable, reachable, "{} lookups", lookups);
        }
    }

    #[test]
    fn test_resolve_backtracks() {
        let mut route_mgr = route_mgr(vec![
            observed_route("192.168.1.0/24", None, 1),
            observed_route("10.0.0.0/8", Some("192.168.1.1"), 1),
        ]);
        route_mgr.apply_changes(vec![
            set("10.5.0.0/16", vec![recursive("172.16.9.9")]),
            set("20.0.0.0/24", vec![recursive("10.5.0.1")]),
        ]);
        assert!(resolved(&mut route_mgr, "10.5.0.0/16").is_empty());
        assert_eq!(
            resolved(&mut route_mgr, "20.0.0.0/24"),
            vec![("192.168.1.1".to_string(), 1)]
        );
    }

    #[test]
    fn test_resolve_loop_keeps_other_nhs() {
        let mut route_mgr = route_mgr(vec![observed_route("192.168.1.0/24", None, 1)]);
        route_mgr.apply_changes(vec![
            set(
                "10.1.0.0/16",
                vec![recursive("10.2.0.1"), recursive("192.168.1.1")],
            ),
            set("10.2.0.0/16", vec![recursive("10.1.0.1")]),
        ]);
        assert_eq!(
            resolved(&mut route_mgr, "10.1.0.0/16"),
            vec![("192.168.1.1".to_string(), 1)]
        );
        assert!(resolved(&mut route_mgr, "10.2.0.0/16").is_empty());
    }

    #[test]
    fn test_resolve_nested_loops() {
        // 10.0.0.0/8 to 10.0.0.0/31, each next hop covered by all of them.
        let mut route_mgr = route_mgr(vec![observed_route("192.0.2.0/24", None, 1)]);
        route_mgr.apply_changes(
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
            assert!(resolved(&mut route_mgr, &prefix).is_empty(), "{}", prefix);
        }

        // The loop goes once the longest route leads out of it, and is back
        // once it doesn't.
        for (nh, expected) in [
            ("192.0.2.7", vec![("192.0.2.7".to_string(), 1)]),
            ("10.0.0.1", vec![]),
        ] {
            route_mgr.apply_changes(vec![
                set("10.0.0.0/31", vec![recursive(nh)]),
                set("10.0.0.0/30", vec![recursive("10.0.0.1")]),
            ]);
            assert_eq!(resolved(&mut route_mgr, "10.0.0.0/30"), expected, "{}", nh);
        }
    }

    #[test]
    fn test_resolve_nested_loops_after_underlying_route_goes() {
        // 10.1.0.1 and 10.2.0.1 need each other. 10.3.0.1 needs 10.1.0.1.
        let mut route_mgr = route_mgr(vec![
            observed_route("192.0.2.0/24", None, 1),
            observed_route("10.0.0.0/8", Some("192.0.2.1"), 1),
        ]);
        route_mgr.apply_changes(vec![
            set("10.1.0.0/16", vec![recursive("10.2.0.1")]),
            set("10.2.0.0/16", vec![recursive("10.1.0.1")]),
            set("10.3.0.0/16", vec![recursive("10.1.0.1")]),
            set("20.0.0.0/24", vec![recursive("10.3.0.1")]),
        ]);
        let via = |gateway: &str| vec![(gateway.to_string(), 1)];
        assert!(
            resolved(&mut route_mgr, "20.0.0.0/24").is_empty(),
            "in a loop"
        );

        // 10.2.0.1 goes from a loop to unreachable: neither has a gateway,
        // but now a broader route may be tried.
        route_mgr.apply_changes(vec![set("10.2.0.0/16", vec![recursive("172.16.0.1")])]);
        assert_eq!(resolved(&mut route_mgr, "20.0.0.0/24"), via("192.0.2.1"));
        route_mgr.observed_route_deleted(&observed_route("10.0.0.0/8", Some("192.0.2.1"), 1));
        assert!(
            resolved(&mut route_mgr, "20.0.0.0/24").is_empty(),
            "unreachable"
        );
        route_mgr.observed_route_added(observed_route("172.16.0.0/16", Some("192.0.2.2"), 1));
        assert_eq!(resolved(&mut route_mgr, "20.0.0.0/24"), via("192.0.2.2"));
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
        let mut route_mgr = route_mgr(vec![observed_route("192.0.2.0/24", None, 1)]);
        route_mgr.apply_changes(vec![set("10.254.0.0/16", vec![recursive("10.255.0.1")])]);
        for (name, gateways, nhs, expected) in cases {
            // Replaces the route of the last case.
            route_mgr.observed_route_replaced(ObservedRoute {
                nhs: gateways
                    .iter()
                    .map(|(gateway, share)| {
                        ObservedNh::new(
                            Via::Gateway(Gateway {
                                addr: gateway.parse().unwrap(),
                                ifindex: iface_index(1),
                                onlink: false,
                            }),
                            weight(*share),
                        )
                    })
                    .collect(),
                ..observed_route("10.255.0.0/16", None, 1)
            });
            route_mgr.apply_changes(vec![KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: "20.0.0.0/24".parse().unwrap(),
                nhs: nhs
                    .iter()
                    .map(|(addr, share)| (recursive(addr), weight(*share)))
                    .collect(),
                source: None,
            })]);
            route_mgr.resolve_nhs();
            let nhs = route_mgr
                .route_nhs(&"20.0.0.0/24".parse().unwrap())
                .unwrap();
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
        route_mgr.take_to_reconcile(usize::MAX);
        let mut other_weights = observed_route("10.255.0.0/16", Some("192.0.2.1"), 1);
        other_weights.nhs.push(ObservedNh::new(
            Via::Gateway(Gateway {
                addr: "192.0.2.2".parse().unwrap(),
                ifindex: iface_index(1),
                onlink: false,
            }),
            weight(2),
        ));
        route_mgr.observed_route_replaced(other_weights);
        route_mgr.resolve_nhs();
        let mut to_write = route_mgr.take_to_reconcile(usize::MAX);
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
        let subnet = observed_route("192.168.0.0/16", None, 1);
        let mut route_mgr = route_mgr(vec![subnet]);
        let gateway = |index: usize| format!("192.168.{}.{}", index / 256, index % 256);
        let nhs = (0..MAX_GATEWAYS + 50).map(|index| recursive(&gateway(index)));
        route_mgr.apply_changes(vec![
            set("10.0.0.0/16", nhs.collect()),
            set("20.0.0.0/24", vec![recursive("10.0.0.1")]),
        ]);
        let expected: Vec<_> = (0..MAX_GATEWAYS).map(|index| (gateway(index), 1)).collect();
        for prefix in ["10.0.0.0/16", "20.0.0.0/24"] {
            assert_eq!(resolved(&mut route_mgr, prefix), expected, "{}", prefix);
        }
    }
}
