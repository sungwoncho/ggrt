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

//! A copy of the kernel's main table.

use std::net::IpAddr;

use super::kernel::FibRoute;
use crate::net::prefix::{Prefix, PrefixTrie};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

/// The kernel's main table: every route, ours and others', connected
/// subnets included. The kernel keys a route by prefix and metric.
#[derive(Default)]
pub(super) struct Fib {
    /// Per prefix, lowest metric first.
    ipv4: PrefixTrie<Ipv4Net, Vec<FibRoute>>,
    ipv6: PrefixTrie<Ipv6Net, Vec<FibRoute>>,
}

impl Fib {
    /// Adds a route, or replaces the one with its prefix and metric.
    pub(super) fn add(&mut self, route: FibRoute) {
        match route.prefix {
            IpNetwork::V4(net) => add(&mut self.ipv4, net, route),
            IpNetwork::V6(net) => add(&mut self.ipv6, net, route),
        }
    }

    /// Deletes the route with this prefix and metric.
    pub(super) fn delete(&mut self, prefix: &IpNetwork, metric: u32) {
        match prefix {
            IpNetwork::V4(net) => delete(&mut self.ipv4, net, metric),
            IpNetwork::V6(net) => delete(&mut self.ipv6, net, metric),
        }
    }

    /// Replaces every route.
    pub(super) fn replace_all(&mut self, routes: Vec<FibRoute>) {
        self.ipv4 = PrefixTrie::new();
        self.ipv6 = PrefixTrie::new();
        for route in routes {
            self.add(route);
        }
    }

    /// The route with this prefix and metric.
    pub(super) fn get(&self, prefix: &IpNetwork, metric: u32) -> Option<&FibRoute> {
        let routes = match prefix {
            IpNetwork::V4(net) => self.ipv4.get(net),
            IpNetwork::V6(net) => self.ipv6.get(net),
        }?;
        routes.iter().find(|route| route.metric == metric)
    }

    /// The route `addr` goes through, skipping ours: longest match, then
    /// lowest metric.
    pub(super) fn lookup(&self, addr: IpAddr) -> Option<&FibRoute> {
        match addr {
            IpAddr::V4(addr) => lookup(
                &self.ipv4,
                &Ipv4Net {
                    addr,
                    prefix_length: 32,
                },
            ),
            IpAddr::V6(addr) => lookup(
                &self.ipv6,
                &Ipv6Net {
                    addr,
                    prefix_length: 128,
                },
            ),
        }
    }
}

fn add<K: Prefix>(trie: &mut PrefixTrie<K, Vec<FibRoute>>, key: K, route: FibRoute) {
    let Some(routes) = trie.get_mut(&key) else {
        trie.insert(key, vec![route]);
        return;
    };
    routes.retain(|existing| existing.metric != route.metric);
    let position = routes.partition_point(|existing| existing.metric < route.metric);
    routes.insert(position, route);
}

fn delete<K: Prefix>(trie: &mut PrefixTrie<K, Vec<FibRoute>>, key: &K, metric: u32) {
    let Some(routes) = trie.get_mut(key) else {
        return;
    };
    routes.retain(|existing| existing.metric != metric);
    if routes.is_empty() {
        trie.remove(key);
    }
}

fn lookup<'a, K: Prefix>(trie: &'a PrefixTrie<K, Vec<FibRoute>>, host: &K) -> Option<&'a FibRoute> {
    // Covering prefixes come shortest first.
    trie.covering(host)
        .into_iter()
        .rev()
        .find_map(|(_, routes)| routes.iter().find(|route| !route.ours))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::{FibNextHop, FibRouteKind};

    fn route(prefix: &str, metric: u32, gateway: &str) -> FibRoute {
        FibRoute {
            prefix: prefix.parse().unwrap(),
            metric,
            ours: false,
            kind: FibRouteKind::Unicast,
            next_hops: vec![FibNextHop {
                gateway: Some(gateway.parse().unwrap()),
                ifindex: None,
                weight: 1,
                onlink: false,
            }],
        }
    }

    #[test]
    fn test_lookup() {
        let mut routes = Fib::default();
        routes.replace_all(vec![
            route("0.0.0.0/0", 0, "192.0.2.1"),
            route("10.0.0.0/8", 100, "192.0.2.2"),
            route("10.0.0.0/8", 10, "192.0.2.3"),
            route("10.1.0.0/16", 0, "192.0.2.4"),
            route("2001:db8::/32", 0, "fe80::1"),
            FibRoute {
                ours: true,
                ..route("10.1.2.0/24", 20, "192.0.2.5")
            },
            FibRoute {
                kind: FibRouteKind::Blackhole,
                next_hops: vec![],
                ..route("10.9.0.0/16", 0, "192.0.2.9")
            },
        ]);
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
            let found = routes
                .lookup(addr.parse().unwrap())
                .map(|route| match route.kind {
                    FibRouteKind::Blackhole => "blackhole".to_string(),
                    _ => route.next_hops[0].gateway.unwrap().to_string(),
                });
            assert_eq!(found.as_deref(), expected, "{}", name);
        }
    }

    #[test]
    fn test_add_and_delete() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let cases = [
            (
                "replace with same metric",
                vec![route("10.0.0.0/8", 10, "192.0.2.1")],
                vec![route("10.0.0.0/8", 10, "192.0.2.2")],
                vec![],
                Some("192.0.2.2"),
            ),
            (
                "delete lowest metric",
                vec![
                    route("10.0.0.0/8", 10, "192.0.2.1"),
                    route("10.0.0.0/8", 20, "192.0.2.2"),
                ],
                vec![],
                vec![route("10.0.0.0/8", 10, "192.0.2.1")],
                Some("192.0.2.2"),
            ),
            (
                "delete only route",
                vec![route("10.0.0.0/8", 10, "192.0.2.1")],
                vec![],
                vec![route("10.0.0.0/8", 10, "192.0.2.9")],
                None,
            ),
            (
                "delete other metric",
                vec![route("10.0.0.0/8", 10, "192.0.2.1")],
                vec![],
                vec![route("10.0.0.0/8", 20, "192.0.2.1")],
                Some("192.0.2.1"),
            ),
        ];
        for (name, dump, adds, deletes, expected) in cases {
            let mut routes = Fib::default();
            routes.replace_all(dump);
            for added in adds {
                routes.add(added);
            }
            for deleted in &deletes {
                routes.delete(&deleted.prefix, deleted.metric);
            }
            let found = routes
                .lookup(addr)
                .map(|route| route.next_hops[0].gateway.unwrap());
            assert_eq!(
                found,
                expected.map(|gateway| gateway.parse().unwrap()),
                "{}",
                name
            );
        }
    }
}
