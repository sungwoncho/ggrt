// Copyright 2025 bgpgg Authors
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

use crate::bgp::table::rib::AdjRibInKeys;
use crate::bgp::table::{PerFamily, Route, RouteKey, RouteTable};
use crate::bgp::wire::mp::AfiSafi;
use std::net::IpAddr;

/// Adj-RIB-In: the paths a peer sent us, as it sent them, before import
/// policy and best path selection.
#[derive(Clone, Copy)]
pub struct AdjRibIn<'a> {
    table: &'a RouteTable,
    peer_ip: IpAddr,
    keys: Option<&'a AdjRibInKeys>,
}

impl<'a> AdjRibIn<'a> {
    pub(super) fn new(
        table: &'a RouteTable,
        peer_ip: IpAddr,
        keys: Option<&'a AdjRibInKeys>,
    ) -> Self {
        Self {
            table,
            peer_ip,
            keys,
        }
    }

    /// The peer's paths at `key`. None if it sent none.
    pub fn get(&self, key: &RouteKey) -> Option<Route> {
        let dest = self.table.get(key)?;
        let paths: Vec<_> = dest.received_from(self.peer_ip).cloned().collect();
        (!paths.is_empty()).then(|| Route {
            key: key.clone(),
            paths,
        })
    }

    /// Keys of one family, or all.
    pub fn keys(&self, afi_safi: Option<AfiSafi>) -> Vec<RouteKey> {
        self.keys
            .map(|keys| keys.route_keys(afi_safi).cloned().collect())
            .unwrap_or_default()
    }

    /// The peer's routes of one family, or all.
    pub fn get_routes(&self, afi_safi: Option<AfiSafi>) -> Vec<Route> {
        let Some(keys) = self.keys else {
            return vec![];
        };
        keys.route_keys(afi_safi)
            .filter_map(|key| self.get(key))
            .collect()
    }

    /// Route count across all families.
    pub fn len(&self) -> usize {
        self.family_counts().total()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Path count for one family. With ADD-PATH a route may have several.
    pub fn path_count(&self, family: &AfiSafi) -> usize {
        self.keys
            .map(AdjRibInKeys::path_counts)
            .unwrap_or_default()
            .get(family)
            .copied()
            .unwrap_or(0)
    }

    /// Route count per family. Zero counts included.
    pub fn family_counts(&self) -> PerFamily<usize> {
        self.keys.map(AdjRibInKeys::counts).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use crate::bgp::table::{ImportDecision, PendingRoute, Rib, RouteKey, RoutePath};
    use crate::bgp::test_helpers::*;
    use crate::bgp::wire::ls_nlri::{
        build_ls_nlri, LsDescriptors, LsNlriType, LsProtocolId, NodeDescriptor,
    };
    use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
    use crate::bgp::wire::msg_update_types::PathId;
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr};

    fn peer(octet: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet))
    }

    fn key(octet: u8) -> RouteKey {
        RouteKey::Prefix(create_test_prefix_n(octet))
    }

    fn announce(from: u8, octet: u8, remote_path_id: Option<PathId>, med: u32) -> PendingRoute {
        PendingRoute::Announce(RoutePath {
            key: key(octet),
            path: create_test_path_with(peer(from), Ipv4Addr::new(192, 0, 2, from), |p| {
                p.remote_path_id = remote_path_id;
                p.update_attrs(|attrs| attrs.med = Some(med));
            }),
        })
    }

    fn withdraw(octet: u8, remote_path_id: Option<PathId>) -> PendingRoute {
        PendingRoute::Withdraw((key(octet), remote_path_id))
    }

    #[test]
    fn test_adj_rib_in() {
        // Routes from peer 1, then peer 2, each rejected by import policy.
        // (name, from peer 1, from peer 2, peer 1's (prefix, path ID, MED))
        type Paths = Vec<(u8, Option<PathId>, u32)>;
        let cases: Vec<(&str, Vec<PendingRoute>, Vec<PendingRoute>, Paths)> = vec![
            (
                "add",
                vec![announce(1, 1, None, 10)],
                vec![],
                vec![(1, None, 10)],
            ),
            (
                "replace",
                vec![announce(1, 1, None, 10), announce(1, 1, None, 20)],
                vec![],
                vec![(1, None, 20)],
            ),
            (
                "withdraw",
                vec![
                    announce(1, 1, None, 10),
                    announce(1, 2, None, 10),
                    withdraw(1, None),
                ],
                vec![],
                vec![(2, None, 10)],
            ),
            ("withdraw missing", vec![withdraw(1, None)], vec![], vec![]),
            (
                "add-path",
                vec![
                    announce(1, 1, Some(PathId::from(1)), 10),
                    announce(1, 1, Some(PathId::from(2)), 10),
                    announce(1, 1, Some(PathId::from(1)), 20),
                ],
                vec![],
                vec![
                    (1, Some(PathId::from(1)), 20),
                    (1, Some(PathId::from(2)), 10),
                ],
            ),
            (
                "add-path withdraw",
                vec![
                    announce(1, 1, Some(PathId::from(1)), 10),
                    announce(1, 1, Some(PathId::from(2)), 10),
                    withdraw(1, Some(PathId::from(1))),
                ],
                vec![],
                vec![(1, Some(PathId::from(2)), 10)],
            ),
            (
                "other peer",
                vec![announce(1, 1, None, 10)],
                vec![announce(2, 1, None, 20), announce(2, 2, None, 20)],
                vec![(1, None, 10)],
            ),
            (
                "other peer withdraws",
                vec![announce(1, 1, None, 10)],
                vec![announce(2, 1, None, 20), withdraw(1, None)],
                vec![(1, None, 10)],
            ),
        ];
        for (name, from_peer1, from_peer2, want) in cases {
            let mut rib = Rib::default();
            for (from, routes) in [(1, from_peer1), (2, from_peer2)] {
                let mut routes = routes;
                rib.apply_update(
                    peer(from),
                    &mut routes,
                    &HashMap::new(),
                    |_| {},
                    |_, _| ImportDecision::Reject,
                );
            }
            let adj_rib_in = rib.adj_in(peer(1));
            let mut got: Vec<_> = adj_rib_in
                .get_routes(None)
                .iter()
                .flat_map(|route| {
                    route.paths.iter().map(|path| {
                        let key = format!("{:?}", route.key);
                        (key, path.remote_path_id, path.med().unwrap())
                    })
                })
                .collect();
            got.sort();
            let mut want: Vec<_> = want
                .into_iter()
                .map(|(octet, id, med)| (format!("{:?}", key(octet)), id, med))
                .collect();
            want.sort();
            assert_eq!(got, want, "{name}");
            let routes = want.iter().map(|(key, _, _)| key).collect::<HashSet<_>>();
            assert_eq!(adj_rib_in.len(), routes.len(), "{name}: count");
            assert!(rib.loc().is_empty(), "{name}: Loc-RIB");
        }
    }

    #[test]
    fn test_counts_per_family() {
        let nlri = build_ls_nlri(
            LsNlriType::Node,
            LsProtocolId::IsIsL1,
            0,
            LsDescriptors::Node {
                local_node: NodeDescriptor {
                    igp_router_id: Some(vec![1]),
                    ..NodeDescriptor::default()
                },
            },
            None,
        );
        let mut routes = vec![
            announce(1, 1, Some(PathId::from(1)), 10),
            announce(1, 1, Some(PathId::from(2)), 10),
            PendingRoute::Announce(RoutePath {
                key: RouteKey::LinkState(Box::new(nlri)),
                path: create_test_path(peer(1), Ipv4Addr::new(192, 0, 2, 1)),
            }),
        ];
        let mut rib = Rib::default();
        rib.apply_update(
            peer(1),
            &mut routes,
            &HashMap::new(),
            |_| {},
            |_, _| ImportDecision::Accept { igp_metric: 0 },
        );

        let adj_rib_in = rib.adj_in(peer(1));
        // (afi, safi, route count, path count)
        let cases = vec![
            (Afi::Ipv4, Safi::Unicast, 1, 2),
            (Afi::Ipv6, Safi::Unicast, 0, 0),
            (Afi::LinkState, Safi::LinkState, 1, 1),
        ];
        for (afi, safi, route_count, path_count) in cases {
            let family = AfiSafi::new(afi, safi);
            assert_eq!(
                adj_rib_in.family_counts().get(&family),
                Some(&route_count),
                "family={family}"
            );
            assert_eq!(
                adj_rib_in.path_count(&family),
                path_count,
                "family={family}"
            );
        }
        assert_eq!(adj_rib_in.len(), 2);
        assert!(adj_rib_in.get(&key(1)).is_some());
        assert!(rib.adj_in(peer(2)).get(&key(1)).is_none());
    }
}
