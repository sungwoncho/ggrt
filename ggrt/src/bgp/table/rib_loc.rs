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

use crate::bgp::table::{Destination, Path, PerFamily, Route, RouteKey, RouteTable};
use crate::bgp::wire::mp::AfiSafi;
use crate::conf::bgp::PreferCurrentPathConfig;
use std::sync::Arc;

#[derive(Debug)]
pub enum LocRibError {
    /// The LS table is at capacity (max_ls_entries limit).
    MaxLsEntriesReached { limit: u32 },
}

/// Configuration for the Loc-RIB.
#[derive(Debug, Clone, Default)]
pub struct LocRibConfig {
    /// Maximum number of BGP-LS entries. 0 = unlimited.
    pub max_ls_entries: u32,
    pub prefer_current_path: PreferCurrentPathConfig,
}

/// Loc-RIB: the paths that passed import policy and local routes, best
/// first.
#[derive(Clone, Copy)]
pub struct LocRib<'a> {
    table: &'a RouteTable,
}

impl<'a> LocRib<'a> {
    pub(super) fn new(table: &'a RouteTable) -> Self {
        Self { table }
    }

    /// The destination at `key`, if it has an accepted path.
    pub fn get(&self, key: &RouteKey) -> Option<&'a Destination> {
        self.table.get(key).filter(|dest| !dest.accepted.is_empty())
    }

    pub fn contains_key(&self, key: &RouteKey) -> bool {
        self.get(key).is_some()
    }

    pub fn get_best_path(&self, key: &RouteKey) -> Option<&'a Arc<Path>> {
        self.get(key)?.best()
    }

    pub fn get_all_paths(&self, key: &RouteKey) -> Vec<Arc<Path>> {
        self.get(key)
            .map(|dest| {
                dest.accepted
                    .iter()
                    .map(|accepted| accepted.path.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Destinations with an accepted path, of one family or all.
    pub fn routes(&self, afi_safi: Option<AfiSafi>) -> impl Iterator<Item = &'a Destination> {
        self.table
            .entries(afi_safi)
            .filter(|dest| !dest.accepted.is_empty())
    }

    pub fn get_routes(&self, afi_safi: Option<AfiSafi>) -> Vec<Route> {
        self.routes(afi_safi)
            .map(|dest| Route {
                key: dest.key.clone(),
                paths: dest
                    .accepted
                    .iter()
                    .map(|accepted| accepted.path.clone())
                    .collect(),
            })
            .collect()
    }

    /// Route count across all families.
    pub fn len(&self) -> usize {
        self.routes(None).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Path count across all families.
    pub fn paths_len(&self) -> usize {
        self.routes(None).map(|dest| dest.accepted.len()).sum()
    }

    /// Route count per family. Zero counts included.
    pub fn family_counts(&self) -> PerFamily<usize> {
        let mut counts = PerFamily::default();
        for dest in self.routes(None) {
            *counts.of_key_mut(&dest.key) += 1;
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::rpki::vrp::RpkiValidation;
    use crate::bgp::table::path_id::PathIdAllocator;
    use crate::bgp::table::{
        ImportDecision, PathAttrs, PendingRoute, Rib, RouteDelta, RoutePath, RouteSource,
    };
    use crate::bgp::test_helpers::*;
    use crate::bgp::wire::ls_nlri::LsNlri;
    use crate::bgp::wire::mp::Afi;
    use crate::bgp::wire::mp::Safi;
    use crate::bgp::wire::msg_update::{AsPathSegment, AsPathSegmentType, NextHopAddr, Origin};
    use crate::bgp::wire::msg_update_types::PathId;
    use crate::bgp::wire::rd::RouteDistinguisher;
    use crate::conf::bgp::Asn;
    use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use thin_vec::{thin_vec, ThinVec};

    const ACCEPT: ImportDecision = ImportDecision::Accept { igp_metric: 0 };

    impl<A: PathIdAllocator> Rib<A> {
        /// Announce `path` from its peer, accepted by import policy. Returns
        /// false if the Loc-RIB rejected it.
        fn announce_path(&mut self, key: RouteKey, path: Arc<Path>) -> bool {
            let peer_ip = path.source().peer_ip().unwrap();
            let routes = [PendingRoute::Announce(RoutePath {
                key: key.clone(),
                path,
            })];
            let delta = self.apply_peer_update(peer_ip, &routes, |_, _| ACCEPT);
            delta.changed.contains(&key)
        }

        fn apply_peer_update(
            &mut self,
            peer_ip: IpAddr,
            routes: &[PendingRoute],
            import: impl Fn(&RouteKey, &mut Path) -> ImportDecision,
        ) -> RouteDelta {
            let mut routes = routes.to_vec();
            self.apply_update(peer_ip, &mut routes, &HashMap::new(), |_| {}, import)
                .0
        }
    }

    /// Best paths that don't depend on which path came first.
    fn tie_breakers_only() -> LocRibConfig {
        LocRibConfig {
            prefer_current_path: PreferCurrentPathConfig {
                ebgp: false,
                ibgp: false,
            },
            ..Default::default()
        }
    }

    fn test_peer_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    }

    fn test_bgp_id() -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, 1)
    }

    fn test_peer_ip2() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))
    }

    fn test_bgp_id2() -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, 2)
    }

    #[test]
    fn test_new_loc_rib() {
        let loc_rib = Rib::default();
        assert!(loc_rib.loc().get_routes(None).is_empty());
        assert_eq!(loc_rib.loc().len(), 0);
    }

    #[test]
    fn test_upsert_path() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let peer_ip = test_peer_ip();
        let prefix = create_test_prefix();
        let path = create_test_path(peer_ip, test_bgp_id());

        loc_rib.announce_path(RouteKey::Prefix(prefix), path.clone());

        let routes = loc_rib.loc().get_routes(None);
        assert_eq!(routes.len(), 1);
        let expected_path = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.local_path_id = Some(PathId::from(1));
        });
        assert_eq!(
            routes[0],
            Route {
                key: RouteKey::Prefix(prefix),
                paths: vec![expected_path]
            }
        );
    }

    #[test]
    fn test_add_multiple_routes_different_prefixes() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let peer_ip = test_peer_ip();

        let prefix1 = create_test_prefix();
        let prefix2 = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 1, 0, 0),
            prefix_length: 24,
        });

        loc_rib.announce_path(
            RouteKey::Prefix(prefix1),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.announce_path(
            RouteKey::Prefix(prefix2),
            create_test_path(peer_ip, test_bgp_id()),
        );

        let mut routes = loc_rib.loc().get_routes(None);
        routes.sort_by_key(|r| format!("{:?}", r.key));

        let expected_path1 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.local_path_id = Some(PathId::from(1));
        });
        let expected_path2 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.local_path_id = Some(PathId::from(2));
        });
        let mut expected = [
            Route {
                key: RouteKey::Prefix(prefix1),
                paths: vec![expected_path1],
            },
            Route {
                key: RouteKey::Prefix(prefix2),
                paths: vec![expected_path2],
            },
        ];
        expected.sort_by_key(|r| format!("{:?}", r.key));

        assert_eq!(routes, expected);
    }

    #[test]
    fn test_add_multiple_paths_same_prefix_different_peers() {
        let mut loc_rib = Rib::default();
        let peer1 = test_peer_ip();
        let peer2 = test_peer_ip2();
        let prefix = create_test_prefix();

        let path1 = create_test_path(peer1, test_bgp_id());
        let path2 = create_test_path(peer2, test_bgp_id2());

        loc_rib.announce_path(RouteKey::Prefix(prefix), path1.clone());
        loc_rib.announce_path(RouteKey::Prefix(prefix), path2.clone());

        let routes = loc_rib.loc().get_routes(None);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].key, RouteKey::Prefix(prefix));

        let mut paths = routes[0].paths.clone();
        paths.sort_by_key(|p| format!("{:?}", p.source()));

        let mut expected_paths = [path1, path2];
        expected_paths.sort_by_key(|p| format!("{:?}", p.source()));

        assert_eq!(paths.len(), expected_paths.len());
        for (path, exp) in paths.iter().zip(expected_paths.iter()) {
            assert_eq!(path.attrs, exp.attrs);
        }
    }

    #[test]
    fn test_upsert_path_same_peer_updates_path() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let peer_ip = test_peer_ip();
        let prefix = create_test_prefix();

        let path1 = create_test_path(peer_ip, test_bgp_id());
        let path2 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.update_attrs(|attrs| {
                attrs.as_path = thin_vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(300).unwrap(), Asn::new(400).unwrap()],
                }]
            });
        });

        loc_rib.announce_path(RouteKey::Prefix(prefix), path1);
        loc_rib.announce_path(RouteKey::Prefix(prefix), Arc::clone(&path2));

        let routes = loc_rib.loc().get_routes(None);
        assert_eq!(routes.len(), 1);
        let expected_path = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.local_path_id = Some(PathId::from(1));
            p.update_attrs(|attrs| attrs.as_path = path2.attrs.as_path.clone());
        });
        assert_eq!(
            routes[0],
            Route {
                key: RouteKey::Prefix(prefix),
                paths: vec![expected_path]
            }
        );
    }

    #[test]
    fn test_remove_routes_from_peer() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let peer1 = test_peer_ip();
        let peer2 = test_peer_ip2();
        let prefix = create_test_prefix();

        let path1 = create_test_path(peer1, test_bgp_id());
        let path2 = create_test_path(peer2, test_bgp_id2());

        loc_rib.announce_path(RouteKey::Prefix(prefix), path1);
        loc_rib.announce_path(RouteKey::Prefix(prefix), path2.clone());

        loc_rib.remove_peer(peer1);

        let routes = loc_rib.loc().get_routes(None);
        assert_eq!(routes.len(), 1);
        let expected_path = create_test_path_with(peer2, test_bgp_id2(), |p| {
            p.local_path_id = Some(PathId::from(2));
        });
        assert_eq!(
            routes[0],
            Route {
                key: RouteKey::Prefix(prefix),
                paths: vec![expected_path]
            }
        );
    }

    #[test]
    fn test_remove_routes_from_peer_removes_empty_routes() {
        let mut loc_rib = Rib::default();
        let peer_ip = test_peer_ip();
        let prefix = create_test_prefix();
        let path = create_test_path(peer_ip, test_bgp_id());

        loc_rib.announce_path(RouteKey::Prefix(prefix), path);
        loc_rib.remove_peer(peer_ip);

        assert!(loc_rib.loc().get_routes(None).is_empty());
        assert_eq!(loc_rib.loc().len(), 0);
    }

    #[test]
    fn test_add_and_remove_local_route() {
        let mut loc_rib = Rib::default();
        let prefix = create_test_prefix();
        let nh = Ipv4Addr::new(192, 0, 2, 1);

        let key = RouteKey::Prefix(prefix);
        loc_rib
            .add_local_route(
                key.clone(),
                PathAttrs {
                    next_hop: NextHopAddr::Ipv4(nh),
                    origin: Origin::IGP,
                    as_path: ThinVec::new(),
                    source: RouteSource::Local,
                    local_pref: None,
                    med: None,
                    atomic_aggregate: false,
                    aggregator: None,
                    communities: ThinVec::new(),
                    extended_communities: ThinVec::new(),
                    large_communities: ThinVec::new(),
                    unknown_attrs: ThinVec::new(),
                    originator_id: None,
                    cluster_list: ThinVec::new(),
                    ls_attr: None,
                    tunnel_encap: None,
                    evpn_attrs: None,
                    partial_attrs: ThinVec::new(),
                    source_addr: None,
                },
                |_, _| RpkiValidation::NotFound,
            )
            .expect("add_local_route should succeed");
        assert_eq!(loc_rib.loc().len(), 1);
        assert!(loc_rib.loc().contains_key(&key));

        assert!(loc_rib.remove_local_route(&key).has_changes());
        assert_eq!(loc_rib.loc().len(), 0);
        assert!(!loc_rib.loc().contains_key(&key));

        // Removing again should return no changes
        assert!(!loc_rib.remove_local_route(&key).has_changes());
    }

    #[test]
    fn test_add_local_route_with_custom_local_pref() {
        let mut loc_rib = Rib::default();
        let prefix = create_test_prefix();
        let nh = Ipv4Addr::new(192, 0, 2, 1);

        loc_rib
            .add_local_route(
                RouteKey::Prefix(prefix),
                PathAttrs {
                    next_hop: NextHopAddr::Ipv4(nh),
                    origin: Origin::IGP,
                    as_path: ThinVec::new(),
                    source: RouteSource::Local,
                    local_pref: Some(200),
                    med: None,
                    atomic_aggregate: false,
                    aggregator: None,
                    communities: ThinVec::new(),
                    extended_communities: ThinVec::new(),
                    large_communities: ThinVec::new(),
                    unknown_attrs: ThinVec::new(),
                    originator_id: None,
                    cluster_list: ThinVec::new(),
                    ls_attr: None,
                    tunnel_encap: None,
                    evpn_attrs: None,
                    partial_attrs: ThinVec::new(),
                    source_addr: None,
                },
                |_, _| RpkiValidation::NotFound,
            )
            .expect("add_local_route should succeed");

        let path = loc_rib
            .loc()
            .get_best_path(&RouteKey::Prefix(prefix))
            .unwrap();
        assert_eq!(path.local_pref(), Some(200));
    }

    #[test]
    fn test_mixed_ipv4_ipv6_routes() {
        let mut loc_rib = Rib::default();
        let peer_ip = test_peer_ip();

        let prefix_v4 = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        });
        let prefix_v6 = IpNetwork::V6(Ipv6Net {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        });

        loc_rib.announce_path(
            RouteKey::Prefix(prefix_v4),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.announce_path(
            RouteKey::Prefix(prefix_v6),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.announce_path(
            RouteKey::Prefix(prefix_v4),
            create_test_path(test_peer_ip2(), test_bgp_id2()),
        );

        assert_eq!(loc_rib.loc().len(), 2);
        assert_eq!(loc_rib.loc().paths_len(), 3);
        assert!(loc_rib.loc().contains_key(&RouteKey::Prefix(prefix_v4)));
        assert!(loc_rib.loc().contains_key(&RouteKey::Prefix(prefix_v6)));

        let routes = loc_rib.loc().get_routes(None);
        assert_eq!(routes.len(), 2);
    }

    #[test]
    fn test_get_routes_family_filter() {
        let mut loc_rib = Rib::default();
        let peer_ip = test_peer_ip();
        let path = create_test_path(peer_ip, test_bgp_id());

        let v4_key = RouteKey::Prefix(create_test_prefix());
        let v6_key = RouteKey::Prefix(IpNetwork::V6(Ipv6Net {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        }));
        let ls_key = RouteKey::LinkState(Box::new(test_ls_nlri(1)));

        loc_rib.announce_path(v4_key.clone(), Arc::clone(&path));
        loc_rib.announce_path(v6_key.clone(), Arc::clone(&path));
        loc_rib.announce_path(ls_key.clone(), Arc::clone(&path));

        // upsert_path assigns local_path_id sequentially: 1, 2, 3
        fn make_expected(key: RouteKey, path: &Arc<Path>, path_id: u32) -> Route {
            let mut expected_path = (**path).clone();
            expected_path.local_path_id = Some(PathId::from(path_id));
            Route {
                key,
                paths: vec![Arc::new(expected_path)],
            }
        }
        let v4_route = make_expected(v4_key, &path, 1);
        let v6_route = make_expected(v6_key, &path, 2);
        let ls_route = make_expected(ls_key, &path, 3);

        let cases: Vec<(&str, Option<AfiSafi>, Vec<&Route>)> = vec![
            ("all", None, vec![&v4_route, &v6_route, &ls_route]),
            (
                "ipv4",
                Some(AfiSafi::new(Afi::Ipv4, Safi::Unicast)),
                vec![&v4_route],
            ),
            (
                "ipv6",
                Some(AfiSafi::new(Afi::Ipv6, Safi::Unicast)),
                vec![&v6_route],
            ),
            (
                "ls",
                Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)),
                vec![&ls_route],
            ),
            (
                "unsupported",
                Some(AfiSafi::new(Afi::Ipv4, Safi::LinkState)),
                vec![],
            ),
        ];

        for (name, filter, expected) in &cases {
            let mut actual = loc_rib.loc().get_routes(*filter);
            actual.sort_by_key(|r| format!("{:?}", r.key));
            let mut expected: Vec<Route> = expected.iter().map(|route| (*route).clone()).collect();
            expected.sort_by_key(|r| format!("{:?}", r.key));
            assert_eq!(actual, expected, "filter={name}");
        }
    }

    #[test]
    fn test_remove_routes_from_peer_mixed() {
        let mut loc_rib = Rib::default();
        let peer1 = test_peer_ip();
        let peer2 = test_peer_ip2();

        let prefix_v4 = create_test_prefix();
        let prefix_v6 = IpNetwork::V6(Ipv6Net {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        });

        loc_rib.announce_path(
            RouteKey::Prefix(prefix_v4),
            create_test_path(peer1, test_bgp_id()),
        );
        loc_rib.announce_path(
            RouteKey::Prefix(prefix_v6),
            create_test_path(peer2, test_bgp_id2()),
        );

        let delta = loc_rib.remove_peer(peer1);

        assert_eq!(delta.best_changed.len(), 1);
        assert_eq!(delta.best_changed[0], RouteKey::Prefix(prefix_v4));
        assert_eq!(delta.changed.len(), 1);
        assert_eq!(delta.changed[0], RouteKey::Prefix(prefix_v4));
        assert!(!loc_rib.loc().contains_key(&RouteKey::Prefix(prefix_v4)));
        assert!(loc_rib.loc().contains_key(&RouteKey::Prefix(prefix_v6)));
    }

    #[test]
    fn test_empty_tables() {
        let loc_rib = Rib::default();
        assert_eq!(loc_rib.loc().len(), 0);
        assert_eq!(loc_rib.loc().get_routes(None).len(), 0);
    }

    // --- Path ID allocation tests ---

    #[test]
    fn test_path_id_allocated_on_add() {
        let mut loc_rib = Rib::default();
        let prefix = create_test_prefix();
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        loc_rib.announce_path(RouteKey::Prefix(prefix), path);

        let stored = loc_rib
            .loc()
            .get_best_path(&RouteKey::Prefix(prefix))
            .unwrap();
        assert!(
            stored.local_path_id.is_some(),
            "loc-rib path should have allocated ID"
        );
    }

    #[test]
    fn test_path_id_reused_on_replace() {
        let mut loc_rib = Rib::default();
        let prefix = create_test_prefix();
        let peer_ip = test_peer_ip();

        // Add initial path
        loc_rib.announce_path(
            RouteKey::Prefix(prefix),
            create_test_path(peer_ip, test_bgp_id()),
        );
        let id1 = loc_rib
            .loc()
            .get_best_path(&RouteKey::Prefix(prefix))
            .unwrap()
            .local_path_id;

        let before = Arc::clone(
            loc_rib
                .loc()
                .get_best_path(&RouteKey::Prefix(prefix))
                .unwrap(),
        );

        // Replace with updated path (same source, same remote_path_id=None)
        let path2 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.update_attrs(|attrs| attrs.med = Some(50));
        });
        loc_rib.announce_path(RouteKey::Prefix(prefix), path2);
        let after = loc_rib
            .loc()
            .get_best_path(&RouteKey::Prefix(prefix))
            .unwrap();

        assert_eq!(
            id1, after.local_path_id,
            "replaced path should inherit local_path_id"
        );
        assert!(
            !Arc::ptr_eq(&before, after),
            "path should be replaced, not reused"
        );
    }

    #[test]
    fn test_identical_path_is_noop() {
        let mut loc_rib = Rib::default();
        let prefix = create_test_prefix();
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        loc_rib.announce_path(RouteKey::Prefix(prefix), Arc::clone(&path));
        let stored = loc_rib
            .loc()
            .get_best_path(&RouteKey::Prefix(prefix))
            .unwrap();
        let ptr_before = Arc::as_ptr(stored);

        // Re-add identical path — should not replace the Arc
        loc_rib.announce_path(RouteKey::Prefix(prefix), Arc::clone(&path));
        let stored = loc_rib
            .loc()
            .get_best_path(&RouteKey::Prefix(prefix))
            .unwrap();
        assert!(
            std::ptr::eq(ptr_before, Arc::as_ptr(stored)),
            "identical path should keep existing Arc"
        );
    }

    #[test]
    fn test_path_id_different_sources_get_unique_ids() {
        let mut loc_rib = Rib::default();
        let prefix = create_test_prefix();

        loc_rib.announce_path(
            RouteKey::Prefix(prefix),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );
        loc_rib.announce_path(
            RouteKey::Prefix(prefix),
            create_test_path(test_peer_ip2(), test_bgp_id2()),
        );

        let routes = loc_rib.loc().get_routes(None);
        let ids: Vec<Option<PathId>> = routes[0].paths.iter().map(|p| p.local_path_id).collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1], "different sources should get different IDs");
    }

    #[test]
    fn test_path_id_different_remote_path_id_coexist() {
        let mut loc_rib = Rib::default();
        let prefix = create_test_prefix();
        let peer_ip = test_peer_ip();

        // Add two paths from same peer with different remote path IDs
        let path1 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.remote_path_id = Some(PathId::from(1));
        });
        loc_rib.announce_path(RouteKey::Prefix(prefix), path1);

        let path2 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.remote_path_id = Some(PathId::from(2));
        });
        loc_rib.announce_path(RouteKey::Prefix(prefix), path2);

        let routes = loc_rib.loc().get_routes(None);
        assert_eq!(
            routes[0].paths.len(),
            2,
            "different remote_path_ids should coexist"
        );

        let ids: Vec<Option<PathId>> = routes[0].paths.iter().map(|p| p.local_path_id).collect();
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn test_path_id_freed_on_peer_removal() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let prefix = create_test_prefix();
        let peer_ip = test_peer_ip();

        loc_rib.announce_path(
            RouteKey::Prefix(prefix),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.remove_peer(peer_ip);

        assert_eq!(loc_rib.path_ids.freed, vec![PathId::from(1)]);
    }

    #[test]
    fn test_path_id_freed_on_local_route_removal() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let prefix = create_test_prefix();

        let key = RouteKey::Prefix(prefix);
        loc_rib
            .add_local_route(
                key.clone(),
                PathAttrs {
                    next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                    origin: Origin::IGP,
                    as_path: ThinVec::new(),
                    source: RouteSource::Local,
                    local_pref: None,
                    med: None,
                    atomic_aggregate: false,
                    aggregator: None,
                    communities: ThinVec::new(),
                    extended_communities: ThinVec::new(),
                    large_communities: ThinVec::new(),
                    unknown_attrs: ThinVec::new(),
                    originator_id: None,
                    cluster_list: ThinVec::new(),
                    ls_attr: None,
                    tunnel_encap: None,
                    evpn_attrs: None,
                    partial_attrs: ThinVec::new(),
                    source_addr: None,
                },
                |_, _| RpkiValidation::NotFound,
            )
            .expect("add_local_route should succeed");
        loc_rib.remove_local_route(&key);

        assert_eq!(loc_rib.path_ids.freed, vec![PathId::from(1)]);
    }

    #[test]
    fn test_path_id_freed_on_remove_all_peer_paths() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let peer_ip = test_peer_ip();

        loc_rib.announce_path(
            RouteKey::Prefix(create_test_prefix_n(0)),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.announce_path(
            RouteKey::Prefix(create_test_prefix_n(1)),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.remove_peer(peer_ip);

        let mut freed = loc_rib.path_ids.freed.clone();
        freed.sort();
        assert_eq!(freed, vec![PathId::from(1), PathId::from(2)]);
    }

    #[test]
    fn test_get_all_paths() {
        let mut loc_rib = Rib::default();
        let prefix = create_test_prefix();

        // Empty prefix -> empty vec
        assert!(loc_rib
            .loc()
            .get_all_paths(&RouteKey::Prefix(prefix))
            .is_empty());

        // One path
        loc_rib.announce_path(
            RouteKey::Prefix(prefix),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );
        assert_eq!(
            loc_rib.loc().get_all_paths(&RouteKey::Prefix(prefix)).len(),
            1
        );

        // Two paths from different peers
        loc_rib.announce_path(
            RouteKey::Prefix(prefix),
            create_test_path(test_peer_ip2(), test_bgp_id2()),
        );
        let paths = loc_rib.loc().get_all_paths(&RouteKey::Prefix(prefix));
        assert_eq!(paths.len(), 2);
        // Best first: same neighbor AS and MED, lower BGP ID wins.
        assert_eq!(paths[0].source().peer_ip(), Some(test_peer_ip()));
    }

    #[test]
    fn test_apply_peer_update_returns_changed() {
        let mut loc_rib = Rib::default();
        let peer1 = test_peer_ip();
        let peer2 = test_peer_ip2();
        let prefix = create_test_prefix();

        // Add a route from peer1 (the best)
        loc_rib.announce_path(
            RouteKey::Prefix(prefix),
            create_test_path(peer1, test_bgp_id()),
        );

        // Now announce from peer2 with a worse path (longer AS path)
        let worse_path = create_test_path_with(peer2, test_bgp_id2(), |p| {
            p.update_attrs(|attrs| {
                attrs.as_path = thin_vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![
                        Asn::new(100).unwrap(),
                        Asn::new(200).unwrap(),
                        Asn::new(300).unwrap()
                    ],
                }]
            });
        });

        let delta = loc_rib.apply_peer_update(
            peer2,
            &[PendingRoute::Announce(RoutePath {
                key: RouteKey::Prefix(prefix),
                path: worse_path,
            })],
            |_, _| ACCEPT,
        );

        // Best didn't change (peer1's path is still best)
        assert!(
            delta.best_changed.is_empty(),
            "best should not have changed"
        );
        // But the prefix IS affected (new path added)
        assert_eq!(
            delta.changed,
            vec![RouteKey::Prefix(prefix)],
            "prefix should be in changed"
        );
        // Both paths should exist
        assert_eq!(
            loc_rib.loc().get_all_paths(&RouteKey::Prefix(prefix)).len(),
            2
        );
    }

    /// Regression test: when a better path (lower bgp_id) arrives after a worse one,
    /// best_changed must include the prefix so adj-rib-out gets updated.
    #[test]
    fn test_best_changed_detects_better_path_from_second_peer() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), tie_breakers_only());
        let prefix = create_test_prefix();

        // Peer with higher bgp_id (worse) sends first
        let peer_high = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
        let bgp_id_high = Ipv4Addr::new(127, 0, 0, 4);
        let path_high = create_test_path(peer_high, bgp_id_high);

        let delta1 = loc_rib.apply_peer_update(
            peer_high,
            &[PendingRoute::Announce(RoutePath {
                key: RouteKey::Prefix(prefix),
                path: path_high,
            })],
            |_prefix, _path| ACCEPT,
        );
        assert!(
            delta1.best_changed.contains(&RouteKey::Prefix(prefix)),
            "first path should trigger best_changed"
        );

        // Peer with lower bgp_id (better) sends second
        let peer_low = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let bgp_id_low = Ipv4Addr::new(127, 0, 0, 1);
        let path_low = create_test_path(peer_low, bgp_id_low);

        let delta2 = loc_rib.apply_peer_update(
            peer_low,
            &[PendingRoute::Announce(RoutePath {
                key: RouteKey::Prefix(prefix),
                path: path_low,
            })],
            |_prefix, _path| ACCEPT,
        );
        assert!(
            delta2.best_changed.contains(&RouteKey::Prefix(prefix)),
            "better path from second peer must trigger best_changed"
        );

        // Verify the best path is from the lower bgp_id peer
        let best = loc_rib
            .loc()
            .get_best_path(&RouteKey::Prefix(prefix))
            .unwrap();
        assert_eq!(
            best.source().peer_ip(),
            Some(peer_low),
            "best path should be from peer with lower bgp_id"
        );
    }

    #[test]
    fn test_announce_then_withdraw_same_path() {
        let mut loc_rib = Rib::default();
        let peer_ip = test_peer_ip();
        let prefix = create_test_prefix();
        let path = create_test_path(peer_ip, test_bgp_id());
        let remote_path_id = path.remote_path_id;

        let routes = vec![
            PendingRoute::Announce(RoutePath {
                key: RouteKey::Prefix(prefix),
                path: path.clone(),
            }),
            PendingRoute::Withdraw((RouteKey::Prefix(prefix), remote_path_id)),
        ];

        loc_rib.apply_peer_update(peer_ip, &routes, |_, _| ACCEPT);

        assert!(
            loc_rib
                .loc()
                .get_best_path(&RouteKey::Prefix(prefix))
                .is_none(),
            "path should be gone: withdraw after announce must win"
        );
    }

    fn test_ls_nlri(router_id: u8) -> LsNlri {
        use crate::bgp::wire::ls_nlri::{
            build_ls_nlri, LsDescriptors, LsNlriType, LsProtocolId, NodeDescriptor,
        };

        build_ls_nlri(
            LsNlriType::Node,
            LsProtocolId::IsIsL1,
            0,
            LsDescriptors::Node {
                local_node: NodeDescriptor {
                    igp_router_id: Some(vec![router_id]),
                    ..NodeDescriptor::default()
                },
            },
            None,
        )
    }

    fn ls_key(nlri: LsNlri) -> RouteKey {
        RouteKey::LinkState(Box::new(nlri))
    }

    #[test]
    fn test_upsert_ls_path() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let nlri = test_ls_nlri(1);
        let key = ls_key(nlri.clone());
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        loc_rib.announce_path(key.clone(), path);

        assert_eq!(
            loc_rib
                .loc()
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            1
        );
        let best = loc_rib.loc().get_best_path(&key);
        assert!(best.is_some());
        assert_eq!(best.unwrap().local_path_id, Some(PathId::from(1)));
    }

    #[test]
    fn test_ls_best_path_selection() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let key = ls_key(test_ls_nlri(1));

        let path_low = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.update_attrs(|attrs| attrs.local_pref = Some(50));
        });
        let path_high = create_test_path_with(test_peer_ip2(), test_bgp_id2(), |p| {
            p.update_attrs(|attrs| attrs.local_pref = Some(200));
        });

        loc_rib.announce_path(key.clone(), path_low);
        loc_rib.announce_path(key.clone(), path_high);

        let best = loc_rib.loc().get_best_path(&key).unwrap();
        assert_eq!(best.local_pref(), Some(200));
        assert_eq!(loc_rib.loc().get_all_paths(&key).len(), 2);
    }

    #[test]
    fn test_withdraw_ls_route() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let key = ls_key(test_ls_nlri(1));
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        loc_rib.announce_path(key.clone(), path);
        assert_eq!(
            loc_rib
                .loc()
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            1
        );

        let withdraw = [PendingRoute::Withdraw((key.clone(), None))];
        let delta = loc_rib.apply_peer_update(test_peer_ip(), &withdraw, |_, _| ACCEPT);
        assert!(delta.best_changed.contains(&key));
        assert_eq!(
            loc_rib
                .loc()
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            0
        );
        assert!(loc_rib.loc().get_best_path(&key).is_none());
    }

    #[test]
    fn test_replace_ls_route() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let key = ls_key(test_ls_nlri(1));

        let path1 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.update_attrs(|attrs| attrs.med = Some(10));
        });
        loc_rib.announce_path(key.clone(), path1);

        let path2 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.update_attrs(|attrs| attrs.med = Some(20));
        });
        loc_rib.announce_path(key.clone(), path2);

        assert_eq!(
            loc_rib
                .loc()
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            1
        );
        let best = loc_rib.loc().get_best_path(&key).unwrap();
        assert_eq!(best.med(), Some(20));
    }

    #[test]
    fn test_remove_ls_routes_from_peer() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let key1 = ls_key(test_ls_nlri(1));
        let key2 = ls_key(test_ls_nlri(2));

        loc_rib.announce_path(
            key1.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );
        loc_rib.announce_path(
            key2.clone(),
            create_test_path(test_peer_ip2(), test_bgp_id2()),
        );

        let delta = loc_rib.remove_peer(test_peer_ip());

        assert_eq!(
            loc_rib
                .loc()
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            1
        );
        assert!(loc_rib.loc().get_best_path(&key1).is_none());
        assert!(loc_rib.loc().get_best_path(&key2).is_some());
        assert!(delta.best_changed.contains(&key1));
        assert!(delta.changed.contains(&key1));
    }

    #[test]
    fn test_ls_different_nlri_key() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let key1 = ls_key(test_ls_nlri(1));
        let key2 = ls_key(test_ls_nlri(2));

        loc_rib.announce_path(
            key1.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );
        loc_rib.announce_path(
            key2.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );

        assert_eq!(
            loc_rib
                .loc()
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            2
        );
        assert!(loc_rib.loc().get_best_path(&key1).is_some());
        assert!(loc_rib.loc().get_best_path(&key2).is_some());
    }

    #[test]
    fn test_apply_peer_update_ls_route() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let key = ls_key(test_ls_nlri(1));
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        let routes = vec![PendingRoute::Announce(RoutePath {
            key: key.clone(),
            path,
        })];
        let delta = loc_rib.apply_peer_update(test_peer_ip(), &routes, |_key, _path| ACCEPT);

        assert!(loc_rib.loc().get_best_path(&key).is_some());
        assert!(delta.best_changed.contains(&key));
        assert!(delta.changed.contains(&key));
    }

    #[test]
    fn test_apply_peer_update_ls_withdrawal() {
        let mut loc_rib = Rib::with(FakeAllocator::new(), LocRibConfig::default());
        let key = ls_key(test_ls_nlri(1));
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        // Insert first
        let routes = vec![PendingRoute::Announce(RoutePath {
            key: key.clone(),
            path,
        })];
        loc_rib.apply_peer_update(test_peer_ip(), &routes, |_key, _path| ACCEPT);
        assert!(loc_rib.loc().get_best_path(&key).is_some());

        // Withdraw
        let routes = vec![PendingRoute::Withdraw((key.clone(), None))];
        let delta = loc_rib.apply_peer_update(test_peer_ip(), &routes, |_key, _path| ACCEPT);

        assert!(loc_rib.loc().get_best_path(&key).is_none());
        assert!(delta.best_changed.contains(&key));
    }

    #[test]
    fn test_max_ls_entries() {
        let cases = vec![
            // (max_ls_entries, num_inserts, expected_count)
            (0, 5, 5), // unlimited
            (3, 5, 3), // capped at 3
            (5, 3, 3), // under limit
            (1, 1, 1), // exactly at limit
        ];
        for (max_ls, num_inserts, expected) in cases {
            let mut loc_rib = Rib::new(LocRibConfig {
                max_ls_entries: max_ls,
                ..Default::default()
            });
            for i in 0..num_inserts {
                let nlri = test_ls_nlri(i as u8);
                let key = ls_key(nlri);
                let path = create_test_path(test_peer_ip(), test_bgp_id());
                loc_rib.announce_path(key, path);
            }
            let routes = loc_rib
                .loc()
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)));
            assert_eq!(
                routes.len(),
                expected as usize,
                "max_ls={max_ls}, inserts={num_inserts}"
            );
        }
    }

    #[test]
    fn test_max_ls_entries_update_existing_allowed() {
        let mut loc_rib = Rib::new(LocRibConfig {
            max_ls_entries: 1,
            ..Default::default()
        });
        let nlri = test_ls_nlri(1);
        let key = ls_key(nlri);

        // First insert succeeds
        let path1 = create_test_path(test_peer_ip(), test_bgp_id());
        assert!(loc_rib.announce_path(key.clone(), path1));

        // Update to same key succeeds even at capacity
        let path2 = create_test_path("10.0.0.2".parse().unwrap(), Ipv4Addr::new(2, 2, 2, 2));
        assert!(loc_rib.announce_path(key.clone(), path2));

        // New key rejected
        let nlri2 = test_ls_nlri(2);
        let key2 = ls_key(nlri2);
        let path3 = create_test_path(test_peer_ip(), test_bgp_id());
        assert!(!loc_rib.announce_path(key2, path3));
    }

    #[test]
    fn test_max_ls_entries_caps_ls_and_ls_vpn_together() {
        let ls = ls_key(test_ls_nlri(1));
        let mut vpn_nlri = test_ls_nlri(1);
        vpn_nlri.route_distinguisher = Some(RouteDistinguisher([0, 0, 0xfd, 0xea, 0, 0, 0, 1]));
        let ls_vpn = ls_key(vpn_nlri);

        for (first, second) in [(&ls, &ls_vpn), (&ls_vpn, &ls)] {
            let mut loc_rib = Rib::new(LocRibConfig {
                max_ls_entries: 1,
                ..Default::default()
            });
            let path = create_test_path(test_peer_ip(), test_bgp_id());
            assert!(loc_rib.announce_path(first.clone(), path.clone()));
            assert!(
                !loc_rib.announce_path(second.clone(), path),
                "{second:?} accepted after {first:?}"
            );
        }
    }

    #[test]
    fn test_max_ls_entries_does_not_affect_ip() {
        let mut loc_rib = Rib::new(LocRibConfig {
            max_ls_entries: 1,
            ..Default::default()
        });

        // Fill LS table to capacity
        let nlri = test_ls_nlri(1);
        let key = ls_key(nlri);
        loc_rib.announce_path(key, create_test_path(test_peer_ip(), test_bgp_id()));

        // IPv4 insert still works
        let prefix_key = RouteKey::Prefix(create_test_prefix());
        assert!(loc_rib.announce_path(
            prefix_key.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        ));
        assert!(loc_rib.loc().get_best_path(&prefix_key).is_some());
    }

    #[test]
    fn test_add_local_route_rejected_at_capacity() {
        let mut loc_rib = Rib::new(LocRibConfig {
            max_ls_entries: 1,
            ..Default::default()
        });
        let nlri1 = test_ls_nlri(1);
        let key1 = ls_key(nlri1);
        let attrs = PathAttrs::clone(&create_test_path(test_peer_ip(), test_bgp_id()).attrs);
        assert!(loc_rib
            .add_local_route(key1, attrs.clone(), |_, _| RpkiValidation::NotFound)
            .is_ok());

        let nlri2 = test_ls_nlri(2);
        let key2 = ls_key(nlri2);
        let result = loc_rib.add_local_route(key2, attrs, |_, _| RpkiValidation::NotFound);
        assert!(
            matches!(result, Err(LocRibError::MaxLsEntriesReached { limit: 1 })),
            "expected MaxLsEntriesReached, got {result:?}"
        );
    }

    fn med_path(peer: u8, bgp_id: u8, asn: Asn, med: u32) -> Arc<Path> {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer));
        create_test_path_with(peer_ip, Ipv4Addr::new(9, 9, 9, bgp_id), |path| {
            path.update_attrs(|attrs| {
                attrs.as_path = thin_vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![asn],
                }];
                attrs.med = Some(med);
            });
        })
    }

    #[test]
    fn test_med_best_path_order_independent() {
        // A and B share neighbor AS 100, so B loses on MED. C beats A on BGP ID.
        let path_a = med_path(1, 3, Asn::new(100).unwrap(), 10);
        let path_b = med_path(2, 1, Asn::new(100).unwrap(), 20);
        let path_c = med_path(3, 2, Asn::new(200).unwrap(), 0);
        let orders = [
            [&path_a, &path_b, &path_c],
            [&path_a, &path_c, &path_b],
            [&path_b, &path_a, &path_c],
            [&path_b, &path_c, &path_a],
            [&path_c, &path_a, &path_b],
            [&path_c, &path_b, &path_a],
        ];
        let key = RouteKey::Prefix(create_test_prefix());
        for (idx, order) in orders.into_iter().enumerate() {
            let mut loc_rib = Rib::with(FakeAllocator::new(), tie_breakers_only());
            for path in order {
                loc_rib.announce_path(key.clone(), path.clone());
            }
            let best = loc_rib.loc().get_best_path(&key).unwrap();
            assert_eq!(
                best.source().peer_ip(),
                path_c.source().peer_ip(),
                "order {idx}"
            );
        }
    }

    #[test]
    fn test_med_best_path_after_removal() {
        // Ranked C, A, B. Without A, B no longer loses on MED and beats C on BGP ID.
        let path_a = med_path(1, 3, Asn::new(100).unwrap(), 10);
        let path_b = med_path(2, 1, Asn::new(100).unwrap(), 20);
        let path_c = med_path(3, 2, Asn::new(200).unwrap(), 0);
        let key = RouteKey::Prefix(create_test_prefix());
        let mut loc_rib = Rib::with(FakeAllocator::new(), tie_breakers_only());
        for path in [&path_a, &path_b, &path_c] {
            loc_rib.announce_path(key.clone(), path.clone());
        }
        let best = loc_rib.loc().get_best_path(&key).unwrap();
        assert_eq!(best.source().peer_ip(), path_c.source().peer_ip());

        loc_rib.remove_peer(path_a.source().peer_ip().unwrap());
        let best = loc_rib.loc().get_best_path(&key).unwrap();
        assert_eq!(best.source().peer_ip(), path_b.source().peer_ip());
    }

    #[test]
    fn test_med_best_path_many_paths_flap() {
        // 24 paths from 3 neighbor ASes. Each peer flaps, then changes MED.
        // A non-total sort order panics in sort_by with more than 20 paths.
        let key = RouteKey::Prefix(create_test_prefix());
        let make = |peer: u8, med_step: u32| {
            let med = u32::from(peer) * med_step % 50;
            med_path(
                peer,
                25 - peer,
                Asn::new(300 + u32::from(peer % 3)).unwrap(),
                med,
            )
        };
        let peer_ips = |loc_rib: &Rib<FakeAllocator>| {
            loc_rib
                .loc()
                .get_all_paths(&key)
                .iter()
                .map(|path| path.source().peer_ip())
                .collect::<Vec<_>>()
        };
        let mut paths: Vec<Arc<Path>> = (1..=24u8).map(|peer| make(peer, 7)).collect();
        let mut loc_rib = Rib::with(FakeAllocator::new(), tie_breakers_only());
        for path in &paths {
            loc_rib.announce_path(key.clone(), path.clone());
        }
        for idx in 0..paths.len() {
            let peer = idx as u8 + 1;
            loc_rib.remove_peer(paths[idx].source().peer_ip().unwrap());
            loc_rib.announce_path(key.clone(), paths[idx].clone());
            paths[idx] = make(peer, 11);
            loc_rib.announce_path(key.clone(), paths[idx].clone());

            // Same paths inserted in reverse order must rank the same.
            let mut fresh = Rib::with(FakeAllocator::new(), tie_breakers_only());
            for path in paths.iter().rev() {
                fresh.announce_path(key.clone(), path.clone());
            }
            assert_eq!(peer_ips(&loc_rib), peer_ips(&fresh), "flap {idx}");
        }
    }
}
