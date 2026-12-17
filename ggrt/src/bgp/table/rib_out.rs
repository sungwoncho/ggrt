// Copyright 2026 bgpgg Authors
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

use crate::bgp::rpki::vrp::RpkiValidation;
use crate::bgp::table::{Interned, Path, PathAttrs, PerFamily, Route, RouteKey, RoutePath};
use crate::bgp::wire::mp::AfiSafi;
use crate::bgp::wire::msg_update_types::PathId;
use std::collections::{HashMap, HashSet};
use std::slice;
use std::sync::Arc;

/// A path we sent.
#[derive(Clone, PartialEq)]
struct SentPath {
    path_id: Option<PathId>,
    attrs: Interned<PathAttrs>,
}

impl From<&Path> for SentPath {
    fn from(path: &Path) -> Self {
        SentPath {
            path_id: path.local_path_id,
            attrs: path.attrs.clone(),
        }
    }
}

impl From<&SentPath> for Path {
    fn from(sent: &SentPath) -> Self {
        Path {
            local_path_id: sent.path_id,
            remote_path_id: None,
            attrs: sent.attrs.clone(),
            stale: false,
            rpki_state: RpkiValidation::NotFound,
        }
    }
}

/// The paths sent for one route. Most routes have one.
enum SentPaths {
    One(SentPath),
    Many(Vec<SentPath>),
}

impl SentPaths {
    fn as_slice(&self) -> &[SentPath] {
        match self {
            SentPaths::One(sent) => slice::from_ref(sent),
            SentPaths::Many(sent) => sent,
        }
    }

    /// Add `sent`, in place of a path with the same path ID.
    fn insert(&mut self, sent: SentPath) {
        match self {
            SentPaths::One(existing) if existing.path_id == sent.path_id => *existing = sent,
            SentPaths::One(existing) => *self = SentPaths::Many(vec![existing.clone(), sent]),
            SentPaths::Many(paths) => {
                match paths
                    .iter_mut()
                    .find(|existing| existing.path_id == sent.path_id)
                {
                    Some(existing) => *existing = sent,
                    None => paths.push(sent),
                }
            }
        }
    }

    /// Remove the path with `path_id`. Returns whether none are left.
    fn remove(&mut self, path_id: Option<PathId>) -> bool {
        match self {
            SentPaths::One(existing) => existing.path_id == path_id,
            SentPaths::Many(paths) => {
                paths.retain(|existing| existing.path_id != path_id);
                match paths.len() {
                    0 => true,
                    1 => {
                        let last = paths.remove(0);
                        *self = SentPaths::One(last);
                        false
                    }
                    _ => false,
                }
            }
        }
    }
}

/// Adj-RIB-Out: the paths we sent one peer.
#[derive(Default)]
pub struct AdjRibOut {
    paths: HashMap<RouteKey, SentPaths>,
}

impl AdjRibOut {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a sent path, in place of a sent path with the same local
    /// path ID.
    pub fn insert_path(&mut self, key: RouteKey, path: &Path) {
        let sent = SentPath::from(path);
        match self.paths.get_mut(&key) {
            Some(paths) => paths.insert(sent),
            None => {
                self.paths.insert(key, SentPaths::One(sent));
            }
        }
    }

    pub fn remove_path(&mut self, key: &RouteKey, path_id: Option<PathId>) {
        if self
            .paths
            .get_mut(key)
            .is_some_and(|paths| paths.remove(path_id))
        {
            self.paths.remove(key);
        }
    }

    /// Whether we sent `route`: the same path ID with the same attributes.
    pub fn contains(&self, route: &RoutePath) -> bool {
        let sent = SentPath::from(route.path.as_ref());
        self.paths
            .get(&route.key)
            .is_some_and(|paths| paths.as_slice().contains(&sent))
    }

    /// Path IDs sent at `key` that are not in `active`.
    pub fn withdrawn_path_ids(&self, key: &RouteKey, active: &[RoutePath]) -> Vec<PathId> {
        let Some(paths) = self.paths.get(key) else {
            return vec![];
        };
        let active_ids: HashSet<PathId> = active
            .iter()
            .filter_map(|route_path| route_path.path.local_path_id)
            .collect();
        paths
            .as_slice()
            .iter()
            .filter_map(|sent| sent.path_id)
            .filter(|path_id| !active_ids.contains(path_id))
            .collect()
    }

    /// Routes of one family, or all.
    pub fn get_routes(&self, afi_safi: Option<AfiSafi>) -> Vec<Route> {
        let matching = PerFamily::matching(afi_safi);
        self.paths
            .iter()
            .filter(|(key, _)| *matching.of_key(key))
            .map(|(key, paths)| Route {
                key: key.clone(),
                paths: paths
                    .as_slice()
                    .iter()
                    .map(|sent| Arc::new(Path::from(sent)))
                    .collect(),
            })
            .collect()
    }

    /// Keys of one family's routes.
    pub fn get_keys(&self, afi_safi: AfiSafi) -> Vec<RouteKey> {
        self.paths
            .keys()
            .filter(|key| key.afi_safi() == afi_safi)
            .cloned()
            .collect()
    }

    /// The paths sent at `key`.
    pub fn get_paths(&self, key: &RouteKey) -> Vec<RoutePath> {
        let paths = self.paths.get(key).map(SentPaths::as_slice);
        paths
            .unwrap_or_default()
            .iter()
            .map(|sent| RoutePath::new(key.clone(), Path::from(sent)))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Route count per family.
    pub fn family_counts(&self) -> PerFamily<usize> {
        let mut counts = PerFamily::default();
        for key in self.paths.keys() {
            *counts.of_key_mut(key) += 1;
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::create_test_path_with;
    use crate::net::IpNetwork;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_path(path_id: PathId) -> Arc<Path> {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        create_test_path_with(peer_ip, bgp_id, |path| {
            path.local_path_id = Some(path_id);
        })
    }

    fn route_key_v4(s: &str) -> RouteKey {
        let prefix: IpNetwork = s.parse().unwrap();
        RouteKey::Prefix(prefix)
    }

    #[test]
    fn test_insert_and_get_routes() {
        let mut rib = AdjRibOut::new();
        let key = route_key_v4("10.0.0.0/24");
        let path = make_path(PathId::from(1));

        rib.insert_path(key.clone(), &path);

        let routes = rib.get_routes(None);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].key, key);
        assert_eq!(routes[0].paths.len(), 1);
    }

    #[test]
    fn test_insert_and_remove_path() {
        let key = route_key_v4("10.0.0.0/24");
        let ids = |rib: &AdjRibOut| -> Vec<Option<PathId>> {
            rib.get_routes(None)
                .iter()
                .flat_map(|route| route.paths.iter().map(|path| path.local_path_id))
                .collect()
        };
        let mut rib = AdjRibOut::new();
        rib.insert_path(key.clone(), &make_path(PathId::from(1)));
        rib.insert_path(key.clone(), &make_path(PathId::from(1)));
        assert_eq!(ids(&rib), vec![Some(PathId::from(1))]);
        rib.insert_path(key.clone(), &make_path(PathId::from(2)));
        rib.insert_path(key.clone(), &make_path(PathId::from(3)));
        assert_eq!(
            ids(&rib),
            vec![
                Some(PathId::from(1)),
                Some(PathId::from(2)),
                Some(PathId::from(3))
            ]
        );
        rib.remove_path(&key, Some(PathId::from(1)));
        rib.remove_path(&key, Some(PathId::from(3)));
        assert_eq!(ids(&rib), vec![Some(PathId::from(2))]);
        rib.remove_path(&key, Some(PathId::from(2)));
        assert!(rib.is_empty());
    }

    #[test]
    fn test_contains() {
        let route = |prefix: &str, path_id: u32, med: u32| {
            let mut path = Path::clone(&make_path(PathId::from(path_id)));
            path.update_attrs(|attrs| attrs.med = Some(med));
            RoutePath::new(route_key_v4(prefix), path)
        };
        let mut rib = AdjRibOut::new();
        let sent = route("10.0.0.0/24", 1, 10);
        rib.insert_path(sent.key.clone(), &sent.path);

        let cases = [
            ("same path", route("10.0.0.0/24", 1, 10), true),
            ("other attributes", route("10.0.0.0/24", 1, 20), false),
            ("other path ID", route("10.0.0.0/24", 2, 10), false),
            ("other prefix", route("10.0.1.0/24", 1, 10), false),
        ];
        for (name, route, expected) in cases {
            assert_eq!(rib.contains(&route), expected, "case: {name}");
        }
    }

    #[test]
    fn test_withdrawn_path_ids() {
        let key = route_key_v4("10.0.0.0/24");

        struct Case {
            name: &'static str,
            in_rib: Vec<PathId>,
            active: Vec<PathId>,
            expected: Vec<PathId>,
        }

        let cases = vec![
            Case {
                name: "key not in rib",
                in_rib: vec![],
                active: vec![],
                expected: vec![],
            },
            Case {
                name: "all paths active",
                in_rib: vec![PathId::from(1), PathId::from(2)],
                active: vec![PathId::from(1), PathId::from(2)],
                expected: vec![],
            },
            Case {
                name: "some paths withdrawn",
                in_rib: vec![PathId::from(1), PathId::from(2), PathId::from(3)],
                active: vec![PathId::from(2)],
                expected: vec![PathId::from(1), PathId::from(3)],
            },
            Case {
                name: "all paths withdrawn",
                in_rib: vec![PathId::from(1), PathId::from(2)],
                active: vec![],
                expected: vec![PathId::from(1), PathId::from(2)],
            },
            Case {
                name: "active has ids not in rib",
                in_rib: vec![PathId::from(1)],
                active: vec![PathId::from(1), PathId::from(99)],
                expected: vec![],
            },
        ];

        for tc in cases {
            let mut rib = AdjRibOut::new();
            for id in &tc.in_rib {
                rib.insert_path(key.clone(), &make_path(*id));
            }
            let active: Vec<RoutePath> = tc
                .active
                .iter()
                .map(|id| RoutePath {
                    key: key.clone(),
                    path: make_path(*id),
                })
                .collect();

            let mut withdrawn_ids = rib.withdrawn_path_ids(&key, &active);
            withdrawn_ids.sort_unstable();

            let mut expected = tc.expected.clone();
            expected.sort_unstable();

            assert_eq!(withdrawn_ids, expected, "case: {}", tc.name);
        }
    }
}
