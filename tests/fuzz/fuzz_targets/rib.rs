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

// Loc-RIB against a model. Peers send batches of announcements and
// withdrawals (some rejected by import policy) and go down; after each step
// the Loc-RIB must hold exactly the model's paths, pick a best path that an
// RFC 4271 Section 9.1.2.2 model picks too, and report every change, or peers
// aren't told. Each Loc-RIB path must have an entry in its peer's Adj-RIB-In.
// At the end, without `prefer-current-path`, the best paths must not depend on
// the order routes arrived in.
#![no_main]

use arbitrary::Arbitrary;
use ggrt::bgp::table::rib_loc::{LocRib, LocRibConfig};
use ggrt::bgp::table::RouteDelta;
use ggrt::bgp::table::{
    ImportDecision, Path, PathAttrs, PendingRoute, Rib, RouteKey, RoutePath, RouteSource,
    DEFAULT_LOCAL_PREF,
};
use ggrt::bgp::wire::comm::{Community, LLGR_STALE};
use ggrt::bgp::wire::mp::{Afi, AfiSafi, Safi};
use ggrt::bgp::wire::msg_update_types::{
    AsPathSegment, AsPathSegmentType, NextHopAddr, Origin, PathId,
};
use ggrt::conf::bgp::{Asn, PreferCurrentPathConfig};
use ggrt::net::{IpNetwork, Ipv4Net, Ipv6Net};
use ggrt_fuzz::check;
use libfuzzer_sys::fuzz_target;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use thin_vec::ThinVec;

const PEERS: u8 = 6;
const REJECT: Community = Community(0xfffe_0001);

#[derive(Arbitrary, Debug)]
enum Op {
    Update { peer: u8, routes: Vec<Route> },
    PeerDown { peer: u8 },
}

#[derive(Arbitrary, Debug)]
struct Route {
    prefix: u8,
    path_id: Option<u8>,
    withdraw: bool,
    attrs: Attrs,
}

#[derive(Arbitrary, Debug)]
struct Attrs {
    local_pref: Option<u8>,
    med: Option<u8>,
    as_path: Vec<u8>,
    as_set: bool,
    origin: u8,
    next_hop: u8,
    originator_id: Option<u8>,
    cluster_len: u8,
    llgr_stale: bool,
    reject: bool,
}

/// (prefix index, peer index, remote path ID)
type Slot = (u8, u8, Option<PathId>);

/// A path that can still be best: peer index, remote path ID, path.
type Candidate<'a> = (u8, Option<PathId>, &'a Path);

/// Who sent a path (peer index, remote path ID) and what.
type Identity = (Option<u8>, Option<PathId>, PathAttrs);

fn prefix(index: u8) -> RouteKey {
    let v4 = |a, b, len| {
        IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, a, b, 0),
            prefix_length: len,
        })
    };
    RouteKey::Prefix(match index % 6 {
        0 => v4(0, 0, 8),
        1 => v4(1, 0, 16),
        2 => v4(1, 1, 24),
        3 => v4(2, 0, 24),
        4 => IpNetwork::V6(Ipv6Net {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        }),
        _ => IpNetwork::V6(Ipv6Net {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0),
            prefix_length: 48,
        }),
    })
}

fn peer_ip(peer: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer + 1))
}

/// Peers 0-2 are eBGP, 3-5 iBGP.
fn is_ebgp(peer: u8) -> bool {
    peer < 3
}

/// Every peer has its own BGP ID.
fn source(peer: u8) -> RouteSource {
    let bgp_id = Ipv4Addr::new(1, 1, 1, peer + 1);
    if is_ebgp(peer) {
        RouteSource::Ebgp {
            peer_ip: peer_ip(peer),
            bgp_id,
            multihop: false,
        }
    } else {
        RouteSource::Ibgp {
            peer_ip: peer_ip(peer),
            bgp_id,
            rr_client: false,
            multihop: true,
        }
    }
}

fn path(peer: u8, path_id: Option<PathId>, attrs: &Attrs) -> Path {
    // Few distinct ASNs, so paths share neighbor ASes and MED is compared.
    let asns: Vec<Asn> = attrs
        .as_path
        .iter()
        .take(4)
        .filter_map(|asn| Asn::new(65001 + u32::from(asn % 3)))
        .collect();
    let mut as_path = ThinVec::new();
    if !asns.is_empty() {
        let segment_type = if attrs.as_set {
            AsPathSegmentType::AsSet
        } else {
            AsPathSegmentType::AsSequence
        };
        as_path.push(AsPathSegment {
            segment_type,
            asn_list: asns,
        });
    }
    let mut comms = ThinVec::new();
    if attrs.llgr_stale {
        comms.push(LLGR_STALE);
    }
    if attrs.reject {
        comms.push(REJECT);
    }
    Path::new(PathAttrs {
        origin: match attrs.origin % 3 {
            0 => Origin::IGP,
            1 => Origin::EGP,
            _ => Origin::INCOMPLETE,
        },
        as_path,
        next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, attrs.next_hop % 4)),
        source: source(peer),
        local_pref: attrs.local_pref.map(|pref| u32::from(pref % 4) * 50),
        med: attrs.med.map(|med| u32::from(med % 4)),
        atomic_aggregate: false,
        aggregator: None,
        communities: comms,
        extended_communities: ThinVec::new(),
        large_communities: ThinVec::new(),
        unknown_attrs: ThinVec::new(),
        originator_id: attrs.originator_id.map(|id| Ipv4Addr::new(2, 2, 2, id % 4)),
        cluster_list: (0..attrs.cluster_len % 3)
            .map(|i| Ipv4Addr::new(3, 3, 3, i))
            .collect(),
        ls_attr: None,
        tunnel_encap: None,
        evpn_attrs: None,
        partial_attrs: ThinVec::new(),
        source_addr: None,
    })
    .with_remote_path_id(path_id)
}

/// Every accepted path has the same IGP metric.
fn import(_key: &RouteKey, path: &mut Path) -> ImportDecision {
    if path.attrs.communities.contains(&REJECT) {
        ImportDecision::Reject
    } else {
        ImportDecision::Accept { igp_metric: 0 }
    }
}

fn peer_of(path: &Path) -> Option<u8> {
    (0..PEERS).find(|&peer| path.is_from_peer(peer_ip(peer)))
}

/// (peer index, remote path ID) of a Loc-RIB path.
fn slot_of(path: &Path) -> (u8, Option<PathId>) {
    (peer_of(path).unwrap_or(u8::MAX), path.remote_path_id)
}

/// AS_SEQUENCE counts each ASN, AS_SET counts as 1, confederation
/// segments don't count (RFC 5065).
fn as_path_len(path: &Path) -> usize {
    path.as_path()
        .iter()
        .map(|segment| match segment.segment_type {
            AsPathSegmentType::AsSequence => segment.asn_list.len(),
            AsPathSegmentType::AsSet => 1,
            AsPathSegmentType::AsConfedSequence | AsPathSegmentType::AsConfedSet => 0,
        })
        .sum()
}

/// First ASN of the first AS_SEQUENCE.
fn neighbor_as(path: &Path) -> Option<Asn> {
    path.as_path()
        .iter()
        .find(|segment| {
            segment.segment_type == AsPathSegmentType::AsSequence && !segment.asn_list.is_empty()
        })
        .and_then(|segment| segment.asn_list.first().copied())
}

fn bgp_id(path: &Path) -> Ipv4Addr {
    match path.source() {
        RouteSource::Ebgp { bgp_id, .. } | RouteSource::Ibgp { bgp_id, .. } => bgp_id,
        RouteSource::Local => Ipv4Addr::UNSPECIFIED,
    }
}

/// Keep the paths with the lowest `key`.
fn keep_min<K: Ord>(paths: &mut Vec<Candidate>, key: impl Fn(&Path) -> K) {
    if let Some(min) = paths.iter().map(|(_, _, path)| key(path)).min() {
        paths.retain(|(_, _, path)| key(path) == min);
    }
}

/// A path's identity for comparing best paths: who sent it, and what.
fn identity(path: &Path) -> Identity {
    (peer_of(path), path.remote_path_id, (*path.attrs).clone())
}

struct Model {
    paths: BTreeMap<Slot, Path>,
}

impl Model {
    fn remove(&mut self, prefix: u8, peer: u8, path_id: Option<PathId>) {
        // A withdrawal without a path ID removes all of the peer's paths.
        self.paths.retain(|&(p, q, id), _| {
            !(p == prefix && q == peer && (path_id.is_none() || id == path_id))
        });
    }

    /// RFC 4271 Section 9.1.2.2 as elimination up to the BGP Identifier, plus
    /// RFC 9494 (LLGR_STALE last).
    fn tied_before_bgp_id(&self, prefix: u8) -> Vec<Candidate<'_>> {
        let mut paths: Vec<_> = self
            .paths
            .iter()
            .filter(|(slot, _)| slot.0 == prefix)
            .map(|(&(_, peer, id), path)| (peer, id, path))
            .collect();
        keep_min(&mut paths, |path| path.comms().contains(&LLGR_STALE));
        keep_min(&mut paths, |path| {
            Reverse(path.local_pref().unwrap_or(DEFAULT_LOCAL_PREF))
        });
        keep_min(&mut paths, as_path_len);
        keep_min(&mut paths, |path| path.origin() as u8);
        let all = paths.clone();
        paths.retain(|(_, _, path)| {
            let med = path.med().unwrap_or(0);
            !all.iter().any(|(_, _, other)| {
                neighbor_as(other) == neighbor_as(path) && other.med().unwrap_or(0) < med
            })
        });
        keep_min(&mut paths, |path| {
            matches!(path.source(), RouteSource::Ibgp { .. })
        });
        paths
    }

    /// The rest of RFC 4271 Section 9.1.2.2, plus RFC 4456 Section 9. Returns
    /// every equally good best path, all from one peer.
    fn best_slots(&self, prefix: u8) -> BTreeSet<(u8, Option<PathId>)> {
        let mut paths = self.tied_before_bgp_id(prefix);
        keep_min(&mut paths, |path| match path.source() {
            RouteSource::Ibgp { bgp_id, .. } => path.originator_id().unwrap_or(bgp_id),
            _ => Ipv4Addr::UNSPECIFIED,
        });
        keep_min(&mut paths, |path| path.cluster_list().len());
        keep_min(&mut paths, bgp_id);
        paths.into_iter().map(|(peer, id, _)| (peer, id)).collect()
    }

    /// The best path when `current` was best before, with the default
    /// `prefer-current-path`.
    fn best_slot(
        &self,
        prefix: u8,
        current: Option<(u8, Option<PathId>)>,
    ) -> Option<(u8, Option<PathId>)> {
        let best = self.best_slots(prefix);
        let lowest_path_id = *best.first()?;
        let kept = current.filter(|slot| {
            // RFC 5004 Section 3
            let tied_with_other_peer = is_ebgp(slot.0)
                && slot.0 != lowest_path_id.0
                && self
                    .tied_before_bgp_id(prefix)
                    .iter()
                    .any(|(peer, id, _)| (*peer, *id) == *slot);
            tied_with_other_peer || best.contains(slot)
        });
        Some(kept.unwrap_or(lowest_path_id))
    }

    fn slots(&self, prefix: u8) -> BTreeSet<(u8, Option<PathId>)> {
        self.paths
            .keys()
            .filter(|slot| slot.0 == prefix)
            .map(|&(_, peer, id)| (peer, id))
            .collect()
    }
}

fn best_identities(rib: &LocRib) -> Vec<Option<Identity>> {
    (0..6)
        .map(|index| rib.get_best_path(&prefix(index)).map(|best| identity(best)))
        .collect()
}

fn check_rib(
    rib: &LocRib,
    model: &Model,
    before: &[Option<Identity>],
    changed: &HashSet<u8>,
    delta: &RouteDelta,
    step: usize,
) {
    let after = best_identities(rib);
    for index in 0..6 {
        let key = prefix(index);
        let paths = rib.get_all_paths(&key);
        let got: BTreeSet<(u8, Option<PathId>)> = paths
            .iter()
            .map(|path| (peer_of(path).unwrap_or(u8::MAX), path.remote_path_id))
            .collect();
        let want = model.slots(index);
        check!(
            "rib-paths",
            got == want,
            "step {step}, {key:?}: Loc-RIB has paths {got:?}, expected {want:?}"
        );
        for stored in &paths {
            let slot = (
                index,
                peer_of(stored).unwrap_or(u8::MAX),
                stored.remote_path_id,
            );
            if let Some(sent) = model.paths.get(&slot) {
                check!(
                    "rib-attrs",
                    stored.attrs == sent.attrs,
                    "step {step}, {key:?} {slot:?}: stored attributes are not the last ones sent"
                );
            }
        }
        let ids: Vec<_> = paths.iter().map(|path| path.local_path_id).collect();
        let unique: HashSet<_> = ids.iter().collect();
        check!(
            "rib-path-id",
            ids.iter().all(Option::is_some) && unique.len() == ids.len(),
            "step {step}, {key:?}: local path IDs {ids:?}"
        );
        let best = rib.get_best_path(&key);
        check!(
            "rib-best",
            best.is_some() == !want.is_empty(),
            "step {step}, {key:?}: best path {best:?} with {} paths",
            want.len()
        );
        if let Some(best) = best {
            let current = before[index as usize]
                .as_ref()
                .map(|(peer, id, _)| (peer.unwrap_or(u8::MAX), *id));
            let want = model.best_slot(index, current);
            check!(
                "rib-best",
                want == Some(slot_of(best)),
                "step {step}, {key:?}: best path {:?} is not the expected {want:?}, best before: {current:?}",
                identity(best)
            );
        }
        if before[index as usize] != after[index as usize] {
            check!(
                "rib-delta:best",
                delta.best_changed.contains(&key),
                "step {step}, {key:?}: best path changed from {:?} to {:?} but best_changed doesn't list it",
                before[index as usize],
                after[index as usize]
            );
        }
        if changed.contains(&index) {
            check!(
                "rib-delta:changed",
                delta.changed.contains(&key),
                "step {step}, {key:?}: paths changed but changed doesn't list it"
            );
        }
    }
    let routes = (0..6)
        .filter(|&index| !model.slots(index).is_empty())
        .count();
    check!(
        "rib-count",
        rib.len() == routes,
        "routes_len {} != {routes}",
        rib.len()
    );
    check!(
        "rib-count",
        rib.paths_len() == model.paths.len(),
        "paths_len {} != {}",
        rib.paths_len(),
        model.paths.len()
    );
}

fn check_order(model: &Model) {
    let mut reversed = Rib::new(LocRibConfig {
        prefer_current_path: PreferCurrentPathConfig {
            ebgp: false,
            ibgp: false,
        },
        ..Default::default()
    });
    for (&(index, peer, _), path) in model.paths.iter().rev() {
        let route = PendingRoute::Announce(RoutePath {
            key: prefix(index),
            path: Arc::new(path.clone()),
        });
        reversed.apply_update(
            peer_ip(peer),
            &mut vec![route],
            &HashMap::new(),
            |_| {},
            |_, _| ImportDecision::Accept { igp_metric: 0 },
        );
    }
    for index in 0..6 {
        let key = prefix(index);
        if let Some(best) = reversed.loc().get_best_path(&key) {
            let winners = model.best_slots(index);
            check!(
                "rib-order",
                winners.contains(&slot_of(best)),
                "{key:?}: best path depends on arrival order: {:?} is not one of {winners:?}",
                identity(best)
            );
        }
    }
}

fn check_sync(rib: &Rib, step: usize) {
    for index in 0..6 {
        let key = prefix(index);
        for path in rib.loc().get_all_paths(&key) {
            let Some(peer) = peer_of(&path) else {
                continue;
            };
            let in_adj_rib_in = rib.adj_in(peer_ip(peer)).get(&key).is_some_and(|route| {
                route
                    .paths
                    .iter()
                    .any(|stored| stored.remote_path_id == path.remote_path_id)
            });
            check!(
                "rib-sync",
                in_adj_rib_in,
                "step {step}, {key:?}: peer {peer} path {:?} is in Loc-RIB but not Adj-RIB-In",
                path.remote_path_id
            );
        }
    }
    for peer in 0..PEERS {
        let adj_rib_in = rib.adj_in(peer_ip(peer));
        let listed: BTreeSet<String> = adj_rib_in
            .get_routes(None)
            .iter()
            .map(|route| format!("{:?}", route.key))
            .collect();
        let found: BTreeSet<String> = (0..6)
            .map(prefix)
            .filter(|key| adj_rib_in.get(key).is_some())
            .map(|key| format!("{key:?}"))
            .collect();
        check!(
            "peer-keys",
            listed == found && adj_rib_in.len() == found.len(),
            "step {step}, peer {peer}: listed {listed:?}, found {found:?}"
        );
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            let family = AfiSafi::new(afi, Safi::Unicast);
            let path_count: usize = adj_rib_in
                .get_routes(Some(family))
                .iter()
                .map(|route| route.paths.len())
                .sum();
            check!(
                "peer-keys",
                adj_rib_in.path_count(&family) == path_count,
                "step {step}, peer {peer}, {family}: path count {}, found {path_count} paths",
                adj_rib_in.path_count(&family)
            );
        }
    }
}

fuzz_target!(|ops: Vec<Op>| {
    let mut rib = Rib::default();
    let mut model = Model {
        paths: BTreeMap::new(),
    };
    for (step, op) in ops.iter().take(64).enumerate() {
        let before = best_identities(&rib.loc());
        let mut changed = HashSet::new();
        let delta = match op {
            Op::Update { peer, routes } => {
                let peer = peer % PEERS;
                let mut pending = Vec::new();
                for route in routes.iter().take(16) {
                    let index = route.prefix % 6;
                    let path_id = route.path_id.map(|id| PathId::from(u32::from(id % 4)));
                    changed.insert(index);
                    if route.withdraw {
                        model.remove(index, peer, path_id);
                        pending.push(PendingRoute::Withdraw((prefix(index), path_id)));
                    } else {
                        let path = path(peer, path_id, &route.attrs);
                        if route.attrs.reject {
                            model.remove(index, peer, path_id);
                        } else {
                            model.paths.insert((index, peer, path_id), path.clone());
                        }
                        pending.push(PendingRoute::Announce(RoutePath {
                            key: prefix(index),
                            path: Arc::new(path),
                        }));
                    }
                }
                rib.apply_update(peer_ip(peer), &mut pending, &HashMap::new(), |_| {}, import)
                    .0
            }
            Op::PeerDown { peer } => {
                let peer = peer % PEERS;
                for (index, _, _) in model.paths.keys().filter(|slot| slot.1 == peer) {
                    changed.insert(*index);
                }
                model.paths.retain(|slot, _| slot.1 != peer);
                rib.remove_peer(peer_ip(peer))
            }
        };
        check_rib(&rib.loc(), &model, &before, &changed, &delta, step);
        check_sync(&rib, step);
    }
    check_order(&model);
});
