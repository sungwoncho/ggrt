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

use crate::bgp::log::{debug, info, warn};
use crate::bgp::peer::PendingRoute;
use crate::bgp::table::path_id::{BitmapPathIdAllocator, PathIdAllocator};
use crate::bgp::table::rib_in::AdjRibIn;
use crate::bgp::table::rib_loc::{LocRib, LocRibConfig, LocRibError};
use crate::bgp::table::rib_out::AdjRibOut;
use crate::bgp::table::stale::filter_and_mark_llgr_stale;
use crate::bgp::table::{
    rank_paths, Path, PathAttrs, PerFamily, RouteKey, RoutePath, RouteSource, RouteTable,
    DEFAULT_LOCAL_PREF,
};
use crate::bgp::wire::msg_update_types::PathId;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi};
use crate::net::IpNetwork;
use std::collections::{HashMap, HashSet};
use std::mem;
use std::net::IpAddr;
use std::sync::Arc;

/// Everything at one route key: the paths peers sent, as they sent them,
/// and the paths that passed import policy, best first.
#[derive(Debug, Clone)]
pub struct Destination {
    pub key: RouteKey,
    /// Every peer's paths, accepted or not (Adj-RIB-In).
    pub received: Vec<Arc<Path>>,
    /// Paths import policy accepted, and local routes, best first (Loc-RIB).
    pub accepted: Vec<Arc<Path>>,
}

impl Destination {
    fn new(key: RouteKey) -> Self {
        Self {
            key,
            received: vec![],
            accepted: vec![],
        }
    }

    fn is_empty(&self) -> bool {
        self.received.is_empty() && self.accepted.is_empty()
    }

    /// The paths `peer_ip` sent.
    pub fn received_from(&self, peer_ip: IpAddr) -> impl Iterator<Item = &Arc<Path>> {
        self.received
            .iter()
            .filter(move |path| path.is_from_peer(peer_ip))
    }

    /// Staleness of the paths `peer_ip` sent. None if it sent none.
    fn staleness(&self, peer_ip: IpAddr) -> Option<Staleness> {
        let mut paths = self.received_from(peer_ip);
        let first = paths.next()?.stale;
        Some(if paths.any(|path| path.stale != first) {
            Staleness::Mixed
        } else if first {
            Staleness::Stale
        } else {
            Staleness::Fresh
        })
    }

    /// Add a path `peer_ip` sent, in place of its path with the same
    /// remote path ID.
    fn insert_received(&mut self, peer_ip: IpAddr, path: Arc<Path>) {
        match self.received.iter_mut().find(|existing| {
            existing.is_from_peer(peer_ip) && existing.remote_path_id == path.remote_path_id
        }) {
            Some(existing) => *existing = path,
            None => self.received.push(path),
        }
    }

    /// Remove the path `peer_ip` sent with `remote_path_id`.
    fn remove_received(&mut self, peer_ip: IpAddr, remote_path_id: Option<PathId>) {
        self.received
            .retain(|path| !path.is_from_peer(peer_ip) || path.remote_path_id != remote_path_id);
    }

    /// Insert or update an accepted path.
    /// - Same peer path with the same attrs: update rpki_state in place, to
    ///   keep the Arc (ADD-PATH propagation relies on ptr_eq).
    /// - Same peer path, new attrs: replace it, keeping its local_path_id.
    /// - Otherwise: append it with a new local_path_id.
    fn upsert_path(&mut self, mut path: Arc<Path>, path_ids: &mut impl PathIdAllocator) {
        match self.accepted.iter_mut().find(|p| p.matches_remote(&path)) {
            Some(existing) if existing.attrs == path.attrs => {
                if existing.rpki_state != path.rpki_state {
                    Arc::make_mut(existing).rpki_state = path.rpki_state;
                }
            }
            Some(existing) => {
                Arc::make_mut(&mut path).local_path_id = existing.local_path_id;
                *existing = path;
                rank_paths(&mut self.accepted);
            }
            None => {
                Arc::make_mut(&mut path).local_path_id = Some(path_ids.alloc());
                self.accepted.push(path);
                rank_paths(&mut self.accepted);
            }
        }
    }

    /// Remove the accepted paths for which `remove` is true and re-rank the
    /// rest. Returns true if any was removed.
    fn remove_paths(
        &mut self,
        path_ids: &mut impl PathIdAllocator,
        remove: impl Fn(&Path) -> bool,
    ) -> bool {
        let mut freed = Vec::new();
        self.accepted.retain(|path| {
            if remove(path) {
                freed.extend(path.local_path_id);
                return false;
            }
            true
        });
        if freed.is_empty() {
            return false;
        }
        rank_paths(&mut self.accepted);
        path_ids.free_all(freed);
        true
    }
}

/// Result of a change to the Loc-RIB.
#[derive(Debug, Default)]
pub struct RouteDelta {
    /// Routes where the best path changed (for non-ADD-PATH peers)
    pub best_changed: Vec<RouteKey>,
    /// All routes with any path added or removed (for ADD-PATH peers)
    pub changed: Vec<RouteKey>,
}

impl RouteDelta {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn has_changes(&self) -> bool {
        !self.best_changed.is_empty() || !self.changed.is_empty()
    }

    pub fn extend(&mut self, other: RouteDelta) {
        self.best_changed.extend(other.best_changed);
        self.changed.extend(other.changed);
    }

    /// Record a change at `dest` whose best path was `old_best`.
    fn record(&mut self, dest: &Destination, old_best: Option<&Arc<Path>>) {
        self.changed.push(dest.key.clone());
        if best_changed(old_best, dest.accepted.first()) {
            self.best_changed.push(dest.key.clone());
        }
    }
}

fn best_changed(old: Option<&Arc<Path>>, new: Option<&Arc<Path>>) -> bool {
    match (old, new) {
        (Some(old), Some(new)) => !Arc::ptr_eq(old, new),
        (None, None) => false,
        _ => true,
    }
}

/// Whether the paths a peer sent at a key are stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Staleness {
    Fresh,
    /// Some are stale and some are not (ADD-PATH).
    Mixed,
    Stale,
}

/// The keys a peer sent paths for in one family. Each key is in the set for
/// its staleness only.
#[derive(Default)]
pub(super) struct FamilyKeys {
    fresh: HashSet<RouteKey>,
    mixed: HashSet<RouteKey>,
    stale: HashSet<RouteKey>,
}

impl FamilyKeys {
    fn len(&self) -> usize {
        self.fresh.len() + self.mixed.len() + self.stale.len()
    }

    fn iter(&self) -> impl Iterator<Item = &RouteKey> {
        self.fresh.iter().chain(self.with_stale())
    }

    /// Keys with a stale path.
    fn with_stale(&self) -> impl Iterator<Item = &RouteKey> {
        self.mixed.iter().chain(&self.stale)
    }

    /// Keys with a path that isn't stale.
    fn with_fresh(&self) -> impl Iterator<Item = &RouteKey> {
        self.fresh.iter().chain(&self.mixed)
    }

    /// Put `key` in the set for `staleness`, or in none.
    fn set(&mut self, key: &RouteKey, staleness: Option<Staleness>) {
        for (keys, holds) in [
            (&mut self.fresh, Staleness::Fresh),
            (&mut self.mixed, Staleness::Mixed),
            (&mut self.stale, Staleness::Stale),
        ] {
            if staleness != Some(holds) {
                keys.remove(key);
            } else if !keys.contains(key) {
                keys.insert(key.clone());
            }
        }
    }

    /// Move every key to the stale set.
    fn set_all_stale(&mut self) {
        let fresh = mem::take(&mut self.fresh);
        if self.stale.is_empty() {
            self.stale = fresh;
        } else {
            self.stale.extend(fresh);
        }
        self.stale.extend(mem::take(&mut self.mixed));
    }
}

/// The keys a peer sent paths for, per family.
pub(super) type PeerKeys = PerFamily<FamilyKeys>;

impl PeerKeys {
    /// Keys of one family, or all.
    pub(super) fn keys(&self, family: Option<AfiSafi>) -> impl Iterator<Item = &RouteKey> {
        self.select(family).into_iter().flat_map(FamilyKeys::iter)
    }

    pub(super) fn counts(&self) -> PerFamily<usize> {
        PerFamily {
            ipv4_unicast: self.ipv4_unicast.len(),
            ipv6_unicast: self.ipv6_unicast.len(),
            link_state: self.link_state.len(),
        }
    }
}

/// Record the peer's paths at `key` in its index. `staleness` is None when it
/// has none there.
fn index_key(
    peer_keys: &mut HashMap<IpAddr, PeerKeys>,
    peer_ip: IpAddr,
    key: &RouteKey,
    staleness: Option<Staleness>,
) {
    if staleness.is_some() {
        let keys = peer_keys.entry(peer_ip).or_default();
        keys.of_key_mut(key).set(key, staleness);
    } else if let Some(keys) = peer_keys.get_mut(&peer_ip) {
        keys.of_key_mut(key).set(key, None);
    }
}

/// BGP's RIB: one table of destinations per family, and each peer's
/// Adj-RIB-Out. Every peer path in the Loc-RIB is also in the
/// destination's received paths.
pub struct Rib<A: PathIdAllocator = BitmapPathIdAllocator> {
    table: RouteTable,
    /// ADD-PATH local path IDs of Loc-RIB paths (RFC 7911).
    pub(super) path_ids: A,
    config: LocRibConfig,
    /// The keys each peer sent paths for.
    peer_keys: HashMap<IpAddr, PeerKeys>,
    adj_rib_out: HashMap<IpAddr, AdjRibOut>,
}

impl Default for Rib {
    fn default() -> Self {
        Self::new(LocRibConfig::default())
    }
}

impl Rib {
    pub fn new(config: LocRibConfig) -> Self {
        Self::with(BitmapPathIdAllocator::new(), config)
    }
}

impl<A: PathIdAllocator> Rib<A> {
    pub(super) fn with(path_ids: A, config: LocRibConfig) -> Self {
        Self {
            table: RouteTable::new(),
            path_ids,
            config,
            peer_keys: HashMap::new(),
            adj_rib_out: HashMap::new(),
        }
    }

    pub fn loc(&self) -> LocRib<'_> {
        LocRib::new(&self.table)
    }

    /// The paths the peer sent us.
    pub fn adj_in(&self, peer_ip: IpAddr) -> AdjRibIn<'_> {
        AdjRibIn::new(&self.table, peer_ip, self.peer_keys.get(&peer_ip))
    }

    /// The peer's Adj-RIB-Out. None if we sent it nothing.
    pub fn adj_out(&self, peer_ip: IpAddr) -> Option<&AdjRibOut> {
        self.adj_rib_out.get(&peer_ip)
    }

    /// The Loc-RIB to export from and the peer's Adj-RIB-Out to record
    /// what was sent.
    pub fn export_tables(&mut self, peer_ip: IpAddr) -> (LocRib<'_>, &mut AdjRibOut) {
        (
            LocRib::new(&self.table),
            self.adj_rib_out.entry(peer_ip).or_default(),
        )
    }

    /// Forget what was sent to the peer, e.g. when its session ends.
    pub fn clear_adj_out(&mut self, peer_ip: IpAddr) {
        self.adj_rib_out.remove(&peer_ip);
    }

    /// Prefixes with any path, received or accepted, that are subnets of
    /// (or equal to) `prefix`.
    pub fn subtree(&self, prefix: &IpNetwork) -> Vec<IpNetwork> {
        self.table.subtree(prefix)
    }

    /// Run `edit` on the destination at `key`, added first if missing and
    /// `add` is true. Keeps the peer's index and drops the destination once
    /// empty.
    fn edit<R: Default>(
        &mut self,
        key: &RouteKey,
        peer_ip: Option<IpAddr>,
        add: bool,
        edit: impl FnOnce(&mut Destination, &mut A) -> R,
    ) -> R {
        let dest = if add {
            Some(self.table.entry(key, || Destination::new(key.clone())))
        } else {
            self.table.get_mut(key)
        };
        let Some(dest) = dest else {
            return R::default();
        };
        let result = edit(dest, &mut self.path_ids);
        let empty = dest.is_empty();
        if let Some(peer_ip) = peer_ip {
            let staleness = dest.staleness(peer_ip);
            index_key(&mut self.peer_keys, peer_ip, key, staleness);
        }
        if empty {
            self.table.remove(key);
        }
        result
    }

    /// The keys the peer sent paths for, of one family or all.
    fn peer_keys(&self, peer_ip: IpAddr, family: Option<AfiSafi>) -> Vec<RouteKey> {
        self.peer_keys
            .get(&peer_ip)
            .map(|keys| keys.keys(family).cloned().collect())
            .unwrap_or_default()
    }

    /// The keys where the peer has a stale path of the family.
    fn stale_keys(&self, peer_ip: IpAddr, afi_safi: &AfiSafi) -> Vec<RouteKey> {
        self.peer_keys
            .get(&peer_ip)
            .and_then(|keys| keys.get(afi_safi))
            .map(|keys| keys.with_stale().cloned().collect())
            .unwrap_or_default()
    }

    /// Run `edit` on the destinations at `keys`, which the peer sent paths to.
    fn edit_peer(
        &mut self,
        keys: Vec<RouteKey>,
        peer_ip: IpAddr,
        mut edit: impl FnMut(&mut Destination, &mut A),
    ) {
        for key in keys {
            self.edit(&key, Some(peer_ip), false, |dest, path_ids| {
                edit(dest, path_ids)
            });
        }
    }

    /// Add a locally originated route.
    /// Returns Err if the route was rejected (e.g. max LS entries reached).
    pub fn add_local_route(
        &mut self,
        key: RouteKey,
        path_attrs: PathAttrs,
    ) -> Result<RouteDelta, LocRibError> {
        let old_best = self.loc().get_best_path(&key).cloned();
        let path = Arc::new(Path::new(PathAttrs {
            source: RouteSource::Local,
            local_pref: path_attrs.local_pref.or(Some(DEFAULT_LOCAL_PREF)),
            ..path_attrs
        }));
        if !self.upsert_path(&key, path) {
            return Err(LocRibError::MaxLsEntriesReached {
                limit: self.config.max_ls_entries,
            });
        }
        Ok(self.delta_at(&key, old_best.as_ref()))
    }

    /// Remove a locally originated route.
    pub fn remove_local_route(&mut self, key: &RouteKey) -> RouteDelta {
        info!(key = ?key, "removing local route from Loc-RIB");
        let old_best = self.loc().get_best_path(key).cloned();
        let removed = self.edit(key, None, false, |dest, path_ids| {
            dest.remove_paths(path_ids, |path| path.attrs.source == RouteSource::Local)
        });
        if !removed {
            return RouteDelta::new();
        }
        self.delta_at(key, old_best.as_ref())
    }

    /// A delta for a change at `key` whose best path was `old_best`.
    fn delta_at(&self, key: &RouteKey, old_best: Option<&Arc<Path>>) -> RouteDelta {
        let mut delta = RouteDelta::new();
        delta.changed.push(key.clone());
        if best_changed(old_best, self.loc().get_best_path(key)) {
            delta.best_changed.push(key.clone());
        }
        delta
    }

    /// True if a new prefix from the peer would take its family over
    /// `limit`. Replacing a prefix the peer already sent never does.
    fn exceeds_limit(&self, peer_ip: IpAddr, key: &RouteKey, limit: usize) -> bool {
        let sent = self
            .table
            .get(key)
            .is_some_and(|dest| dest.received_from(peer_ip).next().is_some());
        !sent && self.adj_in(peer_ip).family_count(&key.afi_safi()) >= limit
    }

    /// Store the routes of an UPDATE as received, in arrival order, then
    /// apply them to the Loc-RIB through `import`. A new prefix that would
    /// take its family over `limits` is dropped. `check` edits the routes in
    /// between, e.g. treat-as-withdraw. Returns the delta and the families
    /// that hit their limit.
    pub fn apply_update(
        &mut self,
        peer_ip: IpAddr,
        routes: &mut Vec<PendingRoute>,
        limits: &HashMap<AfiSafi, usize>,
        check: impl FnOnce(&mut [PendingRoute]),
        import: impl Fn(&RouteKey, &mut Path) -> bool,
    ) -> (RouteDelta, HashSet<AfiSafi>) {
        let mut over_limit = HashSet::new();
        routes.retain(|route| match route {
            PendingRoute::Withdraw((key, path_id)) => {
                self.edit(key, Some(peer_ip), false, |dest, _| {
                    dest.remove_received(peer_ip, *path_id)
                });
                true
            }
            PendingRoute::Announce(route_path) => {
                let family = route_path.key.afi_safi();
                let over = limits
                    .get(&family)
                    .is_some_and(|limit| self.exceeds_limit(peer_ip, &route_path.key, *limit));
                if over {
                    over_limit.insert(family);
                    return false;
                }
                self.edit(&route_path.key, Some(peer_ip), true, |dest, _| {
                    dest.insert_received(peer_ip, Arc::clone(&route_path.path))
                });
                true
            }
        });
        check(routes);
        let delta = self.import(peer_ip, routes, import);
        (delta, over_limit)
    }

    /// Run `check` and `import` again on the peer's paths at `keys`, or on
    /// all of them.
    pub fn reimport(
        &mut self,
        peer_ip: IpAddr,
        keys: Option<&[RouteKey]>,
        check: impl FnOnce(&mut [PendingRoute]),
        import: impl Fn(&RouteKey, &mut Path) -> bool,
    ) -> RouteDelta {
        let mut routes: Vec<PendingRoute> = match keys {
            Some(keys) => keys
                .iter()
                .filter_map(|key| self.table.get(key))
                .flat_map(|dest| announcements(dest, peer_ip))
                .collect(),
            None => self
                .peer_keys(peer_ip, None)
                .iter()
                .filter_map(|key| self.table.get(key))
                .flat_map(|dest| announcements(dest, peer_ip))
                .collect(),
        };
        if routes.is_empty() {
            return RouteDelta::new();
        }
        check(&mut routes);
        self.import(peer_ip, &routes, import)
    }

    /// Apply the peer's routes to the Loc-RIB in order, so a later route
    /// for the same key wins.
    fn import(
        &mut self,
        peer_ip: IpAddr,
        routes: &[PendingRoute],
        import: impl Fn(&RouteKey, &mut Path) -> bool,
    ) -> RouteDelta {
        let affected: Vec<RouteKey> = routes
            .iter()
            .map(|route| route.route_key())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let loc_rib = self.loc();
        let old_best: HashMap<RouteKey, Arc<Path>> = affected
            .iter()
            .filter_map(|key| {
                loc_rib
                    .get_best_path(key)
                    .map(|best| (key.clone(), Arc::clone(best)))
            })
            .collect();

        let mut rejected: HashSet<RouteKey> = HashSet::new();
        for route in routes {
            match route {
                PendingRoute::Withdraw((key, remote_path_id)) => {
                    info!(route_key = ?key, peer_ip = %peer_ip, "withdrawing route from Loc-RIB");
                    self.remove_peer_path(key, peer_ip, *remote_path_id);
                }
                PendingRoute::Announce(RoutePath {
                    key,
                    path: received,
                }) => {
                    let mut path = (**received).clone();
                    if !import(key, &mut path) {
                        debug!(route_key = ?key, peer_ip = %peer_ip, "route rejected by import policy");
                        self.remove_peer_path(key, peer_ip, received.remote_path_id);
                    } else if self.upsert_path(key, Arc::new(path)) {
                        info!(route_key = ?key, peer_ip = %peer_ip, "adding route to Loc-RIB");
                    } else {
                        warn!(route_key = ?key, peer_ip = %peer_ip, "route rejected: max LS entries reached");
                        rejected.insert(key.clone());
                    }
                }
            }
        }

        let changed: Vec<RouteKey> = affected
            .into_iter()
            .filter(|key| !rejected.contains(key))
            .collect();
        let loc_rib = self.loc();
        let best_changed = changed
            .iter()
            .filter(|key| best_changed(old_best.get(*key), loc_rib.get_best_path(key)))
            .cloned()
            .collect();
        RouteDelta {
            best_changed,
            changed,
        }
    }

    /// Insert or update an accepted path. Returns false if the Loc-RIB is at
    /// its BGP-LS limit.
    fn upsert_path(&mut self, key: &RouteKey, path: Arc<Path>) -> bool {
        if let RouteKey::LinkState(nlri) = key {
            let limit = self.config.max_ls_entries as usize;
            let family = AfiSafi::new(Afi::LinkState, nlri.safi());
            if limit > 0
                && !self.loc().contains_key(key)
                && self.loc().routes(Some(family)).count() >= limit
            {
                return false;
            }
        }
        self.edit(key, None, true, |dest, path_ids| {
            dest.upsert_path(path, path_ids)
        });
        true
    }

    /// Remove the peer's accepted path at `key`, or all of them when
    /// `remote_path_id` is None. Returns true if one was removed.
    fn remove_peer_path(
        &mut self,
        key: &RouteKey,
        peer_ip: IpAddr,
        remote_path_id: Option<PathId>,
    ) -> bool {
        self.edit(key, None, false, |dest, path_ids| {
            dest.remove_paths(path_ids, |path| {
                path.is_from_peer(peer_ip)
                    && remote_path_id.is_none_or(|id| path.remote_path_id == Some(id))
            })
        })
    }

    /// Keep the peer's paths of the `keep` families. Remove the rest.
    pub fn retain_families(&mut self, peer_ip: IpAddr, keep: &[AfiSafi]) -> RouteDelta {
        let mut delta = RouteDelta::new();
        let keys = self.peer_keys(peer_ip, None);
        self.edit_peer(keys, peer_ip, |dest, path_ids| {
            if !keep.contains(&dest.key.afi_safi()) {
                remove_peer_paths(dest, peer_ip, path_ids, &mut delta);
            }
        });
        delta
    }

    /// Remove every path from the peer. Walks the whole table, not the
    /// peer's keys, so none can be left behind.
    pub fn remove_peer(&mut self, peer_ip: IpAddr) -> RouteDelta {
        let mut delta = RouteDelta::new();
        let Rib {
            table, path_ids, ..
        } = self;
        table.retain(None, |dest| {
            remove_peer_paths(dest, peer_ip, path_ids, &mut delta);
            !dest.is_empty()
        });
        self.peer_keys.remove(&peer_ip);
        delta
    }

    /// Mark every path of the family from the peer stale. Returns how many
    /// weren't stale yet.
    pub fn mark_stale(&mut self, peer_ip: IpAddr, afi_safi: AfiSafi) -> usize {
        let Some(keys) = self
            .peer_keys
            .get_mut(&peer_ip)
            .and_then(|keys| keys.get_mut(&afi_safi))
        else {
            return 0;
        };
        let mut count = 0;
        for key in keys.with_fresh() {
            let Some(dest) = self.table.get_mut(key) else {
                continue;
            };
            for path in &mut dest.received {
                if !path.stale && path.is_from_peer(peer_ip) {
                    Arc::make_mut(path).stale = true;
                    count += 1;
                }
            }
        }
        keys.set_all_stale();
        count
    }

    /// Families with stale paths from the peer.
    pub fn stale_afi_safis(&self, peer_ip: IpAddr) -> HashSet<AfiSafi> {
        let Some(keys) = self.peer_keys.get(&peer_ip) else {
            return HashSet::new();
        };
        keys.select(None)
            .into_iter()
            .flat_map(FamilyKeys::with_stale)
            .map(RouteKey::afi_safi)
            .collect()
    }

    /// Remove the peer's stale paths of the families.
    pub fn sweep_stale(&mut self, peer_ip: IpAddr, afi_safis: &[AfiSafi]) -> RouteDelta {
        self.edit_stale(peer_ip, afi_safis, |_| false)
    }

    /// RFC 9494: move the peer's stale paths of the families to the LLGR
    /// phase.
    pub fn apply_llgr(&mut self, peer_ip: IpAddr, afi_safis: &[AfiSafi]) -> RouteDelta {
        self.edit_stale(peer_ip, afi_safis, |path| {
            filter_and_mark_llgr_stale(Arc::make_mut(path))
        })
    }

    /// Keep the peer's stale paths of the families for which `keep` returns
    /// true, received and accepted alike.
    fn edit_stale(
        &mut self,
        peer_ip: IpAddr,
        afi_safis: &[AfiSafi],
        keep: impl Fn(&mut Arc<Path>) -> bool,
    ) -> RouteDelta {
        let mut delta = RouteDelta::new();
        for afi_safi in afi_safis {
            let keys = self.stale_keys(peer_ip, afi_safi);
            self.edit_peer(keys, peer_ip, |dest, path_ids| {
                let mut stale_ids = Vec::new();
                dest.received.retain_mut(|path| {
                    if !path.stale || !path.is_from_peer(peer_ip) {
                        return true;
                    }
                    stale_ids.push(path.remote_path_id);
                    keep(path)
                });
                let old_best = dest.accepted.first().cloned();
                let mut visited = false;
                let mut freed = Vec::new();
                dest.accepted.retain_mut(|path| {
                    if !path.is_from_peer(peer_ip) || !stale_ids.contains(&path.remote_path_id) {
                        return true;
                    }
                    visited = true;
                    if keep(path) {
                        return true;
                    }
                    freed.extend(path.local_path_id);
                    false
                });
                if !visited {
                    return;
                }
                rank_paths(&mut dest.accepted);
                path_ids.free_all(freed);
                delta.record(dest, old_best.as_ref());
            });
        }
        delta
    }
}

/// Remove the peer's paths at `dest`, received and accepted.
fn remove_peer_paths(
    dest: &mut Destination,
    peer_ip: IpAddr,
    path_ids: &mut impl PathIdAllocator,
    delta: &mut RouteDelta,
) {
    dest.received.retain(|path| !path.is_from_peer(peer_ip));
    let old_best = dest.accepted.first().cloned();
    if dest.remove_paths(path_ids, |path| path.is_from_peer(peer_ip)) {
        delta.record(dest, old_best.as_ref());
    }
}

/// The paths `peer_ip` sent at `dest`, as announcements.
fn announcements(dest: &Destination, peer_ip: IpAddr) -> impl Iterator<Item = PendingRoute> + '_ {
    dest.received_from(peer_ip).map(|path| {
        PendingRoute::Announce(RoutePath {
            key: dest.key.clone(),
            path: Arc::clone(path),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::rpki::vrp::RpkiValidation;
    use crate::bgp::test_helpers::*;
    use crate::bgp::wire::community;
    use crate::bgp::wire::msg_update_types::PathId;
    use crate::bgp::wire::multiprotocol::Safi;
    use crate::net::{Ipv4Net, Ipv6Net};
    use std::net::Ipv4Addr;
    use std::time::Instant;

    type PathIds = Vec<(RouteKey, Option<PathId>)>;

    fn test_peer_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    }

    fn v4() -> AfiSafi {
        AfiSafi::new(Afi::Ipv4, Safi::Unicast)
    }

    fn key(octet: u8) -> RouteKey {
        RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, octet, 0),
            prefix_length: 24,
        }))
    }

    fn announce(octet: u8, remote_path_id: Option<PathId>) -> PendingRoute {
        announce_with(octet, remote_path_id, vec![])
    }

    fn announce_with(
        octet: u8,
        remote_path_id: Option<PathId>,
        communities: Vec<u32>,
    ) -> PendingRoute {
        PendingRoute::Announce(RoutePath {
            key: key(octet),
            path: create_test_path_with(test_peer_ip(), Ipv4Addr::new(192, 0, 2, 1), |p| {
                p.remote_path_id = remote_path_id;
                p.update_attrs(|attrs| attrs.communities = communities.into());
            }),
        })
    }

    fn update(rib: &mut Rib, mut routes: Vec<PendingRoute>, accept: bool) -> HashSet<AfiSafi> {
        let limits = HashMap::from([(v4(), 2)]);
        let (_, over_limit) =
            rib.apply_update(test_peer_ip(), &mut routes, &limits, |_| {}, |_, _| accept);
        over_limit
    }

    fn sorted(mut paths: PathIds) -> PathIds {
        paths.sort_by_key(|(key, id)| (format!("{key:?}"), *id));
        paths
    }

    /// The peer's (key, remote path ID) pairs in the Loc-RIB.
    fn loc_paths(rib: &Rib) -> PathIds {
        let paths = rib.loc().routes(None).flat_map(|dest| {
            dest.accepted
                .iter()
                .filter(|path| path.is_from_peer(test_peer_ip()))
                .map(|path| (dest.key.clone(), path.remote_path_id))
        });
        sorted(paths.collect())
    }

    /// The peer's (key, remote path ID) pairs as received.
    fn received_paths(rib: &Rib) -> PathIds {
        let paths = rib
            .adj_in(test_peer_ip())
            .get_routes(None)
            .into_iter()
            .flat_map(|route| {
                route
                    .paths
                    .iter()
                    .map(|path| (route.key.clone(), path.remote_path_id))
                    .collect::<Vec<_>>()
            });
        sorted(paths.collect())
    }

    #[test]
    fn test_rib() {
        // Start: 10.0.1.0/24 with path IDs 1 and 2, 10.0.2.0/24 without.
        // (name, op, Loc-RIB paths after, received paths after)
        type Op = fn(&mut Rib);
        let all = vec![
            (key(1), Some(PathId::from(1))),
            (key(1), Some(PathId::from(2))),
            (key(2), None),
        ];
        let cases: Vec<(&str, Op, PathIds, PathIds)> = vec![
            ("start", |_| {}, all.clone(), all.clone()),
            (
                "withdraw",
                |rib| {
                    update(
                        rib,
                        vec![PendingRoute::Withdraw((key(1), Some(PathId::from(2))))],
                        true,
                    );
                },
                vec![(key(1), Some(PathId::from(1))), (key(2), None)],
                vec![(key(1), Some(PathId::from(1))), (key(2), None)],
            ),
            (
                "import rejects",
                |rib| {
                    update(rib, vec![announce(2, None)], false);
                },
                vec![
                    (key(1), Some(PathId::from(1))),
                    (key(1), Some(PathId::from(2))),
                ],
                all.clone(),
            ),
            (
                "over the limit",
                |rib| {
                    let over_limit = update(rib, vec![announce(3, None)], true);
                    assert_eq!(over_limit, HashSet::from([v4()]));
                },
                all.clone(),
                all.clone(),
            ),
            (
                "reimport rejects",
                |rib| {
                    rib.reimport(
                        test_peer_ip(),
                        Some(&[key(1), key(3)]),
                        |_| {},
                        |_, _| false,
                    );
                },
                vec![(key(2), None)],
                all.clone(),
            ),
            (
                "reimport all rejects, then accepts",
                |rib| {
                    rib.reimport(test_peer_ip(), None, |_| {}, |_, _| false);
                    assert!(rib.loc().is_empty());
                    rib.reimport(test_peer_ip(), None, |_| {}, |_, _| true);
                },
                all.clone(),
                all.clone(),
            ),
            (
                "sweep without mark",
                |rib| {
                    rib.sweep_stale(test_peer_ip(), &[v4()]);
                },
                all.clone(),
                all.clone(),
            ),
            (
                "mark, resend one, sweep",
                |rib| {
                    assert_eq!(rib.mark_stale(test_peer_ip(), v4()), 3);
                    update(rib, vec![announce(1, Some(PathId::from(1)))], true);
                    assert_eq!(rib.stale_afi_safis(test_peer_ip()), HashSet::from([v4()]));
                    rib.sweep_stale(test_peer_ip(), &[v4()]);
                    assert!(rib.stale_afi_safis(test_peer_ip()).is_empty());
                },
                vec![(key(1), Some(PathId::from(1)))],
                vec![(key(1), Some(PathId::from(1)))],
            ),
            (
                "mark twice, resend one, mark, sweep",
                |rib| {
                    assert_eq!(rib.mark_stale(test_peer_ip(), v4()), 3);
                    assert_eq!(rib.mark_stale(test_peer_ip(), v4()), 0);
                    update(rib, vec![announce(1, Some(PathId::from(1)))], true);
                    assert_eq!(rib.mark_stale(test_peer_ip(), v4()), 1);
                    rib.sweep_stale(test_peer_ip(), &[v4()]);
                },
                vec![],
                vec![],
            ),
            (
                "mark, withdraw one, resend one, sweep",
                |rib| {
                    rib.mark_stale(test_peer_ip(), v4());
                    let withdraw = PendingRoute::Withdraw((key(1), Some(PathId::from(2))));
                    update(rib, vec![withdraw, announce(2, None)], true);
                    rib.sweep_stale(test_peer_ip(), &[v4()]);
                    assert!(rib.stale_afi_safis(test_peer_ip()).is_empty());
                },
                vec![(key(2), None)],
                vec![(key(2), None)],
            ),
            (
                "retain other families",
                |rib| {
                    let v6 = AfiSafi::new(Afi::Ipv6, Safi::Unicast);
                    rib.retain_families(test_peer_ip(), &[v6]);
                },
                vec![],
                vec![],
            ),
            (
                "remove peer",
                |rib| {
                    rib.remove_peer(test_peer_ip());
                },
                vec![],
                vec![],
            ),
        ];
        for (name, op, want_loc, want_received) in cases {
            let mut rib = Rib::default();
            let routes = vec![
                announce(1, Some(PathId::from(1))),
                announce(1, Some(PathId::from(2))),
                announce(2, None),
            ];
            update(&mut rib, routes, true);
            op(&mut rib);
            assert_eq!(loc_paths(&rib), want_loc, "{name}: Loc-RIB");
            assert_eq!(received_paths(&rib), want_received, "{name}: received");
            let keys = |paths: &PathIds| {
                paths
                    .iter()
                    .map(|(key, _)| key)
                    .collect::<HashSet<_>>()
                    .len()
            };
            assert_eq!(rib.loc().len(), keys(&want_loc), "{name}: Loc-RIB count");
            assert_eq!(
                rib.adj_in(test_peer_ip()).len(),
                keys(&want_received),
                "{name}: received count"
            );
            assert_eq!(
                rib.table.len(),
                keys(&want_received),
                "{name}: destinations"
            );
        }
    }

    /// Marking and sweeping again when there is nothing to do doesn't walk the
    /// peer's routes.
    #[test]
    fn test_repeated_mark_and_sweep() {
        const ROUTES: u32 = 20_000;
        const REPEATS: usize = 100;
        let mut rib = Rib::default();
        let path = create_test_path(test_peer_ip(), Ipv4Addr::new(192, 0, 2, 1));
        let mut routes: Vec<PendingRoute> = (0..ROUTES)
            .map(|index| {
                PendingRoute::Announce(RoutePath {
                    key: RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
                        addr: Ipv4Addr::from(0x0a00_0000 + index),
                        prefix_length: 32,
                    })),
                    path: Arc::clone(&path),
                })
            })
            .collect();
        rib.apply_update(
            test_peer_ip(),
            &mut routes,
            &HashMap::new(),
            |_| {},
            |_, _| true,
        );

        let start = Instant::now();
        for _ in 0..REPEATS {
            assert!(!rib.sweep_stale(test_peer_ip(), &[v4()]).has_changes());
        }
        let sweeps = start.elapsed();

        let start = Instant::now();
        assert_eq!(rib.mark_stale(test_peer_ip(), v4()), ROUTES as usize);
        let first_mark = start.elapsed();

        let start = Instant::now();
        for _ in 0..REPEATS {
            assert_eq!(rib.mark_stale(test_peer_ip(), v4()), 0);
        }
        let marks = start.elapsed();
        assert!(sweeps < first_mark, "{sweeps:?} >= {first_mark:?}");
        assert!(marks < first_mark, "{marks:?} >= {first_mark:?}");
    }

    #[test]
    fn test_llgr() {
        // NO_LLGR paths go, the rest get LLGR_STALE, received and accepted.
        let mut rib = Rib::default();
        let routes = vec![
            announce(1, Some(PathId::from(1))),
            announce(1, Some(PathId::from(2))),
            announce_with(2, None, vec![community::NO_LLGR]),
        ];
        update(&mut rib, routes, true);
        rib.mark_stale(test_peer_ip(), v4());
        update(&mut rib, vec![announce(1, Some(PathId::from(1)))], true);

        let mut delta = rib.apply_llgr(test_peer_ip(), &[v4()]);
        delta.changed.sort_by_key(|key| format!("{key:?}"));
        assert_eq!(delta.changed, vec![key(1), key(2)]);
        let want = vec![
            (key(1), Some(PathId::from(1))),
            (key(1), Some(PathId::from(2))),
        ];
        assert_eq!(loc_paths(&rib), want);
        assert_eq!(received_paths(&rib), want);

        let tagged = |path: &Arc<Path>| {
            (
                path.remote_path_id,
                path.attrs.communities.contains(&community::LLGR_STALE),
            )
        };
        let dest = rib.table.get(&key(1)).unwrap();
        let mut received: Vec<_> = dest.received.iter().map(tagged).collect();
        received.sort();
        assert_eq!(
            received,
            vec![
                (Some(PathId::from(1)), false),
                (Some(PathId::from(2)), true)
            ]
        );
        let mut accepted: Vec<_> = dest.accepted.iter().map(tagged).collect();
        accepted.sort();
        assert_eq!(
            accepted,
            vec![
                (Some(PathId::from(1)), false),
                (Some(PathId::from(2)), true)
            ]
        );
    }

    #[test]
    fn test_upsert_path_updates_rpki_state_in_place() {
        let mut dest = Destination::new(key(1));
        let mut path_ids = FakeAllocator::new();
        let bgp_id = Ipv4Addr::new(192, 0, 2, 1);
        dest.upsert_path(create_test_path(test_peer_ip(), bgp_id), &mut path_ids);
        let before = Arc::as_ptr(&dest.accepted[0]);

        let valid = create_test_path_with(test_peer_ip(), bgp_id, |p| {
            p.rpki_state = RpkiValidation::Valid;
        });
        dest.upsert_path(valid, &mut path_ids);
        assert_eq!(dest.accepted[0].rpki_state, RpkiValidation::Valid);
        assert_eq!(before, Arc::as_ptr(&dest.accepted[0]));
    }

    #[test]
    fn test_exceeds_limit() {
        let ipv6 = RouteKey::Prefix(IpNetwork::V6(Ipv6Net {
            addr: "2001:db8::".parse().unwrap(),
            prefix_length: 32,
        }));
        let mut rib = Rib::default();
        update(&mut rib, vec![announce(0, None), announce(1, None)], false);

        // (name, key, limit, expected)
        let cases = vec![
            ("new prefix at limit", key(2), 2, true),
            ("new prefix under limit", key(2), 3, false),
            ("stored prefix at limit", key(0), 2, false),
            ("other family at limit", ipv6, 2, false),
            ("new prefix with zero limit", key(2), 0, true),
        ];
        for (name, key, limit, expected) in cases {
            assert_eq!(
                rib.exceeds_limit(test_peer_ip(), &key, limit),
                expected,
                "{name}"
            );
        }
        let other_peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert!(!rib.exceeds_limit(other_peer, &key(2), 2));
    }

    #[test]
    fn test_subtree() {
        // Rejected paths are found too, and gone once withdrawn.
        let all = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 16,
        });
        let keys = |rib: &Rib| {
            let mut keys: Vec<RouteKey> = rib
                .subtree(&all)
                .into_iter()
                .map(RouteKey::Prefix)
                .collect();
            keys.sort_by_key(|key| format!("{key:?}"));
            keys
        };
        let mut rib = Rib::default();
        update(&mut rib, vec![announce(1, None)], true);
        update(&mut rib, vec![announce(2, None)], false);
        assert_eq!(keys(&rib), vec![key(1), key(2)]);
        assert!(!rib.loc().contains_key(&key(2)));

        update(&mut rib, vec![PendingRoute::Withdraw((key(2), None))], true);
        assert_eq!(keys(&rib), vec![key(1)]);
    }
}
