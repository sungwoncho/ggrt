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
use crate::bgp::rpki::vrp::RpkiValidation;
use crate::bgp::table::path_id::{BitmapPathIdAllocator, PathIdAllocator};
use crate::bgp::table::rib_in::AdjRibIn;
use crate::bgp::table::rib_loc::{LocRib, LocRibConfig, LocRibError};
use crate::bgp::table::rib_out::AdjRibOut;
use crate::bgp::table::stale::filter_and_mark_llgr_stale;
use crate::bgp::table::{
    rank_paths, AcceptedPath, Path, PathAttrs, PendingRoute, PerFamily, Route, RouteKey, RoutePath,
    RouteSource, RouteTable, TieBreak, DEFAULT_LOCAL_PREF,
};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg_update_types::{NextHopAddr, PathId};
use crate::conf::bgp::PreferCurrentPathConfig;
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
    pub accepted: Vec<AcceptedPath>,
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

    pub fn best(&self) -> Option<&Arc<Path>> {
        self.accepted.first().map(|accepted| &accepted.path)
    }

    /// The accepted paths as a route.
    pub fn to_route(&self) -> Route {
        Route {
            key: self.key.clone(),
            paths: self
                .accepted
                .iter()
                .map(|accepted| accepted.path.clone())
                .collect(),
        }
    }

    /// The paths `peer_ip` sent.
    pub fn received_from(&self, peer_ip: IpAddr) -> impl Iterator<Item = &Arc<Path>> {
        self.received
            .iter()
            .filter(move |path| path.is_from_peer(peer_ip))
    }

    /// Add a path `peer_ip` sent, in place of its path with the same
    /// remote path ID. Returns the path it replaces.
    fn insert_received(&mut self, peer_ip: IpAddr, path: Arc<Path>) -> Option<Arc<Path>> {
        match self.received.iter_mut().find(|existing| {
            existing.remote_path_id == path.remote_path_id && existing.is_from_peer(peer_ip)
        }) {
            Some(existing) => Some(mem::replace(existing, path)),
            None => {
                self.received.push(path);
                None
            }
        }
    }

    /// Remove the path `peer_ip` sent with `remote_path_id` and return it.
    fn remove_received(
        &mut self,
        peer_ip: IpAddr,
        remote_path_id: Option<PathId>,
    ) -> Option<Arc<Path>> {
        let idx = self
            .received
            .iter()
            .position(|path| path.remote_path_id == remote_path_id && path.is_from_peer(peer_ip))?;
        Some(self.received.remove(idx))
    }

    /// Insert or update an accepted path.
    /// - Same peer path with the same attrs: update rpki_state and igp_metric,
    ///   and keep the Arc if the path didn't change. RouteDelta relies on it.
    /// - Same peer path, new attrs: replace it, keeping its local_path_id.
    /// - Otherwise: append it with a new local_path_id.
    ///
    /// Returns true if the accepted paths need ranking.
    fn upsert_path(&mut self, mut new: AcceptedPath, path_ids: &mut impl PathIdAllocator) -> bool {
        match self
            .accepted
            .iter_mut()
            .find(|existing| existing.path.matches_remote(&new.path))
        {
            Some(existing) if existing.path.attrs == new.path.attrs => {
                if existing.path.rpki_state != new.path.rpki_state {
                    Arc::make_mut(&mut existing.path).rpki_state = new.path.rpki_state;
                }
                let needs_rank = existing.igp_metric != new.igp_metric;
                existing.igp_metric = new.igp_metric;
                needs_rank
            }
            Some(existing) => {
                Arc::make_mut(&mut new.path).local_path_id = existing.path.local_path_id;
                *existing = new;
                true
            }
            None => {
                Arc::make_mut(&mut new.path).local_path_id = Some(path_ids.alloc());
                self.accepted.push(new);
                true
            }
        }
    }

    /// Order the accepted paths best first.
    fn rank(&mut self, tie_break: TieBreak) {
        rank_paths(&mut self.accepted, tie_break);
    }

    /// Remove the accepted paths for which `remove` is true. Returns true if
    /// any was removed, so the rest need ranking.
    fn remove_paths(
        &mut self,
        path_ids: &mut impl PathIdAllocator,
        remove: impl Fn(&Path) -> bool,
    ) -> bool {
        let mut freed = Vec::new();
        self.accepted.retain(|AcceptedPath { path, .. }| {
            if remove(path) {
                freed.extend(path.local_path_id);
                return false;
            }
            true
        });
        if freed.is_empty() {
            return false;
        }
        path_ids.free_all(freed);
        true
    }

    /// Remove the stale paths `peer_ip` sent, from the Loc-RIB and the
    /// Adj-RIB-In. Returns true if the Loc-RIB changed.
    fn remove_stale(
        &mut self,
        peer_ip: IpAddr,
        path_ids: &mut impl PathIdAllocator,
        tie_break: TieBreak,
    ) -> bool {
        let stale_ids: Vec<_> = self
            .received_from(peer_ip)
            .filter(|path| path.stale)
            .map(|path| path.remote_path_id)
            .collect();
        self.received
            .retain(|path| !path.is_from_peer(peer_ip) || !path.stale);
        let removed = self.remove_paths(path_ids, |path| {
            path.is_from_peer(peer_ip) && stale_ids.contains(&path.remote_path_id)
        });
        if removed {
            self.rank(tie_break);
        }
        removed
    }

    /// Start LLGR for the stale paths `peer_ip` sent. Those with NO_LLGR in the
    /// Loc-RIB are removed, from the Adj-RIB-In too. Returns true if the Loc-RIB
    /// changed.
    fn start_llgr(
        &mut self,
        peer_ip: IpAddr,
        path_ids: &mut impl PathIdAllocator,
        tie_break: TieBreak,
    ) -> bool {
        let mut changed = false;
        let mut no_llgr_ids = Vec::new();
        for AcceptedPath { path, .. } in &mut self.accepted {
            let stale = path.is_from_peer(peer_ip)
                && self
                    .received
                    .iter()
                    .any(|received| received.stale && received.matches_remote(path));
            if !stale {
                continue;
            }
            changed = true;
            if !filter_and_mark_llgr_stale(Arc::make_mut(path)) {
                no_llgr_ids.push(path.remote_path_id);
            }
        }
        for id in no_llgr_ids {
            self.remove_received(peer_ip, id);
            self.remove_paths(path_ids, |path| {
                path.is_from_peer(peer_ip) && path.remote_path_id == id
            });
        }
        if changed {
            self.rank(tie_break);
        }
        changed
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
        if best_changed(old_best, dest.best()) {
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

/// What to do with a path on import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportDecision {
    /// Put it in the Loc-RIB.
    Accept { igp_metric: u32 },
    /// Keep it out of the Loc-RIB.
    Reject,
    /// We don't know yet if it can be used. Until then, the path it replaces
    /// stays in the Loc-RIB.
    Wait,
}

/// A next hop and the source that sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NhSource {
    pub source: RouteSource,
    pub nh: NextHopAddr,
}

impl NhSource {
    fn of(path: &Path) -> Self {
        Self {
            source: path.source(),
            nh: *path.nh(),
        }
    }
}

/// The routes received with each next hop, per source. Only prefixes.
pub type RoutesByNextHop = HashMap<NhSource, HashSet<RouteKey>>;

/// How many paths a peer sent at a key.
#[derive(Debug, Clone, Copy, Default)]
struct PathCounts {
    fresh: usize,
    stale: usize,
}

impl PathCounts {
    fn new<'a>(paths: impl Iterator<Item = &'a Arc<Path>>) -> Self {
        paths.fold(Self::default(), |counts, path| {
            if path.stale {
                Self {
                    stale: counts.stale + 1,
                    ..counts
                }
            } else {
                Self {
                    fresh: counts.fresh + 1,
                    ..counts
                }
            }
        })
    }

    fn total(&self) -> usize {
        self.fresh + self.stale
    }
}

/// The route keys a peer sent us in one family, with their path counts. Each
/// key is in one map only.
#[derive(Default)]
struct FamilyKeys {
    /// Keys without a stale path.
    fresh: HashMap<RouteKey, usize>,
    /// Keys with both stale paths and others (ADD-PATH).
    mixed: HashMap<RouteKey, usize>,
    /// Keys with only stale paths.
    stale: HashMap<RouteKey, usize>,
}

impl FamilyKeys {
    fn len(&self) -> usize {
        self.fresh.len() + self.mixed.len() + self.stale.len()
    }

    fn iter(&self) -> impl Iterator<Item = &RouteKey> {
        self.fresh.keys().chain(self.with_stale())
    }

    /// Keys with a stale path.
    fn with_stale(&self) -> impl Iterator<Item = &RouteKey> {
        self.mixed.keys().chain(self.stale.keys())
    }

    /// Keys with a path that isn't stale.
    fn with_fresh(&self) -> impl Iterator<Item = &RouteKey> {
        self.fresh.keys().chain(self.mixed.keys())
    }

    /// Put `key` in the map for its paths, or in none if it has no paths.
    /// Returns its old path count.
    fn set(&mut self, key: &RouteKey, counts: PathCounts) -> usize {
        let old_path_count = [&mut self.fresh, &mut self.mixed, &mut self.stale]
            .into_iter()
            .find_map(|keys| keys.remove(key))
            .unwrap_or(0);
        let keys = match (counts.fresh, counts.stale) {
            (0, 0) => return old_path_count,
            (_, 0) => &mut self.fresh,
            (0, _) => &mut self.stale,
            _ => &mut self.mixed,
        };
        keys.insert(key.clone(), counts.total());
        old_path_count
    }

    /// Move every key to the stale map.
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

/// The route keys a peer sent us, with their path counts.
#[derive(Default)]
pub(super) struct AdjRibInKeys {
    route_keys: PerFamily<FamilyKeys>,
    /// Path count of each family.
    path_counts: PerFamily<usize>,
}

impl AdjRibInKeys {
    /// Route keys of one family, or all.
    pub(super) fn route_keys(&self, family: Option<AfiSafi>) -> impl Iterator<Item = &RouteKey> {
        self.route_keys
            .select(family)
            .into_iter()
            .flat_map(FamilyKeys::iter)
    }

    /// Route count per family.
    pub(super) fn counts(&self) -> PerFamily<usize> {
        PerFamily {
            ipv4_unicast: self.route_keys.ipv4_unicast.len(),
            ipv6_unicast: self.route_keys.ipv6_unicast.len(),
            ls: self.route_keys.ls.len(),
            ls_vpn: self.route_keys.ls_vpn.len(),
            l2vpn_evpn: self.route_keys.l2vpn_evpn.len(),
        }
    }

    /// Path count per family.
    pub(super) fn path_counts(&self) -> PerFamily<usize> {
        self.path_counts
    }

    /// Set the peer's path counts at `key`. A key without paths is removed.
    fn set_path_counts(&mut self, key: &RouteKey, counts: PathCounts) {
        let old_path_count = self.route_keys.of_key_mut(key).set(key, counts);
        let family_path_count = self.path_counts.of_key_mut(key);
        *family_path_count = *family_path_count - old_path_count + counts.total();
    }
}

/// BGP's RIB: one table of destinations per family, and each peer's
/// Adj-RIB-Out. Every peer path in the Loc-RIB is also in the
/// destination's received paths.
pub struct Rib<A: PathIdAllocator = BitmapPathIdAllocator> {
    routes: RouteTable,
    /// ADD-PATH local path IDs of Loc-RIB paths (RFC 7911).
    pub(super) path_ids: A,
    config: LocRibConfig,
    /// The route keys each peer sent us.
    adj_rib_in_keys: HashMap<IpAddr, AdjRibInKeys>,
    /// Whether to keep `routes_by_nh`.
    track_nhs: bool,
    routes_by_nh: RoutesByNextHop,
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
            routes: RouteTable::new(),
            path_ids,
            config,
            adj_rib_in_keys: HashMap::new(),
            track_nhs: false,
            routes_by_nh: HashMap::new(),
            adj_rib_out: HashMap::new(),
        }
    }

    /// Whether to keep `routes_by_nh` for routes received from now on.
    pub fn set_track_nhs(&mut self, track_nhs: bool) {
        self.track_nhs = track_nhs;
    }

    /// Empty unless next hops are tracked.
    pub fn routes_by_nh(&self) -> &RoutesByNextHop {
        &self.routes_by_nh
    }

    pub fn loc(&self) -> LocRib<'_> {
        LocRib::new(&self.routes)
    }

    /// The paths the peer sent us.
    pub fn adj_in(&self, peer_ip: IpAddr) -> AdjRibIn<'_> {
        AdjRibIn::new(&self.routes, peer_ip, self.adj_rib_in_keys.get(&peer_ip))
    }

    /// The peer's Adj-RIB-Out. None if we sent it nothing.
    pub fn adj_out(&self, peer_ip: IpAddr) -> Option<&AdjRibOut> {
        self.adj_rib_out.get(&peer_ip)
    }

    /// The Loc-RIB to export from and the peer's Adj-RIB-Out to record
    /// what was sent.
    pub fn export_tables(&mut self, peer_ip: IpAddr) -> (LocRib<'_>, &mut AdjRibOut) {
        (
            LocRib::new(&self.routes),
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
        self.routes.subtree(prefix)
    }

    /// Run `edit` on the destination at `key`, added first if missing and
    /// `add` is true. Updates the peer's route keys and drops the destination
    /// once empty.
    fn edit<R: Default>(
        &mut self,
        key: &RouteKey,
        peer_ip: Option<IpAddr>,
        add: bool,
        edit: impl FnOnce(&mut Destination, &mut A) -> R,
    ) -> R {
        let dest = if add {
            Some(self.routes.entry(key, || Destination::new(key.clone())))
        } else {
            self.routes.get_mut(key)
        };
        let Some(dest) = dest else {
            return R::default();
        };
        let result = edit(dest, &mut self.path_ids);
        let empty = dest.is_empty();
        if let Some(peer_ip) = peer_ip {
            let counts = PathCounts::new(dest.received_from(peer_ip));
            self.adj_rib_in_keys
                .entry(peer_ip)
                .or_default()
                .set_path_counts(key, counts);
        }
        if empty {
            self.routes.remove(key);
        }
        result
    }

    /// The keys the peer sent paths for, of one family or all.
    fn peer_route_keys(&self, peer_ip: IpAddr, family: Option<AfiSafi>) -> Vec<RouteKey> {
        self.adj_rib_in_keys
            .get(&peer_ip)
            .map(|keys| keys.route_keys(family).cloned().collect())
            .unwrap_or_default()
    }

    /// The keys where the peer has a stale path of the family.
    fn stale_keys(&self, peer_ip: IpAddr, afi_safi: &AfiSafi) -> Vec<RouteKey> {
        self.adj_rib_in_keys
            .get(&peer_ip)
            .and_then(|keys| keys.route_keys.get(afi_safi))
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
            let before = self.received_nhs(&key, peer_ip);
            self.edit(&key, Some(peer_ip), false, |dest, path_ids| {
                edit(dest, path_ids)
            });
            let after = self.received_nhs(&key, peer_ip);
            for nh_source in before.difference(&after) {
                self.remove_route_by_nh(&key, nh_source);
            }
        }
    }

    /// The sources and next hops of the paths the peer sent at `key`. Empty
    /// unless next hops are tracked.
    fn received_nhs(&self, key: &RouteKey, peer_ip: IpAddr) -> HashSet<NhSource> {
        if !self.tracks_nhs_of(key) {
            return HashSet::new();
        }
        self.routes
            .get(key)
            .into_iter()
            .flat_map(|dest| dest.received_from(peer_ip))
            .map(|path| NhSource::of(path))
            .collect()
    }

    fn tracks_nhs_of(&self, key: &RouteKey) -> bool {
        self.track_nhs && matches!(key, RouteKey::Prefix(_))
    }

    /// Add `key` to the routes with this next hop.
    fn add_route_by_nh(&mut self, key: &RouteKey, nh_source: NhSource) {
        self.routes_by_nh
            .entry(nh_source)
            .or_default()
            .insert(key.clone());
    }

    /// Remove `key` from the routes with this next hop.
    fn remove_route_by_nh(&mut self, key: &RouteKey, nh_source: &NhSource) {
        if let Some(keys) = self.routes_by_nh.get_mut(nh_source) {
            keys.remove(key);
            if keys.is_empty() {
                self.routes_by_nh.remove(nh_source);
            }
        }
    }

    /// Add a path the peer sent, in place of its path with the same remote
    /// path ID.
    fn insert_received(&mut self, key: &RouteKey, peer_ip: IpAddr, path: Arc<Path>) {
        let nh_source = NhSource::of(&path);
        let replaced = self.edit(key, Some(peer_ip), true, |dest, _| {
            dest.insert_received(peer_ip, path)
        });
        if self.tracks_nhs_of(key) {
            self.add_route_by_nh(key, nh_source);
        }
        if let Some(replaced) = replaced {
            self.remove_route_by_nh_if_unused(key, peer_ip, &NhSource::of(&replaced));
        }
    }

    /// Remove the path the peer sent with `remote_path_id`.
    fn remove_received(&mut self, key: &RouteKey, peer_ip: IpAddr, remote_path_id: Option<PathId>) {
        let removed = self.edit(key, Some(peer_ip), false, |dest, _| {
            dest.remove_received(peer_ip, remote_path_id)
        });
        if let Some(removed) = removed {
            self.remove_route_by_nh_if_unused(key, peer_ip, &NhSource::of(&removed));
        }
    }

    /// Remove `key` from the routes with this next hop, unless another path
    /// the peer sent at `key` has it.
    fn remove_route_by_nh_if_unused(
        &mut self,
        key: &RouteKey,
        peer_ip: IpAddr,
        nh_source: &NhSource,
    ) {
        if !self.tracks_nhs_of(key) {
            return;
        }
        let used = self.routes.get(key).is_some_and(|dest| {
            dest.received_from(peer_ip)
                .any(|path| NhSource::of(path) == *nh_source)
        });
        if !used {
            self.remove_route_by_nh(key, nh_source);
        }
    }

    /// Add a locally originated route. `validate` stamps its RPKI state.
    /// Returns Err if the route was rejected (e.g. max LS entries reached).
    pub fn add_local_route(
        &mut self,
        key: RouteKey,
        path_attrs: PathAttrs,
        validate: impl FnOnce(&RouteKey, &Path) -> RpkiValidation,
    ) -> Result<RouteDelta, LocRibError> {
        let old_best = self.loc().get_best_path(&key).cloned();
        let mut path = Path::new(PathAttrs {
            source: RouteSource::Local,
            local_pref: path_attrs.local_pref.or(Some(DEFAULT_LOCAL_PREF)),
            ..path_attrs
        });
        path.rpki_state = validate(&key, &path);
        let accepted = AcceptedPath {
            path: Arc::new(path),
            igp_metric: 0,
        };
        if self.upsert_path(&key, accepted)? {
            self.rank(&key, old_best.as_ref());
        }
        Ok(self.delta_at(&key, old_best.as_ref()))
    }

    /// Re-validate the local paths at `keys` after a VRP change. Only
    /// keys whose RPKI state changed are in the delta.
    pub fn revalidate_local_paths(
        &mut self,
        keys: &[RouteKey],
        validate: impl Fn(&RouteKey, &Path) -> RpkiValidation,
    ) -> RouteDelta {
        let mut delta = RouteDelta::new();
        for key in keys {
            self.edit(key, None, false, |dest, _| {
                let old_best = dest.accepted.first().map(|best| best.path.clone());
                let mut touched = false;
                for AcceptedPath { path, .. } in dest.accepted.iter_mut() {
                    if path.attrs.source != RouteSource::Local {
                        continue;
                    }
                    let state = validate(key, path);
                    if state != path.rpki_state {
                        Arc::make_mut(path).rpki_state = state;
                        touched = true;
                    }
                }
                if touched {
                    delta.record(dest, old_best.as_ref());
                }
            });
        }
        delta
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
        self.rank(key, old_best.as_ref());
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

    /// True if a new path from the peer would take its family over
    /// `limit`. Replacing a path the peer already sent, with the same path
    /// ID, never does.
    fn exceeds_limit(&self, peer_ip: IpAddr, route_path: &RoutePath, limit: usize) -> bool {
        let sent = self.routes.get(&route_path.key).is_some_and(|dest| {
            dest.received_from(peer_ip)
                .any(|path| path.remote_path_id == route_path.path.remote_path_id)
        });
        !sent && self.adj_in(peer_ip).path_count(&route_path.key.afi_safi()) >= limit
    }

    /// Store the routes of an UPDATE as received, in arrival order, then
    /// apply them to the Loc-RIB through `import`. A new path that would
    /// take its family over `limits` is dropped. `check` edits the routes in
    /// between, e.g. treat-as-withdraw. Returns the delta and the families
    /// that hit their limit.
    pub fn apply_update(
        &mut self,
        peer_ip: IpAddr,
        routes: &mut Vec<PendingRoute>,
        limits: &HashMap<AfiSafi, usize>,
        check: impl FnOnce(&mut [PendingRoute]),
        import: impl Fn(&RouteKey, &mut Path) -> ImportDecision,
    ) -> (RouteDelta, HashSet<AfiSafi>) {
        let mut over_limit = HashSet::new();
        routes.retain(|route| match route {
            PendingRoute::Withdraw((key, path_id)) => {
                self.remove_received(key, peer_ip, *path_id);
                true
            }
            PendingRoute::Announce(route_path) => {
                let family = route_path.key.afi_safi();
                let over = limits
                    .get(&family)
                    .is_some_and(|limit| self.exceeds_limit(peer_ip, route_path, *limit));
                if over {
                    over_limit.insert(family);
                    return false;
                }
                self.insert_received(&route_path.key, peer_ip, Arc::clone(&route_path.path));
                true
            }
        });
        check(routes);
        let delta = self.import(peer_ip, routes, import);
        (delta, over_limit)
    }

    /// Run `import` again on the paths `peer_ips` sent, at `keys` or at all of
    /// them. The delta has only keys whose Loc-RIB paths changed.
    pub fn reimport(
        &mut self,
        peer_ips: &[IpAddr],
        keys: Option<&[RouteKey]>,
        import: impl Fn(IpAddr, &RouteKey, &mut Arc<Path>) -> ImportDecision,
    ) -> RouteDelta {
        let keys: HashSet<RouteKey> = match keys {
            Some(keys) => keys.iter().cloned().collect(),
            None => peer_ips
                .iter()
                .filter_map(|peer_ip| self.adj_rib_in_keys.get(peer_ip))
                .flat_map(|keys| keys.route_keys(None))
                .cloned()
                .collect(),
        };
        let mut delta = RouteDelta::new();
        for key in &keys {
            self.reimport_key(key, peer_ips, &import, &mut delta);
        }
        delta
    }

    /// Run `import` again on the paths `peer_ips` sent for one route.
    fn reimport_key(
        &mut self,
        key: &RouteKey,
        peer_ips: &[IpAddr],
        import: &impl Fn(IpAddr, &RouteKey, &mut Arc<Path>) -> ImportDecision,
        delta: &mut RouteDelta,
    ) {
        let Some(dest) = self.routes.get(key) else {
            return;
        };
        let received = dest.received.clone();
        let before = self.loc().get_all_paths(key);
        let mut needs_rank = false;
        for mut path in received {
            let Some(peer_ip) = path.source().peer_ip() else {
                continue;
            };
            if !peer_ips.contains(&peer_ip) {
                continue;
            }
            match import(peer_ip, key, &mut path) {
                ImportDecision::Accept { igp_metric } => {
                    match self.upsert_path(key, AcceptedPath { path, igp_metric }) {
                        Ok(changed) => needs_rank |= changed,
                        Err(_) => {
                            warn!(route_key = ?key, %peer_ip, "route rejected: max LS entries reached")
                        }
                    }
                }
                ImportDecision::Wait => {}
                ImportDecision::Reject => {
                    debug!(route_key = ?key, %peer_ip, "route rejected on import");
                    needs_rank |= self.remove_peer_path(key, peer_ip, path.remote_path_id);
                }
            }
        }
        if needs_rank {
            self.rank(key, before.first());
        }
        let after = self.loc().get_all_paths(key);
        let same = before.len() == after.len()
            && before
                .iter()
                .zip(&after)
                .all(|(old, new)| Arc::ptr_eq(old, new));
        if same {
            return;
        }
        if let Some(dest) = self.routes.get(key) {
            delta.record(dest, before.first());
        }
    }

    /// Apply the peer's routes to the Loc-RIB in order, so a later route
    /// for the same key wins.
    fn import(
        &mut self,
        peer_ip: IpAddr,
        routes: &[PendingRoute],
        import: impl Fn(&RouteKey, &mut Path) -> ImportDecision,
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
        // Ranked once at the end: with ADD-PATH, many routes can share a key.
        let mut unranked: HashSet<RouteKey> = HashSet::new();
        for route in routes {
            match self.import_route(peer_ip, route, &import) {
                Ok(true) => {
                    unranked.insert(route.route_key());
                }
                Ok(false) => {}
                Err(_) => {
                    let key = route.route_key();
                    warn!(route_key = ?key, peer_ip = %peer_ip, "route rejected: max LS entries reached");
                    rejected.insert(key);
                }
            }
        }
        for key in &unranked {
            self.rank(key, old_best.get(key));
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

    /// Apply one route to the Loc-RIB. Returns true if the paths at its key
    /// need ranking, or an error if the Loc-RIB is at its BGP-LS limit.
    fn import_route(
        &mut self,
        peer_ip: IpAddr,
        route: &PendingRoute,
        import: &impl Fn(&RouteKey, &mut Path) -> ImportDecision,
    ) -> Result<bool, LocRibError> {
        let RoutePath {
            key,
            path: received,
        } = match route {
            PendingRoute::Withdraw((key, remote_path_id)) => {
                info!(route_key = ?key, peer_ip = %peer_ip, "withdrawing route from Loc-RIB");
                return Ok(self.remove_peer_path(key, peer_ip, *remote_path_id));
            }
            PendingRoute::Announce(route_path) => route_path,
        };
        let mut path = (**received).clone();
        match import(key, &mut path) {
            ImportDecision::Accept { igp_metric } => {
                let path = Arc::new(path);
                let needs_rank = self.upsert_path(key, AcceptedPath { path, igp_metric })?;
                info!(route_key = ?key, peer_ip = %peer_ip, "adding route to Loc-RIB");
                Ok(needs_rank)
            }
            ImportDecision::Reject => {
                debug!(route_key = ?key, peer_ip = %peer_ip, "route rejected on import");
                Ok(self.remove_peer_path(key, peer_ip, received.remote_path_id))
            }
            ImportDecision::Wait => Ok(false),
        }
    }

    /// Rank the accepted paths at `key`, best first. `current_best` is the
    /// best path before the change.
    fn rank(&mut self, key: &RouteKey, current_best: Option<&Arc<Path>>) {
        if let Some(dest) = self.routes.get_mut(key) {
            dest.rank(TieBreak {
                current_best: current_best.map(Arc::as_ref),
                prefer_current: self.config.prefer_current_path,
            });
        }
    }

    /// Loc-RIB route count of BGP-LS and BGP-LS-VPN together.
    fn loc_ls_count(&self) -> usize {
        [Safi::LinkState, Safi::LinkStateVpn]
            .into_iter()
            .map(|safi| {
                let family = AfiSafi::new(Afi::LinkState, safi);
                self.loc().routes(Some(family)).count()
            })
            .sum()
    }

    /// Insert or update an accepted path. Returns true if the paths at `key`
    /// need ranking, or an error if the Loc-RIB is at its BGP-LS limit.
    fn upsert_path(&mut self, key: &RouteKey, path: AcceptedPath) -> Result<bool, LocRibError> {
        if let RouteKey::LinkState(_) = key {
            let limit = self.config.max_ls_entries as usize;
            if limit > 0 && !self.loc().contains_key(key) && self.loc_ls_count() >= limit {
                return Err(LocRibError::MaxLsEntriesReached {
                    limit: self.config.max_ls_entries,
                });
            }
        }
        Ok(self.edit(key, None, true, |dest, path_ids| {
            dest.upsert_path(path, path_ids)
        }))
    }

    /// Remove the peer's accepted path at `key`, or all of them when
    /// `remote_path_id` is None. Returns true if one was removed, so the
    /// paths at `key` need ranking.
    fn remove_peer_path(
        &mut self,
        key: &RouteKey,
        peer_ip: IpAddr,
        remote_path_id: Option<PathId>,
    ) -> bool {
        self.edit(key, None, false, |dest, path_ids| {
            dest.remove_paths(path_ids, |path| {
                remote_path_id.is_none_or(|id| path.remote_path_id == Some(id))
                    && path.is_from_peer(peer_ip)
            })
        })
    }

    /// Keep the peer's paths of the `keep` families. Remove the rest.
    pub fn retain_families(&mut self, peer_ip: IpAddr, keep: &[AfiSafi]) -> RouteDelta {
        let prefer_current = self.config.prefer_current_path;
        let mut delta = RouteDelta::new();
        let keys = self.peer_route_keys(peer_ip, None);
        self.edit_peer(keys, peer_ip, |dest, path_ids| {
            if !keep.contains(&dest.key.afi_safi()) {
                remove_peer_paths(dest, peer_ip, path_ids, prefer_current, &mut delta);
            }
        });
        delta
    }

    /// Remove every path from the peer. Walks the whole table, not the
    /// peer's keys, so none can be left behind.
    pub fn remove_peer(&mut self, peer_ip: IpAddr) -> RouteDelta {
        let mut delta = RouteDelta::new();
        let prefer_current = self.config.prefer_current_path;
        let Rib {
            routes, path_ids, ..
        } = self;
        routes.retain(None, |dest| {
            remove_peer_paths(dest, peer_ip, path_ids, prefer_current, &mut delta);
            !dest.is_empty()
        });
        self.adj_rib_in_keys.remove(&peer_ip);
        self.routes_by_nh
            .retain(|nh_source, _| nh_source.source.peer_ip() != Some(peer_ip));
        delta
    }

    /// Change `prefer-current-path` and rank every route again.
    pub fn set_prefer_current_path(
        &mut self,
        prefer_current: PreferCurrentPathConfig,
    ) -> RouteDelta {
        self.config.prefer_current_path = prefer_current;
        let mut delta = RouteDelta::new();
        self.routes.retain(None, |dest| {
            let old_best = dest.best().cloned();
            dest.rank(TieBreak {
                current_best: old_best.as_deref(),
                prefer_current,
            });
            if best_changed(old_best.as_ref(), dest.best()) {
                delta.record(dest, old_best.as_ref());
            }
            true
        });
        delta
    }

    /// Mark every path of the family from the peer stale. Returns how many
    /// weren't stale yet.
    pub fn mark_stale(&mut self, peer_ip: IpAddr, afi_safi: AfiSafi) -> usize {
        let Some(keys) = self
            .adj_rib_in_keys
            .get_mut(&peer_ip)
            .and_then(|keys| keys.route_keys.get_mut(&afi_safi))
        else {
            return 0;
        };
        let mut count = 0;
        for key in keys.with_fresh() {
            let Some(dest) = self.routes.get_mut(key) else {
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
        let Some(keys) = self.adj_rib_in_keys.get(&peer_ip) else {
            return HashSet::new();
        };
        keys.route_keys
            .select(None)
            .into_iter()
            .flat_map(FamilyKeys::with_stale)
            .map(RouteKey::afi_safi)
            .collect()
    }

    /// Remove the peer's stale paths of the families.
    pub fn sweep_stale(&mut self, peer_ip: IpAddr, afi_safis: &[AfiSafi]) -> RouteDelta {
        let prefer_current = self.config.prefer_current_path;
        let mut delta = RouteDelta::new();
        for afi_safi in afi_safis {
            let keys = self.stale_keys(peer_ip, afi_safi);
            self.edit_peer(keys, peer_ip, |dest, path_ids| {
                let old_best = dest.best().cloned();
                let tie_break = TieBreak {
                    current_best: old_best.as_deref(),
                    prefer_current,
                };
                if dest.remove_stale(peer_ip, path_ids, tie_break) {
                    delta.record(dest, old_best.as_ref());
                }
            });
        }
        delta
    }

    /// RFC 9494: move the peer's stale paths of the families to the LLGR
    /// phase.
    pub fn apply_llgr(&mut self, peer_ip: IpAddr, afi_safis: &[AfiSafi]) -> RouteDelta {
        let prefer_current = self.config.prefer_current_path;
        let mut delta = RouteDelta::new();
        for afi_safi in afi_safis {
            let keys = self.stale_keys(peer_ip, afi_safi);
            self.edit_peer(keys, peer_ip, |dest, path_ids| {
                let old_best = dest.best().cloned();
                let tie_break = TieBreak {
                    current_best: old_best.as_deref(),
                    prefer_current,
                };
                if dest.start_llgr(peer_ip, path_ids, tie_break) {
                    delta.record(dest, old_best.as_ref());
                }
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
    prefer_current: PreferCurrentPathConfig,
    delta: &mut RouteDelta,
) {
    dest.received.retain(|path| !path.is_from_peer(peer_ip));
    let old_best = dest.best().cloned();
    if dest.remove_paths(path_ids, |path| path.is_from_peer(peer_ip)) {
        dest.rank(TieBreak {
            current_best: old_best.as_deref(),
            prefer_current,
        });
        delta.record(dest, old_best.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::rpki::vrp::RpkiValidation;
    use crate::bgp::test_helpers::*;
    use crate::bgp::wire::comm::{self, Community};
    use crate::bgp::wire::mp::Safi;
    use crate::net::{Ipv4Net, Ipv6Net};
    use std::net::{Ipv4Addr, Ipv6Addr};

    const ACCEPT: ImportDecision = ImportDecision::Accept { igp_metric: 0 };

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
        comms: Vec<Community>,
    ) -> PendingRoute {
        PendingRoute::Announce(RoutePath {
            key: key(octet),
            path: create_test_path_with(test_peer_ip(), Ipv4Addr::new(192, 0, 2, 1), |p| {
                p.remote_path_id = remote_path_id;
                p.update_attrs(|attrs| attrs.communities = comms.into());
            }),
        })
    }

    fn update(rib: &mut Rib, mut routes: Vec<PendingRoute>, accept: bool) -> HashSet<AfiSafi> {
        let limits = HashMap::from([(v4(), 3)]);
        let (_, over_limit) = rib.apply_update(
            test_peer_ip(),
            &mut routes,
            &limits,
            |_| {},
            |_, _| match accept {
                true => ACCEPT,
                false => ImportDecision::Reject,
            },
        );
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
                .map(|accepted| &accepted.path)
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

    /// How many of the peer's keys a mark visits, and how many a sweep does.
    fn visit_counts(rib: &Rib) -> (usize, usize) {
        let keys = &rib.adj_rib_in_keys[&test_peer_ip()].route_keys.ipv4_unicast;
        (keys.with_fresh().count(), keys.with_stale().count())
    }

    #[test]
    fn test_reimport_reports_only_changes() {
        // Another peer's path for 10.0.1.0/24, with metric 10 and the higher
        // BGP ID.
        let other_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let other = create_test_path(other_ip, Ipv4Addr::new(192, 0, 2, 9));
        let mut rib = Rib::default();
        let mut routes = vec![PendingRoute::Announce(RoutePath {
            key: key(1),
            path: other,
        })];
        rib.apply_update(
            other_ip,
            &mut routes,
            &HashMap::new(),
            |_| {},
            |_, _| ImportDecision::Accept { igp_metric: 10 },
        );
        update(&mut rib, vec![announce(1, None)], true);

        let accept = |igp_metric| ImportDecision::Accept { igp_metric };
        // (name, decision for the peer's path, is it best, reported in changed
        // and best_changed)
        let steps = [
            ("metric changes, still best", accept(5), true, false),
            ("same metric", accept(5), true, false),
            ("metric is higher", accept(20), false, true),
            ("metric changes, still not best", accept(30), false, false),
            ("metric is lower", accept(5), true, true),
            ("rejected", ImportDecision::Reject, false, true),
            ("still rejected", ImportDecision::Reject, false, false),
            ("waits, not used before", ImportDecision::Wait, false, false),
            ("accepted", accept(5), true, true),
            ("waits, used before", ImportDecision::Wait, true, false),
        ];
        for (name, decision, is_best, reported) in steps {
            let delta = rib.reimport(&[test_peer_ip()], Some(&[key(1)]), |_, _, _| decision);
            let loc = rib.loc();
            let best = loc.get_best_path(&key(1)).unwrap();
            assert_eq!(best.is_from_peer(test_peer_ip()), is_best, "{}", name);
            let expected = if reported { vec![key(1)] } else { vec![] };
            assert_eq!(delta.changed, expected, "{}", name);
            assert_eq!(delta.best_changed, expected, "{}", name);
        }
    }

    #[test]
    fn test_routes_by_nh() {
        let peer_ip = test_peer_ip();
        let bgp_id = Ipv4Addr::new(192, 0, 2, 1);
        let global = |last| Ipv4Addr::new(192, 0, 2, last);
        let link_local: Ipv6Addr = "fe80::2".parse().unwrap();
        let via = |octet, path_id: u32, addr| {
            let path = create_test_path_with(peer_ip, bgp_id, |path| {
                path.remote_path_id = Some(PathId::from(path_id));
                path.update_attrs(|attrs| {
                    attrs.next_hop = addr;
                    attrs.source = ebgp_source(peer_ip, bgp_id);
                });
            });
            PendingRoute::Announce(RoutePath {
                key: key(octet),
                path,
            })
        };
        let via_global =
            |octet, path_id, last| via(octet, path_id, NextHopAddr::Ipv4(global(last)));
        let ipv4 = |last| NextHopAddr::Ipv4(global(last));
        let withdraw =
            |octet, path_id: u32| PendingRoute::Withdraw((key(octet), Some(PathId::from(path_id))));
        let check = |rib: &Rib, name: &str, expected: Vec<(NextHopAddr, Vec<RouteKey>)>| {
            let source = ebgp_source(peer_ip, bgp_id);
            let expected: RoutesByNextHop = expected
                .into_iter()
                .map(|(nh, keys)| (NhSource { source, nh }, keys.into_iter().collect()))
                .collect();
            assert_eq!(*rib.routes_by_nh(), expected, "{}", name);
        };

        let mut rib = Rib::default();
        update(&mut rib, vec![via_global(1, 1, 1)], false);
        check(&rib, "not tracked", vec![]);

        let mut rib = Rib::default();
        rib.set_track_nhs(true);
        // (name, routes, prefixes per next hop)
        let steps = [
            (
                "two paths of a prefix with one next hop, and a rejected one",
                vec![
                    via_global(1, 1, 1),
                    via_global(1, 2, 1),
                    via_global(2, 1, 2),
                ],
                vec![(ipv4(1), vec![key(1)]), (ipv4(2), vec![key(2)])],
            ),
            (
                "one of the two moves",
                vec![via_global(1, 2, 3)],
                vec![
                    (ipv4(1), vec![key(1)]),
                    (ipv4(2), vec![key(2)]),
                    (ipv4(3), vec![key(1)]),
                ],
            ),
            (
                "and back",
                vec![via_global(1, 2, 1)],
                vec![(ipv4(1), vec![key(1)]), (ipv4(2), vec![key(2)])],
            ),
            (
                "one of the two goes",
                vec![withdraw(1, 2)],
                vec![(ipv4(1), vec![key(1)]), (ipv4(2), vec![key(2)])],
            ),
            (
                "the other moves",
                vec![via_global(1, 1, 2)],
                vec![(ipv4(2), vec![key(1), key(2)])],
            ),
            (
                "one is withdrawn",
                vec![withdraw(1, 1)],
                vec![(ipv4(2), vec![key(2)])],
            ),
            (
                "link-local",
                vec![via(3, 1, NextHopAddr::Ipv6(link_local))],
                vec![
                    (ipv4(2), vec![key(2)]),
                    (NextHopAddr::Ipv6(link_local), vec![key(3)]),
                ],
            ),
        ];
        for (name, routes, expected) in steps {
            update(&mut rib, routes, false);
            check(&rib, name, expected);
        }
        rib.remove_peer(peer_ip);
        check(&rib, "peer removed", vec![]);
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
                    rib.reimport(&[test_peer_ip()], Some(&[key(1), key(3)]), |_, _, _| {
                        ImportDecision::Reject
                    });
                },
                vec![(key(2), None)],
                all.clone(),
            ),
            (
                "reimport all rejects, then accepts",
                |rib| {
                    rib.reimport(&[test_peer_ip()], None, |_, _, _| ImportDecision::Reject);
                    assert!(rib.loc().is_empty());
                    rib.reimport(&[test_peer_ip()], None, |_, _, _| ACCEPT);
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
                    assert_eq!(visit_counts(rib), (2, 0));
                    assert_eq!(rib.mark_stale(test_peer_ip(), v4()), 3);
                    assert_eq!(visit_counts(rib), (0, 2));
                    assert_eq!(rib.mark_stale(test_peer_ip(), v4()), 0);
                    update(rib, vec![announce(1, Some(PathId::from(1)))], true);
                    assert_eq!(visit_counts(rib), (1, 2));
                    assert_eq!(rib.mark_stale(test_peer_ip(), v4()), 1);
                    assert_eq!(visit_counts(rib), (0, 2));
                    rib.sweep_stale(test_peer_ip(), &[v4()]);
                    assert_eq!(visit_counts(rib), (0, 0));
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
                    assert_eq!(visit_counts(rib), (1, 1));
                    rib.sweep_stale(test_peer_ip(), &[v4()]);
                    assert_eq!(visit_counts(rib), (1, 0));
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
                rib.adj_in(test_peer_ip()).path_count(&v4()),
                want_received.len(),
                "{name}: received path count"
            );
            assert_eq!(
                rib.routes.len(),
                keys(&want_received),
                "{name}: destinations"
            );
        }
    }

    #[test]
    fn test_llgr() {
        // NO_LLGR paths go, the rest get LLGR_STALE in the Loc-RIB.
        let mut rib = Rib::default();
        let routes = vec![
            announce(1, Some(PathId::from(1))),
            announce(1, Some(PathId::from(2))),
            announce_with(2, None, vec![comm::NO_LLGR]),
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
                path.attrs.communities.contains(&comm::LLGR_STALE),
            )
        };
        let dest = rib.routes.get(&key(1)).unwrap();
        let mut received: Vec<_> = dest.received.iter().map(tagged).collect();
        received.sort();
        assert_eq!(
            received,
            vec![
                (Some(PathId::from(1)), false),
                (Some(PathId::from(2)), false)
            ]
        );
        let mut accepted: Vec<_> = dest
            .accepted
            .iter()
            .map(|accepted| tagged(&accepted.path))
            .collect();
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
    fn test_upsert_path_in_place() {
        let mut dest = Destination::new(key(1));
        let mut path_ids = FakeAllocator::new();
        let bgp_id = Ipv4Addr::new(192, 0, 2, 1);
        let path = create_test_path(test_peer_ip(), bgp_id);
        let mut upsert = |path, igp_metric| {
            dest.upsert_path(AcceptedPath { path, igp_metric }, &mut path_ids);
            let accepted = &dest.accepted[0];
            let ptr = Arc::as_ptr(&accepted.path);
            (ptr, accepted.path.rpki_state, accepted.igp_metric)
        };
        let (before, _, _) = upsert(path, 0);

        let valid = create_test_path_with(test_peer_ip(), bgp_id, |p| {
            p.rpki_state = RpkiValidation::Valid;
        });
        assert_eq!(upsert(valid, 10), (before, RpkiValidation::Valid, 10));
    }

    #[test]
    fn test_reimport_keeps_current_best() {
        // 192.0.2.1 has the lower BGP ID, but 192.0.2.2 was there first. A new
        // IGP metric for both, applied one path at a time, changes nothing.
        let peers = [test_peer_ip(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))];
        let mut rib = Rib::default();
        for (peer_ip, id) in [(peers[1], 2), (peers[0], 1)] {
            let path = create_test_path(peer_ip, Ipv4Addr::new(192, 0, 2, id));
            let mut routes = vec![PendingRoute::Announce(RoutePath { key: key(1), path })];
            rib.apply_update(peer_ip, &mut routes, &HashMap::new(), |_| {}, |_, _| ACCEPT);
        }
        let best_peer = |rib: &Rib| {
            let loc = rib.loc();
            loc.get_best_path(&key(1)).unwrap().source().peer_ip()
        };
        assert_eq!(best_peer(&rib), Some(peers[1]));

        for igp_metric in [10, 5] {
            let delta = rib.reimport(&peers, None, |_, _, _| ImportDecision::Accept {
                igp_metric,
            });
            assert_eq!(best_peer(&rib), Some(peers[1]));
            assert_eq!(delta.best_changed, vec![], "igp_metric {igp_metric}");
        }
    }

    #[test]
    fn test_exceeds_limit() {
        let ipv6 = RouteKey::Prefix(IpNetwork::V6(Ipv6Net {
            addr: "2001:db8::".parse().unwrap(),
            prefix_length: 32,
        }));
        let id = |id: u32| Some(PathId::from(id));
        let route = |key: RouteKey, remote_path_id: Option<PathId>| RoutePath {
            key,
            path: create_test_path_with(test_peer_ip(), Ipv4Addr::new(192, 0, 2, 1), |p| {
                p.remote_path_id = remote_path_id;
            }),
        };
        let mut rib = Rib::default();
        update(&mut rib, vec![announce(0, None), announce(1, None)], false);
        let mut add_path = Rib::default();
        update(
            &mut add_path,
            vec![announce(0, id(1)), announce(0, id(2))],
            false,
        );

        // (name, rib, route, limit, expected)
        let cases = vec![
            ("new prefix at limit", &rib, route(key(2), None), 2, true),
            (
                "new prefix under limit",
                &rib,
                route(key(2), None),
                3,
                false,
            ),
            (
                "stored prefix at limit",
                &rib,
                route(key(0), None),
                2,
                false,
            ),
            ("other family at limit", &rib, route(ipv6, None), 2, false),
            (
                "new prefix with zero limit",
                &rib,
                route(key(2), None),
                0,
                true,
            ),
            (
                "new path id at limit",
                &add_path,
                route(key(0), id(3)),
                2,
                true,
            ),
            (
                "new path id under limit",
                &add_path,
                route(key(0), id(3)),
                3,
                false,
            ),
            (
                "stored path id at limit",
                &add_path,
                route(key(0), id(2)),
                2,
                false,
            ),
        ];
        for (name, rib, route, limit, expected) in cases {
            assert_eq!(
                rib.exceeds_limit(test_peer_ip(), &route, limit),
                expected,
                "{name}"
            );
        }
        let other_peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert!(!rib.exceeds_limit(other_peer, &route(key(2), None), 2));

        // Withdrawing a path frees its place.
        update(
            &mut add_path,
            vec![PendingRoute::Withdraw((key(0), id(1)))],
            false,
        );
        assert!(!add_path.exceeds_limit(test_peer_ip(), &route(key(0), id(3)), 2));
        assert_eq!(add_path.adj_in(test_peer_ip()).path_count(&v4()), 1);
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

    #[test]
    fn test_best_of_many_paths_in_one_update() {
        let path_id = |id: u32| Some(PathId::from(id));
        let withdraw = |id| PendingRoute::Withdraw((key(1), path_id(id)));
        let announce = |id, local_pref| {
            let bgp_id = Ipv4Addr::new(192, 0, 2, 1);
            PendingRoute::Announce(RoutePath {
                key: key(1),
                path: create_test_path_with(test_peer_ip(), bgp_id, |path| {
                    path.remote_path_id = path_id(id);
                    path.update_attrs(|attrs| attrs.local_pref = Some(local_pref));
                }),
            })
        };
        // (name, routes of the UPDATE, path IDs after it, best first)
        let steps = [
            (
                "announced",
                vec![announce(1, 100), announce(2, 300), announce(3, 200)],
                vec![2, 3, 1],
            ),
            (
                "best withdrawn, another one better",
                vec![withdraw(2), announce(1, 400)],
                vec![1, 3],
            ),
            (
                "announced and withdrawn",
                vec![announce(4, 500), withdraw(4)],
                vec![1, 3],
            ),
        ];
        let mut rib = Rib::default();
        for (name, routes, expected) in steps {
            update(&mut rib, routes, true);
            let paths = rib.loc().get_all_paths(&key(1));
            let ids: Vec<_> = paths.iter().map(|path| path.remote_path_id).collect();
            let expected: Vec<_> = expected.into_iter().map(path_id).collect();
            assert_eq!(ids, expected, "{}", name);
        }
    }
}
