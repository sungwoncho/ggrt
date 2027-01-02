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

//! Our next hops and groups in the kernel. We compare the groups we intend with
//! those the kernel has, and decide what to write. Here we pick their ids, share
//! them, and find those that nothing uses. The krib task makes the writes, and
//! tells us the results.

use std::collections::{HashMap, HashSet};
use std::mem;
use std::num::NonZeroU32;
use std::sync::Arc;

use tokio::time::Instant;

use super::kernel::{Gateway, KernelError, NhGroupId, NhId, NhObject, ObservedNh, Via};
use super::nh::{GroupEvent, GroupState, GroupStateChange, LostGroup, ResolvedGroup};
use super::tbl_route::{NhGroup, RouteCount};
use super::{RouteFamilies, WorkQueue};

/// Ids of our next hops and groups. All programs on the host share the ids, so
/// ours are far from the low ones others use.
pub const FIRST_ID: NonZeroU32 = match NonZeroU32::new(210_000_000) {
    Some(id) => id,
    None => NonZeroU32::MIN,
};
const LAST_ID: u32 = 219_999_999;

/// Replace a group only if it has at least 1/128 of the table's routes.
/// Otherwise, writing its routes again is faster.
const GROUP_REPLACE_MIN_ROUTES_DIVISOR: usize = 128;

/// A group to write to the kernel.
#[derive(Debug)]
pub enum GroupWrite {
    /// A new one, which these groups share.
    Create {
        resolved: ResolvedGroup,
        groups: Vec<Arc<NhGroup>>,
    },
    Replace {
        id: NhGroupId,
        resolved: ResolvedGroup,
    },
}

impl GroupWrite {
    pub fn resolved(&self) -> &ResolvedGroup {
        let (GroupWrite::Create { resolved, .. } | GroupWrite::Replace { resolved, .. }) = self;
        resolved
    }
}

/// A group in use.
#[derive(Default)]
struct GroupEntry {
    /// None if nothing in it resolves.
    resolved: Option<ResolvedGroup>,
    /// How many routes it had when it last changed.
    route_count: RouteCount,
    state: GroupState,
}

/// A group we want in the kernel, shared by groups that resolve to the same.
struct IntendedGroup {
    resolved: ResolvedGroup,
    /// The groups that share it.
    groups: HashSet<Arc<NhGroup>>,
    /// Left from the last run. Stale routes may still use it, so we keep it as the
    /// kernel has it until the protocols have converged.
    stale: bool,
}

/// A group of ours in the kernel, as far as we know.
struct ObservedGroup {
    resolved: ResolvedGroup,
    /// Families of the routes in the kernel that use it.
    used_by: RouteFamilies,
}

/// A group, with what it resolves to now.
type GroupResolution = (Option<ResolvedGroup>, Arc<NhGroup>);

/// Who shares an intended group, and what they need.
struct GroupUsage<'a> {
    /// What the intended group has now.
    current: &'a ResolvedGroup,
    /// Whether stale routes may use it.
    stale: bool,
    /// Whether IPv6 routes in the kernel use it.
    has_ipv6_routes: bool,
    /// For each group that shares it, what that resolves to now, if anything, and
    /// how many routes it has.
    wanted: Vec<(Option<&'a ResolvedGroup>, RouteCount)>,
    /// How many routes the whole table has.
    table_route_count: RouteCount,
}

impl GroupUsage<'_> {
    /// Whether writing the routes of these groups again is faster than replacing the
    /// one they share.
    fn is_rewrite_faster(&self) -> bool {
        let mut route_count = RouteCount::default();
        for (_, wanted_count) in &self.wanted {
            route_count.ipv4 += wanted_count.ipv4;
            route_count.ipv6 += wanted_count.ipv6;
        }
        // Linux walks only the tables of the families that use the group.
        let mut walked_count = 0;
        if route_count.ipv4 > 0 {
            walked_count += self.table_route_count.ipv4;
        }
        if route_count.ipv6 > 0 {
            walked_count += self.table_route_count.ipv6;
        }
        route_count
            .total()
            .saturating_mul(GROUP_REPLACE_MIN_ROUTES_DIVISOR)
            < walked_count
    }
}

/// How to move routes to their new gateways.
#[derive(Debug, PartialEq)]
enum RouteMoveStrategy {
    /// Replace the group they use with this.
    ReplaceGroup(ResolvedGroup),
    /// Leave the group as it is, and write the routes again, to another group.
    RewriteRoutes,
}

/// If all groups that share it move, the intended one gets the gateways that most
/// routes need, of those the kernel accepts for it. A small one stays as it is.
fn choose_route_move_strategy(usage: &GroupUsage) -> RouteMoveStrategy {
    let mut wanted = usage.wanted.iter();
    let some_stay = wanted.any(|(resolved, _)| *resolved == Some(usage.current));
    if some_stay || usage.stale || usage.is_rewrite_faster() {
        return RouteMoveStrategy::RewriteRoutes;
    }
    let mut route_counts: HashMap<&ResolvedGroup, usize> = HashMap::new();
    for (resolved, route_count) in &usage.wanted {
        let Some(resolved) = resolved else {
            continue;
        };
        // Linux refuses an IPv4 gateway for a group that IPv6 routes use.
        if usage.has_ipv6_routes && resolved.has_ipv4_gateway() {
            continue;
        }
        *route_counts.entry(resolved).or_default() += route_count.total();
    }
    match route_counts.into_iter().max_by_key(|(_, count)| *count) {
        Some((resolved, _)) => RouteMoveStrategy::ReplaceGroup(resolved.clone()),
        None => RouteMoveStrategy::RewriteRoutes,
    }
}

/// Decides which next hops and groups to write to the kernel and which to delete, by
/// comparing the groups we intend with those the kernel has. The krib task writes them.
#[derive(Default)]
pub struct NhGroupManager {
    /// Every group in use.
    groups: HashMap<Arc<NhGroup>, GroupEntry>,
    intended: HashMap<NhGroupId, IntendedGroup>,
    /// The intended groups by what they resolve to. Several can have the same: we
    /// don't merge large ones, as that would rewrite many routes.
    by_intended: HashMap<ResolvedGroup, Vec<NhGroupId>>,
    /// The groups in the kernel, as far as we know. Those that aren't intended are
    /// deleted once no route uses them.
    observed: HashMap<NhGroupId, ObservedGroup>,
    /// The next hop in the kernel for each gateway.
    nhs: HashMap<Gateway, NhEntry>,
    /// Groups that are new or resolve differently.
    changed: WorkQueue<Arc<NhGroup>>,
    /// Observed groups that nothing uses anymore.
    to_delete: WorkQueue<NhGroupId>,
    ids: NhIds,
}

impl NhGroupManager {
    /// Starts with the next hops and groups left in the kernel from the last run.
    /// The groups stay until `release_stale`, and groups that resolve to the same
    /// share them.
    pub fn with_stale(objects: Vec<NhObject>) -> Self {
        let mut nhg_mgr = Self::default();
        nhg_mgr.observe(objects);
        let observed = nhg_mgr.observed.iter();
        let stale: Vec<_> = observed
            .map(|(id, group)| (*id, group.resolved.clone()))
            .collect();
        for (id, resolved) in stale {
            nhg_mgr.add_intended(id, resolved, true);
        }
        if let Some(id) = nhg_mgr.highest_id() {
            nhg_mgr.ids.start_after(id);
        }
        nhg_mgr
    }

    /// Treats the stale groups like all others. Those that nothing uses are
    /// deleted.
    pub fn release_stale(&mut self) {
        let stale = self.intended.iter_mut().filter(|(_, group)| group.stale);
        let released: Vec<_> = stale
            .map(|(id, group)| {
                group.stale = false;
                *id
            })
            .collect();
        for id in released {
            self.drop_if_unshared(id);
        }
    }

    /// Applies what changed in the routes.
    pub fn apply_group_events(&mut self, events: Vec<GroupEvent>) {
        for event in events {
            match event {
                GroupEvent::Resolved {
                    group,
                    resolved,
                    route_count,
                } => {
                    let entry = self.groups.entry(Arc::clone(&group)).or_default();
                    entry.resolved = resolved;
                    entry.route_count = route_count;
                    self.changed.insert(group);
                }
                GroupEvent::Removed(group) => {
                    self.unassign(&group);
                    self.groups.remove(&group);
                    self.changed.remove(&group);
                }
                GroupEvent::Used(id, families) => {
                    self.set_used_by(id, families);
                }
                GroupEvent::Unused(id) => {
                    self.set_used_by(id, RouteFamilies::default());
                    self.delete_if_unused(id);
                }
            }
        }
    }

    pub fn has_changed(&self) -> bool {
        self.changed.has_ready()
    }

    /// Whether there are groups to write or delete.
    pub fn has_work(&self) -> bool {
        self.has_changed() || self.to_delete.has_ready()
    }

    /// When the next backoff is over. None if nothing failed.
    pub fn next_due(&self) -> Option<Instant> {
        let next = [self.changed.next_due(), self.to_delete.next_due()];
        next.into_iter().flatten().min()
    }

    /// Decides what to do about up to `max` changed groups. Returns the writes for
    /// the krib task to make, and the groups whose state changed.
    pub fn plan_group_changes(
        &mut self,
        max: usize,
        table_route_count: RouteCount,
    ) -> (Vec<GroupWrite>, Vec<GroupStateChange>) {
        let (ids, unassigned) = self.update_intended(max, table_route_count);
        let (creates, reassigned) = self.assign_groups(unassigned);
        let replaces = ids.into_iter().filter_map(|id| self.reconcile_group(id));
        let writes = replaces.chain(creates).collect();
        (writes, self.state_changes(reassigned))
    }

    /// Compares the group we intend with the one the kernel has. Returns what to
    /// write to make them the same, if anything.
    fn reconcile_group(&self, id: NhGroupId) -> Option<GroupWrite> {
        let intended = &self.intended.get(&id)?.resolved;
        let observed = self.observed(id)?;
        (intended != observed).then(|| GroupWrite::Replace {
            id,
            resolved: intended.clone(),
        })
    }

    /// Updates the intended groups that up to `max` groups in `changed` share.
    /// Returns their ids, and the groups that share none, with what they resolve to.
    ///
    /// `choose_route_move_strategy` decides whether an intended group changes. Groups
    /// that need other gateways than it then has leave it.
    fn update_intended(
        &mut self,
        max: usize,
        table_route_count: RouteCount,
    ) -> (Vec<NhGroupId>, Vec<GroupResolution>) {
        let mut ids = Vec::new();
        let mut unassigned = Vec::new();
        let mut handled = HashSet::new();
        for group in self.changed.take(max) {
            // Handled already, with another group it shares one with.
            if handled.contains(&group) {
                continue;
            }
            let id = self.assigned_id(&group);
            let Some((id, shared)) = id.and_then(|id| Some((id, self.intended.get(&id)?))) else {
                unassigned.push((self.resolved(&group), group));
                continue;
            };
            ids.push(id);
            let members: Vec<_> = shared
                .groups
                .iter()
                .map(|member| (self.resolved(member), Arc::clone(member)))
                .collect();
            let wanted = members
                .iter()
                .map(|(resolved, member)| (resolved.as_ref(), self.route_count(member)));
            let strategy = choose_route_move_strategy(&GroupUsage {
                current: &shared.resolved,
                stale: shared.stale,
                has_ipv6_routes: self.used_by(id).ipv6,
                wanted: wanted.collect(),
                table_route_count,
            });
            let kept = match strategy {
                RouteMoveStrategy::ReplaceGroup(resolved) => {
                    self.set_intended(id, resolved.clone());
                    resolved
                }
                RouteMoveStrategy::RewriteRoutes => shared.resolved.clone(),
            };
            for (_, member) in &members {
                self.changed.skip(member);
                handled.insert(Arc::clone(member));
            }
            for (resolved, group) in members {
                if resolved.as_ref() != Some(&kept) {
                    self.unassign(&group);
                    unassigned.push((resolved, group));
                }
            }
        }
        (ids, unassigned)
    }

    /// Assigns each of these to an intended group with the same gateways. Returns the
    /// ones to create where there is none, and the groups whose routes have to be
    /// written: those that were assigned, and those where nothing resolves.
    fn assign_groups(
        &mut self,
        unassigned: Vec<GroupResolution>,
    ) -> (Vec<GroupWrite>, Vec<Arc<NhGroup>>) {
        let mut new_groups: HashMap<ResolvedGroup, Vec<Arc<NhGroup>>> = HashMap::new();
        let mut reassigned = Vec::new();
        for (resolved, group) in unassigned {
            let Some(resolved) = resolved else {
                self.set_state(&group, GroupState::Unassigned);
                self.changed.done(&group);
                reassigned.push(group);
                continue;
            };
            let id = self.by_intended.get(&resolved).and_then(|ids| ids.first());
            match id.copied() {
                Some(id) => {
                    self.assign(&group, id);
                    reassigned.push(group);
                }
                None => new_groups.entry(resolved).or_default().push(group),
            }
        }
        let creates = new_groups.into_iter();
        let creates = creates.map(|(resolved, groups)| GroupWrite::Create { resolved, groups });
        (creates.collect(), reassigned)
    }

    /// Records the result of a write to the kernel: the group's id, or why the kernel
    /// refused it. Returns the new states of the groups that use it, for their routes.
    pub fn apply_write_result(
        &mut self,
        write: GroupWrite,
        result: Result<NhGroupId, KernelError>,
    ) -> Vec<GroupStateChange> {
        let groups = match result {
            Ok(id) => {
                match write {
                    GroupWrite::Create { resolved, groups } => {
                        self.set_observed(id, resolved.clone());
                        self.add_intended(id, resolved, false);
                        for group in &groups {
                            self.assign(group, id);
                        }
                    }
                    GroupWrite::Replace { resolved, .. } => self.set_observed(id, resolved),
                }
                self.sharing(id)
            }
            Err(err) => {
                let mut failed = match write {
                    GroupWrite::Create { groups, .. } => groups,
                    GroupWrite::Replace { id, .. } => self.sharing(id),
                };
                for group in &failed {
                    self.changed.failed(Arc::clone(group));
                }
                // The others' routes failed already.
                let refused = GroupState::Refused(err);
                failed.retain(|group| self.state(group) != Some(&refused));
                for group in &failed {
                    self.unassign(group);
                    self.set_state(group, refused.clone());
                }
                failed
            }
        };
        self.state_changes(groups)
    }

    /// The states of these groups, for their routes.
    fn state_changes(&self, groups: Vec<Arc<NhGroup>>) -> Vec<GroupStateChange> {
        let with_state = |group: Arc<NhGroup>| {
            let state = self.state(&group)?.clone();
            Some(GroupStateChange { group, state })
        };
        groups.into_iter().filter_map(with_state).collect()
    }

    /// Updates the observed next hops and groups with a fresh read of them. Groups
    /// whose one in the kernel is missing or different have to be reconciled. Returns
    /// the missing ones.
    pub fn observe(&mut self, objects: Vec<NhObject>) -> Vec<LostGroup> {
        let (gateways, in_kernel) = split_nhs(objects);
        let missing: Vec<NhGroupId> = self
            .observed
            .keys()
            .filter(|id| !in_kernel.contains_key(id))
            .copied()
            .collect();
        let mut lost = Vec::new();
        for id in missing {
            let groups = self.sharing(id);
            for group in &groups {
                self.set_state(group, GroupState::Unassigned);
            }
            self.changed.extend(groups.iter().cloned());
            let stale = self.is_stale(id);
            self.remove_intended(id);
            self.remove_observed(id);
            lost.push(LostGroup { id, groups, stale });
        }
        for (id, resolved) in in_kernel {
            if self.observed(id) == Some(&resolved) {
                continue;
            }
            self.changed.extend(self.sharing(id));
            if self.is_stale(id) {
                self.set_intended(id, resolved.clone());
            }
            self.set_observed(id, resolved);
        }
        self.replace_nhs(&gateways);
        lost
    }

    /// The kernel has none of our next hops and groups anymore.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// The groups that share one in the kernel.
    fn sharing(&self, id: NhGroupId) -> Vec<Arc<NhGroup>> {
        let shared = self.intended.get(&id).into_iter();
        let groups = shared.flat_map(|shared| &shared.groups);
        groups.cloned().collect()
    }

    /// Whether stale routes may use this group.
    fn is_stale(&self, id: NhGroupId) -> bool {
        self.intended.get(&id).is_some_and(|group| group.stale)
    }

    /// What a group in the kernel has. None if we don't know it.
    fn observed(&self, id: NhGroupId) -> Option<&ResolvedGroup> {
        self.observed.get(&id).map(|group| &group.resolved)
    }

    /// The next hops of a group in the kernel. Empty if we don't know it.
    pub fn observed_nhs(&self, id: NhGroupId) -> Vec<ObservedNh> {
        let resolved = self.observed(id).into_iter();
        let gateways = resolved.flat_map(|resolved| &resolved.gateways);
        gateways
            .map(|(gateway, weight)| ObservedNh::new(Via::Gateway(*gateway), *weight))
            .collect()
    }

    /// What a group in use resolves to.
    fn resolved(&self, group: &NhGroup) -> Option<ResolvedGroup> {
        self.groups.get(group)?.resolved.clone()
    }

    /// How many routes a group in use had when it last changed.
    fn route_count(&self, group: &NhGroup) -> RouteCount {
        let entry = self.groups.get(group);
        entry.map(|entry| entry.route_count).unwrap_or_default()
    }

    fn state(&self, group: &NhGroup) -> Option<&GroupState> {
        self.groups.get(group).map(|entry| &entry.state)
    }

    /// The id of the intended group it shares. None if it has none.
    fn assigned_id(&self, group: &NhGroup) -> Option<NhGroupId> {
        match self.state(group)? {
            GroupState::Assigned(id) => Some(*id),
            GroupState::Unassigned | GroupState::Refused(_) => None,
        }
    }

    fn set_state(&mut self, group: &NhGroup, state: GroupState) {
        if let Some(entry) = self.groups.get_mut(group) {
            entry.state = state;
        }
    }

    fn add_intended(&mut self, id: NhGroupId, resolved: ResolvedGroup, stale: bool) {
        let ids = self.by_intended.entry(resolved.clone()).or_default();
        ids.push(id);
        let group = IntendedGroup {
            resolved,
            groups: HashSet::new(),
            stale,
        };
        self.intended.insert(id, group);
    }

    fn set_intended(&mut self, id: NhGroupId, resolved: ResolvedGroup) {
        let Some(group) = self.intended.get_mut(&id) else {
            return;
        };
        let old = mem::replace(&mut group.resolved, resolved.clone());
        self.remove_from_index(&old, id);
        self.by_intended.entry(resolved).or_default().push(id);
    }

    fn remove_intended(&mut self, id: NhGroupId) {
        if let Some(group) = self.intended.remove(&id) {
            self.remove_from_index(&group.resolved, id);
        }
    }

    fn remove_from_index(&mut self, resolved: &ResolvedGroup, id: NhGroupId) {
        if let Some(ids) = self.by_intended.get_mut(resolved) {
            ids.retain(|existing| *existing != id);
            if ids.is_empty() {
                self.by_intended.remove(resolved);
            }
        }
    }

    /// The group shares the intended one with this id from now on.
    fn assign(&mut self, group: &Arc<NhGroup>, id: NhGroupId) {
        let entry = self.groups.get_mut(group);
        if let (Some(entry), Some(shared)) = (entry, self.intended.get_mut(&id)) {
            entry.state = GroupState::Assigned(id);
            shared.groups.insert(Arc::clone(group));
            self.changed.done(group);
        }
    }

    /// The group no longer shares an intended one.
    fn unassign(&mut self, group: &Arc<NhGroup>) {
        let Some(id) = self.assigned_id(group) else {
            return;
        };
        self.set_state(group, GroupState::Unassigned);
        if let Some(shared) = self.intended.get_mut(&id) {
            shared.groups.remove(group);
        }
        self.drop_if_unshared(id);
    }

    /// We no longer intend a group that none shares, unless it is stale.
    fn drop_if_unshared(&mut self, id: NhGroupId) {
        let unshared = |group: &IntendedGroup| !group.stale && group.groups.is_empty();
        if self.intended.get(&id).is_some_and(unshared) {
            self.remove_intended(id);
            self.delete_if_unused(id);
        }
    }

    /// The kernel has this group.
    fn set_observed(&mut self, id: NhGroupId, resolved: ResolvedGroup) {
        for gateway in resolved.gateways.keys() {
            if let Some(entry) = self.nhs.get_mut(gateway) {
                entry.group_num += 1;
            }
        }
        let before = self.remove_observed(id);
        let used_by = before.map(|group| group.used_by).unwrap_or_default();
        self.observed
            .insert(id, ObservedGroup { resolved, used_by });
    }

    /// Families of the routes in the kernel that use the group with this id.
    fn used_by(&self, id: NhGroupId) -> RouteFamilies {
        let group = self.observed.get(&id);
        group.map(|group| group.used_by).unwrap_or_default()
    }

    fn set_used_by(&mut self, id: NhGroupId, families: RouteFamilies) {
        if let Some(group) = self.observed.get_mut(&id) {
            group.used_by = families;
        }
    }

    /// The kernel no longer has this group. Returns what we knew of it.
    fn remove_observed(&mut self, id: NhGroupId) -> Option<ObservedGroup> {
        let group = self.observed.remove(&id)?;
        for gateway in group.resolved.gateways.keys() {
            if let Some(entry) = self.nhs.get_mut(gateway) {
                entry.group_num = entry.group_num.saturating_sub(1);
            }
        }
        Some(group)
    }

    /// Whether the kernel has a group that we don't intend and no route uses.
    fn is_unused(&self, id: NhGroupId) -> bool {
        let observed = self.observed.contains_key(&id);
        observed && self.used_by(id).is_empty() && !self.intended.contains_key(&id)
    }

    fn delete_if_unused(&mut self, id: NhGroupId) {
        if self.is_unused(id) {
            self.to_delete.insert(id);
        }
    }

    pub fn take_to_delete(&mut self) -> Vec<NhGroupId> {
        let ids = self.to_delete.take(usize::MAX).into_iter();
        let (unused, used): (Vec<_>, Vec<_>) = ids.partition(|id| self.is_unused(*id));
        for id in &used {
            self.to_delete.done(id);
        }
        unused
    }

    /// The kernel deleted a group that nothing used.
    pub fn group_deleted(&mut self, id: NhGroupId) {
        self.remove_observed(id);
        self.to_delete.done(&id);
    }

    /// The kernel refused to delete a group.
    pub fn group_delete_failed(&mut self, id: NhGroupId) {
        self.to_delete.failed(id);
    }

    /// An id for a new next hop or group. Another program can have it already.
    pub fn next_id(&mut self) -> NonZeroU32 {
        self.ids.next_id()
    }

    /// The highest id of our next hops and groups in the kernel.
    fn highest_id(&self) -> Option<NonZeroU32> {
        let nh_id: Option<NonZeroU32> = self.nhs.values().map(|nh| nh.id.into()).max();
        let group_id = self.observed.keys().map(|id| (*id).into()).max();
        nh_id.max(group_id)
    }

    /// The id of the gateway's next hop. None if the kernel has none.
    pub fn nh_id(&self, gateway: &Gateway) -> Option<NhId> {
        self.nhs.get(gateway).map(|entry| entry.id)
    }

    /// The kernel created a next hop.
    pub fn add_nh(&mut self, gateway: Gateway, id: NhId) {
        self.nhs.insert(gateway, NhEntry { id, group_num: 0 });
    }

    /// The kernel has exactly these next hops.
    fn replace_nhs(&mut self, gateways: &HashMap<NhId, Gateway>) {
        self.nhs.clear();
        for (id, gateway) in gateways {
            self.add_nh(*gateway, *id);
        }
        for group in self.observed.values() {
            for gateway in group.resolved.gateways.keys() {
                if let Some(entry) = self.nhs.get_mut(gateway) {
                    entry.group_num += 1;
                }
            }
        }
    }

    /// Takes the next hops that no group has, to delete them from the kernel.
    pub fn take_unused_nhs(&mut self) -> Vec<NhId> {
        let unused = self.nhs.extract_if(|_, nh| nh.group_num == 0);
        unused.map(|(_, nh)| nh.id).collect()
    }
}

/// A next hop of ours in the kernel.
struct NhEntry {
    id: NhId,
    /// How many groups have it. At 0 we delete it from the kernel.
    group_num: usize,
}

/// Hands out ids for new next hops and groups.
struct NhIds {
    next: NonZeroU32,
}

impl Default for NhIds {
    fn default() -> Self {
        NhIds { next: FIRST_ID }
    }
}

impl NhIds {
    /// The next id to try. Another program can have it already.
    fn next_id(&mut self) -> NonZeroU32 {
        let id = self.next;
        let next = id.checked_add(1).filter(|next| next.get() <= LAST_ID);
        self.next = next.unwrap_or(FIRST_ID);
        id
    }

    /// Continues after this id if it is in our range.
    fn start_after(&mut self, id: NonZeroU32) {
        if (FIRST_ID.get()..=LAST_ID).contains(&id.get()) {
            self.next = id;
            self.next_id();
        }
    }
}

/// Each next hop's gateway, and the groups with gateways in place of ids.
fn split_nhs(nhs: Vec<NhObject>) -> (HashMap<NhId, Gateway>, HashMap<NhGroupId, ResolvedGroup>) {
    let mut gateways = HashMap::new();
    let mut members_by_group = Vec::new();
    for nh in nhs {
        match nh {
            NhObject::Nh(id, gateway) => {
                gateways.insert(id, gateway);
            }
            NhObject::Group(id, members) => members_by_group.push((id, members)),
        }
    }
    let groups = members_by_group
        .into_iter()
        .map(|(id, members)| {
            let gateways = members
                .into_iter()
                .filter_map(|(member, weight)| Some((*gateways.get(&member)?, weight)))
                .collect();
            (id, ResolvedGroup { gateways })
        })
        .collect();
    (gateways, groups)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use tokio::time::advance;

    use super::*;
    use crate::krib::iface::iface_index;
    use crate::krib::{Nh, Weight};

    fn gateway(addr: &str, ifindex: u32, onlink: bool) -> Gateway {
        Gateway {
            addr: addr.parse().unwrap(),
            ifindex: iface_index(ifindex),
            onlink,
        }
    }

    fn nh_id(id: u32) -> NhId {
        NonZeroU32::new(id).unwrap().into()
    }

    fn group_id(id: u32) -> NhGroupId {
        NhGroupId::new(id).unwrap()
    }

    /// Gateways on interface 2, all with weight 1.
    fn resolved(addrs: &[&str]) -> ResolvedGroup {
        let gateways = addrs.iter().map(|addr| gateway(addr, 2, false));
        ResolvedGroup {
            gateways: gateways.map(|gateway| (gateway, Weight::ONE)).collect(),
        }
    }

    fn group(nh: &str) -> Arc<NhGroup> {
        let nh = Nh::Recursive(nh.parse().unwrap());
        Arc::new(NhGroup {
            nhs: BTreeMap::from([(nh, Weight::ONE)]),
        })
    }

    #[test]
    fn test_with_stale() {
        let (first, second) = ("192.0.2.1", "192.0.2.2");
        let (id, member) = (group_id(FIRST_ID.get() + 1), nh_id(FIRST_ID.get()));
        let mut nhg_mgr = NhGroupManager::with_stale(vec![
            NhObject::Nh(member, gateway(first, 2, false)),
            NhObject::Group(id, vec![(member, Weight::ONE)]),
            // We crashed before we wrote its group.
            NhObject::Nh(nh_id(7), gateway(second, 2, false)),
        ]);
        assert_eq!(nhg_mgr.take_unused_nhs(), vec![nh_id(7)]);
        assert_eq!(nhg_mgr.next_id().get(), id.get() + 1);

        // A stale route uses it until it is replaced.
        let ipv6 = RouteFamilies {
            ipv4: false,
            ipv6: true,
        };
        nhg_mgr.apply_group_events(vec![GroupEvent::Used(id, ipv6)]);
        nhg_mgr.release_stale();
        assert!(nhg_mgr.take_to_delete().is_empty());
        nhg_mgr.apply_group_events(vec![GroupEvent::Unused(id)]);
        assert_eq!(nhg_mgr.take_to_delete(), vec![id]);
    }

    #[test]
    fn test_unused_nhs() {
        let (first, second) = ("192.0.2.1", "192.0.2.2");
        let both = [first, second].map(|addr| gateway(addr, 2, false));
        let mut nhg_mgr = NhGroupManager::default();
        nhg_mgr.add_nh(both[0], nh_id(1));
        nhg_mgr.add_nh(both[1], nh_id(2));
        nhg_mgr.set_observed(group_id(10), resolved(&[first, second]));
        nhg_mgr.set_observed(group_id(11), resolved(&[first]));
        assert!(nhg_mgr.take_unused_nhs().is_empty());

        nhg_mgr.set_observed(group_id(10), resolved(&[first]));
        assert_eq!(nhg_mgr.take_unused_nhs(), vec![nh_id(2)]);
        assert_eq!(nhg_mgr.nh_id(&both[1]), None);

        // The kernel refused a group with a new next hop.
        nhg_mgr.add_nh(both[1], nh_id(3));
        assert_eq!(nhg_mgr.take_unused_nhs(), vec![nh_id(3)]);

        nhg_mgr.group_deleted(group_id(10));
        assert!(nhg_mgr.take_unused_nhs().is_empty());
        nhg_mgr.group_deleted(group_id(11));
        assert_eq!(nhg_mgr.take_unused_nhs(), vec![nh_id(1)]);
    }

    #[test]
    fn test_fresh_read() {
        let first = gateway("192.0.2.1", 2, false);
        let second = gateway("192.0.2.2", 2, false);
        let mut nhg_mgr = NhGroupManager::default();
        // The second next hop is left: another program deleted its group.
        let lost = nhg_mgr.observe(vec![
            NhObject::Group(group_id(10), vec![(nh_id(1), Weight::MAX)]),
            NhObject::Nh(nh_id(1), first),
            NhObject::Nh(nh_id(2), second),
        ]);
        assert!(lost.is_empty());
        let resolved = ResolvedGroup {
            gateways: BTreeMap::from([(first, Weight::MAX)]),
        };
        assert_eq!(nhg_mgr.observed.len(), 1);
        assert_eq!(nhg_mgr.observed(group_id(10)), Some(&resolved));
        assert_eq!(nhg_mgr.nh_id(&first), Some(nh_id(1)));
        assert_eq!(nhg_mgr.nh_id(&second), Some(nh_id(2)));
        assert_eq!(nhg_mgr.take_unused_nhs(), vec![nh_id(2)]);

        let lost = nhg_mgr.observe(Vec::new());
        let expected = LostGroup {
            id: group_id(10),
            groups: Vec::new(),
            stale: false,
        };
        assert_eq!(lost, vec![expected]);
        assert!(nhg_mgr.nhs.is_empty());
    }

    #[test]
    fn test_choose_route_move_strategy() {
        const STALE: bool = true;
        const IPV6: bool = true;
        // What a next hop group resolves to, and how many IPv4 routes it has.
        type Wanted = (&'static [&'static str], usize);
        // The intended group has fe80::1, and the table 256 IPv4 routes.
        // (name, stale, IPv6 routes, wanted, the new gateways if replaced)
        type Case = (
            &'static str,
            bool,
            bool,
            &'static [Wanted],
            Option<&'static [&'static str]>,
        );
        let cases: [Case; 11] = [
            (
                "one stays",
                !STALE,
                !IPV6,
                &[(&["fe80::1"], 1), (&["fe80::2"], 9)],
                None,
            ),
            ("stale", STALE, !IPV6, &[(&["fe80::2"], 2)], None),
            ("nothing resolves", !STALE, !IPV6, &[(&[], 2)], None),
            ("no groups left", !STALE, IPV6, &[], None),
            (
                "all move, but have less than 1/128 of the table",
                !STALE,
                !IPV6,
                &[(&["192.0.2.2"], 1)],
                None,
            ),
            (
                "all move: most routes win, added up",
                !STALE,
                !IPV6,
                &[(&["fe80::2"], 3), (&["192.0.2.2"], 2), (&["192.0.2.2"], 2)],
                Some(&["192.0.2.2"]),
            ),
            (
                "one moves, one is unreachable",
                !STALE,
                !IPV6,
                &[(&[], 9), (&["192.0.2.2"], 1)],
                Some(&["192.0.2.2"]),
            ),
            (
                "IPv6 routes, to an IPv6 gateway",
                !STALE,
                IPV6,
                &[(&["fe80::2"], 2)],
                Some(&["fe80::2"]),
            ),
            (
                "IPv6 routes: IPv4 gateways don't count",
                !STALE,
                IPV6,
                &[(&["fe80::2"], 1), (&["192.0.2.2"], 9)],
                Some(&["fe80::2"]),
            ),
            (
                "IPv6 routes, only an IPv4 gateway",
                !STALE,
                IPV6,
                &[(&["192.0.2.2"], 2)],
                None,
            ),
            (
                "IPv6 routes, ECMP with one IPv4 gateway",
                !STALE,
                IPV6,
                &[(&["fe80::2", "192.0.2.2"], 2)],
                None,
            ),
        ];
        let current = resolved(&["fe80::1"]);
        for (name, stale, has_ipv6_routes, wanted, replaced) in cases {
            let wanted: Vec<_> = wanted
                .iter()
                .map(|(gateways, ipv4)| {
                    let reachable = !gateways.is_empty();
                    let route_count = RouteCount {
                        ipv4: *ipv4,
                        ipv6: 0,
                    };
                    (reachable.then(|| resolved(gateways)), route_count)
                })
                .collect();
            let strategy = choose_route_move_strategy(&GroupUsage {
                current: &current,
                stale,
                has_ipv6_routes,
                wanted: wanted
                    .iter()
                    .map(|(resolved, route_count)| (resolved.as_ref(), *route_count))
                    .collect(),
                table_route_count: RouteCount { ipv4: 256, ipv6: 0 },
            });
            let expected = match replaced {
                Some(gateways) => RouteMoveStrategy::ReplaceGroup(resolved(gateways)),
                None => RouteMoveStrategy::RewriteRoutes,
            };
            assert_eq!(strategy, expected, "{}", name);
        }
    }

    #[test]
    fn test_highest_id() {
        let mut nhg_mgr = NhGroupManager::default();
        assert_eq!(nhg_mgr.highest_id(), None);
        nhg_mgr.add_nh(gateway("192.0.2.1", 2, false), nh_id(1));
        nhg_mgr.set_observed(group_id(10), resolved(&["192.0.2.1"]));
        assert_eq!(nhg_mgr.highest_id(), NonZeroU32::new(10));
        nhg_mgr.add_nh(gateway("192.0.2.2", 2, false), nh_id(11));
        assert_eq!(nhg_mgr.highest_id(), NonZeroU32::new(11));
    }

    #[test]
    fn test_ids_stay_in_range() {
        let mut ids = NhIds::default();
        assert_eq!(ids.next_id(), FIRST_ID);
        assert_eq!(ids.next_id().get(), FIRST_ID.get() + 1);
        ids.next = NonZeroU32::new(LAST_ID).unwrap();
        assert_eq!(ids.next_id().get(), LAST_ID);
        assert_eq!(ids.next_id(), FIRST_ID);

        // (last id in use, next id)
        let first = FIRST_ID.get();
        let cases = [
            (7, first),
            (first + 9, first + 10),
            (LAST_ID, first),
            (LAST_ID + 1, first),
        ];
        for (last, expected) in cases {
            let mut ids = NhIds::default();
            ids.start_after(NonZeroU32::new(last).unwrap());
            assert_eq!(ids.next_id().get(), expected, "{}", last);
        }
    }

    /// Writes only what differs, and believes only what the kernel says.
    #[tokio::test(start_paused = true)]
    async fn test_reconcile() {
        let id = group_id(7);
        let (first, second) = (resolved(&["192.0.2.1"]), resolved(&["192.0.2.2"]));
        let group = group("10.255.0.1");
        let change = |state: GroupState| {
            vec![GroupStateChange {
                group: Arc::clone(&group),
                state,
            }]
        };
        let mut nhg_mgr = NhGroupManager::default();
        let next_write = |nhg_mgr: &mut NhGroupManager, resolved: &ResolvedGroup| {
            nhg_mgr.apply_group_events(vec![GroupEvent::Resolved {
                group: Arc::clone(&group),
                resolved: Some(resolved.clone()),
                route_count: RouteCount { ipv4: 1, ipv6: 0 },
            }]);
            let (mut writes, changes) = nhg_mgr.plan_group_changes(1, RouteCount::default());
            assert!(changes.is_empty());
            writes.pop()
        };

        let create = next_write(&mut nhg_mgr, &first).unwrap();
        assert!(matches!(create, GroupWrite::Create { .. }));
        assert!(nhg_mgr.observed.is_empty());
        let changes = nhg_mgr.apply_write_result(create, Ok(id));
        assert_eq!(changes, change(GroupState::Assigned(id)));
        assert_eq!(nhg_mgr.observed(id), Some(&first));
        assert!(next_write(&mut nhg_mgr, &first).is_none());

        // The kernel has another gateway in it than we intend.
        let lost = nhg_mgr.observe(vec![
            NhObject::Nh(nh_id(2), gateway("192.0.2.2", 2, false)),
            NhObject::Group(id, vec![(nh_id(2), Weight::ONE)]),
        ]);
        assert!(lost.is_empty());
        let replace = next_write(&mut nhg_mgr, &first).unwrap();
        assert!(matches!(&replace, GroupWrite::Replace { resolved, .. } if *resolved == first));
        assert_eq!(nhg_mgr.observed(id), Some(&second));
        nhg_mgr.apply_write_result(replace, Ok(id));
        assert_eq!(nhg_mgr.observed(id), Some(&first));

        // A refused replace leaves the old group, which has to go.
        let replace = next_write(&mut nhg_mgr, &second).unwrap();
        let changes = nhg_mgr.apply_write_result(replace, Err(KernelError::Unsupported));
        let refused = GroupState::Refused(KernelError::Unsupported);
        assert_eq!(changes, change(refused));
        assert_eq!(nhg_mgr.observed(id), Some(&first));
        assert_eq!(nhg_mgr.take_to_delete(), vec![id]);
        assert!(nhg_mgr.take_to_delete().is_empty());

        nhg_mgr.group_delete_failed(id);
        assert!(nhg_mgr.take_to_delete().is_empty());
        advance(Duration::from_secs(1)).await;
        assert_eq!(nhg_mgr.take_to_delete(), vec![id]);
        nhg_mgr.group_deleted(id);
        assert!(!nhg_mgr.to_delete.has_failed(&id));
        assert!(nhg_mgr.observed.is_empty());

        // Refused again with the same error: its routes know already.
        let (mut writes, _) = nhg_mgr.plan_group_changes(1, RouteCount::default());
        let create = writes.pop().unwrap();
        let changes = nhg_mgr.apply_write_result(create, Err(KernelError::Unsupported));
        assert!(changes.is_empty());
    }
}
