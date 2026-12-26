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

//! The next hop groups in use, the routes of each, and the groups we have in
//! the kernel.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::mem;
use std::sync::Arc;

use super::kernel::{KernelError, NextHopGroupId};
use super::resolve::Gateways;
use super::tbl_route::NextHopGroup;
use super::KernelNextHop;
use crate::net::IpNetwork;

/// How we write a route's next hops, depending on the kernel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NextHopMode {
    /// Routes point to a next hop group in the kernel. One write to the group
    /// moves them all.
    Group,
    /// Each route has its own gateways, for a kernel without next hop groups.
    #[default]
    Inline,
}

/// What a next hop group resolves to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedGroup {
    pub gateways: Gateways,
}

impl ResolvedGroup {
    /// For a route with its own gateways.
    pub fn into_nhs(self) -> Vec<KernelNextHop> {
        let gateways = self.gateways.into_iter();
        gateways
            .map(|(gateway, weight)| KernelNextHop { gateway, weight })
            .collect()
    }
}

/// A group to write to the kernel.
#[derive(Debug)]
pub enum GroupWrite {
    /// A new one, which these groups share.
    Create {
        resolved: ResolvedGroup,
        groups: Vec<Arc<NextHopGroup>>,
    },
    Replace {
        id: NextHopGroupId,
        resolved: ResolvedGroup,
    },
}

/// What follows from groups that are new or resolve differently.
#[derive(Default)]
pub struct GroupChanges {
    pub writes: Vec<GroupWrite>,
    /// Groups that now use another installed one, or none: their routes have to
    /// be written.
    pub moved: Vec<Arc<NextHopGroup>>,
    /// Prefixes to write before the groups in `waiting` can be replaced.
    pub write_first: Vec<IpNetwork>,
}

/// By installed group, prefixes of our routes in the kernel that use it, but have
/// to use another group or go.
pub type OutdatedRoutes = HashMap<NextHopGroupId, Vec<IpNetwork>>;

#[derive(Default)]
struct GroupEntry {
    /// Prefixes of its routes.
    routes: HashSet<IpNetwork>,
    state: GroupState,
}

/// Whether the kernel has a group.
#[derive(Default)]
enum GroupState {
    /// Not written yet, or nothing in it resolves.
    #[default]
    NotInstalled,
    Installed(NextHopGroupId),
    /// The kernel refused it.
    Refused(KernelError),
}

/// A group in the kernel, shared by groups that resolve to the same.
struct InstalledGroup {
    /// As last written.
    resolved: ResolvedGroup,
    /// The groups that share it. Without any, it is deleted once no route uses
    /// it.
    groups: HashSet<Arc<NextHopGroup>>,
    /// How many of our routes in the kernel use it.
    installed_routes: usize,
}

/// Every group in use. If the kernel supports groups, each is also installed
/// there, and its routes point to it.
#[derive(Default)]
pub struct GroupTable {
    groups: HashMap<Arc<NextHopGroup>, GroupEntry>,
    mode: NextHopMode,
    installed: HashMap<NextHopGroupId, InstalledGroup>,
    /// The installed groups in use, by what they resolve to. Several can
    /// have the same: we don't merge them, as that would rewrite routes.
    by_resolved: HashMap<ResolvedGroup, Vec<NextHopGroupId>>,
    /// Groups that are new or resolve differently.
    changed: HashSet<Arc<NextHopGroup>>,
    /// Installed groups to replace once all routes that have to leave them did.
    waiting: HashSet<NextHopGroupId>,
    /// Installed groups that nothing uses anymore.
    to_delete: Vec<NextHopGroupId>,
}

impl GroupTable {
    pub fn new(mode: NextHopMode) -> Self {
        GroupTable {
            mode,
            ..Self::default()
        }
    }

    pub fn mode(&self) -> NextHopMode {
        self.mode
    }

    /// The group in use that equals `group`.
    pub fn get(&self, group: &NextHopGroup) -> Option<&Arc<NextHopGroup>> {
        self.groups.get_key_value(group).map(|(in_use, _)| in_use)
    }

    pub fn insert(&mut self, group: Arc<NextHopGroup>) {
        self.groups
            .insert(Arc::clone(&group), GroupEntry::default());
        // Inline, only its routes are written, and they are new too.
        if self.mode == NextHopMode::Group {
            self.changed.insert(group);
        }
    }

    pub fn add_route(&mut self, group: &Arc<NextHopGroup>, prefix: IpNetwork) {
        if let Some(entry) = self.groups.get_mut(group) {
            entry.routes.insert(prefix);
        }
    }

    /// Returns true if that was the last route, and the group is gone.
    pub fn remove_route(&mut self, group: &Arc<NextHopGroup>, prefix: &IpNetwork) -> bool {
        let Some(entry) = self.groups.get_mut(group) else {
            return false;
        };
        entry.routes.remove(prefix);
        if !entry.routes.is_empty() {
            return false;
        }
        self.leave_installed(group);
        self.groups.remove(group);
        self.changed.remove(group);
        true
    }

    /// Prefixes of the group's routes.
    pub fn routes(&self, group: &NextHopGroup) -> impl Iterator<Item = &IpNetwork> {
        let entry = self.groups.get(group);
        entry.into_iter().flat_map(|entry| &entry.routes)
    }

    /// The group resolves differently: it or its routes have to be written.
    pub fn set_changed(&mut self, group: &Arc<NextHopGroup>) {
        self.changed.insert(Arc::clone(group));
    }

    pub fn has_changed(&self) -> bool {
        !self.changed.is_empty()
    }

    /// Whether there are groups to write or delete.
    pub fn has_work(&self) -> bool {
        self.has_changed() || !self.waiting.is_empty() || !self.to_delete.is_empty()
    }

    /// Handles the groups that wait to be replaced again: those that share them
    /// count as changed. Returns false if none waits.
    pub fn retry_waiting(&mut self) -> bool {
        let waiting = mem::take(&mut self.waiting);
        for id in &waiting {
            if let Some(shared) = self.installed.get(id) {
                self.changed.extend(shared.groups.iter().cloned());
            }
        }
        !waiting.is_empty()
    }

    /// Finds an installed group for up to `max` groups in `changed`, and for
    /// those that share one with them. `resolve` tells what a group resolves to
    /// now, if anything.
    ///
    /// If all groups that share one move, we replace it: one write moves all
    /// routes. If some stay, the others leave it. If they move apart, those with
    /// the most routes keep it, and we replace it after the routes of the others
    /// left it: until then they would go through a gateway that isn't theirs.
    /// `outdated_routes` finds routes that still have to leave.
    ///
    /// Inline, there are no groups to write, only the routes of all that changed.
    pub fn take_changed(
        &mut self,
        max: usize,
        resolve: impl Fn(&NextHopGroup) -> Option<ResolvedGroup>,
        outdated_routes: impl Fn(&Self) -> OutdatedRoutes,
    ) -> GroupChanges {
        let mut changes = GroupChanges::default();
        if self.mode == NextHopMode::Inline {
            changes.moved = mem::take(&mut self.changed).into_iter().collect();
            return changes;
        }
        // Read only if we replace a group, as it goes through all changed routes.
        let mut outdated: Option<OutdatedRoutes> = None;
        // Groups that aren't installed, and what they resolve to.
        let mut homeless = Vec::new();
        let groups: Vec<_> = self.changed.iter().take(max).cloned().collect();
        for group in groups {
            // Handled already, with another group it shares one with.
            if !self.changed.remove(&group) {
                continue;
            }
            let id = self.installed_id(&group);
            let Some((id, shared)) = id.and_then(|id| Some((id, self.installed.get(&id)?))) else {
                homeless.push((resolve(&group), group));
                continue;
            };
            let current = shared.resolved.clone();
            let members: Vec<_> = shared
                .groups
                .iter()
                .map(|member| (resolve(member), Arc::clone(member)))
                .collect();
            for (_, member) in &members {
                self.changed.remove(member);
            }
            self.waiting.remove(&id);
            let mut kept = current.clone();
            if !members
                .iter()
                .any(|(resolved, _)| resolved.as_ref() == Some(&current))
            {
                if let Some(new) = self.most_routes(&members) {
                    kept = new.clone();
                    let move_apart = members
                        .iter()
                        .any(|(resolved, _)| resolved.as_ref() != Some(&new));
                    let outdated = outdated.get_or_insert_with(|| outdated_routes(self));
                    let to_leave = outdated.remove(&id).unwrap_or_default();
                    if move_apart || !to_leave.is_empty() {
                        self.waiting.insert(id);
                        changes.write_first.extend(to_leave);
                    } else {
                        self.set_resolved(id, new.clone());
                        let replace = GroupWrite::Replace { id, resolved: new };
                        changes.writes.push(replace);
                    }
                }
            }
            for (resolved, group) in members {
                if resolved.as_ref() != Some(&kept) {
                    self.leave_installed(&group);
                    homeless.push((resolved, group));
                }
            }
        }

        let mut new_groups: HashMap<ResolvedGroup, Vec<Arc<NextHopGroup>>> = HashMap::new();
        for (resolved, group) in homeless {
            let Some(resolved) = resolved else {
                self.set_state(&group, GroupState::NotInstalled);
                changes.moved.push(group);
                continue;
            };
            // One that waits will soon resolve to something else.
            let ids = self.by_resolved.get(&resolved).into_iter().flatten();
            let id = ids.copied().find(|id| !self.waiting.contains(id));
            match id {
                Some(id) => {
                    self.join_installed(&group, id);
                    changes.moved.push(group);
                }
                None => new_groups.entry(resolved).or_default().push(group),
            }
        }
        let created = new_groups.into_iter();
        let creates = created.map(|(resolved, groups)| GroupWrite::Create { resolved, groups });
        changes.writes.extend(creates);
        changes
    }

    /// Of what these groups resolve to, the one with the most routes.
    fn most_routes(
        &self,
        members: &[(Option<ResolvedGroup>, Arc<NextHopGroup>)],
    ) -> Option<ResolvedGroup> {
        let mut routes: HashMap<&ResolvedGroup, usize> = HashMap::new();
        for (resolved, group) in members {
            if let Some(resolved) = resolved {
                *routes.entry(resolved).or_default() += self.routes(group).count();
            }
        }
        let (resolved, _) = routes.into_iter().max_by_key(|(_, count)| *count)?;
        Some(resolved.clone())
    }

    /// The kernel wrote a group, or refused it. Returns the groups that use
    /// it, or that failed with it: their routes may have to be written.
    pub fn written(
        &mut self,
        write: GroupWrite,
        result: Result<NextHopGroupId, KernelError>,
    ) -> Vec<Arc<NextHopGroup>> {
        match result {
            Ok(id) => {
                if let GroupWrite::Create { resolved, groups } = write {
                    if let Entry::Vacant(entry) = self.installed.entry(id) {
                        entry.insert(InstalledGroup {
                            resolved: resolved.clone(),
                            groups: HashSet::new(),
                            installed_routes: 0,
                        });
                        self.by_resolved.entry(resolved).or_default().push(id);
                    }
                    for group in &groups {
                        self.join_installed(group, id);
                    }
                }
                self.sharing(id)
            }
            Err(err) => {
                let mut failed = match write {
                    GroupWrite::Create { groups, .. } => groups,
                    GroupWrite::Replace { id, .. } => self.sharing(id),
                };
                // The others' routes failed already.
                failed.retain(|group| self.error(group) != Some(&err));
                for group in &failed {
                    self.leave_installed(group);
                    self.set_state(group, GroupState::Refused(err.clone()));
                }
                failed
            }
        }
    }

    /// The groups that share an installed one.
    fn sharing(&self, id: NextHopGroupId) -> Vec<Arc<NextHopGroup>> {
        let shared = self.installed.get(&id).into_iter();
        let groups = shared.flat_map(|shared| &shared.groups);
        groups.cloned().collect()
    }

    /// The kernel's id of the group. None if it isn't installed.
    pub fn installed_id(&self, group: &NextHopGroup) -> Option<NextHopGroupId> {
        match self.groups.get(group)?.state {
            GroupState::Installed(id) => Some(id),
            GroupState::NotInstalled | GroupState::Refused(_) => None,
        }
    }

    /// Why the kernel refused the group.
    pub fn error(&self, group: &NextHopGroup) -> Option<&KernelError> {
        match &self.groups.get(group)?.state {
            GroupState::Refused(err) => Some(err),
            GroupState::NotInstalled | GroupState::Installed(_) => None,
        }
    }

    fn set_state(&mut self, group: &NextHopGroup, state: GroupState) {
        if let Some(entry) = self.groups.get_mut(group) {
            entry.state = state;
        }
    }

    fn join_installed(&mut self, group: &Arc<NextHopGroup>, id: NextHopGroupId) {
        let entry = self.groups.get_mut(group);
        if let (Some(entry), Some(shared)) = (entry, self.installed.get_mut(&id)) {
            entry.state = GroupState::Installed(id);
            shared.groups.insert(Arc::clone(group));
        }
    }

    /// The group no longer shares the installed one.
    fn leave_installed(&mut self, group: &Arc<NextHopGroup>) {
        let Some(id) = self.installed_id(group) else {
            return;
        };
        self.set_state(group, GroupState::NotInstalled);
        let Some(shared) = self.installed.get_mut(&id) else {
            return;
        };
        shared.groups.remove(group);
        if shared.groups.is_empty() {
            let resolved = shared.resolved.clone();
            self.remove_from_resolved(&resolved, id);
            self.delete_if_unused(id);
        }
    }

    fn set_resolved(&mut self, id: NextHopGroupId, resolved: ResolvedGroup) {
        let Some(shared) = self.installed.get_mut(&id) else {
            return;
        };
        let old = mem::replace(&mut shared.resolved, resolved.clone());
        self.remove_from_resolved(&old, id);
        self.by_resolved.entry(resolved).or_default().push(id);
    }

    fn remove_from_resolved(&mut self, resolved: &ResolvedGroup, id: NextHopGroupId) {
        if let Some(ids) = self.by_resolved.get_mut(resolved) {
            ids.retain(|existing| *existing != id);
            if ids.is_empty() {
                self.by_resolved.remove(resolved);
            }
        }
    }

    /// A route in the kernel uses this group now.
    pub fn inc_routes(&mut self, id: NextHopGroupId) {
        if let Some(shared) = self.installed.get_mut(&id) {
            shared.installed_routes += 1;
        }
    }

    /// A route in the kernel no longer uses this group. After the last one, the
    /// group is deleted, unless it is still in use.
    pub fn dec_routes(&mut self, id: NextHopGroupId) {
        if let Some(shared) = self.installed.get_mut(&id) {
            shared.installed_routes = shared.installed_routes.saturating_sub(1);
            self.delete_if_unused(id);
        }
    }

    fn delete_if_unused(&mut self, id: NextHopGroupId) {
        let unused = self
            .installed
            .get(&id)
            .is_some_and(|shared| shared.groups.is_empty() && shared.installed_routes == 0);
        if unused {
            self.installed.remove(&id);
            self.to_delete.push(id);
        }
    }

    pub fn take_to_delete(&mut self) -> Vec<NextHopGroupId> {
        mem::take(&mut self.to_delete)
    }

    /// Compares the installed groups with a fresh read of them. Those that are
    /// missing, different or refused have to be written. Returns the missing
    /// ones with the groups that shared them: the kernel deleted their routes
    /// too.
    pub fn check_installed(
        &mut self,
        in_kernel: &HashMap<NextHopGroupId, ResolvedGroup>,
    ) -> Vec<(NextHopGroupId, Vec<Arc<NextHopGroup>>)> {
        let refused = self
            .groups
            .iter()
            .filter(|(_, entry)| matches!(entry.state, GroupState::Refused(_)));
        self.changed
            .extend(refused.map(|(group, _)| Arc::clone(group)));

        let mut missing = Vec::new();
        let ids: Vec<NextHopGroupId> = self.installed.keys().copied().collect();
        for id in ids {
            let Some(shared) = self.installed.get(&id) else {
                continue;
            };
            let Some(resolved) = in_kernel.get(&id) else {
                let groups = self.sharing(id);
                for group in &groups {
                    self.set_state(group, GroupState::NotInstalled);
                }
                self.changed.extend(groups.iter().cloned());
                if let Some(shared) = self.installed.remove(&id) {
                    self.remove_from_resolved(&shared.resolved, id);
                }
                missing.push((id, groups));
                continue;
            };
            if *resolved != shared.resolved && !shared.groups.is_empty() {
                self.changed.extend(shared.groups.iter().cloned());
                self.set_resolved(id, resolved.clone());
            }
        }
        missing
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = (&Arc<NextHopGroup>, &HashSet<IpNetwork>)> {
        self.groups
            .iter()
            .map(|(group, entry)| (group, &entry.routes))
    }
}
