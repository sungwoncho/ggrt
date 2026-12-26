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

//! The next hop groups in use, the routes of each, and its group in the kernel. Also
//! what changed in them, for `NhGroupManager`.

use std::collections::{HashMap, HashSet};
use std::mem;
use std::sync::Arc;

use super::kernel::{KernelError, NhGroupId};
use super::nh::{GroupEvent, GroupState};
use super::tbl_route::{NhGroup, RouteCount};
use crate::net::IpNetwork;

/// IPv4 routes point to a group once it has 1 in this many of them. When a link
/// goes down, Linux walks its whole IPv4 table for each group they point to.
const LARGE_GROUP_SHARE: usize = 16;
/// They stop once it has fewer than 1 in this many. The gap avoids rewriting
/// them back and forth.
const SMALL_GROUP_SHARE: usize = 32;

#[derive(Default)]
struct GroupEntry {
    /// Prefixes of its routes.
    routes: HashSet<IpNetwork>,
    ipv4_count: usize,
    state: GroupState,
}

impl GroupEntry {
    /// The id of its group in the kernel. None if it has none.
    fn assigned_id(&self) -> Option<NhGroupId> {
        match self.state {
            GroupState::Assigned(id) => Some(id),
            GroupState::Unassigned | GroupState::Refused(_) => None,
        }
    }
}

/// The IPv4 routes of a group in the kernel.
#[derive(Default)]
struct Ipv4Share {
    /// How many the groups that share it have.
    count: usize,
    /// Large enough for them to point to it. Otherwise they have their own
    /// gateways.
    large: bool,
    /// Stale ones point to it. It stays large until the protocols have converged.
    stale: bool,
}

impl Ipv4Share {
    /// Whether it should be large, with `total` IPv4 routes in the whole table.
    fn should_be_large(&self, total: usize) -> bool {
        let share = if self.large {
            SMALL_GROUP_SHARE
        } else {
            LARGE_GROUP_SHARE
        };
        self.stale || self.count.saturating_mul(share) >= total
    }
}

fn is_ipv4(prefix: &IpNetwork) -> bool {
    matches!(prefix, IpNetwork::V4(_))
}

/// Every group in use.
#[derive(Default)]
pub struct GroupTable {
    groups: HashMap<Arc<NhGroup>, GroupEntry>,
    /// Groups that are new or resolve differently.
    changed: HashSet<Arc<NhGroup>>,
    /// Other changes: groups that were removed, used or unused.
    events: Vec<GroupEvent>,
    /// How many of our routes in the kernel use each group there.
    route_count_by_id: HashMap<NhGroupId, usize>,
    /// Groups in the kernel that IPv4 routes have or point to.
    ipv4_shares: HashMap<NhGroupId, Ipv4Share>,
    /// Those that got more IPv4 routes since `resize`.
    grown: HashSet<NhGroupId>,
    /// How many IPv4 routes there were when `resize` last compared all groups with
    /// that.
    compared_with: usize,
}

impl GroupTable {
    /// The group in use that equals `group`.
    pub fn get(&self, group: &NhGroup) -> Option<&Arc<NhGroup>> {
        self.groups.get_key_value(group).map(|(in_use, _)| in_use)
    }

    pub fn insert(&mut self, group: Arc<NhGroup>) {
        self.groups.insert(group, GroupEntry::default());
    }

    pub fn add_route(&mut self, group: &Arc<NhGroup>, prefix: IpNetwork) {
        let Some(entry) = self.groups.get_mut(group) else {
            return;
        };
        if entry.routes.insert(prefix) && is_ipv4(&prefix) {
            entry.ipv4_count += 1;
            if let Some(id) = entry.assigned_id() {
                self.add_to_share(id, 1);
            }
        }
    }

    /// Returns true if that was the last route, and the group is gone.
    pub fn remove_route(&mut self, group: &Arc<NhGroup>, prefix: &IpNetwork) -> bool {
        let Some(entry) = self.groups.get_mut(group) else {
            return false;
        };
        let removed = entry.routes.remove(prefix);
        let is_last = entry.routes.is_empty();
        if removed && is_ipv4(prefix) {
            entry.ipv4_count -= 1;
            if let Some(id) = entry.assigned_id() {
                self.remove_from_share(id, 1);
            }
        }
        if is_last {
            self.groups.remove(group);
        }
        is_last
    }

    /// Prefixes of the group's routes.
    pub fn routes(&self, group: &NhGroup) -> impl Iterator<Item = &IpNetwork> {
        let entry = self.groups.get(group).into_iter();
        entry.flat_map(|entry| &entry.routes)
    }

    /// How many routes the group has.
    pub fn route_count(&self, group: &NhGroup) -> RouteCount {
        let mut route_count = RouteCount::default();
        for prefix in self.routes(group) {
            route_count.inc(prefix);
        }
        route_count
    }

    pub fn set_state(&mut self, group: &NhGroup, state: GroupState) {
        let Some(entry) = self.groups.get_mut(group) else {
            return;
        };
        let before = entry.assigned_id();
        entry.state = state;
        let after = entry.assigned_id();
        let ipv4_count = entry.ipv4_count;
        if before == after {
            return;
        }
        if let Some(id) = before {
            self.remove_from_share(id, ipv4_count);
        }
        if let Some(id) = after {
            self.add_to_share(id, ipv4_count);
        }
    }

    /// The id of its group in the kernel. None if it has none.
    pub fn assigned_id(&self, group: &NhGroup) -> Option<NhGroupId> {
        self.groups.get(group)?.assigned_id()
    }

    fn add_to_share(&mut self, id: NhGroupId, count: usize) {
        if count > 0 {
            self.ipv4_shares.entry(id).or_default().count += count;
            self.grown.insert(id);
        }
    }

    fn remove_from_share(&mut self, id: NhGroupId, count: usize) {
        if let Some(share) = self.ipv4_shares.get_mut(&id) {
            share.count -= count;
            if share.count == 0 && !share.stale {
                self.ipv4_shares.remove(&id);
            }
        }
    }

    /// Stale IPv4 routes point to the group with this id.
    pub fn add_stale(&mut self, id: NhGroupId) {
        let share = self.ipv4_shares.entry(id).or_default();
        share.large = true;
        share.stale = true;
    }

    /// Treats the groups of stale routes like all others.
    pub fn release_stale(&mut self) {
        self.ipv4_shares.retain(|_, share| {
            share.stale = false;
            share.count > 0
        });
        // Compare all groups at the next `resize`: they can be small now.
        self.compared_with = 0;
    }

    /// Whether a route for `prefix` with this group points to it. Otherwise it has
    /// its own gateways.
    pub fn points_to(&self, prefix: &IpNetwork, id: NhGroupId) -> bool {
        !is_ipv4(prefix) || self.ipv4_shares.get(&id).is_some_and(|share| share.large)
    }

    /// Finds the groups in the kernel that became large or small, with `total` IPv4
    /// routes in the whole table. Returns the prefixes of their IPv4 routes, which
    /// have to be written.
    pub fn resize(&mut self, total: usize) -> Vec<IpNetwork> {
        let grown = mem::take(&mut self.grown);
        let became_large = grown
            .iter()
            .filter_map(|id| self.ipv4_shares.get(id))
            .any(|share| !share.large && share.should_be_large(total));
        // Comparing all of them for each batch of routes would be slow.
        let table_changed = total.abs_diff(self.compared_with) > self.compared_with / 8;
        if !became_large && !table_changed {
            return Vec::new();
        }
        self.compared_with = total;
        let mut resized = HashSet::new();
        for (id, share) in &mut self.ipv4_shares {
            let large = share.should_be_large(total);
            if large != share.large {
                share.large = large;
                resized.insert(*id);
            }
        }
        if resized.is_empty() {
            return Vec::new();
        }
        let is_resized = |entry: &&GroupEntry| {
            let id = entry.assigned_id();
            id.is_some_and(|id| resized.contains(&id))
        };
        let entries = self.groups.values().filter(is_resized);
        let prefixes = entries.flat_map(|entry| &entry.routes);
        prefixes.filter(|prefix| is_ipv4(prefix)).copied().collect()
    }

    /// Why the kernel refused the group.
    pub fn error(&self, group: &NhGroup) -> Option<&KernelError> {
        match &self.groups.get(group)?.state {
            GroupState::Refused(err) => Some(err),
            GroupState::Unassigned | GroupState::Assigned(_) => None,
        }
    }

    /// The group is new or resolves differently.
    pub fn mark_changed(&mut self, group: Arc<NhGroup>) {
        self.changed.insert(group);
    }

    /// The group is no longer in use.
    pub fn mark_removed(&mut self, group: Arc<NhGroup>) {
        self.changed.remove(&group);
        self.events.push(GroupEvent::Removed(group));
    }

    /// One more route in the kernel uses the group with this id.
    pub fn mark_used(&mut self, id: NhGroupId) {
        let route_count = self.route_count_by_id.entry(id).or_default();
        *route_count += 1;
        if *route_count == 1 {
            self.events.push(GroupEvent::Used(id));
        }
    }

    /// One less route in the kernel uses the group with this id.
    pub fn mark_unused(&mut self, id: NhGroupId) {
        let Some(route_count) = self.route_count_by_id.get_mut(&id) else {
            return;
        };
        *route_count -= 1;
        if *route_count == 0 {
            self.route_count_by_id.remove(&id);
            self.events.push(GroupEvent::Unused(id));
        }
    }

    /// Whether there are changes to take.
    pub fn has_changes(&self) -> bool {
        !self.changed.is_empty() || !self.events.is_empty()
    }

    pub fn take_changed(&mut self) -> HashSet<Arc<NhGroup>> {
        mem::take(&mut self.changed)
    }

    pub fn take_events(&mut self) -> Vec<GroupEvent> {
        mem::take(&mut self.events)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = (&Arc<NhGroup>, &HashSet<IpNetwork>)> {
        self.groups
            .iter()
            .map(|(group, entry)| (group, &entry.routes))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::krib::{Nh, Weight};

    fn nh_group(gateway: &str) -> Arc<NhGroup> {
        Arc::new(NhGroup {
            nhs: BTreeMap::from([(Nh::Direct(gateway.parse().unwrap()), Weight::ONE)]),
        })
    }

    #[test]
    fn test_group_routes_and_state() {
        let mut groups = GroupTable::default();
        let group = nh_group("192.0.2.1");
        let prefixes: [IpNetwork; 2] = ["10.0.0.0/24", "2001:db8::/48"].map(|p| p.parse().unwrap());
        groups.insert(Arc::clone(&group));
        for prefix in prefixes {
            groups.add_route(&group, prefix);
        }

        // An equal group finds the one in use.
        let in_use = groups.get(&nh_group("192.0.2.1")).unwrap();
        assert!(Arc::ptr_eq(in_use, &group));
        assert!(groups.get(&nh_group("192.0.2.2")).is_none());

        // (state, id, error)
        let id = NhGroupId::new(10).unwrap();
        let refused = KernelError::Unreachable;
        let states = [
            (GroupState::Assigned(id), Some(id), None),
            (GroupState::Refused(refused.clone()), None, Some(&refused)),
            (GroupState::Unassigned, None, None),
        ];
        for (state, assigned_id, error) in states {
            groups.set_state(&group, state.clone());
            assert_eq!(groups.assigned_id(&group), assigned_id, "{:?}", state);
            assert_eq!(groups.error(&group), error, "{:?}", state);
        }

        assert_eq!(groups.route_count(&group), RouteCount { ipv4: 1, ipv6: 1 });

        // Gone with its last route.
        assert!(!groups.remove_route(&group, &prefixes[0]));
        assert!(groups.routes(&group).eq([&prefixes[1]]));
        assert!(groups.remove_route(&group, &prefixes[1]));
        assert!(groups.get(&group).is_none());
        assert!(!groups.remove_route(&group, &prefixes[1]));
    }

    #[test]
    fn test_group_changes() {
        let mut groups = GroupTable::default();
        let (kept, removed) = (nh_group("192.0.2.1"), nh_group("192.0.2.2"));
        assert!(!groups.has_changes());

        // A removed group is no longer a changed one.
        groups.mark_changed(Arc::clone(&kept));
        groups.mark_changed(Arc::clone(&removed));
        groups.mark_removed(Arc::clone(&removed));
        assert!(groups.has_changes());
        assert_eq!(groups.take_changed(), HashSet::from([kept]));
        assert!(groups.has_changes());
        let events = groups.take_events();
        assert!(
            matches!(&events[..], [GroupEvent::Removed(group)] if *group == removed),
            "{:?}",
            events
        );
        assert!(!groups.has_changes());

        // Only the first and last route in the kernel make an event.
        let id = NhGroupId::new(10).unwrap();
        groups.mark_used(id);
        groups.mark_used(id);
        let events = groups.take_events();
        assert!(
            matches!(events[..], [GroupEvent::Used(used)] if used == id),
            "{:?}",
            events
        );
        groups.mark_unused(id);
        assert!(!groups.has_changes());
        groups.mark_unused(id);
        groups.mark_unused(id);
        let events = groups.take_events();
        assert!(
            matches!(events[..], [GroupEvent::Unused(unused)] if unused == id),
            "{:?}",
            events
        );
    }
}
