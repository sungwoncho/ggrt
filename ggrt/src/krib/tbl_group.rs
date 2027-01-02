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

#[derive(Default)]
struct GroupEntry {
    /// Prefixes of its routes.
    routes: HashSet<IpNetwork>,
    state: GroupState,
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
    route_count_by_id: HashMap<NhGroupId, RouteCount>,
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
        if let Some(entry) = self.groups.get_mut(group) {
            entry.routes.insert(prefix);
        }
    }

    /// Returns true if that was the last route, and the group is gone.
    pub fn remove_route(&mut self, group: &Arc<NhGroup>, prefix: &IpNetwork) -> bool {
        let Some(entry) = self.groups.get_mut(group) else {
            return false;
        };
        entry.routes.remove(prefix);
        if !entry.routes.is_empty() {
            return false;
        }
        self.groups.remove(group);
        true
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
        if let Some(entry) = self.groups.get_mut(group) {
            entry.state = state;
        }
    }

    /// The id of its group in the kernel. None if it has none.
    pub fn assigned_id(&self, group: &NhGroup) -> Option<NhGroupId> {
        match self.groups.get(group)?.state {
            GroupState::Assigned(id) => Some(id),
            GroupState::Unassigned | GroupState::Refused(_) => None,
        }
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

    /// Our route for `prefix` in the kernel uses the group with this id now.
    pub fn mark_used(&mut self, id: NhGroupId, prefix: &IpNetwork) {
        let route_count = self.route_count_by_id.entry(id).or_default();
        let before = route_count.families();
        route_count.inc(prefix);
        let families = route_count.families();
        if families != before {
            self.events.push(GroupEvent::Used(id, families));
        }
    }

    /// Our route for `prefix` in the kernel no longer uses the group with this id.
    pub fn mark_unused(&mut self, id: NhGroupId, prefix: &IpNetwork) {
        let Some(route_count) = self.route_count_by_id.get_mut(&id) else {
            return;
        };
        let before = route_count.families();
        route_count.dec(prefix);
        let families = route_count.families();
        if families == before {
            return;
        }
        if families.is_empty() {
            self.route_count_by_id.remove(&id);
            self.events.push(GroupEvent::Unused(id));
        } else {
            self.events.push(GroupEvent::Used(id, families));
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
    use crate::krib::{Nh, RouteFamilies, Weight};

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

        // Only the first and last route of a family in the kernel make an event.
        let id = NhGroupId::new(10).unwrap();
        let ipv4: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let ipv6: IpNetwork = "2001:db8::/48".parse().unwrap();
        let used = |ipv4, ipv6| Some(GroupEvent::Used(id, RouteFamilies { ipv4, ipv6 }));
        // (whether a route starts to use the group, its prefix, event)
        let steps = [
            (true, ipv4, used(true, false)),
            (true, ipv4, None),
            (true, ipv6, used(true, true)),
            (false, ipv4, None),
            (false, ipv4, used(false, true)),
            (false, ipv6, Some(GroupEvent::Unused(id))),
            (false, ipv6, None),
        ];
        for (step, (starts, prefix, expected)) in steps.into_iter().enumerate() {
            if starts {
                groups.mark_used(id, &prefix);
            } else {
                groups.mark_unused(id, &prefix);
            }
            let events = groups.take_events();
            assert_eq!(events, Vec::from_iter(expected), "step {}", step);
        }
    }
}
