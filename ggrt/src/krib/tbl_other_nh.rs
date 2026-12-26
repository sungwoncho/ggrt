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

//! Other programs' next hops and groups in the kernel (`ip nexthop`), which
//! their routes can use by id.

use std::collections::HashMap;

use super::kernel::{FibNextHop, FibRoute, FibRouteKind, NextHopGroupId, OtherNextHop};
use super::Weight;

/// Other programs' next hops and groups, by id.
#[derive(Default)]
pub struct OtherNextHopTable(HashMap<NextHopGroupId, OtherNextHop>);

impl OtherNextHopTable {
    pub fn new(nhs: Vec<(NextHopGroupId, OtherNextHop)>) -> Self {
        OtherNextHopTable(nhs.into_iter().collect())
    }

    pub fn set(&mut self, id: NextHopGroupId, nh: OtherNextHop) {
        self.0.insert(id, nh);
    }

    pub fn remove(&mut self, id: NextHopGroupId) {
        self.0.remove(&id);
    }

    /// Whether `group` is a group with the next hop `nh`.
    pub fn has_member(&self, group: NextHopGroupId, nh: NextHopGroupId) -> bool {
        match self.0.get(&group) {
            Some(OtherNextHop::Group(members)) => members.iter().any(|(member, _)| *member == nh),
            _ => false,
        }
    }

    /// Fills in the next hops of another program's route that the kernel lists
    /// by id only.
    pub fn fill_in(&self, route: &mut FibRoute) {
        if route.ours || route.kind != FibRouteKind::Unicast || !route.nhs.is_empty() {
            return;
        }
        if let Some(id) = route.nh_group {
            (route.kind, route.nhs) = self.look_up(id);
        }
    }

    /// What a route that uses a next hop or group does with traffic. No next
    /// hops if there is none we can use.
    pub fn look_up(&self, id: NextHopGroupId) -> (FibRouteKind, Vec<FibNextHop>) {
        let one = [(id, Weight::ONE)];
        let members = match self.0.get(&id) {
            Some(OtherNextHop::Group(members)) => members.as_slice(),
            _ => &one,
        };
        let mut nhs = Vec::with_capacity(members.len());
        for (member, weight) in members {
            match self.0.get(member) {
                Some(OtherNextHop::Via(via)) => nhs.push(FibNextHop {
                    via: *via,
                    weight: *weight,
                }),
                // Always the only one in its group.
                Some(OtherNextHop::Blackhole) => return (FibRouteKind::Blackhole, Vec::new()),
                Some(OtherNextHop::Unusable | OtherNextHop::Group(_)) | None => {}
            }
        }
        (FibRouteKind::Unicast, nhs)
    }
}
