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

//! Types for next hops and groups that both managers use.

use std::net::IpAddr;
use std::sync::Arc;

use super::kernel::{KernelError, NhGroupId};
use super::resolve::Gateways;
use super::tbl_route::{NhGroup, RouteCount};
use super::IntendedNh;

/// How we write a route's next hops, depending on the kernel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NhMode {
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
    pub fn gateway_addrs(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.gateways.keys().map(|gateway| gateway.addr)
    }

    /// For a route with its own gateways.
    pub fn into_nhs(self) -> Vec<IntendedNh> {
        let gateways = self.gateways.into_iter();
        gateways
            .map(|(gateway, weight)| IntendedNh { gateway, weight })
            .collect()
    }
}

/// Which group in the kernel a group shares, if any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum GroupState {
    /// New, or nothing in it resolves.
    #[default]
    Unassigned,
    /// Shares the intended group with this id. The kernel may still have that one
    /// with other gateways.
    Assigned(NhGroupId),
    /// The kernel refused it.
    Refused(KernelError),
}

/// How routes in the kernel use a next hop group there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GroupUse {
    pub id: NhGroupId,
    /// The group the routes were written for. None if we don't know, like for stale
    /// routes.
    pub group: Option<Arc<NhGroup>>,
}

/// What changed in the routes, for `NhGroupManager`.
#[derive(Debug)]
pub enum GroupEvent {
    /// The group is new or resolves differently.
    Resolved {
        group: Arc<NhGroup>,
        /// None if nothing in it resolves.
        resolved: Option<ResolvedGroup>,
        /// How many routes it has.
        route_count: RouteCount,
    },
    /// The group is no longer in use.
    Removed(Arc<NhGroup>),
    /// A route in the kernel has this use.
    Used(GroupUse),
    /// No route in the kernel has this use anymore.
    Unused(GroupUse),
}

/// The new state of a group, for its routes.
#[derive(Debug, PartialEq, Eq)]
pub struct GroupStateChange {
    pub group: Arc<NhGroup>,
    pub state: GroupState,
}

/// A group that is gone from the kernel. The kernel deleted its routes too.
#[derive(Debug, PartialEq, Eq)]
pub struct LostGroup {
    pub id: NhGroupId,
    /// The groups that shared it.
    pub groups: Vec<Arc<NhGroup>>,
    /// Stale routes may have used it.
    pub stale: bool,
}
