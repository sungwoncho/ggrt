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
use super::{IntendedNh, RouteFamilies};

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

    pub fn has_ipv4_gateway(&self) -> bool {
        self.gateway_addrs().any(|addr| addr.is_ipv4())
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

/// What changed in the routes, for `NhGroupManager`.
#[derive(Debug, PartialEq, Eq)]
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
    /// Routes of these families in the kernel use this group.
    Used(NhGroupId, RouteFamilies),
    /// No route in the kernel uses this group anymore.
    Unused(NhGroupId),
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
