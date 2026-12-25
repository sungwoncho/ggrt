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

//! What Linux does to routes without an event. Also used by the in-memory kernel.

use super::kernel::AddrChange::{Ipv4Added, NoIpv4Left};
use super::kernel::IfaceChange::{self, Addr, Link};
use super::kernel::LinkChange::{CarrierDown, CarrierUp, Deleted, Down, Up};
use super::kernel::{LinkChange, NextHopObjectId, NextHopOutcome};
use crate::net::IpNetwork::{self, V4, V6};

pub(super) fn nh_outcome(
    iface_change: IfaceChange,
    prefix: &IpNetwork,
    nh_id: Option<NextHopObjectId>,
) -> NextHopOutcome {
    match (iface_change, prefix, nh_id) {
        (Link(Down | CarrierDown | Deleted), _, Some(_)) => NextHopOutcome::Removed,
        (_, _, Some(_)) => NextHopOutcome::None,
        (Link(Down), _, None) => NextHopOutcome::MarkedDead,
        (Link(Up), _, None) => NextHopOutcome::MarkedLive,
        (Link(CarrierDown), _, None) => NextHopOutcome::LostCarrier,
        (Link(CarrierUp), _, None) => NextHopOutcome::GotCarrier,
        (Link(Deleted), V4(_), None) => NextHopOutcome::RouteDeleted,
        (Link(Deleted), V6(_), None) => NextHopOutcome::Removed,
        (Addr(NoIpv4Left), V4(_), None) => NextHopOutcome::MarkedDead,
        (Addr(Ipv4Added), V4(_), None) => NextHopOutcome::MarkedLive,
        (Link(LinkChange::Other) | Addr(_), _, None) => NextHopOutcome::None,
    }
}
