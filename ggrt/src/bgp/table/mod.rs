// Copyright 2025 bgpgg Authors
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

//! BGP's route tables (RFC 4271 Section 3.2). This is the single place
//! that dispatches a RouteKey or AfiSafi to its family map.
//! - Rib: one table per family. Each route key holds the paths every peer
//!   sent (Adj-RIB-In) and the paths that passed import policy, best first
//!   (Loc-RIB). AdjRibIn and LocRib are read views of it.
//! - Adj-RIB-Out: the routes sent to each peer, one table per peer.

mod interned;
mod path;
pub mod path_id;
mod rib;
pub mod rib_in;
pub mod rib_loc;
pub mod rib_out;
mod stale;
mod types;

use crate::bgp::wire::bgpls_nlri::LsNlri;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use crate::net::prefix::PrefixMap;
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};
use std::collections::HashMap;

// Re-exports
pub use interned::{Intern, InternTable, Interned};
pub use path::{rank_paths, AcceptedPath, Path, PathAttrs, DEFAULT_LOCAL_PREF};
pub use rib::{Destination, ImportDecision, Rib, RouteDelta};
pub use rib_out::AdjRibOut;
pub(crate) use stale::filter_and_mark_llgr_stale;
pub use types::{split_withdrawals, Route, RouteKey, RoutePath, RouteSource, Withdrawal};

/// Destinations by route key, one map per family. IPv4 and IPv6 keep a
/// prefix trie for subtree lookups.
#[derive(Default)]
pub struct RouteTable {
    ipv4_unicast: PrefixMap<Ipv4Net, Destination>,
    ipv6_unicast: PrefixMap<Ipv6Net, Destination>,
    link_state: HashMap<LsNlri, Destination>,
    link_state_vpn: HashMap<LsNlri, Destination>,
}

/// One value for each family we hold routes for.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct PerFamily<T> {
    pub ipv4_unicast: T,
    pub ipv6_unicast: T,
    /// BGP-LS (SAFI 71).
    pub link_state: T,
    /// BGP-LS-VPN (SAFI 72).
    pub link_state_vpn: T,
}

impl<T> PerFamily<T> {
    /// The value for `afi_safi`. None for a family we don't hold.
    pub fn get(&self, afi_safi: &AfiSafi) -> Option<&T> {
        match (afi_safi.afi, afi_safi.safi) {
            (Afi::Ipv4, Safi::Unicast) => Some(&self.ipv4_unicast),
            (Afi::Ipv6, Safi::Unicast) => Some(&self.ipv6_unicast),
            (Afi::LinkState, Safi::LinkState) => Some(&self.link_state),
            (Afi::LinkState, Safi::LinkStateVpn) => Some(&self.link_state_vpn),
            _ => None,
        }
    }

    /// The value for the family of `key`.
    pub(super) fn of_key(&self, key: &RouteKey) -> &T {
        match key {
            RouteKey::Prefix(IpNetwork::V4(_)) => &self.ipv4_unicast,
            RouteKey::Prefix(IpNetwork::V6(_)) => &self.ipv6_unicast,
            RouteKey::LinkState(nlri) if nlri.is_vpn() => &self.link_state_vpn,
            RouteKey::LinkState(_) => &self.link_state,
        }
    }

    pub(super) fn of_key_mut(&mut self, key: &RouteKey) -> &mut T {
        match key {
            RouteKey::Prefix(IpNetwork::V4(_)) => &mut self.ipv4_unicast,
            RouteKey::Prefix(IpNetwork::V6(_)) => &mut self.ipv6_unicast,
            RouteKey::LinkState(nlri) if nlri.is_vpn() => &mut self.link_state_vpn,
            RouteKey::LinkState(_) => &mut self.link_state,
        }
    }

    /// The values of one family, or all.
    fn select(&self, family: Option<AfiSafi>) -> Vec<&T> {
        match family {
            None => vec![
                &self.ipv4_unicast,
                &self.ipv6_unicast,
                &self.link_state,
                &self.link_state_vpn,
            ],
            Some(afi_safi) => self.get(&afi_safi).into_iter().collect(),
        }
    }
}

impl PerFamily<bool> {
    /// For each family, whether `family` (all when None) includes it.
    pub(super) fn matching(family: Option<AfiSafi>) -> Self {
        let Some(afi_safi) = family else {
            return PerFamily {
                ipv4_unicast: true,
                ipv6_unicast: true,
                link_state: true,
                link_state_vpn: true,
            };
        };
        let pair = (afi_safi.afi, afi_safi.safi);
        PerFamily {
            ipv4_unicast: pair == (Afi::Ipv4, Safi::Unicast),
            ipv6_unicast: pair == (Afi::Ipv6, Safi::Unicast),
            link_state: pair == (Afi::LinkState, Safi::LinkState),
            link_state_vpn: pair == (Afi::LinkState, Safi::LinkStateVpn),
        }
    }
}

impl PerFamily<usize> {
    pub fn total(&self) -> usize {
        self.ipv4_unicast + self.ipv6_unicast + self.link_state + self.link_state_vpn
    }
}

impl RouteTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &RouteKey) -> Option<&Destination> {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.get(net),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.get(net),
            RouteKey::LinkState(nlri) => self.link_state_table(nlri).get(nlri),
        }
    }

    fn get_mut(&mut self, key: &RouteKey) -> Option<&mut Destination> {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.get_mut(net),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.get_mut(net),
            RouteKey::LinkState(nlri) => self.link_state_table_mut(nlri).get_mut(nlri),
        }
    }

    /// The BGP-LS or BGP-LS-VPN map, by whether `nlri` has an RD.
    fn link_state_table(&self, nlri: &LsNlri) -> &HashMap<LsNlri, Destination> {
        if nlri.is_vpn() {
            &self.link_state_vpn
        } else {
            &self.link_state
        }
    }

    fn link_state_table_mut(&mut self, nlri: &LsNlri) -> &mut HashMap<LsNlri, Destination> {
        if nlri.is_vpn() {
            &mut self.link_state_vpn
        } else {
            &mut self.link_state
        }
    }

    pub fn contains_key(&self, key: &RouteKey) -> bool {
        self.get(key).is_some()
    }

    /// The entry at `key`, added with `new` if missing.
    fn entry(&mut self, key: &RouteKey, new: impl FnOnce() -> Destination) -> &mut Destination {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.get_or_insert_with(*net, new),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.get_or_insert_with(*net, new),
            RouteKey::LinkState(nlri) => self
                .link_state_table_mut(nlri)
                .entry((**nlri).clone())
                .or_insert_with(new),
        }
    }

    fn remove(&mut self, key: &RouteKey) -> Option<Destination> {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.remove(net),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.remove(net),
            RouteKey::LinkState(nlri) => self.link_state_table_mut(nlri).remove(nlri),
        }
    }

    /// Entry count across all families.
    pub fn len(&self) -> usize {
        self.family_counts().total()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Entry count per family.
    pub fn family_counts(&self) -> PerFamily<usize> {
        PerFamily {
            ipv4_unicast: self.ipv4_unicast.len(),
            ipv6_unicast: self.ipv6_unicast.len(),
            link_state: self.link_state.len(),
            link_state_vpn: self.link_state_vpn.len(),
        }
    }

    /// Entries of one family, or all.
    pub fn entries(&self, family: Option<AfiSafi>) -> impl Iterator<Item = &Destination> {
        let PerFamily {
            ipv4_unicast: ipv4,
            ipv6_unicast: ipv6,
            link_state,
            link_state_vpn,
        } = PerFamily::matching(family);
        let ipv4_entries = self.ipv4_unicast.iter().filter(move |_| ipv4);
        let ipv6_entries = self.ipv6_unicast.iter().filter(move |_| ipv6);
        let link_state_entries = self.link_state.iter().filter(move |_| link_state);
        let link_state_vpn_entries = self.link_state_vpn.iter().filter(move |_| link_state_vpn);
        ipv4_entries
            .map(|(_, entry)| entry)
            .chain(ipv6_entries.map(|(_, entry)| entry))
            .chain(link_state_entries.map(|(_, entry)| entry))
            .chain(link_state_vpn_entries.map(|(_, entry)| entry))
    }

    /// Keep only the entries of one family, or all, for which `keep`
    /// returns true.
    fn retain(&mut self, family: Option<AfiSafi>, mut keep: impl FnMut(&mut Destination) -> bool) {
        let matching = PerFamily::matching(family);
        if matching.ipv4_unicast {
            self.ipv4_unicast.retain(|_, entry| keep(entry));
        }
        if matching.ipv6_unicast {
            self.ipv6_unicast.retain(|_, entry| keep(entry));
        }
        if matching.link_state {
            self.link_state.retain(|_, entry| keep(entry));
        }
        if matching.link_state_vpn {
            self.link_state_vpn.retain(|_, entry| keep(entry));
        }
    }

    /// Prefixes in the table that are subnets of (or equal to) `prefix`.
    pub fn subtree(&self, prefix: &IpNetwork) -> Vec<IpNetwork> {
        match prefix {
            IpNetwork::V4(v4) => self
                .ipv4_unicast
                .subtree(v4)
                .into_iter()
                .map(|net| IpNetwork::V4(*net))
                .collect(),
            IpNetwork::V6(v6) => self
                .ipv6_unicast
                .subtree(v6)
                .into_iter()
                .map(|net| IpNetwork::V6(*net))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(octet: u8) -> RouteKey {
        RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, octet, 0),
            prefix_length: 24,
        }))
    }

    fn dest(octet: u8) -> Destination {
        Destination {
            key: key(octet),
            received: vec![],
            accepted: vec![],
        }
    }

    #[test]
    fn test_route_table() {
        let v4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let v6 = AfiSafi::new(Afi::Ipv6, Safi::Unicast);
        let mut table = RouteTable::new();
        for octet in 1..=3 {
            table.entry(&key(octet), || dest(octet));
        }
        table.entry(&key(1), || dest(9));
        assert_eq!(
            table.get(&key(1)).map(|dest| dest.key.clone()),
            Some(key(1))
        );
        assert_eq!(table.family_counts().get(&v4), Some(&3));
        assert_eq!(table.entries(Some(v6)).count(), 0);

        table.retain(Some(v4), |dest| dest.key != key(2));
        assert!(!table.contains_key(&key(2)));
        assert!(table.remove(&key(3)).is_some());
        let all = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 16,
        });
        assert_eq!(
            table.subtree(&all),
            vec![IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::new(10, 0, 1, 0),
                prefix_length: 24,
            })]
        );
        assert_eq!(table.len(), 1);
    }
}
