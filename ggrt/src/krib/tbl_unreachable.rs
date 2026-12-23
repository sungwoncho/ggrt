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

//! What the kernel refused as unreachable, by gateway.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use crate::net::IpNetwork;

/// Routes or groups that failed as `Unreachable`.
pub struct UnreachableTable<K> {
    by_gateway: BTreeMap<IpAddr, HashSet<K>>,
    /// The gateways of each key in `by_gateway`.
    gateways: HashMap<K, Vec<IpAddr>>,
}

impl<K> Default for UnreachableTable<K> {
    fn default() -> Self {
        UnreachableTable {
            by_gateway: BTreeMap::new(),
            gateways: HashMap::new(),
        }
    }
}

impl<K: Clone + Eq + Hash> UnreachableTable<K> {
    /// Replaces the gateways of `key`.
    pub fn insert(&mut self, key: K, gateways: Vec<IpAddr>) {
        self.remove(&key);
        for gateway in &gateways {
            let keys = self.by_gateway.entry(*gateway).or_default();
            keys.insert(key.clone());
        }
        self.gateways.insert(key, gateways);
    }

    pub fn remove(&mut self, key: &K) {
        for gateway in self.gateways.remove(key).unwrap_or_default() {
            if let Some(keys) = self.by_gateway.get_mut(&gateway) {
                keys.remove(key);
                if keys.is_empty() {
                    self.by_gateway.remove(&gateway);
                }
            }
        }
    }

    /// Those with a gateway inside `network`.
    pub fn inside(&self, network: &IpNetwork) -> impl Iterator<Item = K> + '_ {
        self.by_gateway
            .range(address_range(network))
            .flat_map(|(_, keys)| keys)
            .cloned()
    }
}

/// The first and last address of a network.
fn address_range(network: &IpNetwork) -> RangeInclusive<IpAddr> {
    match network {
        IpNetwork::V4(net) => {
            let host_bits = u32::MAX
                .checked_shr(u32::from(net.prefix_length))
                .unwrap_or(0);
            let last = Ipv4Addr::from(u32::from(net.addr) | host_bits);
            IpAddr::V4(net.addr)..=IpAddr::V4(last)
        }
        IpNetwork::V6(net) => {
            let host_bits = u128::MAX
                .checked_shr(u32::from(net.prefix_length))
                .unwrap_or(0);
            let last = Ipv6Addr::from(u128::from(net.addr) | host_bits);
            IpAddr::V6(net.addr)..=IpAddr::V6(last)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inside() {
        let gateways = ["192.0.2.0", "192.0.2.255", "192.0.3.0", "2001:db8::1"];
        // (network, whether each gateway is inside)
        let cases = [
            ("192.0.2.0/24", [true, true, false, false]),
            ("192.0.2.255/32", [false, true, false, false]),
            ("0.0.0.0/0", [true, true, true, false]),
            ("::/0", [false, false, false, true]),
            ("2001:db8::1/128", [false, false, false, true]),
            ("2001:db8:1::/48", [false, false, false, false]),
        ];
        let mut table = UnreachableTable::default();
        for (index, gateway) in gateways.into_iter().enumerate() {
            table.insert(index, vec!["203.0.113.1".parse().unwrap()]);
            // Replaces the gateway above.
            table.insert(index, vec![gateway.parse().unwrap()]);
        }
        for (network, expected) in cases {
            let inside: HashSet<usize> = table.inside(&network.parse().unwrap()).collect();
            let found = [0, 1, 2, 3].map(|index| inside.contains(&index));
            assert_eq!(found, expected, "{}", network);
        }
        for index in 0..gateways.len() {
            table.remove(&index);
        }
        assert!(table.by_gateway.is_empty());
        assert!(table.gateways.is_empty());
    }
}
