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

//! Our routes the kernel refused because it can't reach their gateways.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use crate::net::prefix::{Prefix, PrefixTrie};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

#[derive(Default)]
pub struct RefusedRoutes {
    /// By prefix, the gateways the kernel refused.
    gateways: HashMap<IpNetwork, HashSet<IpAddr>>,
    /// By gateway, the prefixes of its refused routes.
    ipv4: PrefixTrie<Ipv4Net, HashSet<IpNetwork>>,
    ipv6: PrefixTrie<Ipv6Net, HashSet<IpNetwork>>,
}

impl RefusedRoutes {
    /// The kernel refused our route for `prefix` through `gateways`.
    pub fn insert(&mut self, prefix: IpNetwork, gateways: HashSet<IpAddr>) {
        self.remove(&prefix);
        for gateway in &gateways {
            match IpNetwork::host(*gateway) {
                IpNetwork::V4(host) => link(&mut self.ipv4, host, prefix),
                IpNetwork::V6(host) => link(&mut self.ipv6, host, prefix),
            }
        }
        self.gateways.insert(prefix, gateways);
    }

    pub fn remove(&mut self, prefix: &IpNetwork) {
        for gateway in self.gateways.remove(prefix).unwrap_or_default() {
            match IpNetwork::host(gateway) {
                IpNetwork::V4(host) => unlink(&mut self.ipv4, &host, prefix),
                IpNetwork::V6(host) => unlink(&mut self.ipv6, &host, prefix),
            }
        }
    }

    /// Prefixes of the refused routes with a gateway inside `network`.
    pub fn through(&self, network: &IpNetwork) -> HashSet<IpNetwork> {
        if self.gateways.is_empty() {
            return HashSet::new();
        }
        let found: Vec<&HashSet<IpNetwork>> = match network {
            IpNetwork::V4(net) => {
                let hosts = self.ipv4.subtree(net).into_iter();
                hosts.map(|(_, prefixes)| prefixes).collect()
            }
            IpNetwork::V6(net) => {
                let hosts = self.ipv6.subtree(net).into_iter();
                hosts.map(|(_, prefixes)| prefixes).collect()
            }
        };
        found.into_iter().flatten().copied().collect()
    }
}

fn link<K: Prefix>(trie: &mut PrefixTrie<K, HashSet<IpNetwork>>, host: K, prefix: IpNetwork) {
    match trie.get_mut(&host) {
        Some(prefixes) => {
            prefixes.insert(prefix);
        }
        None => {
            trie.insert(host, HashSet::from([prefix]));
        }
    }
}

fn unlink<K: Prefix>(trie: &mut PrefixTrie<K, HashSet<IpNetwork>>, host: &K, prefix: &IpNetwork) {
    let Some(prefixes) = trie.get_mut(host) else {
        return;
    };
    prefixes.remove(prefix);
    if prefixes.is_empty() {
        trie.remove(host);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn addrs(gateways: &[&str]) -> HashSet<IpAddr> {
        gateways
            .iter()
            .map(|gateway| gateway.parse().unwrap())
            .collect()
    }

    #[test]
    fn test_through() {
        let mut refused = RefusedRoutes::default();
        refused.insert(net("10.0.0.0/24"), addrs(&["192.0.2.255"]));
        refused.insert(net("10.0.1.0/24"), addrs(&["192.0.2.1", "192.0.3.0"]));
        refused.insert(net("2001:db8:100::/48"), addrs(&["2001:db8::1"]));
        refused.insert(net("2001:db8:200::/48"), addrs(&["2001:db8::2"]));
        // Refused again, through another gateway.
        refused.insert(net("2001:db8:200::/48"), addrs(&["2001:db8::1"]));

        // (network, refused routes through it)
        let cases = [
            ("192.0.2.0/24", vec!["10.0.0.0/24", "10.0.1.0/24"]),
            ("192.0.2.255/32", vec!["10.0.0.0/24"]),
            ("192.0.3.0/24", vec!["10.0.1.0/24"]),
            ("198.51.100.0/24", vec![]),
            ("0.0.0.0/0", vec!["10.0.0.0/24", "10.0.1.0/24"]),
            (
                "2001:db8::1/128",
                vec!["2001:db8:100::/48", "2001:db8:200::/48"],
            ),
            ("2001:db8::2/128", vec![]),
        ];
        for (network, expected) in cases {
            let expected: HashSet<IpNetwork> = expected.into_iter().map(net).collect();
            assert_eq!(refused.through(&net(network)), expected, "{}", network);
        }

        for prefix in [
            "10.0.0.0/24",
            "10.0.1.0/24",
            "2001:db8:100::/48",
            "2001:db8:200::/48",
        ] {
            refused.remove(&net(prefix));
        }
        assert!(refused.gateways.is_empty());
        assert!(refused.ipv4.is_empty());
        assert!(refused.ipv6.is_empty());
    }
}
