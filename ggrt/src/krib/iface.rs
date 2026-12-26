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

//! The kernel's interfaces and their addresses, and lookups in them.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;

/// An interface's index in the kernel, never 0. A rename keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IfaceIndex(NonZeroU32);

impl IfaceIndex {
    /// None if `index` is 0: the kernel's "no interface".
    pub fn new(index: u32) -> Option<Self> {
        NonZeroU32::new(index).map(IfaceIndex)
    }

    pub fn get(self) -> u32 {
        self.0.get()
    }
}

/// An interface's name, e.g. `eth1`.
pub type IfaceName = String;

/// A network interface and its addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceInfo {
    pub index: IfaceIndex,
    pub name: IfaceName,
    pub addrs: Vec<IpAddr>,
    /// Admin up, with carrier.
    pub up: bool,
}

impl IfaceInfo {
    /// The first link-local IPv6 address.
    pub fn link_local(&self) -> Option<Ipv6Addr> {
        self.addrs.iter().find_map(|addr| match addr {
            IpAddr::V6(addr) if addr.is_unicast_link_local() => Some(*addr),
            _ => None,
        })
    }
}

/// The kernel's interfaces, by index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IfaceTable(BTreeMap<IfaceIndex, IfaceInfo>);

impl IfaceTable {
    pub fn iter(&self) -> impl Iterator<Item = &IfaceInfo> {
        self.0.values()
    }

    pub fn to_vec(&self) -> Vec<IfaceInfo> {
        self.iter().cloned().collect()
    }

    /// Returns false if there was no such interface.
    pub fn remove(&mut self, ifindex: IfaceIndex) -> bool {
        self.0.remove(&ifindex).is_some()
    }

    /// Adds the interfaces and addresses of `known` that aren't here.
    pub fn add_missing(&mut self, known: &IfaceTable) {
        for iface in known.iter() {
            let Some(found) = self.0.get_mut(&iface.index) else {
                self.0.insert(iface.index, iface.clone());
                continue;
            };
            let addrs: HashSet<IpAddr> = found.addrs.iter().copied().collect();
            let missing = iface.addrs.iter().filter(|addr| !addrs.contains(addr));
            found.addrs.extend(missing);
        }
    }

    pub fn is_up(&self, ifindex: IfaceIndex) -> bool {
        self.0.get(&ifindex).is_some_and(|iface| iface.up)
    }

    /// The interfaces that are up.
    pub fn up(&self) -> HashSet<IfaceIndex> {
        let up = self.iter().filter(|iface| iface.up);
        up.map(|iface| iface.index).collect()
    }
}

impl From<Vec<IfaceInfo>> for IfaceTable {
    fn from(ifaces: Vec<IfaceInfo>) -> Self {
        IfaceTable(
            ifaces
                .into_iter()
                .map(|iface| (iface.index, iface))
                .collect(),
        )
    }
}

/// The index, which must be valid.
#[cfg(test)]
pub(super) fn iface_index(index: u32) -> IfaceIndex {
    IfaceIndex::new(index).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iface_index() {
        assert_eq!(IfaceIndex::new(0), None);
        for index in [1, u32::MAX] {
            assert_eq!(IfaceIndex::new(index).unwrap().get(), index);
        }
    }

    #[test]
    fn test_link_local() {
        let iface = |addrs: &[&str]| IfaceInfo {
            index: iface_index(2),
            name: "eth0".to_string(),
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            up: true,
        };
        let cases = [
            (vec!["10.0.0.1"], None),
            (vec!["10.0.0.1", "fe80::1", "fe80::2"], Some("fe80::1")),
        ];
        for (addrs, expected) in cases {
            let expected = expected.map(|addr| addr.parse::<Ipv6Addr>().unwrap());
            assert_eq!(iface(&addrs).link_local(), expected, "{:?}", addrs);
        }
    }

    #[test]
    fn test_add_missing() {
        let iface = |index: u32, name: &str, addrs: &[&str]| IfaceInfo {
            index: iface_index(index),
            name: name.to_string(),
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            up: true,
        };
        let known = IfaceTable::from(vec![
            iface(1, "lo", &["127.0.0.1"]),
            iface(2, "eth0", &["10.0.0.1", "fe80::1"]),
        ]);
        let mut read = IfaceTable::from(vec![
            iface(2, "wan", &["10.0.0.2", "10.0.0.1"]),
            iface(3, "eth1", &["10.1.0.1"]),
        ]);
        read.add_missing(&known);
        assert_eq!(
            read.to_vec(),
            [
                iface(1, "lo", &["127.0.0.1"]),
                iface(2, "wan", &["10.0.0.2", "10.0.0.1", "fe80::1"]),
                iface(3, "eth1", &["10.1.0.1"]),
            ]
        );
    }
}
