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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CStr;
#[cfg(target_os = "linux")]
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::ptr;

use libc::{
    c_uint, freeifaddrs, getifaddrs, if_nametoindex, ifaddrs, sockaddr_in, sockaddr_in6,
    IFF_RUNNING, IFF_UP,
};

/// The flags of an interface that is admin up, with carrier.
const UP_FLAGS: c_uint = (IFF_UP | IFF_RUNNING) as c_uint;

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
    /// In the kernel's order, but deprecated and then tentative IPv6 addresses
    /// last. Without addresses that failed duplicate address detection.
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

/// The state of an address, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
// Only Linux reads address states.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum AddrState {
    Preferred,
    /// Still works, but on its way out.
    Deprecated,
    /// Still in duplicate address detection.
    Tentative,
    /// Another host has it.
    DadFailed,
}

/// The state of IPv6 addresses, by interface.
type Ipv6AddrStates = HashMap<(IfaceIndex, Ipv6Addr), AddrState>;

/// Every interface by index, with its addresses.
pub(super) fn read_ifaces() -> io::Result<Vec<IfaceInfo>> {
    let mut list: *mut ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, freed below.
    if unsafe { getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ifaces: BTreeMap<IfaceIndex, IfaceInfo> = BTreeMap::new();
    let mut current = list;
    while !current.is_null() {
        // SAFETY: `current` is an entry of the list getifaddrs returned.
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        // SAFETY: `ifa_name` is a NUL-terminated string.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) };
        let Ok(name_str) = name.to_str() else {
            continue;
        };
        // An IPv4 address is listed under its label. For `eth0:1` this is the
        // index of eth0.
        // SAFETY: `name` is a NUL-terminated string.
        let index = unsafe { if_nametoindex(name.as_ptr()) };
        let Some(index) = IfaceIndex::new(index) else {
            continue;
        };
        let iface = ifaces.entry(index).or_insert_with(|| IfaceInfo {
            index,
            name: name_str.to_string(),
            addrs: Vec::new(),
            up: entry.ifa_flags & UP_FLAGS == UP_FLAGS,
        });
        // SAFETY: a non-null `ifa_addr` points to a sockaddr of its family.
        if let Some(addr) = unsafe { ip_addr(entry) } {
            iface.addrs.push(addr);
        }
    }

    // SAFETY: `list` came from getifaddrs and isn't used after this.
    unsafe { freeifaddrs(list) };

    let states = ipv6_addr_states();
    for iface in ifaces.values_mut() {
        let addrs = iface.addrs.iter().map(|addr| {
            let state = match addr {
                IpAddr::V6(addr) => states.get(&(iface.index, *addr)).copied(),
                IpAddr::V4(_) => None,
            };
            (*addr, state.unwrap_or(AddrState::Preferred))
        });
        iface.addrs = usable_addrs(addrs.collect());
    }
    Ok(ifaces.into_values().collect())
}

/// The addresses without the DAD-failed ones, best state first. Keeps the order
/// otherwise.
fn usable_addrs(mut addrs: Vec<(IpAddr, AddrState)>) -> Vec<IpAddr> {
    addrs.retain(|(_, state)| *state != AddrState::DadFailed);
    addrs.sort_by_key(|(_, state)| *state);
    addrs.into_iter().map(|(addr, _)| addr).collect()
}

/// The state of every IPv6 address on the host.
#[cfg(target_os = "linux")]
fn ipv6_addr_states() -> Ipv6AddrStates {
    fs::read_to_string("/proc/net/if_inet6")
        .map(|text| parse_if_inet6(&text))
        .unwrap_or_default()
}

/// IPv6 address states: not read here, so every address counts as
/// preferred.
#[cfg(not(target_os = "linux"))]
fn ipv6_addr_states() -> Ipv6AddrStates {
    HashMap::new()
}

/// Parse /proc/net/if_inet6: address, ifindex, prefix length, scope, flags
/// and interface name, in hex where numeric.
#[cfg(target_os = "linux")]
fn parse_if_inet6(text: &str) -> Ipv6AddrStates {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [addr, index, _, _, flags, _] = fields[..] else {
                return None;
            };
            let addr = Ipv6Addr::from(u128::from_str_radix(addr, 16).ok()?);
            let index = IfaceIndex::new(u32::from_str_radix(index, 16).ok()?)?;
            let flags = u32::from_str_radix(flags, 16).ok()?;
            Some(((index, addr), addr_state(flags)))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn addr_state(flags: u32) -> AddrState {
    if flags & libc::IFA_F_DADFAILED != 0 {
        AddrState::DadFailed
    } else if flags & libc::IFA_F_TENTATIVE != 0 {
        AddrState::Tentative
    } else if flags & libc::IFA_F_DEPRECATED != 0 {
        AddrState::Deprecated
    } else {
        AddrState::Preferred
    }
}

/// The entry's IPv4 or IPv6 address.
///
/// # Safety
/// A non-null `ifa_addr` must point to a sockaddr of its family.
unsafe fn ip_addr(entry: &ifaddrs) -> Option<IpAddr> {
    if entry.ifa_addr.is_null() {
        return None;
    }
    match i32::from(unsafe { (*entry.ifa_addr).sa_family }) {
        libc::AF_INET => {
            let sockaddr = unsafe { &*entry.ifa_addr.cast::<sockaddr_in>() };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                sockaddr.sin_addr.s_addr,
            ))))
        }
        libc::AF_INET6 => {
            let sockaddr = unsafe { &*entry.ifa_addr.cast::<sockaddr_in6>() };
            Some(IpAddr::V6(Ipv6Addr::from(sockaddr.sin6_addr.s6_addr)))
        }
        _ => None,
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
    fn test_read_ifaces_has_loopback() {
        let ifaces = read_ifaces().unwrap();
        let loopback = ifaces
            .iter()
            .find(|iface| iface.addrs.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .expect("loopback interface");
        assert!(loopback.up);
    }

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
    fn test_usable_addrs() {
        let preferred = ("2001:db8::1", AddrState::Preferred);
        let deprecated = ("2001:db8::77", AddrState::Deprecated);
        let tentative = ("2001:db8::55", AddrState::Tentative);
        let dad_failed = ("2001:db8::99", AddrState::DadFailed);
        let older = ("2001:db8::2", AddrState::Preferred);
        let cases = [
            (
                vec![dad_failed, tentative, deprecated, preferred, older],
                vec!["2001:db8::1", "2001:db8::2", "2001:db8::77", "2001:db8::55"],
            ),
            (vec![dad_failed, tentative], vec!["2001:db8::55"]),
            (vec![dad_failed], vec![]),
        ];
        for (input, expected) in cases {
            let addrs = input
                .iter()
                .map(|(addr, state)| (addr.parse().unwrap(), *state));
            let expected: Vec<IpAddr> = expected.iter().map(|addr| addr.parse().unwrap()).collect();
            assert_eq!(usable_addrs(addrs.collect()), expected, "{:?}", input);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_parse_if_inet6() {
        let text = "\
20010db8000000000000000000000002 02 40 00 80     eth0
20010db8000000000000000000000099 02 40 00 c8     eth0
20010db8000000000000000000000077 02 40 00 a0     eth0
20010db8000000000000000000000055 02 40 00 c0     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
00000000000000000000000000000001 01 80 10 80       lo
garbage
";
        let states = parse_if_inet6(text);
        let cases = [
            (2, "2001:db8::2", Some(AddrState::Preferred)),
            (2, "2001:db8::99", Some(AddrState::DadFailed)), // also tentative
            (2, "2001:db8::77", Some(AddrState::Deprecated)),
            (2, "2001:db8::55", Some(AddrState::Tentative)),
            (2, "fe80::1", Some(AddrState::Preferred)),
            (1, "::1", Some(AddrState::Preferred)),
            (3, "2001:db8::2", None),
        ];
        assert_eq!(states.len(), 6);
        for (index, addr, expected) in cases {
            let key = (iface_index(index), addr.parse().unwrap());
            assert_eq!(states.get(&key).copied(), expected, "{index} {addr}");
        }
    }
}
