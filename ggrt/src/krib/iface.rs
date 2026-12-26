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

use std::collections::HashMap;
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::ptr;

use libc::{
    c_uint, freeifaddrs, getifaddrs, if_nametoindex, ifaddrs, sockaddr_in, sockaddr_in6,
    IFF_RUNNING, IFF_UP,
};

/// An interface's index in the kernel, never 0. A rename keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceIndex(NonZeroU32);

impl InterfaceIndex {
    /// None if `index` is 0: the kernel's "no interface".
    pub fn new(index: u32) -> Option<Self> {
        NonZeroU32::new(index).map(InterfaceIndex)
    }

    pub fn get(self) -> u32 {
        self.0.get()
    }
}

/// An interface's name, e.g. `eth1`.
pub type InterfaceName = String;

/// A network interface and its addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub index: InterfaceIndex,
    pub name: InterfaceName,
    /// Addresses we can use, in the kernel's order but deprecated IPv6
    /// addresses last. Tentative and DAD-failed IPv6 addresses are left out.
    pub addrs: Vec<IpAddr>,
    /// Admin up, with carrier.
    pub up: bool,
}

impl InterfaceInfo {
    /// The first link-local IPv6 address: a deprecated one only when there
    /// is no other.
    pub fn link_local(&self) -> Option<Ipv6Addr> {
        self.addrs.iter().find_map(|addr| match addr {
            IpAddr::V6(addr) if addr.is_unicast_link_local() => Some(*addr),
            _ => None,
        })
    }
}

/// Whether we may use an address of ours, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
// Only Linux reads address states.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum AddrState {
    Preferred,
    /// Still works, but on its way out.
    Deprecated,
    /// Tentative or failed duplicate address detection: not ours yet.
    Unusable,
}

/// Every interface, with the addresses we can use (see
/// [`InterfaceInfo::addrs`]).
pub(super) fn read_ifaces() -> io::Result<Vec<InterfaceInfo>> {
    let mut list: *mut ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, freed below.
    if unsafe { getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let states = ipv6_addr_states();
    let mut ifaces: Vec<InterfaceInfo> = Vec::new();
    let mut addr_states: Vec<Vec<(IpAddr, AddrState)>> = Vec::new();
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
        // An address label ("eth0:1") is its interface's address.
        let name_str = base_iface(name_str);
        let position = match ifaces.iter().position(|iface| iface.name == name_str) {
            Some(position) => position,
            None => {
                // SAFETY: `name` is a NUL-terminated string.
                let index = unsafe { if_nametoindex(name.as_ptr()) };
                let Some(index) = InterfaceIndex::new(index) else {
                    continue;
                };
                let up_flags = (IFF_UP | IFF_RUNNING) as c_uint;
                ifaces.push(InterfaceInfo {
                    index,
                    name: name_str.to_string(),
                    addrs: Vec::new(),
                    up: entry.ifa_flags & up_flags == up_flags,
                });
                addr_states.push(Vec::new());
                ifaces.len() - 1
            }
        };
        // SAFETY: a non-null `ifa_addr` points to a sockaddr of its family.
        if let Some(addr) = unsafe { ip_addr(entry) } {
            let state = match addr {
                IpAddr::V6(v6) => states
                    .get(&(name_str.to_string(), v6))
                    .copied()
                    .unwrap_or(AddrState::Preferred),
                IpAddr::V4(_) => AddrState::Preferred,
            };
            addr_states[position].push((addr, state));
        }
    }

    // SAFETY: `list` came from getifaddrs and isn't used after this.
    unsafe { freeifaddrs(list) };
    for (iface, addrs) in ifaces.iter_mut().zip(addr_states) {
        iface.addrs = usable_addrs(addrs);
    }
    Ok(ifaces)
}

/// The addresses we can use, best first: drops unusable ones and puts
/// deprecated ones last, keeping the order otherwise.
fn usable_addrs(mut addrs: Vec<(IpAddr, AddrState)>) -> Vec<IpAddr> {
    addrs.retain(|(_, state)| *state != AddrState::Unusable);
    addrs.sort_by_key(|(_, state)| *state);
    addrs.into_iter().map(|(addr, _)| addr).collect()
}

/// The interface an address label such as "eth0:1" belongs to.
#[cfg(target_os = "linux")]
fn base_iface(name: &str) -> &str {
    name.split(':').next().unwrap_or(name)
}

/// The interface an address belongs to: names carry no labels here.
#[cfg(not(target_os = "linux"))]
fn base_iface(name: &str) -> &str {
    name
}

/// The state of every IPv6 address on the host, by interface and address.
#[cfg(target_os = "linux")]
fn ipv6_addr_states() -> HashMap<(String, Ipv6Addr), AddrState> {
    std::fs::read_to_string("/proc/net/if_inet6")
        .map(|text| parse_if_inet6(&text))
        .unwrap_or_default()
}

/// IPv6 address states: not read here, so every address counts as
/// preferred.
#[cfg(not(target_os = "linux"))]
fn ipv6_addr_states() -> HashMap<(String, Ipv6Addr), AddrState> {
    HashMap::new()
}

/// Parse /proc/net/if_inet6: address, ifindex, prefix length, scope, flags
/// and interface name, in hex where numeric.
#[cfg(target_os = "linux")]
fn parse_if_inet6(text: &str) -> HashMap<(String, Ipv6Addr), AddrState> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [addr, _, _, _, flags, name] = fields[..] else {
                return None;
            };
            let addr = Ipv6Addr::from(u128::from_str_radix(addr, 16).ok()?);
            let flags = u32::from_str_radix(flags, 16).ok()?;
            Some(((name.to_string(), addr), addr_state(flags)))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn addr_state(flags: u32) -> AddrState {
    let tentative = flags & libc::IFA_F_TENTATIVE != 0 && flags & libc::IFA_F_OPTIMISTIC == 0;
    if flags & libc::IFA_F_DADFAILED != 0 || tentative {
        AddrState::Unusable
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
pub(super) fn iface_index(index: u32) -> InterfaceIndex {
    InterfaceIndex::new(index).unwrap()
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
        assert_eq!(InterfaceIndex::new(0), None);
        for index in [1, u32::MAX] {
            assert_eq!(InterfaceIndex::new(index).unwrap().get(), index);
        }
    }

    #[test]
    fn test_link_local() {
        let iface = |addrs: &[&str]| InterfaceInfo {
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
        use AddrState::*;
        let addrs = |list: &[(&str, AddrState)]| {
            list.iter()
                .map(|(addr, state)| (addr.parse().unwrap(), *state))
                .collect::<Vec<(IpAddr, AddrState)>>()
        };
        let parsed = |list: &[&str]| -> Vec<IpAddr> {
            list.iter().map(|addr| addr.parse().unwrap()).collect()
        };
        let cases = [
            // Newest first, as the kernel lists them.
            (
                addrs(&[
                    ("10.0.3.1", Preferred),
                    ("2001:db8:3::99", Unusable),
                    ("2001:db8:3::77", Deprecated),
                    ("fe80::99", Unusable),
                    ("fe80::77", Deprecated),
                    ("2001:db8:3::2", Preferred),
                    ("fe80::1", Preferred),
                ]),
                parsed(&[
                    "10.0.3.1",
                    "2001:db8:3::2",
                    "fe80::1",
                    "2001:db8:3::77",
                    "fe80::77",
                ]),
            ),
            // Deprecated only if nothing better.
            (
                addrs(&[("2001:db8:4::99", Unusable), ("2001:db8:4::77", Deprecated)]),
                parsed(&["2001:db8:4::77"]),
            ),
            // DAD-failed only.
            (addrs(&[("2001:db8:5::99", Unusable)]), parsed(&[])),
        ];
        for (input, expected) in cases {
            assert_eq!(usable_addrs(input.clone()), expected, "{:?}", input);
            // The first usable link-local is the preferred one.
            let iface = InterfaceInfo {
                index: iface_index(2),
                name: "eth0".to_string(),
                addrs: usable_addrs(input),
                up: true,
            };
            let first_link_local = expected.iter().find_map(|addr| match addr {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(*v6),
                _ => None,
            });
            assert_eq!(iface.link_local(), first_link_local);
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
20010db8000000000000000000000044 02 40 00 44     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
00000000000000000000000000000001 01 80 10 80       lo
garbage
";
        let states = parse_if_inet6(text);
        let cases = [
            ("eth0", "2001:db8::2", Some(AddrState::Preferred)),
            ("eth0", "2001:db8::99", Some(AddrState::Unusable)), // dadfailed tentative
            ("eth0", "2001:db8::77", Some(AddrState::Deprecated)),
            ("eth0", "2001:db8::55", Some(AddrState::Unusable)), // tentative
            ("eth0", "2001:db8::44", Some(AddrState::Preferred)), // optimistic
            ("eth0", "fe80::1", Some(AddrState::Preferred)),
            ("lo", "::1", Some(AddrState::Preferred)),
            ("eth1", "2001:db8::2", None),
        ];
        assert_eq!(states.len(), 7);
        for (iface, addr, expected) in cases {
            let key = (iface.to_string(), addr.parse().unwrap());
            assert_eq!(states.get(&key).copied(), expected, "{iface} {addr}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_base_iface() {
        for (name, expected) in [("eth0", "eth0"), ("eth0:1", "eth0"), ("lo", "lo")] {
            assert_eq!(base_iface(name), expected);
        }
    }
}
