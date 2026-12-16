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

use std::ffi::CStr;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::ptr;
use std::slice;

use libc::{
    c_uint, freeifaddrs, getifaddrs, if_nametoindex, ifaddrs, sockaddr_in, sockaddr_in6,
    IFF_RUNNING, IFF_UP,
};

use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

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
    pub addrs: Vec<IpAddr>,
    /// Each address with its prefix length.
    pub subnets: Vec<IpNetwork>,
    /// Admin up, with carrier.
    pub up: bool,
}

impl InterfaceInfo {
    /// The first link-local IPv6 address.
    pub fn link_local(&self) -> Option<Ipv6Addr> {
        self.addrs.iter().find_map(|addr| match addr {
            IpAddr::V6(addr) if addr.is_unicast_link_local() => Some(*addr),
            _ => None,
        })
    }

    /// Whether `addr` is in one of our IPv6 subnets other than a /128.
    pub fn on_ipv6_subnet(&self, addr: Ipv6Addr) -> bool {
        self.subnets.iter().any(|subnet| match subnet {
            IpNetwork::V6(net) if net.prefix_length < 128 => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(net.prefix_length))
                    .unwrap_or(0);
                u128::from(net.addr) & mask == u128::from(addr) & mask
            }
            _ => false,
        })
    }
}

/// Every interface, with its addresses in the kernel's order.
pub(super) fn read_ifaces() -> io::Result<Vec<InterfaceInfo>> {
    let mut list: *mut ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, freed below.
    if unsafe { getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ifaces: Vec<InterfaceInfo> = Vec::new();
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
                    subnets: Vec::new(),
                    up: entry.ifa_flags & up_flags == up_flags,
                });
                ifaces.len() - 1
            }
        };
        // SAFETY: a non-null `ifa_addr` points to a sockaddr of its family.
        if let Some((addr, subnet)) = unsafe { ip_subnet(entry) } {
            ifaces[position].addrs.push(addr);
            ifaces[position].subnets.push(subnet);
        }
    }

    // SAFETY: `list` came from getifaddrs and isn't used after this.
    unsafe { freeifaddrs(list) };
    Ok(ifaces)
}

const SIN_ADDR_OFFSET: usize = mem::offset_of!(sockaddr_in, sin_addr);
const SIN6_ADDR_OFFSET: usize = mem::offset_of!(sockaddr_in6, sin6_addr);

/// The entry's IPv4 or IPv6 address, and the address with its prefix length.
///
/// # Safety
/// A non-null `ifa_addr` must point to a sockaddr of its family, and a
/// non-null `ifa_netmask` to a netmask sockaddr.
unsafe fn ip_subnet(entry: &ifaddrs) -> Option<(IpAddr, IpNetwork)> {
    if entry.ifa_addr.is_null() {
        return None;
    }
    let mask = entry.ifa_netmask;
    match i32::from(unsafe { (*entry.ifa_addr).sa_family }) {
        libc::AF_INET => {
            let sockaddr = unsafe { &*entry.ifa_addr.cast::<sockaddr_in>() };
            let prefix_length = if mask.is_null() {
                32
            } else {
                unsafe { netmask_prefix_len(mask, SIN_ADDR_OFFSET, 4) }
            };
            let addr = Ipv4Addr::from(u32::from_be(sockaddr.sin_addr.s_addr));
            let subnet = IpNetwork::V4(Ipv4Net {
                addr,
                prefix_length,
            });
            Some((IpAddr::V4(addr), subnet))
        }
        libc::AF_INET6 => {
            let sockaddr = unsafe { &*entry.ifa_addr.cast::<sockaddr_in6>() };
            let prefix_length = if mask.is_null() {
                128
            } else {
                unsafe { netmask_prefix_len(mask, SIN6_ADDR_OFFSET, 16) }
            };
            let addr = Ipv6Addr::from(sockaddr.sin6_addr.s6_addr);
            let subnet = IpNetwork::V6(Ipv6Net {
                addr,
                prefix_length,
            });
            Some((IpAddr::V6(addr), subnet))
        }
        _ => None,
    }
}

/// The index, which must be valid.
#[cfg(test)]
pub(super) fn iface_index(index: u32) -> InterfaceIndex {
    InterfaceIndex::new(index).unwrap()
}

/// Prefix length of a netmask whose address bytes start at `offset`. BSD may
/// cut a netmask sockaddr short of its zero bytes (sa_len).
///
/// # Safety
/// `mask` must point to a netmask sockaddr from getifaddrs.
unsafe fn netmask_prefix_len(mask: *const libc::sockaddr, offset: usize, addr_len: usize) -> u8 {
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    let len = usize::from(unsafe { (*mask).sa_len })
        .saturating_sub(offset)
        .min(addr_len);
    #[cfg(not(any(target_os = "freebsd", target_os = "macos")))]
    let len = addr_len;
    let bytes = unsafe { slice::from_raw_parts(mask.cast::<u8>().add(offset), len) };
    let mut prefix_len = 0;
    for byte in bytes {
        prefix_len += byte.leading_ones() as u8;
        if *byte != 0xff {
            break;
        }
    }
    prefix_len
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
            subnets: Vec::new(),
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
    fn test_on_ipv6_subnet() {
        let iface = |subnets: &[&str]| InterfaceInfo {
            index: iface_index(2),
            name: "eth0".to_string(),
            addrs: Vec::new(),
            subnets: subnets.iter().map(|net| net.parse().unwrap()).collect(),
            up: true,
        };
        let cases = [
            (vec!["2001:db8::1/64"], "2001:db8::2", true),
            (
                vec!["10.0.0.1/24", "2001:db8::1/64", "2001:db8:5::1/64"],
                "2001:db8:5::9",
                true,
            ),
            (vec!["2001:db8::1/64"], "2001:db8:9::2", false),
            (vec!["2001:db8:3::1/128"], "2001:db8:3::2", false), // no neighbors
            (vec!["2001:db8:4::1/0"], "2001:db8:9::2", true),
            (vec!["10.0.0.1/0"], "2001:db8::2", false),
            (vec![], "2001:db8::2", false),
        ];
        for (subnets, addr, expected) in cases {
            assert_eq!(
                iface(&subnets).on_ipv6_subnet(addr.parse().unwrap()),
                expected,
                "{addr} on {subnets:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_read_ifaces_loopback_subnets_linux() {
        let ifaces = read_ifaces().unwrap();
        let loopback = ifaces.iter().find(|iface| iface.name == "lo").expect("lo");
        for subnet in ["127.0.0.1/8", "::1/128"] {
            let subnet: IpNetwork = subnet.parse().unwrap();
            assert!(
                loopback.subnets.contains(&subnet),
                "{subnet} on lo: {:?}",
                loopback.subnets
            );
        }
    }
}
