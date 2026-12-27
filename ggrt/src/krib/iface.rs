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
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::ptr;

use libc::{
    c_int, c_uint, freeifaddrs, getifaddrs, if_nametoindex, ifaddrs, sockaddr, sockaddr_in,
    sockaddr_in6, IFF_RUNNING, IFF_UP,
};

use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

/// The flags of an interface that is admin up, with carrier.
const UP_FLAGS: c_uint = (IFF_UP | IFF_RUNNING) as c_uint;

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
    /// The subnets of its addresses, e.g. `192.0.2.0/24` for `192.0.2.10/24`.
    pub subnets: HashSet<IpNetwork>,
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
}

/// Interfaces that are up, with their subnets.
pub(super) type UpInterfaces = HashMap<InterfaceIndex, HashSet<IpNetwork>>;

/// Every interface by index, with its addresses in the kernel's order.
pub(super) fn read_ifaces() -> io::Result<Vec<InterfaceInfo>> {
    let mut list: *mut ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, freed below.
    if unsafe { getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ifaces: BTreeMap<InterfaceIndex, InterfaceInfo> = BTreeMap::new();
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
        let Some(index) = InterfaceIndex::new(index) else {
            continue;
        };
        let iface = ifaces.entry(index).or_insert_with(|| InterfaceInfo {
            index,
            name: name_str.to_string(),
            addrs: Vec::new(),
            subnets: HashSet::new(),
            up: entry.ifa_flags & UP_FLAGS == UP_FLAGS,
        });
        if entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: a non-null `ifa_addr` points to a sockaddr of its family, and
        // a non-null `ifa_netmask` to one of the same.
        let (addr, netmask) = unsafe {
            let family = c_int::from((*entry.ifa_addr).sa_family);
            (
                ip_addr(entry.ifa_addr, family),
                ip_addr(entry.ifa_netmask, family),
            )
        };
        if let Some(addr) = addr {
            iface.addrs.push(addr);
            let subnet = netmask.and_then(|netmask| subnet(addr, netmask));
            iface.subnets.extend(subnet);
        }
    }

    // SAFETY: `list` came from getifaddrs and isn't used after this.
    unsafe { freeifaddrs(list) };
    Ok(ifaces.into_values().collect())
}

/// The IPv4 or IPv6 address in a sockaddr. None if it is null.
///
/// # Safety
/// A non-null `addr` must point to a sockaddr of this family.
unsafe fn ip_addr(addr: *const sockaddr, family: c_int) -> Option<IpAddr> {
    if addr.is_null() {
        return None;
    }
    match family {
        libc::AF_INET => {
            let in_addr = unsafe { (*addr.cast::<sockaddr_in>()).sin_addr };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(in_addr.s_addr))))
        }
        libc::AF_INET6 => {
            let in6_addr = unsafe { (*addr.cast::<sockaddr_in6>()).sin6_addr };
            Some(IpAddr::V6(Ipv6Addr::from(in6_addr.s6_addr)))
        }
        _ => None,
    }
}

/// The subnet of an address. None if the netmask is of the other family.
fn subnet(addr: IpAddr, netmask: IpAddr) -> Option<IpNetwork> {
    match (addr, netmask) {
        (IpAddr::V4(addr), IpAddr::V4(netmask)) => Some(IpNetwork::V4(Ipv4Net {
            addr: addr & netmask,
            prefix_length: netmask.to_bits().count_ones() as u8,
        })),
        (IpAddr::V6(addr), IpAddr::V6(netmask)) => Some(IpNetwork::V6(Ipv6Net {
            addr: addr & netmask,
            prefix_length: netmask.to_bits().count_ones() as u8,
        })),
        _ => None,
    }
}

/// The index, which must be valid.
#[cfg(test)]
pub(super) fn iface_index(index: u32) -> InterfaceIndex {
    InterfaceIndex::new(index).unwrap()
}

/// These interfaces up, without addresses.
#[cfg(test)]
pub(super) fn up_ifaces(ifindexes: impl IntoIterator<Item = u32>) -> UpInterfaces {
    let ifindexes = ifindexes.into_iter().map(iface_index);
    ifindexes.map(|ifindex| (ifindex, HashSet::new())).collect()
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
        assert!(loopback.subnets.contains(&"127.0.0.0/8".parse().unwrap()));
    }

    #[test]
    fn test_subnet() {
        // (address, netmask, subnet)
        let cases = [
            ("192.0.2.10", "255.255.255.0", Some("192.0.2.0/24")),
            ("10.1.2.3", "255.255.240.0", Some("10.1.0.0/20")),
            ("192.0.2.10", "255.255.255.255", Some("192.0.2.10/32")),
            (
                "2001:db8:1::10",
                "ffff:ffff:ffff:ffff::",
                Some("2001:db8:1::/64"),
            ),
            ("192.0.2.10", "ffff::", None),
        ];
        for (addr, netmask, expected) in cases {
            let expected = expected.map(|subnet| subnet.parse().unwrap());
            let found = subnet(addr.parse().unwrap(), netmask.parse().unwrap());
            assert_eq!(found, expected, "{} {}", addr, netmask);
        }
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
            subnets: HashSet::new(),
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
}
