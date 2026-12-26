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

use std::collections::BTreeMap;
use std::ffi::CStr;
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

/// Every interface by index, with its addresses in the kernel's order.
pub(crate) fn read_ifaces() -> io::Result<Vec<InterfaceInfo>> {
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
            up: entry.ifa_flags & UP_FLAGS == UP_FLAGS,
        });
        // SAFETY: a non-null `ifa_addr` points to a sockaddr of its family.
        if let Some(addr) = unsafe { ip_addr(entry) } {
            iface.addrs.push(addr);
        }
    }

    // SAFETY: `list` came from getifaddrs and isn't used after this.
    unsafe { freeifaddrs(list) };
    Ok(ifaces.into_values().collect())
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
}
