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

//! Netlink messages about Linux interfaces and their addresses.

use std::collections::HashMap;
use std::net::IpAddr;

use libc::{IFA_ADDRESS, IFA_LOCAL, IFF_RUNNING, IFF_UP, IFLA_IFNAME};

use super::iface::{InterfaceIndex, InterfaceInfo};
use super::linux::ip_addr;
use super::linux_netlink::{parse_rtattrs, read_u32};

/// Size of `struct ifinfomsg`.
pub(super) const IFINFOMSG_LEN: usize = 16;
/// Size of `struct ifaddrmsg`.
pub(super) const IFADDRMSG_LEN: usize = 8;

/// An interface without its addresses, from an `RTM_NEWLINK` payload.
pub(super) fn decode_link(payload: &[u8]) -> Option<InterfaceInfo> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let index = InterfaceIndex::new(read_u32(&payload[4..]))?;
    let flags = read_u32(&payload[8..]);
    let (_, name) = parse_rtattrs(&payload[IFINFOMSG_LEN..])
        .into_iter()
        .find(|(attr_type, _)| *attr_type == IFLA_IFNAME)?;
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    let up_flags = (IFF_UP | IFF_RUNNING) as u32;
    Some(InterfaceInfo {
        index,
        name: String::from_utf8(name.to_vec()).ok()?,
        addrs: Vec::new(),
        up: flags & up_flags == up_flags,
    })
}

/// An address and its interface, from an `RTM_NEWADDR` payload.
pub(super) fn decode_addr(payload: &[u8]) -> Option<(InterfaceIndex, IpAddr)> {
    if payload.len() < IFADDRMSG_LEN {
        return None;
    }
    let index = InterfaceIndex::new(read_u32(&payload[4..]))?;
    let attrs = parse_rtattrs(&payload[IFADDRMSG_LEN..]);
    let attr = |wanted: u16| attrs.iter().find(|(attr_type, _)| *attr_type == wanted);
    // On a point-to-point link, `IFA_ADDRESS` is the other end's.
    let (_, addr) = attr(IFA_LOCAL).or_else(|| attr(IFA_ADDRESS))?;
    Some((index, ip_addr(addr)?))
}

/// Gives each interface its addresses, in their order. Skips those of
/// interfaces that aren't in `ifaces`.
pub(super) fn add_addrs(
    mut ifaces: Vec<InterfaceInfo>,
    addrs: Vec<(InterfaceIndex, IpAddr)>,
) -> Vec<InterfaceInfo> {
    let mut by_index: HashMap<InterfaceIndex, &mut InterfaceInfo> = ifaces
        .iter_mut()
        .map(|iface| (iface.index, iface))
        .collect();
    for (index, addr) in addrs {
        if let Some(iface) = by_index.get_mut(&index) {
            iface.addrs.push(addr);
        }
    }
    ifaces
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::iface::iface_index;
    use crate::krib::linux_netlink::push_attr;

    fn link(index: u32, flags: i32, name: Option<&[u8]>) -> Vec<u8> {
        let mut payload = vec![0u8; 4];
        payload.extend_from_slice(&index.to_ne_bytes());
        payload.extend_from_slice(&flags.to_ne_bytes());
        payload.extend_from_slice(&[0; 4]);
        if let Some(name) = name {
            push_attr(&mut payload, IFLA_IFNAME, name);
        }
        payload
    }

    fn addr(index: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut payload = vec![0u8; 4];
        payload.extend_from_slice(&index.to_ne_bytes());
        for (attr_type, data) in attrs {
            push_attr(&mut payload, *attr_type, data);
        }
        payload
    }

    #[test]
    fn test_decode_link() {
        let iface = |up| {
            Some(InterfaceInfo {
                index: iface_index(7),
                name: "eth0".to_string(),
                addrs: Vec::new(),
                up,
            })
        };
        let name: Option<&[u8]> = Some(b"eth0\0");
        let cases = [
            ("up", link(7, IFF_UP | IFF_RUNNING, name), iface(true)),
            ("no carrier", link(7, IFF_UP, name), iface(false)),
            ("down", link(7, 0, name), iface(false)),
            ("no name", link(7, IFF_UP, None), None),
            ("not UTF-8", link(7, IFF_UP, Some(b"\xff\0")), None),
            ("no index", link(0, IFF_UP, name), None),
            ("short", vec![0; IFINFOMSG_LEN - 1], None),
        ];
        for (case, payload, expected) in cases {
            assert_eq!(decode_link(&payload), expected, "{}", case);
        }
    }

    #[test]
    fn test_decode_addr() {
        let ours: &[u8] = &[192, 0, 2, 1];
        let peer: &[u8] = &[192, 0, 2, 2];
        let mut ipv6 = [0u8; 16];
        ipv6[0] = 0xfe;
        ipv6[1] = 0x80;
        ipv6[15] = 1;
        let cases = [
            (
                "IPv4",
                addr(7, &[(IFA_ADDRESS, ours), (IFA_LOCAL, ours)]),
                Some("192.0.2.1"),
            ),
            (
                "point-to-point",
                addr(7, &[(IFA_ADDRESS, peer), (IFA_LOCAL, ours)]),
                Some("192.0.2.1"),
            ),
            ("IPv6", addr(7, &[(IFA_ADDRESS, &ipv6)]), Some("fe80::1")),
            ("no address", addr(7, &[]), None),
            ("no index", addr(0, &[(IFA_LOCAL, ours)]), None),
            ("short", vec![0; IFADDRMSG_LEN - 1], None),
        ];
        for (case, payload, expected) in cases {
            let expected = expected.map(|addr| (iface_index(7), addr.parse().unwrap()));
            assert_eq!(decode_addr(&payload), expected, "{}", case);
        }
    }

    #[test]
    fn test_add_addrs() {
        let iface = |index: u32, addrs: &[&str]| InterfaceInfo {
            index: iface_index(index),
            name: format!("eth{}", index),
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            up: true,
        };
        let addrs = [
            (2, "192.0.2.2"),
            (1, "192.0.2.1"),
            // Its interface was added after the links were read.
            (3, "192.0.2.3"),
            (2, "fe80::2"),
        ];
        let addrs = addrs.map(|(index, addr)| (iface_index(index), addr.parse().unwrap()));
        assert_eq!(
            add_addrs(vec![iface(1, &[]), iface(2, &[])], addrs.to_vec()),
            [
                iface(1, &["192.0.2.1"]),
                iface(2, &["192.0.2.2", "fe80::2"])
            ]
        );
    }
}
