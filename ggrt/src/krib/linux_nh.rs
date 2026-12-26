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

//! Messages about Linux next hops and groups of them (`ip nexthop`). Linux calls
//! both next hop objects. Each of our next hops is for one gateway, and a group
//! lists the ids of its next hops.

use std::net::IpAddr;
use std::num::NonZeroU32;

use libc::{AF_INET, AF_INET6, AF_UNSPEC, NLM_F_ACK, NLM_F_REQUEST};

use super::iface::InterfaceIndex;
use super::kernel::{Gateway, NextHopGroupId, NextHopId, NextHopObject, OtherNextHop, Via};
use super::linux::{ip_addr, RTNH_F_ONLINK, RTPROT_GGRT};
use super::linux_netlink::{parse_rtattrs, push_attr, read_u32, write_header, NLMSG_HDRLEN};
use super::Weight;

/// Missing from libc for musl.
pub(super) const RTM_NEWNEXTHOP: u16 = 104;
pub(super) const RTM_DELNEXTHOP: u16 = 105;
pub(super) const RTM_GETNEXTHOP: u16 = 106;
pub(super) const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_BLACKHOLE: u16 = 4;
pub(super) const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
const NHA_ENCAP: u16 = 8;

/// Size of `struct nhmsg`.
pub(super) const NHMSG_LEN: usize = 8;
/// Size of `struct nexthop_grp`.
const NEXTHOP_GRP_LEN: usize = 8;

/// A write of a next hop: its gateway and interface.
pub(super) fn encode_nh(id: NextHopId, gateway: &Gateway, flags: u16) -> Vec<u8> {
    let family = match gateway.addr {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let nh_flags = if gateway.onlink { RTNH_F_ONLINK } else { 0 };
    let mut buf = encode_nhmsg(id.into(), family as u8, RTPROT_GGRT, nh_flags);
    push_attr(&mut buf, NHA_OIF, &gateway.ifindex.get().to_ne_bytes());
    match gateway.addr {
        IpAddr::V4(addr) => push_attr(&mut buf, NHA_GATEWAY, &addr.octets()),
        IpAddr::V6(addr) => push_attr(&mut buf, NHA_GATEWAY, &addr.octets()),
    }
    write_header(&mut buf, RTM_NEWNEXTHOP, flags);
    buf
}

/// A write of a group. Each member is a `struct nexthop_grp`: the next hop's
/// id, then the weight minus one.
pub(super) fn encode_group(
    id: NextHopGroupId,
    members: &[(NextHopId, Weight)],
    flags: u16,
) -> Vec<u8> {
    let mut buf = encode_nhmsg(id.into(), AF_UNSPEC as u8, RTPROT_GGRT, 0);
    let mut group = Vec::with_capacity(members.len() * NEXTHOP_GRP_LEN);
    for (member, weight) in members {
        group.extend_from_slice(&NonZeroU32::from(*member).get().to_ne_bytes());
        group.extend_from_slice(&[weight.to_kernel(), 0, 0, 0]);
    }
    push_attr(&mut buf, NHA_GROUP, &group);
    write_header(&mut buf, RTM_NEWNEXTHOP, flags);
    buf
}

pub(super) fn encode_delete_nh(id: NonZeroU32) -> Vec<u8> {
    let mut buf = encode_nhmsg(id, AF_UNSPEC as u8, 0, 0);
    write_header(&mut buf, RTM_DELNEXTHOP, (NLM_F_REQUEST | NLM_F_ACK) as u16);
    buf
}

/// The header space, `struct nhmsg` (family, scope, protocol, reserved,
/// flags) and the id.
fn encode_nhmsg(id: NonZeroU32, family: u8, protocol: u8, nh_flags: u8) -> Vec<u8> {
    let mut buf = vec![0u8; NLMSG_HDRLEN];
    buf.extend_from_slice(&[family, 0, protocol, 0]);
    buf.extend_from_slice(&u32::from(nh_flags).to_ne_bytes());
    push_attr(&mut buf, NHA_ID, &id.get().to_ne_bytes());
    buf
}

/// Whether an `RTM_NEWNEXTHOP` or `RTM_DELNEXTHOP` payload is about a
/// next hop or group of ours.
pub(super) fn is_ours(payload: &[u8]) -> bool {
    payload.len() >= NHMSG_LEN && payload[2] == RTPROT_GGRT
}

/// The attributes of a next hop message.
#[derive(Default)]
struct NextHopAttrs {
    id: Option<NonZeroU32>,
    ifindex: Option<InterfaceIndex>,
    gateway: Option<IpAddr>,
    onlink: bool,
    blackhole: bool,
    encap: bool,
    /// Each member's id and weight.
    group: Option<Vec<(NonZeroU32, Weight)>>,
}

/// None if the payload is too short.
fn decode_attrs(payload: &[u8]) -> Option<NextHopAttrs> {
    if payload.len() < NHMSG_LEN {
        return None;
    }
    let mut attrs = NextHopAttrs {
        onlink: read_u32(&payload[4..]) & u32::from(RTNH_F_ONLINK) != 0,
        ..NextHopAttrs::default()
    };
    for (attr_type, data) in parse_rtattrs(&payload[NHMSG_LEN..]) {
        match attr_type {
            NHA_ID if data.len() >= 4 => attrs.id = NonZeroU32::new(read_u32(data)),
            NHA_OIF if data.len() >= 4 => attrs.ifindex = InterfaceIndex::new(read_u32(data)),
            NHA_GATEWAY => attrs.gateway = ip_addr(data),
            NHA_BLACKHOLE => attrs.blackhole = true,
            NHA_ENCAP => attrs.encap = true,
            NHA_GROUP => {
                let (members, _) = data.as_chunks::<NEXTHOP_GRP_LEN>();
                let members = members.iter().filter_map(|member| {
                    let id = NonZeroU32::new(read_u32(member))?;
                    Some((id, Weight::from_kernel(member[4])))
                });
                attrs.group = Some(members.collect());
            }
            _ => {}
        }
    }
    Some(attrs)
}

/// The id in an `RTM_NEWNEXTHOP` or `RTM_DELNEXTHOP` payload.
pub(super) fn decode_nh_id(payload: &[u8]) -> Option<NextHopGroupId> {
    decode_attrs(payload)?.id.map(NextHopGroupId::from)
}

/// A next hop or group of ours, from an `RTM_NEWNEXTHOP` payload.
pub(super) fn decode_nh(payload: &[u8]) -> Option<NextHopObject> {
    if !is_ours(payload) {
        return None;
    }
    let attrs = decode_attrs(payload)?;
    let id = attrs.id?;
    Some(match attrs.group {
        Some(members) => {
            let members = members.into_iter().map(|(id, weight)| (id.into(), weight));
            NextHopObject::Group(id.into(), members.collect())
        }
        None => {
            let gateway = Gateway {
                addr: attrs.gateway?,
                ifindex: attrs.ifindex?,
                onlink: attrs.onlink,
            };
            NextHopObject::NextHop(id.into(), gateway)
        }
    })
}

/// Another program's next hop or group, from an `RTM_NEWNEXTHOP` payload.
pub(super) fn decode_other_nh(payload: &[u8]) -> Option<(NextHopGroupId, OtherNextHop)> {
    if is_ours(payload) {
        return None;
    }
    let attrs = decode_attrs(payload)?;
    let nh = match (attrs.group, attrs.ifindex, attrs.gateway) {
        (Some(members), ..) => {
            let members = members.into_iter().map(|(id, weight)| (id.into(), weight));
            OtherNextHop::Group(members.collect())
        }
        _ if attrs.blackhole => OtherNextHop::Blackhole,
        _ if attrs.encap => OtherNextHop::Unusable,
        (_, Some(ifindex), Some(addr)) => OtherNextHop::Via(Via::Gateway(Gateway {
            addr,
            ifindex,
            onlink: attrs.onlink,
        })),
        (_, Some(ifindex), None) => OtherNextHop::Via(Via::Interface(ifindex)),
        // For bridge forwarding entries (`fdb`), not routes.
        (_, None, _) => OtherNextHop::Unusable,
    };
    Some((attrs.id?.into(), nh))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::iface::iface_index;
    use libc::RTPROT_STATIC;

    fn gateway(addr: &str, ifindex: u32, onlink: bool) -> Gateway {
        Gateway {
            addr: addr.parse().unwrap(),
            ifindex: iface_index(ifindex),
            onlink,
        }
    }

    fn nh_id(id: u32) -> NextHopId {
        NonZeroU32::new(id).unwrap().into()
    }

    fn group_id(id: u32) -> NextHopGroupId {
        NextHopGroupId::new(id).unwrap()
    }

    #[test]
    fn test_encode_bytes() {
        let attr = |attr_type: u16, data: &[u8]| {
            let mut buf = Vec::new();
            push_attr(&mut buf, attr_type, data);
            buf
        };
        let id = attr(NHA_ID, &7u32.to_ne_bytes());
        let cases = [
            (
                "IPv4 next hop",
                encode_nh(nh_id(7), &gateway("192.0.2.1", 2, false), 5),
                RTM_NEWNEXTHOP,
                [
                    vec![AF_INET as u8, 0, RTPROT_GGRT, 0, 0, 0, 0, 0],
                    id.clone(),
                    attr(NHA_OIF, &2u32.to_ne_bytes()),
                    attr(NHA_GATEWAY, &[192, 0, 2, 1]),
                ]
                .concat(),
            ),
            (
                "group",
                encode_group(
                    group_id(7),
                    &[(nh_id(8), Weight::ONE), (nh_id(9), Weight::MAX)],
                    5,
                ),
                RTM_NEWNEXTHOP,
                [
                    vec![AF_UNSPEC as u8, 0, RTPROT_GGRT, 0, 0, 0, 0, 0],
                    id.clone(),
                    attr(
                        NHA_GROUP,
                        &[
                            &8u32.to_ne_bytes()[..],
                            &[0, 0, 0, 0],
                            &9u32.to_ne_bytes(),
                            &[255, 0, 0, 0],
                        ]
                        .concat(),
                    ),
                ]
                .concat(),
            ),
            (
                "delete",
                encode_delete_nh(group_id(7).into()),
                RTM_DELNEXTHOP,
                [vec![0; NHMSG_LEN], id].concat(),
            ),
        ];
        for (name, buf, msg_type, payload) in cases {
            assert_eq!(read_u32(&buf) as usize, buf.len(), "{}", name);
            assert_eq!(buf[4..6], msg_type.to_ne_bytes(), "{}", name);
            assert_eq!(buf[NLMSG_HDRLEN..], payload, "{}", name);
        }
    }

    /// Another program's next hop with id 7 and these attributes.
    fn other_nh(attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut payload = vec![0, 0, RTPROT_STATIC, 0, 0, 0, 0, 0];
        push_attr(&mut payload, NHA_ID, &7u32.to_ne_bytes());
        for (attr_type, data) in attrs {
            push_attr(&mut payload, *attr_type, data);
        }
        payload
    }

    #[test]
    fn test_decode_other_nh() {
        let oif = (NHA_OIF, &2u32.to_ne_bytes()[..]);
        let via = |gateway| Some(OtherNextHop::Via(Via::Gateway(gateway)));
        let mut onlink = other_nh(&[oif, (NHA_GATEWAY, &[192, 0, 2, 1])]);
        onlink[4] = RTNH_F_ONLINK;
        let mut ours = other_nh(&[oif]);
        ours[2] = RTPROT_GGRT;
        let cases = [
            (
                "gateway",
                other_nh(&[oif, (NHA_GATEWAY, &[192, 0, 2, 1])]),
                via(gateway("192.0.2.1", 2, false)),
            ),
            ("onlink", onlink, via(gateway("192.0.2.1", 2, true))),
            (
                "interface",
                other_nh(&[oif]),
                Some(OtherNextHop::Via(Via::Interface(iface_index(2)))),
            ),
            (
                "blackhole",
                other_nh(&[(NHA_BLACKHOLE, &[])]),
                Some(OtherNextHop::Blackhole),
            ),
            (
                "encapsulation",
                other_nh(&[oif, (NHA_GATEWAY, &[192, 0, 2, 1]), (NHA_ENCAP, &[])]),
                Some(OtherNextHop::Unusable),
            ),
            (
                "group",
                other_nh(&[(
                    NHA_GROUP,
                    &[&8u32.to_ne_bytes()[..], &[2, 0, 0, 0]].concat(),
                )]),
                Some(OtherNextHop::Group(vec![(
                    group_id(8),
                    Weight::new(3).unwrap(),
                )])),
            ),
            ("ours", ours, None),
            ("too short", vec![0; 4], None),
        ];
        for (name, payload, expected) in cases {
            let expected = expected.map(|nh| (group_id(7), nh));
            assert_eq!(decode_other_nh(&payload), expected, "{}", name);
        }
    }

    #[test]
    fn test_decode_nh() {
        let mut other = encode_nh(nh_id(7), &gateway("192.0.2.1", 2, false), 0);
        other[NLMSG_HDRLEN + 2] = 3;
        let round_trip = |gateway: Gateway| {
            let buf = encode_nh(nh_id(7), &gateway, 0);
            (buf, Some(NextHopObject::NextHop(nh_id(7), gateway)))
        };
        let members = vec![(nh_id(8), Weight::ONE), (nh_id(9), Weight::MAX)];
        let cases = [
            ("IPv4", round_trip(gateway("192.0.2.1", 2, false))),
            ("IPv6", round_trip(gateway("fe80::1", 3, false))),
            ("onlink", round_trip(gateway("198.51.100.1", 2, true))),
            (
                "group",
                (
                    encode_group(group_id(7), &members, 0),
                    Some(NextHopObject::Group(group_id(7), members)),
                ),
            ),
            ("another program's", (other, None)),
            ("too short", (vec![0; NLMSG_HDRLEN + 4], None)),
        ];
        for (name, (buf, expected)) in cases {
            assert_eq!(decode_nh(&buf[NLMSG_HDRLEN..]), expected, "{}", name);
        }
    }
}
