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

//! What a link or address message from Linux says about an interface.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use libc::{
    AF_INET, AF_UNSPEC, IFF_LOWER_UP, IFF_RUNNING, IFF_UP, IFLA_MASTER, RTM_DELADDR, RTM_DELLINK,
    RTM_NEWADDR, RTM_NEWLINK,
};

use super::iface::IfaceIndex;
use super::kernel::{
    AddrChange, IfaceChange, KernelError, LinkChange, ObservedNh, ObservedNhState, ObservedRoute,
};
use super::linux_netlink::{parse_rtattrs, read_u32, NetlinkClient};
use crate::net::{Ipv4Net, Prefix};

/// Size of `struct ifinfomsg`.
pub(super) const IFINFOMSG_LEN: usize = 16;
/// Size of `struct ifaddrmsg`.
pub(super) const IFADDRMSG_LEN: usize = 8;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

/// Whether an interface can carry traffic.
pub(super) struct IfaceState {
    ifindex: IfaceIndex,
    /// Turned on, e.g. with `ip link set eth0 up`.
    up: bool,
    /// The cable is plugged in.
    has_carrier: bool,
}

/// An IPv4 address of an interface. It can have one several times, with other
/// subnets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Ipv4IfaceAddr {
    /// Our address, e.g. 192.0.2.1.
    addr: Ipv4Addr,
    /// What it reaches directly, e.g. 192.0.2.0/24, or 172.20.0.2/32 for a tunnel to
    /// 172.20.0.2.
    subnet: Ipv4Net,
}

/// What Linux says happened to an interface.
pub(super) enum IfaceEvent {
    /// The link is new or changed.
    LinkUpdated(IfaceState),
    LinkDeleted,
    /// E.g. about a bridge port.
    LinkOther,
    /// The address is new or changed.
    Ipv4AddrUpdated(Ipv4IfaceAddr),
    Ipv4AddrDeleted(Ipv4IfaceAddr),
    /// E.g. about an IPv6 address.
    AddrOther,
}

/// Follows which interfaces are down or have no carrier, and their IPv4 addresses, to
/// tell the state of next hops on them. Not IPv6 addresses: IPv6 routes can use an
/// interface without one.
#[derive(Default)]
pub(super) struct IfaceTracker {
    /// Interfaces that are set down.
    down: HashSet<IfaceIndex>,
    /// Interfaces that are set up, but have no carrier.
    no_carrier: HashSet<IfaceIndex>,
    /// IPv4 addresses of each interface. When the last one is deleted, IPv4 routes
    /// can't use the interface.
    ipv4_addrs: HashMap<IfaceIndex, HashSet<Ipv4IfaceAddr>>,
}

impl IfaceTracker {
    /// A tracker that starts with the interfaces as they are now.
    pub(super) async fn new() -> Result<Self, KernelError> {
        let mut tracker = Self::default();
        tracker.reload().await?;
        Ok(tracker)
    }

    /// Starts over with the interfaces as they are now. Reads them on a socket of its
    /// own. If that fails, the tracker stays as it was.
    pub(super) async fn reload(&mut self) -> Result<(), KernelError> {
        let mut netlink = NetlinkClient::new()?;
        let ifaces = netlink.links().await?;
        let addrs = netlink.ipv4_addrs().await?;
        *self = Self::from_ifaces(ifaces, addrs);
        Ok(())
    }

    fn from_ifaces(ifaces: Vec<IfaceState>, addrs: Vec<(IfaceIndex, Ipv4IfaceAddr)>) -> Self {
        let mut tracker = Self::default();
        for iface in ifaces {
            tracker.link_updated(iface);
        }
        for (ifindex, addr) in addrs {
            tracker.ipv4_addrs.entry(ifindex).or_default().insert(addr);
        }
        tracker
    }

    /// A route that Linux sent us, with the state of each next hop set. An IPv6 route
    /// loses its dead ones. Say it goes via 192.168.2.1 on eth1:
    ///
    /// 1. eth1's cable is unplugged. If `ignore_routes_with_linkdown` is 1, Linux says
    ///    that 192.168.2.1 is dead. If it is 0, Linux says that it isn't, and still
    ///    uses it. We set `NoCarrier` for both, and don't use it.
    /// 2. The cable is plugged in again. Linux only says that eth1 has carrier. So
    ///    `update` returns `CarrierUp`, and the route manager sets 192.168.2.1 to `Live`.
    /// 3. eth1 is set down. Linux says that 192.168.2.1 is dead, and we set `Dead`. The
    ///    same goes for an IPv4 route if eth1 has no IPv4 address.
    pub(super) fn with_nh_states(&self, route: ObservedRoute) -> ObservedRoute {
        let nhs = route.nhs.iter().map(|nh| ObservedNh {
            state: self.nh_state(&route, nh),
            ..nh.clone()
        });
        let nhs = nhs.filter(|nh| route.is_ipv4() || !nh.is_dead()).collect();
        ObservedRoute { nhs, ..route }
    }

    fn nh_state(&self, route: &ObservedRoute, nh: &ObservedNh) -> ObservedNhState {
        if self.check_dead(route, nh) {
            ObservedNhState::Dead
        } else if self.no_carrier.contains(&nh.via.ifindex()) {
            ObservedNhState::NoCarrier
        } else {
            ObservedNhState::Live
        }
    }

    /// Whether a next hop is dead, and doesn't only lack carrier.
    fn check_dead(&self, route: &ObservedRoute, nh: &ObservedNh) -> bool {
        if !nh.is_dead() {
            return false;
        }
        // Linux deletes an IPv4 route when its only next hop dies. If the route is still
        // there, `dead` only means no carrier, with `ignore_routes_with_linkdown` at 1.
        if route.is_ipv4() && route.nhs.len() == 1 {
            return false;
        }
        let ifindex = nh.via.ifindex();
        let is_down = self.down.contains(&ifindex);
        let lacks_ipv4_addr = route.is_ipv4() && !self.ipv4_addrs.contains_key(&ifindex);
        // If its interface is up and has an address, Linux only says `dead` because there is
        // no carrier.
        is_down || lacks_ipv4_addr
    }

    /// Follows an event of an interface. Returns what changed.
    pub(super) fn update(&mut self, ifindex: IfaceIndex, event: IfaceEvent) -> Vec<IfaceChange> {
        match event {
            IfaceEvent::LinkUpdated(state) => {
                let changes = self.link_updated(state).into_iter();
                changes.map(IfaceChange::Link).collect()
            }
            IfaceEvent::LinkDeleted => {
                self.down.remove(&ifindex);
                self.no_carrier.remove(&ifindex);
                self.ipv4_addrs.remove(&ifindex);
                vec![IfaceChange::Link(LinkChange::Deleted)]
            }
            IfaceEvent::LinkOther => vec![IfaceChange::Link(LinkChange::Other)],
            IfaceEvent::Ipv4AddrUpdated(addr) => {
                let change = self.ipv4_addr_updated(ifindex, addr);
                let mut changes = vec![IfaceChange::Addr(change)];
                // The next hops aren't dead anymore, but still have no carrier.
                if change == AddrChange::Ipv4Added && self.no_carrier.contains(&ifindex) {
                    changes.push(IfaceChange::Link(LinkChange::CarrierDown));
                }
                changes
            }
            IfaceEvent::Ipv4AddrDeleted(addr) => {
                vec![IfaceChange::Addr(self.ipv4_addr_deleted(ifindex, &addr))]
            }
            IfaceEvent::AddrOther => vec![IfaceChange::Addr(AddrChange::Other)],
        }
    }

    fn link_updated(&mut self, state: IfaceState) -> Vec<LinkChange> {
        if !state.up {
            self.down.insert(state.ifindex);
            self.no_carrier.remove(&state.ifindex);
            return vec![LinkChange::Down];
        }
        let mut changes = Vec::new();
        if self.down.remove(&state.ifindex) {
            changes.push(LinkChange::Up);
        }
        if !state.has_carrier {
            self.no_carrier.insert(state.ifindex);
            changes.push(LinkChange::CarrierDown);
        } else if self.no_carrier.remove(&state.ifindex) {
            changes.push(LinkChange::CarrierUp);
        }
        if changes.is_empty() {
            changes.push(LinkChange::Other);
        }
        changes
    }

    fn ipv4_addr_updated(&mut self, ifindex: IfaceIndex, addr: Ipv4IfaceAddr) -> AddrChange {
        // Also sent when e.g. its lifetime changes.
        let is_new = self.ipv4_addrs.entry(ifindex).or_default().insert(addr);
        if is_new && !self.down.contains(&ifindex) {
            AddrChange::Ipv4Added
        } else {
            AddrChange::Other
        }
    }

    fn ipv4_addr_deleted(&mut self, ifindex: IfaceIndex, addr: &Ipv4IfaceAddr) -> AddrChange {
        if let Some(addrs) = self.ipv4_addrs.get_mut(&ifindex) {
            addrs.remove(addr);
            if !addrs.is_empty() {
                return AddrChange::Other;
            }
            self.ipv4_addrs.remove(&ifindex);
        }
        AddrChange::NoIpv4Left
    }
}

/// The event in a link or address message, and its interface.
pub(super) fn decode_iface_event(
    msg_type: u16,
    payload: &[u8],
) -> Option<(IfaceIndex, IfaceEvent)> {
    let ifindex = decode_ifindex(payload)?;
    let event = match msg_type {
        RTM_NEWLINK => {
            decode_iface_state(payload).map_or(IfaceEvent::LinkOther, IfaceEvent::LinkUpdated)
        }
        RTM_DELLINK => {
            decode_iface_state(payload).map_or(IfaceEvent::LinkOther, |_| IfaceEvent::LinkDeleted)
        }
        RTM_NEWADDR => decode_ipv4_addr(payload).map_or(IfaceEvent::AddrOther, |(_, addr)| {
            IfaceEvent::Ipv4AddrUpdated(addr)
        }),
        RTM_DELADDR => decode_ipv4_addr(payload).map_or(IfaceEvent::AddrOther, |(_, addr)| {
            IfaceEvent::Ipv4AddrDeleted(addr)
        }),
        _ => return None,
    };
    Some((ifindex, event))
}

/// The interface that a link or address message is about. Both have its index at
/// the same offset.
fn decode_ifindex(payload: &[u8]) -> Option<IfaceIndex> {
    if payload.len() < IFADDRMSG_LEN {
        return None;
    }
    IfaceIndex::new(read_u32(&payload[4..]))
}

/// The link in an `RTM_NEWLINK` or `RTM_DELLINK` payload. None for a message
/// about a bridge port, with family `AF_BRIDGE`: a port that leaves its bridge
/// isn't deleted.
pub(super) fn decode_iface_state(payload: &[u8]) -> Option<IfaceState> {
    if payload.len() < IFINFOMSG_LEN || i32::from(payload[0]) != AF_UNSPEC {
        return None;
    }
    let ifindex = IfaceIndex::new(read_u32(&payload[4..]))?;
    let flags = read_u32(&payload[8..]);
    Some(IfaceState {
        ifindex,
        up: flags & IFF_UP as u32 != 0,
        has_carrier: flags & (IFF_RUNNING | IFF_LOWER_UP) as u32 != 0,
    })
}

/// The index of an interface in a VRF or bridge, and the VRF's or bridge's own
/// index, from an `RTM_NEWLINK` payload.
pub(super) fn decode_master(payload: &[u8]) -> Option<(IfaceIndex, IfaceIndex)> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let index = IfaceIndex::new(read_u32(&payload[4..]))?;
    let (_, master) = parse_rtattrs(&payload[IFINFOMSG_LEN..])
        .into_iter()
        .find(|(attr_type, data)| *attr_type == IFLA_MASTER && data.len() >= 4)?;
    Some((index, IfaceIndex::new(read_u32(master))?))
}

/// The address in an `RTM_NEWADDR` or `RTM_DELADDR` payload. None for IPv6.
pub(super) fn decode_ipv4_addr(payload: &[u8]) -> Option<(IfaceIndex, Ipv4IfaceAddr)> {
    if payload.len() < IFADDRMSG_LEN || i32::from(payload[0]) != AF_INET {
        return None;
    }
    let ifindex = IfaceIndex::new(read_u32(&payload[4..]))?;
    let attrs = parse_rtattrs(&payload[IFADDRMSG_LEN..]);
    // The kernel leaves out 0.0.0.0.
    let addr = |wanted: u16| {
        let mut found = attrs.iter().filter(|(attr_type, _)| *attr_type == wanted);
        let octets = found
            .next()
            .and_then(|(_, data)| <[u8; 4]>::try_from(*data).ok());
        octets.map_or(Ipv4Addr::UNSPECIFIED, Ipv4Addr::from)
    };
    let prefix_length = payload[1];
    if prefix_length > 32 {
        return None;
    }
    let peer = Ipv4Net {
        addr: addr(IFA_ADDRESS),
        prefix_length,
    };
    Some((
        ifindex,
        Ipv4IfaceAddr {
            addr: addr(IFA_LOCAL),
            subnet: peer.masked(prefix_length),
        },
    ))
}

#[cfg(test)]
mod tests {
    use libc::{AF_BRIDGE, AF_INET6, IFLA_MTU};
    use AddrChange::{Ipv4Added, NoIpv4Left};
    use IfaceChange::{Addr, Link};
    use LinkChange::{CarrierDown, CarrierUp, Deleted, Down, Up};
    use ObservedNhState::{Dead, Live, NoCarrier};

    use super::*;
    use crate::krib::iface::iface_index;
    use crate::krib::kernel::{ObservedRouteKind, Via};
    use crate::krib::linux_netlink::push_attr;
    use crate::krib::Weight;

    fn iface_state(ifindex: u32, up: bool) -> IfaceState {
        IfaceState {
            ifindex: iface_index(ifindex),
            up,
            has_carrier: up,
        }
    }

    /// A message about the link with index 3.
    fn link(family: i32, flags: i32) -> Vec<u8> {
        let mut payload = vec![0u8; IFINFOMSG_LEN];
        payload[0] = family as u8;
        payload[4..8].copy_from_slice(&3u32.to_ne_bytes());
        payload[8..12].copy_from_slice(&(flags as u32).to_ne_bytes());
        payload
    }

    /// A message about an address on that link.
    fn addr(family: i32, addr: [u8; 4], prefix_len: u8) -> Vec<u8> {
        addr_with_peer(family, addr, addr, prefix_len)
    }

    fn addr_with_peer(family: i32, addr: [u8; 4], peer: [u8; 4], prefix_len: u8) -> Vec<u8> {
        let mut payload = vec![0u8; IFADDRMSG_LEN];
        payload[0] = family as u8;
        payload[1] = prefix_len;
        payload[4..8].copy_from_slice(&3u32.to_ne_bytes());
        push_attr(&mut payload, IFA_ADDRESS, &peer);
        push_attr(&mut payload, IFA_LOCAL, &addr);
        payload
    }

    #[test]
    fn test_iface_changes() {
        let running = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
        let addr1 = || addr(AF_INET, [192, 0, 2, 1], 24);
        let addr1_mask = || addr(AF_INET, [192, 0, 2, 1], 25);
        let to_peer = |peer| addr_with_peer(AF_INET, [172, 20, 0, 1], peer, 32);
        let to_alice = || to_peer([172, 20, 0, 2]);
        let to_bob = || to_peer([172, 20, 0, 3]);
        // (name, messages and what changes with each). Before, the link is up
        // and has 192.0.2.1/24.
        let cases = [
            (
                "down and up",
                vec![
                    (
                        RTM_NEWLINK,
                        link(AF_UNSPEC, running),
                        vec![Link(LinkChange::Other)],
                    ),
                    (RTM_NEWLINK, link(AF_UNSPEC, 0), vec![Link(Down)]),
                    (RTM_NEWLINK, link(AF_UNSPEC, running), vec![Link(Up)]),
                    (
                        RTM_NEWLINK,
                        link(AF_UNSPEC, running),
                        vec![Link(LinkChange::Other)],
                    ),
                ],
            ),
            (
                "up without carrier",
                vec![
                    (
                        RTM_NEWLINK,
                        link(AF_UNSPEC, IFF_UP),
                        vec![Link(CarrierDown)],
                    ),
                    (RTM_NEWLINK, link(AF_UNSPEC, 0), vec![Link(Down)]),
                    (
                        RTM_NEWLINK,
                        link(AF_UNSPEC, IFF_UP),
                        vec![Link(Up), Link(CarrierDown)],
                    ),
                    (
                        RTM_NEWADDR,
                        addr1_mask(),
                        vec![Addr(Ipv4Added), Link(CarrierDown)],
                    ),
                    (RTM_NEWLINK, link(AF_UNSPEC, running), vec![Link(CarrierUp)]),
                    (
                        RTM_NEWLINK,
                        link(AF_UNSPEC, running),
                        vec![Link(LinkChange::Other)],
                    ),
                ],
            ),
            (
                "deleted and created again",
                vec![
                    (
                        RTM_DELLINK,
                        link(AF_BRIDGE, running),
                        vec![Link(LinkChange::Other)],
                    ),
                    (RTM_DELLINK, link(AF_UNSPEC, 0), vec![Link(Deleted)]),
                    (RTM_NEWADDR, addr1(), vec![Addr(Ipv4Added)]),
                ],
            ),
            (
                "netmask changed: the old address goes first",
                vec![
                    (RTM_DELADDR, addr1(), vec![Addr(NoIpv4Left)]),
                    (RTM_NEWADDR, addr1_mask(), vec![Addr(Ipv4Added)]),
                ],
            ),
            (
                "netmask changed: the new address comes first",
                vec![
                    (RTM_NEWADDR, addr1_mask(), vec![Addr(Ipv4Added)]),
                    (RTM_DELADDR, addr1(), vec![Addr(AddrChange::Other)]),
                    (RTM_DELADDR, addr1_mask(), vec![Addr(NoIpv4Left)]),
                ],
            ),
            (
                "same address with two peers",
                vec![
                    (RTM_DELADDR, addr1(), vec![Addr(NoIpv4Left)]),
                    (RTM_NEWADDR, to_alice(), vec![Addr(Ipv4Added)]),
                    (RTM_NEWADDR, to_bob(), vec![Addr(Ipv4Added)]),
                    (RTM_DELADDR, to_alice(), vec![Addr(AddrChange::Other)]),
                    (RTM_DELADDR, to_bob(), vec![Addr(NoIpv4Left)]),
                ],
            ),
            (
                "address sent again, and IPv6",
                vec![
                    (RTM_NEWADDR, addr1(), vec![Addr(AddrChange::Other)]),
                    (
                        RTM_NEWADDR,
                        addr(AF_INET6, [0; 4], 64),
                        vec![Addr(AddrChange::Other)],
                    ),
                    (
                        RTM_DELADDR,
                        addr(AF_INET6, [0; 4], 64),
                        vec![Addr(AddrChange::Other)],
                    ),
                ],
            ),
            (
                "address added while down",
                vec![
                    (RTM_NEWLINK, link(AF_UNSPEC, 0), vec![Link(Down)]),
                    (RTM_NEWADDR, addr1_mask(), vec![Addr(AddrChange::Other)]),
                ],
            ),
        ];
        for (name, messages) in cases {
            let ifaces = vec![decode_iface_state(&link(AF_UNSPEC, running)).unwrap()];
            let addrs = vec![decode_ipv4_addr(&addr1()).unwrap()];
            let mut tracker = IfaceTracker::from_ifaces(ifaces, addrs);
            for (step, (msg_type, payload, expected)) in messages.into_iter().enumerate() {
                let (ifindex, event) = decode_iface_event(msg_type, &payload).unwrap();
                let found = tracker.update(ifindex, event);
                assert_eq!(found, expected, "{} step {}", name, step);
            }
        }

        // Down from the start.
        let mut tracker = IfaceTracker::from_ifaces(vec![iface_state(3, false)], vec![]);
        let (ifindex, event) = decode_iface_event(RTM_NEWADDR, &addr1()).unwrap();
        assert_eq!(tracker.update(ifindex, event), [Addr(AddrChange::Other)]);
    }

    #[test]
    fn test_decode_master() {
        let link = |index: u32, attrs: &[(u16, u32)]| {
            let mut payload = vec![0u8; IFINFOMSG_LEN];
            payload[4..8].copy_from_slice(&index.to_ne_bytes());
            for (attr_type, value) in attrs {
                push_attr(&mut payload, *attr_type, &value.to_ne_bytes());
            }
            payload
        };
        let mtu = (IFLA_MTU, 1500);
        let cases = [
            ("no master", link(3, &[mtu]), None),
            (
                "in a VRF",
                link(3, &[mtu, (IFLA_MASTER, 9)]),
                Some((iface_index(3), iface_index(9))),
            ),
            ("cut short", vec![0u8; IFINFOMSG_LEN - 1], None),
        ];
        for (name, payload, expected) in cases {
            assert_eq!(decode_master(&payload), expected, "{}", name);
        }
    }

    /// Interface  link         IPv4 address
    /// 1          up           yes
    /// 2          up           no
    /// 3          down         yes
    /// 4          no carrier   yes
    #[test]
    fn test_with_nh_states() {
        const V4: &str = "10.0.0.0/8";
        const V6: &str = "2001:db8::/32";
        let nhs = |states: &[(u32, ObservedNhState)]| -> Vec<ObservedNh> {
            let nhs = states.iter().map(|(ifindex, state)| ObservedNh {
                via: Via::Iface(iface_index(*ifindex)),
                weight: Weight::ONE,
                state: *state,
            });
            nhs.collect()
        };
        let (_, addr) = decode_ipv4_addr(&addr(AF_INET, [192, 0, 2, 1], 24)).unwrap();
        let tracker = IfaceTracker::from_ifaces(
            vec![
                iface_state(1, true),
                iface_state(2, true),
                iface_state(3, false),
                IfaceState {
                    has_carrier: false,
                    ..iface_state(4, true)
                },
            ],
            [1, 3, 4]
                .map(|ifindex| (iface_index(ifindex), addr))
                .to_vec(),
        );
        // (prefix, interfaces and states of the next hops in Linux, and in our copy)
        type States = Vec<(u32, ObservedNhState)>;
        let cases: Vec<(&str, States, States)> = vec![
            (V4, vec![(1, Live)], vec![(1, Live)]),
            (V4, vec![(1, Dead)], vec![(1, Live)]),
            (
                V4,
                vec![(1, Live), (2, Dead), (3, Dead)],
                vec![(1, Live), (2, Dead), (3, Dead)],
            ),
            (V4, vec![(1, Dead), (2, Dead)], vec![(1, Live), (2, Dead)]),
            // The route would be gone if its only next hop were dead.
            (V4, vec![(2, Dead)], vec![(2, Live)]),
            // Dead for Linux only if ignore_routes_with_linkdown is 1.
            (V4, vec![(4, Live)], vec![(4, NoCarrier)]),
            (V4, vec![(4, Dead)], vec![(4, NoCarrier)]),
            (
                V4,
                vec![(3, Dead), (4, Dead)],
                vec![(3, Dead), (4, NoCarrier)],
            ),
            (V6, vec![(2, Dead)], vec![(2, Live)]),
            (
                V6,
                vec![(1, Live), (2, Dead), (3, Dead), (4, Dead)],
                vec![(1, Live), (2, Live), (4, NoCarrier)],
            ),
        ];
        for (prefix, in_linux, expected) in cases {
            let route = ObservedRoute {
                prefix: prefix.parse().unwrap(),
                metric: 0,
                ours: false,
                connected: false,
                kind: ObservedRouteKind::Unicast,
                nhs: nhs(&in_linux),
                nh_id: None,
                other_attrs: Box::default(),
            };
            let observed = tracker.with_nh_states(route);
            assert_eq!(observed.nhs, nhs(&expected), "{} {:?}", prefix, in_linux);
        }
    }
}
