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

//! Linux kernel: routes and interface events over rtnetlink.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use libc::{
    AF_INET, AF_INET6, AF_UNSPEC, NLMSG_DONE, NLMSG_ERROR, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_REPLACE, NLM_F_REQUEST, RTA_DST, RTA_GATEWAY, RTA_MULTIPATH, RTA_OIF, RTA_PRIORITY,
    RTA_TABLE, RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE,
    RTMGRP_LINK, RTM_DELADDR, RTM_DELLINK, RTM_DELROUTE, RTM_F_CLONED, RTM_GETROUTE, RTM_NEWADDR,
    RTM_NEWLINK, RTM_NEWROUTE, RTN_BLACKHOLE, RTN_PROHIBIT, RTN_UNICAST, RTN_UNREACHABLE,
    RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN,
};
use tokio::time::sleep;
use tracing::warn;

use super::iface::{read_ifaces, InterfaceIndex, InterfaceInfo};
use super::kernel::{
    FibNextHop, FibRoute, FibRouteKind, Kernel, KernelError, KernelEvent, KernelEventSender,
    Neighbor, Via, WATCH_RETRY,
};
use super::netlink::{
    align, io_error, nlmsgerr_result, parse_nlmsgs, parse_rtattrs, push_attr, read_u16, read_u32,
    write_header, NetlinkSocket, NLMSG_HDRLEN,
};
use super::{KernelNextHop, KernelRoute, Weight};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

/// Kernel protocol ID of our routes (`proto ggrt`).
pub const RTPROT_GGRT: u8 = 210;

/// Size of `struct rtmsg`.
const RTMSG_LEN: usize = 12;
/// Size of `struct rtnexthop`.
const RTNH_LEN: usize = 8;

/// Missing from libc for musl.
const RTA_VIA: u16 = 18;
const RTA_ENCAP: u16 = 22;
const RTNH_F_ONLINK: u8 = 4;

const RECV_BUF_LEN: usize = 64 * 1024;

/// Kernel receive buffer of the event socket, so a burst of others' route
/// changes fits.
const EVENT_SOCKET_BUF_LEN: usize = 32 * 1024 * 1024;

/// Netlink groups of link, address and route changes.
const EVENT_GROUPS: u32 =
    (RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE)
        as u32;

/// Most reads of all routes in a row, while IPv6 routes keep being deleted.
const MAX_READS: usize = 5;

/// Routes in the main table over netlink, and interfaces. One request at
/// a time: we read a request's replies before sending the next.
pub struct LinuxKernel {
    socket: NetlinkSocket,
    /// The write socket's port ID, shared with the watcher so its filter
    /// drops the events of our own writes.
    port_id: Arc<AtomicU32>,
    recv_buf: Vec<u8>,
}

impl LinuxKernel {
    pub fn new() -> Result<Self, KernelError> {
        let socket = NetlinkSocket::open(0)?;
        let port_id = Arc::new(AtomicU32::new(socket.port_id()?));
        Ok(LinuxKernel {
            socket,
            port_id,
            recv_buf: vec![0u8; RECV_BUF_LEN],
        })
    }

    /// Sends a request and reads its ACK.
    async fn request(&mut self, message: &[u8]) -> Result<(), KernelError> {
        self.send(message).await?;
        loop {
            let len = self.recv().await?;
            for reply in parse_nlmsgs(&self.recv_buf[..len]) {
                if reply.msg_type == NLMSG_ERROR as u16 {
                    return nlmsgerr_result(reply.payload);
                }
            }
        }
    }

    /// Sends a message. After a socket error we open a new socket, so no
    /// reply is left to be read as the next request's.
    async fn send(&mut self, message: &[u8]) -> Result<(), KernelError> {
        let result = self.socket.send(message).await;
        if result.is_err() {
            self.reopen();
        }
        result
    }

    /// Reads replies into `recv_buf`. After a socket error we open a new
    /// socket, as in `send`.
    async fn recv(&mut self) -> Result<usize, KernelError> {
        let result = self.socket.recv(&mut self.recv_buf).await;
        if result.is_err() {
            self.reopen();
        }
        result
    }

    fn reopen(&mut self) {
        let opened = NetlinkSocket::open(0)
            .and_then(|socket| socket.port_id().map(|port_id| (socket, port_id)));
        match opened {
            Ok((socket, port_id)) => {
                self.socket = socket;
                self.port_id.store(port_id, Ordering::Relaxed);
            }
            Err(err) => warn!(%err, "failed to reopen netlink socket"),
        }
    }

    /// Every route in the main table, IPv4 and IPv6.
    async fn dump_routes(&mut self) -> Result<Vec<FibRoute>, KernelError> {
        let mut message = vec![0u8; NLMSG_HDRLEN + RTMSG_LEN];
        // Family: AF_UNSPEC dumps every family.
        message[NLMSG_HDRLEN] = AF_UNSPEC as u8;
        write_header(
            &mut message,
            RTM_GETROUTE,
            (NLM_F_REQUEST | NLM_F_DUMP) as u16,
        );
        self.send(&message).await?;

        let mut routes = Vec::new();
        loop {
            let len = self.recv().await?;
            for reply in parse_nlmsgs(&self.recv_buf[..len]) {
                match reply.msg_type {
                    t if t == NLMSG_DONE as u16 => return Ok(routes),
                    t if t == NLMSG_ERROR as u16 => nlmsgerr_result(reply.payload)?,
                    RTM_NEWROUTE => routes.extend(decode_route(reply.payload)),
                    _ => {}
                }
            }
        }
    }
}

impl Kernel for LinuxKernel {
    async fn add_routes(
        &mut self,
        metric: u32,
        routes: &[KernelRoute],
    ) -> Vec<Result<(), KernelError>> {
        let mut results = Vec::with_capacity(routes.len());
        for route in routes {
            results.push(self.request(&encode_add(metric, route)).await);
        }
        results
    }

    async fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        let mut results = Vec::with_capacity(prefixes.len());
        for prefix in prefixes {
            results.push(self.request(&encode_delete(metric, prefix)).await);
        }
        results
    }

    async fn delete_all_routes(&mut self) -> Result<(), KernelError> {
        let ours = self
            .dump_routes()
            .await?
            .into_iter()
            .filter(|route| route.ours);
        for FibRoute { prefix, metric, .. } in ours {
            match self.request(&encode_delete(metric, &prefix)).await {
                Ok(()) | Err(KernelError::NotFound) => {}
                Err(KernelError::Permission) => return Err(KernelError::Permission),
                Err(err) => warn!(%prefix, %err, "failed to delete leftover route"),
            }
        }
        Ok(())
    }

    /// The kernel resumes a long IPv6 dump by counting routes, so a delete
    /// meanwhile makes it skip others. It doesn't flag such a dump, so we
    /// watch for deletes, and read again.
    async fn routes(&mut self) -> Result<Vec<FibRoute>, KernelError> {
        let deletes = NetlinkSocket::open(RTMGRP_IPV6_ROUTE as u32)?;
        let mut routes = Vec::new();
        for _ in 0..MAX_READS {
            let read = self.dump_routes().await?;
            if !saw_delete(&deletes, &mut self.recv_buf)? {
                return Ok(read);
            }
            routes = merge_reads(routes, read);
        }
        Ok(routes)
    }

    async fn ifaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError> {
        read_ifaces().map_err(io_error)
    }

    fn subscribe(&mut self, events_tx: KernelEventSender) -> Result<(), KernelError> {
        let socket = open_event_socket(self.port_id.load(Ordering::Relaxed))?;
        tokio::spawn(watch(socket, self.port_id.clone(), events_tx));
        Ok(())
    }
}

/// Whether a route was deleted, from the events waiting on `socket`.
fn saw_delete(socket: &NetlinkSocket, buf: &mut [u8]) -> Result<bool, KernelError> {
    let mut deleted = false;
    loop {
        match socket.try_recv(buf) {
            Ok(Some(len)) => {
                deleted |= parse_nlmsgs(&buf[..len])
                    .iter()
                    .any(|message| message.msg_type == RTM_DELROUTE);
            }
            Ok(None) => return Ok(deleted),
            // Events lost: one may have been a delete.
            Err(KernelError::Io(libc::ENOBUFS)) => deleted = true,
            Err(err) => return Err(err),
        }
    }
}

/// `newer`, and the IPv6 routes only `older` has: skipped in `newer`, or
/// deleted since, and then the event is still to come. IPv4 reads skip
/// nothing, and some IPv4 deletes have no event.
fn merge_reads(older: Vec<FibRoute>, mut newer: Vec<FibRoute>) -> Vec<FibRoute> {
    let read: HashSet<(IpNetwork, u32)> = newer
        .iter()
        .map(|route| (route.prefix, route.metric))
        .collect();
    newer.extend(older.into_iter().filter(|route| {
        matches!(route.prefix, IpNetwork::V6(_)) && !read.contains(&(route.prefix, route.metric))
    }));
    newer
}

/// A socket for link, address and route events, without those of writes on
/// the socket with port ID `own`.
fn open_event_socket(own: u32) -> Result<NetlinkSocket, KernelError> {
    let socket = NetlinkSocket::open(EVENT_GROUPS)?;
    socket.set_receive_buffer(EVENT_SOCKET_BUF_LEN);
    socket.drop_messages_from(own)?;
    Ok(socket)
}

/// Tells krib about each change to interfaces and each route change others
/// make, until krib is gone. On `ENOBUFS` or a socket error, events were
/// lost, so krib reads everything again.
async fn watch(mut socket: NetlinkSocket, own: Arc<AtomicU32>, events_tx: KernelEventSender) {
    let mut filtered = own.load(Ordering::Relaxed);
    let mut buf = vec![0u8; RECV_BUF_LEN];
    loop {
        // Our write socket was opened again, with a new port ID.
        let current = own.load(Ordering::Relaxed);
        if current != filtered {
            match socket.drop_messages_from(current) {
                Ok(()) => filtered = current,
                Err(err) => warn!(%err, "failed to filter route events"),
            }
        }
        // Events lost: read everything again.
        let lost = vec![KernelEvent::InterfacesChanged, KernelEvent::RoutesLost];
        let batch = match socket.recv(&mut buf).await {
            Ok(len) => decode_events(&buf[..len]),
            Err(KernelError::Io(libc::ENOBUFS)) => lost,
            Err(err) => {
                warn!(%err, "failed to watch the kernel, opening a new socket");
                loop {
                    sleep(WATCH_RETRY).await;
                    if events_tx.is_closed() {
                        return;
                    }
                    match open_event_socket(own.load(Ordering::Relaxed)) {
                        Ok(new) => break socket = new,
                        Err(err) => warn!(%err, "failed to open watch socket"),
                    }
                }
                filtered = own.load(Ordering::Relaxed);
                lost
            }
        };
        for event in batch {
            if !events_tx.send(event) {
                return;
            }
        }
    }
}

/// The events in a datagram: one `InterfacesChanged` for any link or
/// address messages, and a route event for each route message.
fn decode_events(buf: &[u8]) -> Vec<KernelEvent> {
    let mut events = Vec::new();
    let mut ifaces_changed = false;
    for message in parse_nlmsgs(buf) {
        match message.msg_type {
            RTM_NEWLINK | RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR => ifaces_changed = true,
            RTM_NEWROUTE => {
                let event = if message.flags & NLM_F_REPLACE as u16 != 0 {
                    KernelEvent::RouteReplaced
                } else {
                    KernelEvent::RouteAdded
                };
                events.extend(decode_route(message.payload).map(event))
            }
            RTM_DELROUTE => {
                events.extend(decode_route(message.payload).map(KernelEvent::RouteDeleted))
            }
            _ => {}
        }
    }
    if ifaces_changed {
        events.insert(0, KernelEvent::InterfacesChanged);
    }
    events
}

/// An add or replace of our route with kernel metric `metric`. Its next
/// hops go in `RTA_MULTIPATH`, even a single one.
fn encode_add(metric: u32, route: &KernelRoute) -> Vec<u8> {
    let mut buf = encode_rtmsg(metric, &route.prefix, RT_SCOPE_UNIVERSE, RTN_UNICAST);
    let mut multipath = Vec::new();
    for next_hop in &route.nhs {
        push_rtnexthop(&mut multipath, &route.prefix, next_hop);
    }
    push_attr(&mut buf, RTA_MULTIPATH, &multipath);
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    write_header(&mut buf, RTM_NEWROUTE, flags as u16);
    buf
}

/// The gateway attribute of a next hop for `prefix`.
fn push_gateway(buf: &mut Vec<u8>, prefix: &IpNetwork, gateway: IpAddr) {
    match (prefix, gateway) {
        (_, IpAddr::V4(addr)) => push_attr(buf, RTA_GATEWAY, &addr.octets()),
        // An IPv4 route with an IPv6 gateway takes `struct
        // rtvia`: the gateway's family, then its address.
        (IpNetwork::V4(_), IpAddr::V6(addr)) => {
            let mut via = (AF_INET6 as u16).to_ne_bytes().to_vec();
            via.extend_from_slice(&addr.octets());
            push_attr(buf, RTA_VIA, &via);
        }
        (IpNetwork::V6(_), IpAddr::V6(addr)) => push_attr(buf, RTA_GATEWAY, &addr.octets()),
    }
}

/// An `RTA_MULTIPATH` entry: `struct rtnexthop` (length, flags, weight
/// minus one, interface), then the gateway.
fn push_rtnexthop(buf: &mut Vec<u8>, prefix: &IpNetwork, next_hop: &KernelNextHop) {
    let start = buf.len();
    let flags = if next_hop.neighbor.onlink {
        RTNH_F_ONLINK
    } else {
        0
    };
    buf.extend_from_slice(&[0, 0, flags, next_hop.weight.to_kernel()]);
    buf.extend_from_slice(&next_hop.neighbor.ifindex.get().to_ne_bytes());
    push_gateway(buf, prefix, next_hop.neighbor.addr);
    let len = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
}

/// A delete of our route with kernel metric `metric`. It names only
/// prefix, protocol, metric and table, so it matches whatever the next hop.
fn encode_delete(metric: u32, prefix: &IpNetwork) -> Vec<u8> {
    // Matches any scope and type.
    let mut buf = encode_rtmsg(metric, prefix, RT_SCOPE_NOWHERE, 0);
    write_header(&mut buf, RTM_DELROUTE, (NLM_F_REQUEST | NLM_F_ACK) as u16);
    buf
}

/// The header space, `rtmsg` and attributes for our route in the main table.
fn encode_rtmsg(metric: u32, prefix: &IpNetwork, scope: u8, route_type: u8) -> Vec<u8> {
    let (family, dst) = match prefix {
        IpNetwork::V4(net) => (AF_INET as u8, net.addr.octets().to_vec()),
        IpNetwork::V6(net) => (AF_INET6 as u8, net.addr.octets().to_vec()),
    };

    let mut buf = vec![0u8; NLMSG_HDRLEN];
    buf.extend_from_slice(&[
        family,
        prefix.prefix_len(),
        0,
        0,
        RT_TABLE_MAIN,
        RTPROT_GGRT,
        scope,
        route_type,
    ]);
    buf.extend_from_slice(&0u32.to_ne_bytes());
    push_attr(&mut buf, RTA_TABLE, &u32::from(RT_TABLE_MAIN).to_ne_bytes());
    push_attr(&mut buf, RTA_DST, &dst);
    push_attr(&mut buf, RTA_PRIORITY, &metric.to_ne_bytes());
    buf
}

/// A route in the main table, from an `RTM_NEWROUTE` or
/// `RTM_DELROUTE` payload.
fn decode_route(payload: &[u8]) -> Option<FibRoute> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let family = i32::from(payload[0]);
    let prefix_len = payload[1];
    let mut table = u32::from(payload[4]);
    let protocol = payload[5];
    let flags = read_u32(&payload[8..]);
    // Cache entries, e.g. from path MTU discovery, aren't routes.
    if flags & RTM_F_CLONED != 0 {
        return None;
    }
    let kind = match payload[7] {
        RTN_UNICAST => FibRouteKind::Unicast,
        RTN_BLACKHOLE => FibRouteKind::Blackhole,
        RTN_UNREACHABLE => FibRouteKind::Unreachable,
        RTN_PROHIBIT => FibRouteKind::Prohibit,
        _ => return None,
    };

    let mut dst = None;
    let mut metric = 0;
    let mut multipath = None;
    let attrs = &payload[RTMSG_LEN..];
    for (attr_type, data) in parse_rtattrs(attrs) {
        match attr_type {
            RTA_DST => dst = Some(data),
            RTA_PRIORITY if data.len() >= 4 => metric = read_u32(data),
            RTA_TABLE if data.len() >= 4 => table = read_u32(data),
            RTA_MULTIPATH => multipath = Some(data),
            _ => {}
        }
    }
    if table != u32::from(RT_TABLE_MAIN) {
        return None;
    }

    let prefix = match family {
        AF_INET => IpNetwork::V4(Ipv4Net {
            addr: dst.map_or(Some(Ipv4Addr::UNSPECIFIED), ipv4)?,
            prefix_length: prefix_len,
        }),
        AF_INET6 => IpNetwork::V6(Ipv6Net {
            addr: dst.map_or(Some(Ipv6Addr::UNSPECIFIED), ipv6)?,
            prefix_length: prefix_len,
        }),
        _ => return None,
    };
    let nhs = match (kind, multipath) {
        (FibRouteKind::Unicast, Some(data)) => decode_multipath(data),
        (FibRouteKind::Unicast, None) => decode_next_hop(None, flags as u8, Weight::ONE, attrs)
            .into_iter()
            .collect(),
        _ => Vec::new(),
    };
    Some(FibRoute {
        prefix,
        metric,
        ours: protocol == RTPROT_GGRT,
        kind,
        nhs,
    })
}

/// A next hop from its attributes, on `ifindex` or the interface in
/// `RTA_OIF`, with its `RTNH_F_*` flags. None without an interface (a route by
/// next hop id only), with encapsulation (e.g. MPLS labels), which we can't
/// write, or if the gateway isn't an IP address.
fn decode_next_hop(
    mut ifindex: Option<InterfaceIndex>,
    flags: u8,
    weight: Weight,
    attrs: &[u8],
) -> Option<FibNextHop> {
    let mut gateway = None;
    for (attr_type, data) in parse_rtattrs(attrs) {
        match attr_type {
            RTA_GATEWAY => gateway = Some(ip_addr(data)?),
            // `struct rtvia`: an address family, then the address.
            RTA_VIA if data.len() >= 2 => gateway = Some(ip_addr(&data[2..])?),
            RTA_OIF if data.len() >= 4 => ifindex = InterfaceIndex::new(read_u32(data)),
            RTA_ENCAP => return None,
            _ => {}
        }
    }
    let ifindex = ifindex?;
    let via = match gateway {
        Some(addr) => Via::Gateway(Neighbor {
            addr,
            ifindex,
            onlink: flags & RTNH_F_ONLINK != 0,
        }),
        None => Via::Interface(ifindex),
    };
    Some(FibNextHop { via, weight })
}

/// The next hops of an `RTA_MULTIPATH` attribute: each a `struct
/// rtnexthop` followed by its attributes.
fn decode_multipath(mut data: &[u8]) -> Vec<FibNextHop> {
    let mut nhs = Vec::new();
    while data.len() >= RTNH_LEN {
        let len = read_u16(data) as usize;
        if len < RTNH_LEN || len > data.len() {
            break;
        }
        nhs.extend(decode_next_hop(
            InterfaceIndex::new(read_u32(&data[4..])),
            data[2],
            Weight::from_kernel(data[3]),
            &data[RTNH_LEN..len],
        ));
        data = &data[align(len).min(data.len())..];
    }
    nhs
}

fn ip_addr(data: &[u8]) -> Option<IpAddr> {
    match data.len() {
        4 => ipv4(data).map(IpAddr::V4),
        16 => ipv6(data).map(IpAddr::V6),
        _ => None,
    }
}

fn ipv4(data: &[u8]) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = data.try_into().ok()?;
    Some(Ipv4Addr::from(octets))
}

fn ipv6(data: &[u8]) -> Option<Ipv6Addr> {
    let octets: [u8; 16] = data.try_into().ok()?;
    Some(Ipv6Addr::from(octets))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::iface::iface_index;
    use crate::krib::kernel::fib_route;
    use libc::RTPROT_STATIC;
    use std::slice;
    use FibRouteKind::{Blackhole, Prohibit, Unicast, Unreachable};

    /// `RTA_NH_ID`, a next hop object's id.
    const RTA_NH_ID: u16 = 30;

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(prefix: &str, gateway: &str, ifindex: u32) -> KernelRoute {
        ecmp_route(prefix, &[(gateway, ifindex)])
    }

    /// A route through each of `nhs`: a gateway and its interface.
    fn ecmp_route(prefix: &str, nhs: &[(&str, u32)]) -> KernelRoute {
        KernelRoute {
            prefix: net(prefix),
            nhs: nhs
                .iter()
                .map(|(gateway, ifindex)| KernelNextHop {
                    neighbor: Neighbor {
                        addr: gateway.parse().unwrap(),
                        ifindex: iface_index(*ifindex),
                        onlink: false,
                    },
                    weight: Weight::ONE,
                })
                .collect(),
        }
    }

    #[test]
    fn test_encode_add_ipv4() {
        let flags = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE) as u16;
        let buf = encode_add(20, &route("10.0.0.0/24", "192.0.2.1", 2));

        let mut expected = Vec::new();
        expected.extend_from_slice(&72u32.to_ne_bytes());
        expected.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
        expected.extend_from_slice(&flags.to_ne_bytes());
        expected.extend_from_slice(&0u32.to_ne_bytes());
        expected.extend_from_slice(&0u32.to_ne_bytes());
        expected.extend_from_slice(&[
            AF_INET as u8,
            24,
            0,
            0,
            RT_TABLE_MAIN,
            RTPROT_GGRT,
            RT_SCOPE_UNIVERSE,
            RTN_UNICAST,
            0,
            0,
            0,
            0,
        ]);
        for (attr_type, data) in [
            (RTA_TABLE, u32::from(RT_TABLE_MAIN).to_ne_bytes().to_vec()),
            (RTA_DST, vec![10, 0, 0, 0]),
            (RTA_PRIORITY, 20u32.to_ne_bytes().to_vec()),
        ] {
            expected.extend_from_slice(&8u16.to_ne_bytes());
            expected.extend_from_slice(&attr_type.to_ne_bytes());
            expected.extend_from_slice(&data);
        }
        // One next hop, still in `RTA_MULTIPATH`.
        expected.extend_from_slice(&20u16.to_ne_bytes());
        expected.extend_from_slice(&RTA_MULTIPATH.to_ne_bytes());
        expected.extend(rtnexthop(2, Ipv4Addr::new(192, 0, 2, 1), 1));
        assert_eq!(buf, expected);
    }

    #[test]
    fn test_encode_add_multipath() {
        let buf = encode_add(
            20,
            &KernelRoute {
                nhs: vec![
                    KernelNextHop {
                        neighbor: Neighbor {
                            addr: "192.0.2.1".parse().unwrap(),
                            ifindex: iface_index(2),
                            onlink: false,
                        },
                        weight: Weight::ONE,
                    },
                    KernelNextHop {
                        neighbor: Neighbor {
                            addr: "192.0.2.2".parse().unwrap(),
                            ifindex: iface_index(3),
                            onlink: false,
                        },
                        weight: Weight::MAX,
                    },
                ],
                ..ecmp_route("10.0.0.0/24", &[])
            },
        );
        let messages = parse_nlmsgs(&buf);
        let attrs = parse_rtattrs(&messages[0].payload[RTMSG_LEN..]);
        let multipath = attrs
            .iter()
            .find(|(attr_type, _)| *attr_type == RTA_MULTIPATH)
            .map(|(_, data)| data.to_vec());
        let mut expected = rtnexthop(2, "192.0.2.1".parse().unwrap(), 1);
        expected.extend(rtnexthop(3, "192.0.2.2".parse().unwrap(), 256));
        assert_eq!(multipath, Some(expected));
        assert!(!attrs
            .iter()
            .any(|(attr_type, _)| *attr_type == RTA_GATEWAY || *attr_type == RTA_OIF));
    }

    #[test]
    fn test_encode_delete_has_no_next_hop() {
        let buf = encode_delete(30, &net("2001:db8::/32"));
        assert_eq!(
            &buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 8],
            &[
                AF_INET6 as u8,
                32,
                0,
                0,
                RT_TABLE_MAIN,
                RTPROT_GGRT,
                RT_SCOPE_NOWHERE,
                0
            ]
        );
        let attrs = parse_rtattrs(&buf[NLMSG_HDRLEN + RTMSG_LEN..]);
        let types: Vec<u16> = attrs.iter().map(|(attr_type, _)| *attr_type).collect();
        assert_eq!(types, vec![RTA_TABLE, RTA_DST, RTA_PRIORITY]);
    }

    fn next_hop(gateway: Option<&str>, ifindex: u32) -> FibNextHop {
        let ifindex = iface_index(ifindex);
        FibNextHop {
            via: gateway.map_or(Via::Interface(ifindex), |gateway| {
                Via::Gateway(Neighbor {
                    addr: gateway.parse().unwrap(),
                    ifindex,
                    onlink: false,
                })
            }),
            weight: Weight::ONE,
        }
    }

    /// An `RTM_NEWROUTE` payload from another protocol, with `attrs` after
    /// the table, prefix and metric.
    fn other_route(prefix: &str, route_type: u8, flags: u32, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut buf = encode_rtmsg(100, &net(prefix), RT_SCOPE_UNIVERSE, route_type);
        buf[NLMSG_HDRLEN + 5] = RTPROT_STATIC;
        buf[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12].copy_from_slice(&flags.to_ne_bytes());
        for (attr_type, data) in attrs {
            push_attr(&mut buf, *attr_type, data);
        }
        buf.split_off(NLMSG_HDRLEN)
    }

    /// A next hop through an onlink gateway.
    fn onlink(gateway: &str, ifindex: u32) -> FibNextHop {
        FibNextHop {
            via: Via::Gateway(Neighbor {
                addr: gateway.parse().unwrap(),
                ifindex: iface_index(ifindex),
                onlink: true,
            }),
            weight: Weight::ONE,
        }
    }

    #[test]
    fn test_onlink_next_hop_round_trip() {
        for (prefix, gateway) in [
            ("10.0.0.0/24", "198.51.100.1"),
            ("2001:db8::/32", "2001:db8:1::1"),
        ] {
            let mut route = route(prefix, gateway, 2);
            route.nhs[0].neighbor.onlink = true;
            let decoded = decode_route(&encode_add(20, &route)[NLMSG_HDRLEN..]).unwrap();
            assert_eq!(decoded.nhs, vec![onlink(gateway, 2)]);
            assert!(route.matches(&decoded), "{}", prefix);
        }
    }

    /// An `RTA_MULTIPATH` entry: `struct rtnexthop`, then a gateway.
    fn rtnexthop(ifindex: u32, gateway: Ipv4Addr, weight: u16) -> Vec<u8> {
        let mut entry = vec![0u8; RTNH_LEN];
        entry[3] = (weight - 1) as u8;
        entry[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        push_attr(&mut entry, RTA_GATEWAY, &gateway.octets());
        let len = entry.len() as u16;
        entry[0..2].copy_from_slice(&len.to_ne_bytes());
        entry
    }

    #[test]
    fn test_decode_our_route() {
        // (route, metric, the attribute with its first gateway)
        let cases = [
            (route("10.0.0.0/24", "192.0.2.1", 2), 20, RTA_GATEWAY),
            (route("0.0.0.0/0", "192.0.2.1", 2), 30, RTA_GATEWAY),
            (route("2001:db8::/32", "2001:db8::1", 2), 20, RTA_GATEWAY),
            (route("2001:db8::/32", "fe80::1", 3), 20, RTA_GATEWAY),
            (route("10.0.0.0/24", "2001:db8::1", 2), 20, RTA_VIA),
            (route("10.0.0.0/24", "fe80::1", 3), 20, RTA_VIA),
            (
                ecmp_route("10.0.0.0/24", &[("192.0.2.1", 2), ("192.0.2.2", 2)]),
                20,
                RTA_GATEWAY,
            ),
            (
                ecmp_route("2001:db8::/32", &[("fe80::1", 3), ("fe80::2", 4)]),
                20,
                RTA_GATEWAY,
            ),
            (
                ecmp_route("10.0.0.0/24", &[("fe80::1", 3), ("192.0.2.2", 2)]),
                20,
                RTA_VIA,
            ),
        ];
        for (route, metric, gateway_attr) in cases {
            let buf = encode_add(metric, &route);
            let messages = parse_nlmsgs(&buf);
            assert_eq!(messages.len(), 1);
            let attrs = parse_rtattrs(&messages[0].payload[RTMSG_LEN..]);
            let multipath = attrs
                .iter()
                .find(|(attr_type, _)| *attr_type == RTA_MULTIPATH)
                .map(|(_, data)| *data)
                .unwrap();
            let first_len = read_u16(multipath) as usize;
            assert!(
                parse_rtattrs(&multipath[RTNH_LEN..first_len])
                    .iter()
                    .any(|(attr_type, _)| *attr_type == gateway_attr),
                "{:?}",
                route
            );
            assert_eq!(
                decode_route(messages[0].payload),
                Some(fib_route(&route, metric)),
                "{:?}",
                route
            );
        }
    }

    #[test]
    fn test_decode_events() {
        let message = |msg_type: u16, payload: &[u8]| {
            let mut msg = vec![0u8; NLMSG_HDRLEN];
            msg.extend_from_slice(payload);
            write_header(&mut msg, msg_type, 0);
            msg
        };
        let route = other_route("10.0.0.0/8", RTN_UNICAST, 0, &[]);
        let decoded = decode_route(&route).unwrap();
        let mut replaced = message(RTM_NEWROUTE, &route);
        write_header(&mut replaced, RTM_NEWROUTE, NLM_F_REPLACE as u16);
        let cases = [
            (
                "link",
                vec![message(RTM_NEWLINK, &[])],
                vec![KernelEvent::InterfacesChanged],
            ),
            (
                "addresses, once",
                vec![message(RTM_NEWADDR, &[]), message(RTM_DELADDR, &[])],
                vec![KernelEvent::InterfacesChanged],
            ),
            (
                "route deleted",
                vec![message(RTM_DELROUTE, &route)],
                vec![KernelEvent::RouteDeleted(decoded.clone())],
            ),
            (
                "route replaced",
                vec![replaced],
                vec![KernelEvent::RouteReplaced(decoded.clone())],
            ),
            (
                "interfaces first",
                vec![message(RTM_NEWROUTE, &route), message(RTM_DELLINK, &[])],
                vec![
                    KernelEvent::InterfacesChanged,
                    KernelEvent::RouteAdded(decoded.clone()),
                ],
            ),
        ];
        for (name, messages, expected) in cases {
            assert_eq!(decode_events(&messages.concat()), expected, "{}", name);
        }
    }

    #[test]
    fn test_merge_reads() {
        let read = |routes: &[(&str, u32, &str)]| -> Vec<FibRoute> {
            routes
                .iter()
                .map(|(prefix, metric, gateway)| fib_route(&route(prefix, gateway, 2), *metric))
                .collect()
        };
        let cases = [
            (
                "skipped IPv6 route is kept",
                read(&[("2001:db8::/32", 20, "fe80::1")]),
                read(&[("2001:db8:1::/48", 20, "fe80::1")]),
                read(&[
                    ("2001:db8:1::/48", 20, "fe80::1"),
                    ("2001:db8::/32", 20, "fe80::1"),
                ]),
            ),
            (
                "newer next hop wins",
                read(&[("2001:db8::/32", 20, "fe80::1")]),
                read(&[("2001:db8::/32", 20, "fe80::2")]),
                read(&[("2001:db8::/32", 20, "fe80::2")]),
            ),
            (
                "another metric is another route",
                read(&[("2001:db8::/32", 20, "fe80::1")]),
                read(&[("2001:db8::/32", 30, "fe80::1")]),
                read(&[
                    ("2001:db8::/32", 30, "fe80::1"),
                    ("2001:db8::/32", 20, "fe80::1"),
                ]),
            ),
            (
                "missing IPv4 route is gone",
                read(&[("10.0.0.0/24", 20, "192.0.2.1")]),
                read(&[]),
                read(&[]),
            ),
        ];
        for (name, older, newer, expected) in cases {
            assert_eq!(merge_reads(older, newer), expected, "{}", name);
        }
    }

    #[test]
    fn test_decode_other_route() {
        let gateway = |addr: &str| addr.parse::<Ipv4Addr>().unwrap().octets().to_vec();
        let oif = (RTA_OIF, 2u32.to_ne_bytes().to_vec());
        let mut via = (AF_INET6 as u16).to_ne_bytes().to_vec();
        via.extend_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        let multipath = [
            rtnexthop(2, "192.0.2.1".parse().unwrap(), 1),
            rtnexthop(3, "192.0.2.2".parse().unwrap(), 4),
        ]
        .concat();
        let cases = [
            (
                "gateway",
                other_route(
                    "10.0.0.0/8",
                    RTN_UNICAST,
                    0,
                    &[(RTA_GATEWAY, gateway("192.0.2.1")), oif.clone()],
                ),
                Some((Unicast, vec![next_hop(Some("192.0.2.1"), 2)])),
            ),
            (
                "connected",
                other_route("10.0.0.0/8", RTN_UNICAST, 0, slice::from_ref(&oif)),
                Some((Unicast, vec![next_hop(None, 2)])),
            ),
            (
                "onlink gateway",
                other_route(
                    "10.0.0.0/8",
                    RTN_UNICAST,
                    RTNH_F_ONLINK.into(),
                    &[(RTA_GATEWAY, gateway("198.51.100.1")), oif.clone()],
                ),
                Some((Unicast, vec![onlink("198.51.100.1", 2)])),
            ),
            (
                "encapsulated",
                other_route(
                    "10.0.0.0/8",
                    RTN_UNICAST,
                    0,
                    &[
                        (RTA_GATEWAY, gateway("192.0.2.1")),
                        oif.clone(),
                        (RTA_ENCAP, vec![0; 8]),
                    ],
                ),
                Some((Unicast, vec![])),
            ),
            (
                "next hop id only",
                other_route(
                    "10.0.0.0/8",
                    RTN_UNICAST,
                    0,
                    &[(RTA_NH_ID, 10u32.to_ne_bytes().to_vec())],
                ),
                Some((Unicast, vec![])),
            ),
            (
                "IPv6 gateway with RTA_VIA",
                other_route("10.0.0.0/8", RTN_UNICAST, 0, &[(RTA_VIA, via), oif]),
                Some((Unicast, vec![next_hop(Some("fe80::1"), 2)])),
            ),
            (
                "multipath",
                other_route("10.0.0.0/8", RTN_UNICAST, 0, &[(RTA_MULTIPATH, multipath)]),
                Some((
                    Unicast,
                    vec![
                        next_hop(Some("192.0.2.1"), 2),
                        FibNextHop {
                            weight: Weight::new(4).unwrap(),
                            ..next_hop(Some("192.0.2.2"), 3)
                        },
                    ],
                )),
            ),
            (
                "blackhole",
                other_route("10.0.0.0/8", RTN_BLACKHOLE, 0, &[]),
                Some((Blackhole, vec![])),
            ),
            (
                "unreachable",
                other_route("10.0.0.0/8", RTN_UNREACHABLE, 0, &[]),
                Some((Unreachable, vec![])),
            ),
            (
                "prohibit",
                other_route("10.0.0.0/8", RTN_PROHIBIT, 0, &[]),
                Some((Prohibit, vec![])),
            ),
            (
                "local",
                other_route("10.0.0.0/8", libc::RTN_LOCAL, 0, &[]),
                None,
            ),
            (
                "cache entry",
                other_route("10.0.0.0/8", RTN_UNICAST, RTM_F_CLONED, &[]),
                None,
            ),
            (
                "other table",
                other_route(
                    "10.0.0.0/8",
                    RTN_UNICAST,
                    0,
                    &[(RTA_TABLE, 100u32.to_ne_bytes().to_vec())],
                ),
                None,
            ),
        ];
        for (name, payload, expected) in cases {
            let decoded = decode_route(&payload);
            if let Some(route) = &decoded {
                assert_eq!(route.prefix, net("10.0.0.0/8"), "{}", name);
                assert_eq!(route.metric, 100, "{}", name);
                assert!(!route.ours, "{}", name);
            }
            assert_eq!(
                decoded.map(|route| (route.kind, route.nhs)),
                expected,
                "{}",
                name
            );
        }
    }

    #[test]
    fn test_ip_from_bytes() {
        assert_eq!(ipv4(&[192, 0, 2, 1]), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(ipv4(&[192, 0, 2]), None);
        assert_eq!(ipv4(&[0; 16]), None);
        let addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(ipv6(&addr.octets()), Some(addr));
        assert_eq!(ipv6(&[0; 4]), None);
    }
}
