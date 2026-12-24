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

use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use libc::{
    c_int, socklen_t, AF_INET, AF_INET6, AF_UNSPEC, ENOPROTOOPT, NLMSG_DONE, NLMSG_ERROR,
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_REPLACE, NLM_F_REQUEST, RTA_DST, RTA_GATEWAY,
    RTA_MULTIPATH, RTA_OIF, RTA_PRIORITY, RTA_SRC, RTA_TABLE, RTMGRP_IPV4_IFADDR,
    RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK, RTM_DELADDR,
    RTM_DELLINK, RTM_DELROUTE, RTM_F_CLONED, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE,
    RTN_BLACKHOLE, RTN_PROHIBIT, RTN_UNICAST, RTN_UNREACHABLE, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE,
    RT_TABLE_MAIN, SOCK_CLOEXEC, SOCK_DGRAM, SOL_SOCKET, SO_BINDTOIFINDEX,
};
use tokio::sync::mpsc::UnboundedSender;
use tokio::time::sleep;
use tracing::warn;

use super::interface::{read_interfaces, InterfaceInfo};
use super::kernel::{
    FibNextHop, FibRoute, FibRouteKind, Kernel, KernelError, KernelEvent, WATCH_RETRY,
};
use super::netlink::{
    align, io_error, nlmsgerr_result, parse_nlmsgs, parse_rtattrs, push_attr, read_u16, read_u32,
    write_header, NetlinkSocket, NLMSG_HDRLEN,
};
use super::{KernelNextHop, KernelRoute};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

/// Kernel protocol ID of our routes (`proto ggrt`).
pub const RTPROT_GGRT: u8 = 210;

/// Size of `struct rtmsg`.
const RTMSG_LEN: usize = 12;
/// Size of `struct rtnexthop`.
const RTNH_LEN: usize = 8;

/// Missing from libc for musl.
const RTA_VIA: u16 = 18;

const RECV_BUF_LEN: usize = 64 * 1024;

/// Kernel receive buffer of the event socket, so a burst of others' route
/// changes fits.
const EVENT_SOCKET_BUF_LEN: usize = 32 * 1024 * 1024;

/// Netlink groups of link, address and route changes.
const EVENT_GROUPS: u32 =
    (RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE)
        as u32;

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

    async fn routes(&mut self) -> Result<Vec<FibRoute>, KernelError> {
        self.dump_routes().await
    }

    async fn interfaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError> {
        read_interfaces().map_err(io_error)
    }

    async fn route_interface(&mut self, source: IpAddr, dest: IpAddr) -> Result<u32, KernelError> {
        // Netlink doesn't follow our VRF, so we name it.
        let vrf = default_device().map_err(io_error)?;
        self.send(&encode_get(source, dest, vrf)).await?;
        loop {
            let len = self.recv().await?;
            for reply in parse_nlmsgs(&self.recv_buf[..len]) {
                match reply.msg_type {
                    t if t == NLMSG_ERROR as u16 => nlmsgerr_result(reply.payload)?,
                    RTM_NEWROUTE => {
                        return decode_oif(reply.payload).ok_or(KernelError::Unreachable);
                    }
                    _ => {}
                }
            }
        }
    }

    fn subscribe(&mut self, events_tx: UnboundedSender<KernelEvent>) -> Result<(), KernelError> {
        let socket = open_event_socket(self.port_id.load(Ordering::Relaxed))?;
        tokio::spawn(watch(socket, self.port_id.clone(), events_tx));
        Ok(())
    }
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
async fn watch(
    mut socket: NetlinkSocket,
    own: Arc<AtomicU32>,
    events_tx: UnboundedSender<KernelEvent>,
) {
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
            if events_tx.send(event).is_err() {
                return;
            }
        }
    }
}

/// The events in a datagram: one `InterfacesChanged` for any link or
/// address messages, and a route event for each route message.
fn decode_events(buf: &[u8]) -> Vec<KernelEvent> {
    let mut events = Vec::new();
    let mut interfaces_changed = false;
    for message in parse_nlmsgs(buf) {
        match message.msg_type {
            RTM_NEWLINK | RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR => interfaces_changed = true,
            RTM_NEWROUTE => {
                events.extend(decode_route(message.payload).map(KernelEvent::RouteAdded))
            }
            RTM_DELROUTE => {
                events.extend(decode_route(message.payload).map(KernelEvent::RouteDeleted))
            }
            _ => {}
        }
    }
    if interfaces_changed {
        events.insert(0, KernelEvent::InterfacesChanged);
    }
    events
}

/// An add or replace of our route with kernel metric `metric`. Its next
/// hops go in `RTA_MULTIPATH`, even a single one.
fn encode_add(metric: u32, route: &KernelRoute) -> Vec<u8> {
    let mut buf = encode_rtmsg(metric, &route.prefix, RT_SCOPE_UNIVERSE, RTN_UNICAST);
    let mut multipath = Vec::new();
    for next_hop in &route.next_hops {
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
    let hops = next_hop.weight.clamp(1, 256) - 1;
    buf.extend_from_slice(&[0, 0, 0, hops as u8]);
    buf.extend_from_slice(&next_hop.ifindex.unwrap_or(0).to_ne_bytes());
    push_gateway(buf, prefix, next_hop.gateway);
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

/// The index of the device our new sockets are bound to: the VRF we were
/// started in with `ip vrf exec`. None outside a VRF.
fn default_device() -> io::Result<Option<u32>> {
    // SAFETY: plain socket(2) call; the fd is owned below.
    let raw = unsafe { libc::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh fd that nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut index: c_int = 0;
    let mut len = size_of::<c_int>() as socklen_t;
    // SAFETY: `index` is a c_int of `len` bytes.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            SOL_SOCKET,
            SO_BINDTOIFINDEX,
            (&mut index as *mut c_int).cast(),
            &mut len,
        )
    };
    if result < 0 {
        let err = io::Error::last_os_error();
        // Kernels before 5.1 can't tell.
        return match err.raw_os_error() {
            Some(ENOPROTOOPT) => Ok(None),
            _ => Err(err),
        };
    }
    Ok(u32::try_from(index).ok().filter(|index| *index != 0))
}

/// A lookup of the route from `source` to `dest`, by the kernel's own rules,
/// in the VRF with index `vrf` if any.
fn encode_get(source: IpAddr, dest: IpAddr, vrf: Option<u32>) -> Vec<u8> {
    let octets = |ip: IpAddr| match ip {
        IpAddr::V4(addr) => addr.octets().to_vec(),
        IpAddr::V6(addr) => addr.octets().to_vec(),
    };
    let (family, host_len) = match dest {
        IpAddr::V4(_) => (AF_INET, 32),
        IpAddr::V6(_) => (AF_INET6, 128),
    };
    let mut buf = vec![0u8; NLMSG_HDRLEN + RTMSG_LEN];
    buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 3].copy_from_slice(&[family as u8, host_len, host_len]);
    push_attr(&mut buf, RTA_DST, &octets(dest));
    push_attr(&mut buf, RTA_SRC, &octets(source));
    if let Some(index) = vrf {
        push_attr(&mut buf, RTA_OIF, &index.to_ne_bytes());
    }
    write_header(&mut buf, RTM_GETROUTE, NLM_F_REQUEST as u16);
    buf
}

/// The interface of the route in an `RTM_NEWROUTE` payload.
fn decode_oif(payload: &[u8]) -> Option<u32> {
    parse_rtattrs(payload.get(RTMSG_LEN..)?)
        .into_iter()
        .find(|(attr_type, data)| *attr_type == RTA_OIF && data.len() >= 4)
        .map(|(_, data)| read_u32(data))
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
    let mut next_hop = FibNextHop {
        gateway: None,
        ifindex: None,
        weight: 1,
    };
    let mut multipath = None;
    for (attr_type, data) in parse_rtattrs(&payload[RTMSG_LEN..]) {
        match attr_type {
            RTA_DST => dst = Some(data),
            RTA_PRIORITY if data.len() >= 4 => metric = read_u32(data),
            RTA_TABLE if data.len() >= 4 => table = read_u32(data),
            RTA_MULTIPATH => multipath = Some(data),
            _ => decode_next_hop_attr(&mut next_hop, attr_type, data),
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
    let next_hops = match (kind, multipath) {
        (FibRouteKind::Unicast, Some(data)) => decode_multipath(data),
        (FibRouteKind::Unicast, None) => vec![next_hop],
        _ => Vec::new(),
    };
    Some(FibRoute {
        prefix,
        metric,
        ours: protocol == RTPROT_GGRT,
        kind,
        next_hops,
    })
}

/// Fills in a next hop from `RTA_GATEWAY`, `RTA_VIA` or `RTA_OIF`.
fn decode_next_hop_attr(next_hop: &mut FibNextHop, attr_type: u16, data: &[u8]) {
    match attr_type {
        RTA_GATEWAY => next_hop.gateway = ip_addr(data),
        // `struct rtvia`: an address family, then the address.
        RTA_VIA if data.len() >= 2 => next_hop.gateway = ip_addr(&data[2..]),
        RTA_OIF if data.len() >= 4 => next_hop.ifindex = Some(read_u32(data)),
        _ => {}
    }
}

/// The next hops of an `RTA_MULTIPATH` attribute: each a `struct
/// rtnexthop` followed by its attributes.
fn decode_multipath(mut data: &[u8]) -> Vec<FibNextHop> {
    let mut next_hops = Vec::new();
    while data.len() >= RTNH_LEN {
        let len = read_u16(data) as usize;
        if len < RTNH_LEN || len > data.len() {
            break;
        }
        let ifindex = read_u32(&data[4..]);
        let mut next_hop = FibNextHop {
            gateway: None,
            ifindex: (ifindex != 0).then_some(ifindex),
            weight: u16::from(data[3]) + 1,
        };
        for (attr_type, attr) in parse_rtattrs(&data[RTNH_LEN..len]) {
            decode_next_hop_attr(&mut next_hop, attr_type, attr);
        }
        next_hops.push(next_hop);
        data = &data[align(len).min(data.len())..];
    }
    next_hops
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
    use crate::krib::kernel::fib_route;
    use libc::RTPROT_STATIC;
    use FibRouteKind::{Blackhole, Prohibit, Unicast, Unreachable};

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(prefix: &str, gateway: &str, ifindex: Option<u32>) -> KernelRoute {
        ecmp_route(prefix, &[(gateway, ifindex)])
    }

    /// A route through each of `next_hops`: a gateway and maybe an interface.
    fn ecmp_route(prefix: &str, next_hops: &[(&str, Option<u32>)]) -> KernelRoute {
        KernelRoute {
            prefix: net(prefix),
            next_hops: next_hops
                .iter()
                .map(|(gateway, ifindex)| KernelNextHop {
                    gateway: gateway.parse().unwrap(),
                    ifindex: *ifindex,
                    weight: 1,
                })
                .collect(),
        }
    }

    #[test]
    fn test_encode_add_ipv4() {
        let flags = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE) as u16;
        let buf = encode_add(20, &route("10.0.0.0/24", "192.0.2.1", None));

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
        expected.extend(rtnexthop(0, Ipv4Addr::new(192, 0, 2, 1), 1));
        assert_eq!(buf, expected);
    }

    #[test]
    fn test_encode_add_multipath() {
        let buf = encode_add(
            20,
            &KernelRoute {
                next_hops: vec![
                    KernelNextHop {
                        gateway: "192.0.2.1".parse().unwrap(),
                        ifindex: None,
                        weight: 1,
                    },
                    KernelNextHop {
                        gateway: "192.0.2.2".parse().unwrap(),
                        ifindex: Some(3),
                        weight: 256,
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
        let mut expected = rtnexthop(0, "192.0.2.1".parse().unwrap(), 1);
        expected.extend(rtnexthop(3, "192.0.2.2".parse().unwrap(), 256));
        assert_eq!(multipath, Some(expected));
        assert!(!attrs
            .iter()
            .any(|(attr_type, _)| *attr_type == RTA_GATEWAY || *attr_type == RTA_OIF));
    }

    #[tokio::test]
    async fn test_route_interface() {
        let mut kernel = LinuxKernel::new().unwrap();
        let interfaces = kernel.interfaces().await.unwrap();
        let loopback = interfaces.iter().find(|iface| iface.name == "lo").unwrap();
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let found = kernel
            .route_interface(localhost, "127.0.0.2".parse().unwrap())
            .await;
        assert_eq!(found, Ok(loopback.index));

        // An error reply ends the lookup: the source isn't ours.
        let not_ours = "192.0.2.1".parse().unwrap();
        assert!(kernel.route_interface(not_ours, localhost).await.is_err());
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

    fn next_hop(gateway: Option<&str>, ifindex: Option<u32>) -> FibNextHop {
        FibNextHop {
            gateway: gateway.map(|gateway| gateway.parse().unwrap()),
            ifindex,
            weight: 1,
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
            (route("10.0.0.0/24", "192.0.2.1", None), 20, RTA_GATEWAY),
            (route("0.0.0.0/0", "192.0.2.1", None), 30, RTA_GATEWAY),
            (route("2001:db8::/32", "2001:db8::1", None), 20, RTA_GATEWAY),
            (route("2001:db8::/32", "fe80::1", Some(3)), 20, RTA_GATEWAY),
            (route("10.0.0.0/24", "2001:db8::1", None), 20, RTA_VIA),
            (route("10.0.0.0/24", "fe80::1", Some(3)), 20, RTA_VIA),
            (
                ecmp_route("10.0.0.0/24", &[("192.0.2.1", None), ("192.0.2.2", None)]),
                20,
                RTA_GATEWAY,
            ),
            (
                ecmp_route(
                    "2001:db8::/32",
                    &[("fe80::1", Some(3)), ("fe80::2", Some(4))],
                ),
                20,
                RTA_GATEWAY,
            ),
            (
                ecmp_route("10.0.0.0/24", &[("fe80::1", Some(3)), ("192.0.2.2", None)]),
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
    fn test_decode_other_route() {
        let gateway = |addr: &str| addr.parse::<Ipv4Addr>().unwrap().octets().to_vec();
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
                    &[(RTA_GATEWAY, gateway("192.0.2.1"))],
                ),
                Some((Unicast, vec![next_hop(Some("192.0.2.1"), None)])),
            ),
            (
                "connected",
                other_route(
                    "10.0.0.0/8",
                    RTN_UNICAST,
                    0,
                    &[(RTA_OIF, 2u32.to_ne_bytes().to_vec())],
                ),
                Some((Unicast, vec![next_hop(None, Some(2))])),
            ),
            (
                "IPv6 gateway with RTA_VIA",
                other_route("10.0.0.0/8", RTN_UNICAST, 0, &[(RTA_VIA, via)]),
                Some((Unicast, vec![next_hop(Some("fe80::1"), None)])),
            ),
            (
                "multipath",
                other_route("10.0.0.0/8", RTN_UNICAST, 0, &[(RTA_MULTIPATH, multipath)]),
                Some((
                    Unicast,
                    vec![
                        next_hop(Some("192.0.2.1"), Some(2)),
                        FibNextHop {
                            weight: 4,
                            ..next_hop(Some("192.0.2.2"), Some(3))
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
                decoded.map(|route| (route.kind, route.next_hops)),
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
