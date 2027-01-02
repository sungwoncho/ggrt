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
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

use libc::{
    AF_INET, AF_INET6, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    RTA_CACHEINFO, RTA_DST, RTA_GATEWAY, RTA_MULTIPATH, RTA_OIF, RTA_PREFSRC, RTA_PRIORITY,
    RTA_TABLE, RTM_DELADDR, RTM_DELLINK, RTM_DELROUTE, RTM_F_CLONED, RTM_NEWADDR, RTM_NEWLINK,
    RTM_NEWROUTE, RTN_BLACKHOLE, RTN_PROHIBIT, RTN_UNICAST, RTN_UNREACHABLE, RTPROT_KERNEL,
    RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN,
};
use tokio::select;
use tokio::sync::mpsc;
use tokio::time::sleep;
use tracing::warn;

use super::iface::{read_ifaces, IfaceIndex, IfaceInfo};
use super::kernel::{
    linux_route_outcome, FibSnapshot, Gateway, IfaceChange, Kernel, KernelError, KernelEvent,
    NhGroupId, NhId, NhObject, NhObjectId, ObservedNh, ObservedNhState, ObservedRoute,
    ObservedRouteKind, RouteOutcome, Via, WATCH_RETRY,
};
use super::linux_bpf::{port_filter, route_loss_filter};
use super::linux_iface::{decode_addr, decode_iface_event, IfaceTracker};
use super::linux_netlink::{
    align, io_error, parse_nlmsgs, parse_rtattrs, push_attr, read_u16, read_u32, write_header,
    NetlinkClient, NetlinkEvent, NetlinkEventHandle, NLMSG_HDRLEN,
};
use super::linux_nh::{
    encode_delete_nh, encode_group, encode_nh, is_ours, RTM_DELNEXTHOP, RTM_NEWNEXTHOP,
};
use super::{IntendedNh, IntendedNhs, IntendedRoute, Weight};
use crate::channel::{Inbox, UnboundedChannel};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

/// Kernel protocol ID of our routes (`proto ggrt`).
pub const RTPROT_GGRT: u8 = 210;

/// Kernel protocol ID of routes from IPv6 router advertisements.
const RTPROT_RA: u8 = 9;

/// Abstract Unix socket held by the daemon that installs routes. The name is
/// per network namespace, like the routes, and is freed when the daemon dies.
const INSTALL_LOCK_SOCKET: &str = "ggrt-krib";

/// Size of `struct rtmsg`.
pub(super) const RTMSG_LEN: usize = 12;
/// Size of `struct rtnexthop`.
const RTNH_LEN: usize = 8;

/// Missing from libc for musl.
const RTA_VIA: u16 = 18;
const RTA_ENCAP: u16 = 22;
/// A next hop's id.
const RTA_NH_ID: u16 = 30;
/// The kernel doesn't use the next hop, e.g. its interface has no IPv4 address.
const RTNH_F_DEAD: u8 = 1;
pub(super) const RTNH_F_ONLINK: u8 = 4;

/// Creates a next hop or group. Fails if the id is taken.
const CREATE_FLAGS: u16 = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL) as u16;
/// Replaces a next hop group. Fails if it is gone.
const REPLACE_FLAGS: u16 = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE) as u16;

/// Routes in the main table over netlink, and interfaces.
pub struct LinuxKernel {
    netlink: NetlinkClient,
    /// From the event socket.
    netlink_events: Inbox<NetlinkEvent>,
    tracker: IfaceTracker,
    /// Events that krib hasn't taken yet.
    kernel_events: Vec<KernelEvent>,
    /// Events were lost, and the tracker hasn't read the interfaces again yet.
    events_lost: bool,
    /// Bound to `INSTALL_LOCK_SOCKET` while we install routes.
    install_lock: Option<UnixDatagram>,
}

impl LinuxKernel {
    /// Starts to follow the interfaces.
    pub async fn new() -> Result<Self, KernelError> {
        let netlink = NetlinkClient::new()?;
        let event_socket = netlink.subscribe(port_filter(netlink.port_id()))?;
        // After subscribing, so that we miss no change.
        let tracker = IfaceTracker::new().await?;
        let netlink_events = UnboundedChannel::new();
        tokio::spawn(monitor_kernel(event_socket, netlink_events.tx));
        Ok(LinuxKernel {
            netlink,
            netlink_events: Inbox::new(netlink_events.rx),
            tracker,
            kernel_events: Vec::new(),
            events_lost: false,
            install_lock: None,
        })
    }

    /// Updates the tracker with what the monitor received. Fails if events were lost
    /// and we can't read the interfaces again.
    async fn handle_netlink_events(&mut self) -> Result<(), KernelError> {
        for event in self.netlink_events.take() {
            match event {
                NetlinkEvent::Messages(buf) => {
                    let events = decode_events(&buf, &mut self.tracker);
                    self.kernel_events.extend(events);
                }
                NetlinkEvent::Lost => self.events_lost = true,
            }
        }
        if self.events_lost {
            self.tracker.reload().await?;
            self.events_lost = false;
            self.kernel_events.push(KernelEvent::EventsLost);
        }
        Ok(())
    }

    /// Sets the state of each next hop in routes that we read. The routes alone don't
    /// tell whether a next hop works: if eth1's cable is unplugged, Linux can still say
    /// that 192.168.2.1 on eth1 is fine. The tracker knows that it isn't, and marks next
    /// hops on eth1 as `NoCarrier`.
    async fn set_nh_states(
        &mut self,
        routes: Vec<ObservedRoute>,
    ) -> Result<Vec<ObservedRoute>, KernelError> {
        // The interfaces can have changed while we read the routes.
        self.handle_netlink_events().await?;
        let routes = routes.into_iter();
        Ok(routes
            .map(|route| self.tracker.with_nh_states(route))
            .collect())
    }
}

/// Binds the abstract Unix socket `name`. `InUse` if it is taken.
fn bind_install_lock(name: &str) -> Result<UnixDatagram, KernelError> {
    let addr = SocketAddr::from_abstract_name(name).map_err(io_error)?;
    UnixDatagram::bind_addr(&addr).map_err(|err| match err.kind() {
        io::ErrorKind::AddrInUse => KernelError::InUse,
        _ => io_error(err),
    })
}

impl Kernel for LinuxKernel {
    fn acquire_install_lock(&mut self) -> Result<(), KernelError> {
        if self.install_lock.is_none() {
            self.install_lock = Some(bind_install_lock(INSTALL_LOCK_SOCKET)?);
        }
        Ok(())
    }

    fn release_install_lock(&mut self) {
        self.install_lock = None;
    }

    async fn add_routes(
        &mut self,
        metric: u32,
        routes: &[IntendedRoute],
    ) -> Vec<Result<(), KernelError>> {
        let requests = routes.iter().map(|route| encode_add(metric, route));
        self.netlink
            .request_all(&requests.collect::<Vec<_>>())
            .await
    }

    async fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        let requests = prefixes.iter().map(|prefix| encode_delete(metric, prefix));
        self.netlink
            .request_all(&requests.collect::<Vec<_>>())
            .await
    }

    /// The kernel sends the routes in chunks. If one is deleted meanwhile, it can
    /// skip others, and doesn't tell. So we listen for changes while we read, and
    /// the snapshot is incomplete if there was one.
    async fn fib_snapshot(&mut self) -> Result<FibSnapshot, KernelError> {
        // Gets the event of every change from here on.
        let listener = self.netlink.subscribe(route_loss_filter())?;
        // We missed the event of a change that began earlier, and it can still be
        // deleting routes. Let it finish before we read.
        self.netlink.wait_for_kernel_changes().await?;

        let routes = self.netlink.routes().await?;
        let routes = self.set_nh_states(routes).await?;

        // A change can delete routes before it sends its event. Let it finish, so
        // that the event is there when we check.
        self.netlink.wait_for_kernel_changes().await?;
        let complete = !listener.has_message()?;
        Ok(FibSnapshot { routes, complete })
    }

    /// Linux has next hops and groups since 5.3. Before that, this fails.
    async fn nh_objects(&mut self) -> Result<Vec<NhObject>, KernelError> {
        self.netlink.nh_objects().await
    }

    async fn create_nh(&mut self, id: NhId, gateway: &Gateway) -> Result<(), KernelError> {
        self.netlink
            .request(&encode_nh(id, gateway, CREATE_FLAGS))
            .await
    }

    async fn create_nh_group(
        &mut self,
        id: NhGroupId,
        members: &[(NhId, Weight)],
    ) -> Result<(), KernelError> {
        self.netlink
            .request(&encode_group(id, members, CREATE_FLAGS))
            .await
    }

    async fn replace_nh_group(
        &mut self,
        id: NhGroupId,
        members: &[(NhId, Weight)],
    ) -> Result<(), KernelError> {
        self.netlink
            .request(&encode_group(id, members, REPLACE_FLAGS))
            .await
    }

    async fn delete_nh(&mut self, id: NhId) -> Result<(), KernelError> {
        self.netlink.request(&encode_delete_nh(id.into())).await
    }

    async fn delete_nh_group(&mut self, id: NhGroupId) -> Result<(), KernelError> {
        self.netlink.request(&encode_delete_nh(id.into())).await
    }

    fn route_outcome(
        iface_change: IfaceChange,
        prefix: &IpNetwork,
        nh_id: Option<NhObjectId>,
    ) -> RouteOutcome {
        linux_route_outcome(iface_change, prefix, nh_id)
    }

    async fn ifaces(&mut self) -> Result<Vec<IfaceInfo>, KernelError> {
        read_ifaces().map_err(io_error)
    }

    async fn wait_for_events(&mut self) {
        if self.events_lost {
            // `take_events` tries again to read the interfaces.
            sleep(WATCH_RETRY).await;
        } else if self.kernel_events.is_empty() {
            self.netlink_events.wait().await;
        }
    }

    async fn take_events(&mut self) -> Vec<KernelEvent> {
        if let Err(err) = self.handle_netlink_events().await {
            warn!(%err, "failed to read interfaces");
        }
        mem::take(&mut self.kernel_events)
    }
}

/// Forwards what the event socket receives, until the kernel is dropped. A task of
/// its own, so that the socket doesn't overflow while krib is busy.
async fn monitor_kernel(
    mut event_socket: NetlinkEventHandle,
    netlink_event_tx: mpsc::UnboundedSender<NetlinkEvent>,
) {
    loop {
        let event = select! {
            event = event_socket.recv() => event,
            () = netlink_event_tx.closed() => return,
        };
        if netlink_event_tx.send(event).is_err() {
            return;
        }
    }
}

/// The events in a datagram: route events, interface changes and addresses in
/// order, and one `NhGroupsChanged` for any about our next hops.
fn decode_events(buf: &[u8], tracker: &mut IfaceTracker) -> Vec<KernelEvent> {
    let mut events = Vec::new();
    let mut nh_groups_changed = false;
    for message in parse_nlmsgs(buf) {
        match message.msg_type {
            RTM_NEWLINK | RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR => {
                if let Some((ifindex, event)) =
                    decode_iface_event(message.msg_type, message.payload)
                {
                    let changes = tracker.update(ifindex, event).into_iter();
                    events.extend(changes.map(|change| KernelEvent::IfaceChanged(ifindex, change)));
                }
                events.extend(decode_addr_event(message.msg_type, message.payload));
            }
            RTM_NEWNEXTHOP | RTM_DELNEXTHOP => nh_groups_changed |= is_ours(message.payload),
            RTM_NEWROUTE => {
                let event = if message.flags & NLM_F_REPLACE as u16 != 0 {
                    KernelEvent::RouteReplaced
                } else {
                    KernelEvent::RouteAdded
                };
                if let Some(route) = decode_route(message.payload) {
                    events.push(event(tracker.with_nh_states(route)));
                }
            }
            RTM_DELROUTE => {
                events.extend(decode_route(message.payload).map(KernelEvent::RouteDeleted))
            }
            _ => {}
        }
    }
    if nh_groups_changed {
        events.push(KernelEvent::NhGroupsChanged);
    }
    events
}

/// The event for the address in an `RTM_NEWADDR` or `RTM_DELADDR` message.
fn decode_addr_event(msg_type: u16, payload: &[u8]) -> Option<KernelEvent> {
    match msg_type {
        RTM_NEWADDR => decode_addr(payload).map(KernelEvent::AddrAdded),
        RTM_DELADDR => decode_addr(payload).map(KernelEvent::AddrDeleted),
        _ => None,
    }
}

/// An add or replace of our route with kernel metric `metric`. It names its
/// next hop group. Without one, its next hops go in `RTA_MULTIPATH`, even a
/// single one.
fn encode_add(metric: u32, route: &IntendedRoute) -> Vec<u8> {
    let mut buf = encode_rtmsg(metric, &route.prefix, RT_SCOPE_UNIVERSE, RTN_UNICAST);
    match route.source {
        Some(IpAddr::V4(addr)) => push_attr(&mut buf, RTA_PREFSRC, &addr.octets()),
        Some(IpAddr::V6(addr)) => push_attr(&mut buf, RTA_PREFSRC, &addr.octets()),
        None => {}
    }
    match &route.nhs {
        IntendedNhs::Group(id) => push_attr(&mut buf, RTA_NH_ID, &id.get().to_ne_bytes()),
        IntendedNhs::Inline(nhs) => {
            let mut multipath = Vec::new();
            for nh in nhs {
                push_rtnexthop(&mut multipath, &route.prefix, nh);
            }
            push_attr(&mut buf, RTA_MULTIPATH, &multipath);
        }
    }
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
fn push_rtnexthop(buf: &mut Vec<u8>, prefix: &IpNetwork, nh: &IntendedNh) {
    let start = buf.len();
    let flags = if nh.gateway.onlink { RTNH_F_ONLINK } else { 0 };
    buf.extend_from_slice(&[0, 0, flags, nh.weight.to_kernel()]);
    buf.extend_from_slice(&nh.gateway.ifindex.get().to_ne_bytes());
    push_gateway(buf, prefix, nh.gateway.addr);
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

/// A route in the main table, from an `RTM_NEWROUTE` or `RTM_DELROUTE` payload. A
/// delete can have only some next hops of an IPv6 route: those that are gone.
pub(super) fn decode_route(payload: &[u8]) -> Option<ObservedRoute> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    // Routes for only one source prefix or TOS don't apply to a next hop lookup.
    let (src_len, tos) = (payload[2], payload[3]);
    if src_len != 0 || tos != 0 {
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
        RTN_UNICAST => ObservedRouteKind::Unicast,
        RTN_BLACKHOLE => ObservedRouteKind::Blackhole,
        RTN_UNREACHABLE => ObservedRouteKind::Unreachable,
        RTN_PROHIBIT => ObservedRouteKind::Prohibit,
        _ => return None,
    };

    let mut dst = None;
    let mut metric = 0;
    let mut multipath = None;
    let mut nh_id = None;
    let mut source = None;
    let attrs = &payload[RTMSG_LEN..];
    for (attr_type, data) in parse_rtattrs(attrs) {
        match attr_type {
            RTA_DST => dst = Some(data),
            RTA_PRIORITY if data.len() >= 4 => metric = read_u32(data),
            RTA_TABLE if data.len() >= 4 => table = read_u32(data),
            RTA_MULTIPATH => multipath = Some(data),
            RTA_NH_ID if data.len() >= 4 => nh_id = NhObjectId::new(read_u32(data)),
            RTA_PREFSRC => source = ip_addr(data),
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
    let nhs: Vec<ObservedNh> = match (kind, multipath) {
        (ObservedRouteKind::Unicast, Some(data)) => decode_multipath(data),
        (ObservedRouteKind::Unicast, None) => decode_fib_nh(None, flags as u8, Weight::ONE, attrs)
            .into_iter()
            .collect(),
        _ => Vec::new(),
    };
    let ours = protocol == RTPROT_GGRT;
    let connected = matches!(protocol, RTPROT_KERNEL | RTPROT_RA)
        && nhs.iter().any(|nh| matches!(nh.via, Via::Iface(_)));
    Some(ObservedRoute {
        prefix,
        metric,
        ours,
        connected,
        kind,
        nhs,
        nh_id,
        source: source.filter(|_| ours),
        other_attrs: if ours {
            Box::default()
        } else {
            encode_other_attrs(payload)
        },
    })
}

/// `ObservedRoute::other_attrs` of an `RTM_NEWROUTE` or `RTM_DELROUTE` payload.
/// Leaves out what changes on a live route: its age and its next hops.
fn encode_other_attrs(payload: &[u8]) -> Box<[u8]> {
    let (protocol, scope) = (payload[5], payload[6]);
    let mut buf = vec![protocol, scope];
    for (attr_type, data) in parse_rtattrs(&payload[RTMSG_LEN..]) {
        match attr_type {
            // `ObservedRoute` has them.
            RTA_TABLE | RTA_DST | RTA_PRIORITY | RTA_OIF | RTA_GATEWAY | RTA_VIA | RTA_NH_ID => {}
            // Only those that `ObservedRoute` leaves out.
            RTA_MULTIPATH => {
                let nhs = parse_rtnexthops(data).into_iter();
                for nh in nhs.filter(|nh| decode_rtnexthop(nh).is_none()) {
                    let start = buf.len();
                    buf.extend_from_slice(nh);
                    buf[start + 2] &= RTNH_F_ONLINK;
                }
            }
            RTA_CACHEINFO => {}
            _ => push_attr(&mut buf, attr_type, data),
        }
    }
    buf.into_boxed_slice()
}

/// A next hop from its attributes, on `ifindex` or the interface in
/// `RTA_OIF`, with its `RTNH_F_*` flags. None if it is without an
/// interface (a route by next hop id only), with encapsulation (e.g. MPLS
/// labels), which we can't write, or if the gateway isn't an IP address.
fn decode_fib_nh(
    mut ifindex: Option<IfaceIndex>,
    flags: u8,
    weight: Weight,
    attrs: &[u8],
) -> Option<ObservedNh> {
    let mut gateway = None;
    for (attr_type, data) in parse_rtattrs(attrs) {
        match attr_type {
            RTA_GATEWAY => gateway = Some(ip_addr(data)?),
            // `struct rtvia`: an address family, then the address.
            RTA_VIA if data.len() >= 2 => gateway = Some(ip_addr(&data[2..])?),
            RTA_OIF if data.len() >= 4 => ifindex = IfaceIndex::new(read_u32(data)),
            RTA_ENCAP => return None,
            _ => {}
        }
    }
    let ifindex = ifindex?;
    let state = if flags & RTNH_F_DEAD != 0 {
        ObservedNhState::Dead
    } else {
        ObservedNhState::Live
    };
    let via = match gateway {
        Some(addr) => Via::Gateway(Gateway {
            addr,
            ifindex,
            onlink: flags & RTNH_F_ONLINK != 0,
        }),
        None => Via::Iface(ifindex),
    };
    Some(ObservedNh { via, weight, state })
}

fn decode_multipath(data: &[u8]) -> Vec<ObservedNh> {
    let nhs = parse_rtnexthops(data).into_iter();
    nhs.filter_map(decode_rtnexthop).collect()
}

fn decode_rtnexthop(nh: &[u8]) -> Option<ObservedNh> {
    decode_fib_nh(
        IfaceIndex::new(read_u32(&nh[4..])),
        nh[2],
        Weight::from_kernel(nh[3]),
        &nh[RTNH_LEN..],
    )
}

/// The next hops of an `RTA_MULTIPATH` attribute: each a `struct
/// rtnexthop` followed by its attributes.
fn parse_rtnexthops(mut data: &[u8]) -> Vec<&[u8]> {
    let mut nhs = Vec::new();
    while data.len() >= RTNH_LEN {
        let len = read_u16(data) as usize;
        if len < RTNH_LEN || len > data.len() {
            break;
        }
        nhs.push(&data[..len]);
        data = &data[align(len).min(data.len())..];
    }
    nhs
}

pub(super) fn ip_addr(data: &[u8]) -> Option<IpAddr> {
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
    use crate::krib::kernel::{AddrChange, LinkChange};
    use crate::krib::linux_iface::{IFADDRMSG_LEN, IFA_ADDRESS, IFA_LOCAL};
    use libc::{
        AF_BRIDGE, AF_UNSPEC, IFF_UP, RTA_METRICS, RTPROT_KERNEL, RTPROT_STATIC, RT_SCOPE_LINK,
    };
    use std::process;
    use std::slice;
    use ObservedRouteKind::{Blackhole, Prohibit, Unicast, Unreachable};

    #[test]
    fn test_install_lock_held_until_dropped() {
        let name = format!("ggrt-krib-test-{}", process::id());
        let lock = bind_install_lock(&name).unwrap();
        assert_eq!(bind_install_lock(&name).unwrap_err(), KernelError::InUse);
        drop(lock);
        assert!(bind_install_lock(&name).is_ok());
    }

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn message(msg_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut msg = vec![0u8; NLMSG_HDRLEN];
        msg.extend_from_slice(payload);
        write_header(&mut msg, msg_type, 0);
        msg
    }

    /// `struct ifinfomsg`: family, padding, type, index, flags, change.
    fn link(family: i32, index: u32) -> Vec<u8> {
        let mut payload = vec![family as u8, 0, 0, 0];
        payload.extend_from_slice(&index.to_ne_bytes());
        payload.extend_from_slice(&[0; 8]);
        payload
    }

    /// A link that is up, but has no carrier.
    fn link_no_carrier(index: u32) -> Vec<u8> {
        let mut payload = link(AF_UNSPEC, index);
        payload[8..12].copy_from_slice(&(IFF_UP as u32).to_ne_bytes());
        payload
    }

    /// The interfaces change while we read the routes. The states are right at once,
    /// and krib still gets the events.
    #[tokio::test]
    async fn test_changes_during_read() {
        let mut kernel = LinuxKernel::new().await.unwrap();
        let netlink_events = UnboundedChannel::new();
        kernel.netlink_events = Inbox::new(netlink_events.rx);
        let routes = vec![ObservedRoute::from_intended(
            &route("10.0.0.0/24", "192.0.2.1", 1000),
            20,
        )];
        let carrier_down = KernelEvent::IfaceChanged(
            iface_index(1000),
            IfaceChange::Link(LinkChange::CarrierDown),
        );
        // (name, received during the read, the next hop's state, events)
        let cases = [
            ("nothing", None, ObservedNhState::Live, vec![]),
            (
                "no carrier",
                Some(NetlinkEvent::Messages(message(
                    RTM_NEWLINK,
                    &link_no_carrier(1000),
                ))),
                ObservedNhState::NoCarrier,
                vec![carrier_down],
            ),
            // This host has no such interface.
            (
                "events lost",
                Some(NetlinkEvent::Lost),
                ObservedNhState::Live,
                vec![KernelEvent::EventsLost],
            ),
        ];
        for (name, during_read, state, expected) in cases {
            if let Some(during_read) = during_read {
                assert!(netlink_events.tx.send(during_read).is_ok(), "{}", name);
            }
            let routes = kernel.set_nh_states(routes.clone()).await.unwrap();
            assert_eq!(routes[0].nhs[0].state, state, "{}", name);
            if !expected.is_empty() {
                // Returns at once.
                kernel.wait_for_events().await;
            }
            assert_eq!(kernel.take_events().await, expected, "{}", name);
            assert!(kernel.take_events().await.is_empty(), "{}", name);
        }
    }

    fn route(prefix: &str, gateway: &str, ifindex: u32) -> IntendedRoute {
        ecmp_route(prefix, &[(gateway, ifindex)])
    }

    /// A route through each of `nhs`: a gateway and its interface.
    fn ecmp_route(prefix: &str, nhs: &[(&str, u32)]) -> IntendedRoute {
        IntendedRoute {
            prefix: net(prefix),
            nhs: IntendedNhs::Inline(
                nhs.iter()
                    .map(|(gateway, ifindex)| IntendedNh {
                        gateway: Gateway {
                            addr: gateway.parse().unwrap(),
                            ifindex: iface_index(*ifindex),
                            onlink: false,
                        },
                        weight: Weight::ONE,
                    })
                    .collect(),
            ),
            source: None,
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
            &IntendedRoute {
                nhs: IntendedNhs::Inline(vec![
                    IntendedNh {
                        gateway: Gateway {
                            addr: "192.0.2.1".parse().unwrap(),
                            ifindex: iface_index(2),
                            onlink: false,
                        },
                        weight: Weight::ONE,
                    },
                    IntendedNh {
                        gateway: Gateway {
                            addr: "192.0.2.2".parse().unwrap(),
                            ifindex: iface_index(3),
                            onlink: false,
                        },
                        weight: Weight::MAX,
                    },
                ]),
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
    fn test_nh_group_round_trip() {
        for prefix in ["10.0.0.0/24", "2001:db8::/32"] {
            let route = IntendedRoute {
                nhs: IntendedNhs::Group(NhGroupId::new(210_000_001).unwrap()),
                ..route(prefix, "fe80::1", 2)
            };
            let buf = encode_add(20, &route);
            let attrs = parse_rtattrs(&buf[NLMSG_HDRLEN + RTMSG_LEN..]);
            let types: Vec<u16> = attrs.iter().map(|(attr_type, _)| *attr_type).collect();
            // The kernel refuses next hops next to an id.
            assert_eq!(types, vec![RTA_TABLE, RTA_DST, RTA_PRIORITY, RTA_NH_ID]);
            let decoded = decode_route(&buf[NLMSG_HDRLEN..]).unwrap();
            assert!(route.matches(&decoded), "{}", prefix);
        }
    }

    #[test]
    fn test_source_round_trip() {
        // (prefix, gateway, source address)
        let cases = [
            ("10.0.0.0/24", "192.0.2.1", "192.0.2.10"),
            ("10.0.0.0/24", "fe80::1", "192.0.2.10"),
            ("2001:db8::/32", "fe80::1", "fd00::1"),
        ];
        for (prefix, gateway, source) in cases {
            let source: IpAddr = source.parse().unwrap();
            let inline = IntendedRoute {
                source: Some(source),
                ..route(prefix, gateway, 2)
            };
            let in_group = IntendedRoute {
                nhs: IntendedNhs::Group(NhGroupId::new(210_000_001).unwrap()),
                ..inline.clone()
            };
            for route in [inline, in_group] {
                let decoded = decode_route(&encode_add(20, &route)[NLMSG_HDRLEN..]).unwrap();
                assert_eq!(decoded.source, Some(source), "{:?}", route);
                assert!(route.matches(&decoded), "{:?}", route);
            }
        }
    }

    #[test]
    fn test_encode_delete_has_no_nh() {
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

    fn nh(gateway: Option<&str>, ifindex: u32) -> ObservedNh {
        let ifindex = iface_index(ifindex);
        ObservedNh::new(
            gateway.map_or(Via::Iface(ifindex), |gateway| {
                Via::Gateway(Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex,
                    onlink: false,
                })
            }),
            Weight::ONE,
        )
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
    fn onlink(gateway: &str, ifindex: u32) -> ObservedNh {
        ObservedNh::new(
            Via::Gateway(Gateway {
                addr: gateway.parse().unwrap(),
                ifindex: iface_index(ifindex),
                onlink: true,
            }),
            Weight::ONE,
        )
    }

    #[test]
    fn test_onlink_nh_round_trip() {
        for (prefix, gateway) in [
            ("10.0.0.0/24", "198.51.100.1"),
            ("2001:db8::/32", "2001:db8:1::1"),
        ] {
            let route = IntendedRoute {
                prefix: net(prefix),
                nhs: IntendedNhs::Inline(vec![IntendedNh {
                    gateway: Gateway {
                        addr: gateway.parse().unwrap(),
                        ifindex: iface_index(2),
                        onlink: true,
                    },
                    weight: Weight::ONE,
                }]),
                source: None,
            };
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
                Some(ObservedRoute::from_intended(&route, metric)),
                "{:?}",
                route
            );
        }
    }

    #[test]
    fn test_decode_events() {
        let link_event =
            |change| KernelEvent::IfaceChanged(iface_index(3), IfaceChange::Link(change));
        // `struct ifaddrmsg` of interface 3, then the attributes.
        let addr = |family: i32, attrs: &[(u16, &[u8])]| {
            let mut payload = vec![family as u8, 32, 0, 0];
            payload.extend_from_slice(&3u32.to_ne_bytes());
            assert_eq!(payload.len(), IFADDRMSG_LEN);
            for (attr_type, data) in attrs {
                push_attr(&mut payload, *attr_type, data);
            }
            payload
        };
        let addr_event =
            |change| KernelEvent::IfaceChanged(iface_index(3), IfaceChange::Addr(change));
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let route = other_route("10.0.0.0/8", RTN_UNICAST, 0, &[]);
        let decoded = decode_route(&route).unwrap();
        let on_link = (RTA_OIF, 2u32.to_ne_bytes().to_vec());
        let no_carrier = other_route(
            "10.0.0.0/8",
            RTN_UNICAST,
            u32::from(RTNH_F_DEAD),
            &[on_link],
        );
        let mut replaced = message(RTM_NEWROUTE, &route);
        write_header(&mut replaced, RTM_NEWROUTE, NLM_F_REPLACE as u16);
        let cases = [
            (
                "link message without an index",
                vec![message(RTM_NEWLINK, &[])],
                vec![],
            ),
            (
                "point-to-point address deleted",
                vec![message(
                    RTM_DELADDR,
                    &addr(
                        AF_INET,
                        &[(IFA_ADDRESS, &[192, 0, 2, 2]), (IFA_LOCAL, &[192, 0, 2, 1])],
                    ),
                )],
                vec![
                    addr_event(AddrChange::NoIpv4Left),
                    KernelEvent::AddrDeleted("192.0.2.1".parse().unwrap()),
                ],
            ),
            (
                "IPv6 address added",
                vec![message(
                    RTM_NEWADDR,
                    &addr(AF_INET6, &[(IFA_ADDRESS, &global.octets())]),
                )],
                vec![
                    addr_event(AddrChange::Other),
                    KernelEvent::AddrAdded(global.into()),
                ],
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
                "route added on a link without carrier",
                vec![
                    message(RTM_NEWLINK, &link_no_carrier(2)),
                    message(RTM_NEWROUTE, &no_carrier),
                ],
                vec![
                    KernelEvent::IfaceChanged(
                        iface_index(2),
                        IfaceChange::Link(LinkChange::CarrierDown),
                    ),
                    KernelEvent::RouteAdded(ObservedRoute {
                        nhs: vec![ObservedNh {
                            state: ObservedNhState::NoCarrier,
                            ..nh(None, 2)
                        }],
                        ..decoded.clone()
                    }),
                ],
            ),
            (
                "our next hops, once",
                vec![
                    message(RTM_DELNEXTHOP, &[0, 0, RTPROT_GGRT, 0, 0, 0, 0, 0]),
                    message(RTM_NEWNEXTHOP, &[0, 0, RTPROT_GGRT, 0, 0, 0, 0, 0]),
                ],
                vec![KernelEvent::NhGroupsChanged],
            ),
            (
                "another program's next hop",
                vec![message(
                    RTM_DELNEXTHOP,
                    &[0, 0, RTPROT_STATIC, 0, 0, 0, 0, 0],
                )],
                vec![],
            ),
            (
                "link deleted",
                vec![message(RTM_DELLINK, &link(AF_UNSPEC, 3))],
                vec![link_event(LinkChange::Deleted)],
            ),
            (
                "link left a bridge",
                vec![message(RTM_DELLINK, &link(AF_BRIDGE, 3))],
                vec![link_event(LinkChange::Other)],
            ),
            (
                "routes and links in order",
                vec![
                    message(RTM_DELROUTE, &route),
                    message(RTM_DELLINK, &link(AF_UNSPEC, 3)),
                    message(RTM_NEWROUTE, &route),
                ],
                vec![
                    KernelEvent::RouteDeleted(decoded.clone()),
                    link_event(LinkChange::Deleted),
                    KernelEvent::RouteAdded(decoded.clone()),
                ],
            ),
        ];
        for (name, messages, expected) in cases {
            let mut tracker = IfaceTracker::default();
            let events = decode_events(&messages.concat(), &mut tracker);
            assert_eq!(events, expected, "{}", name);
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
        let mut dead = rtnexthop(3, "192.0.2.2".parse().unwrap(), 1);
        dead[2] = RTNH_F_DEAD;
        let one_dead = [rtnexthop(2, "192.0.2.1".parse().unwrap(), 1), dead].concat();
        let mut one_tos = other_route("10.0.0.0/8", RTN_UNICAST, 0, slice::from_ref(&oif));
        one_tos[3] = 0x10;
        let mut one_source = other_route("2001:db8::/32", RTN_UNICAST, 0, slice::from_ref(&oif));
        one_source[2] = 48;
        let cases = [
            (
                "gateway",
                other_route(
                    "10.0.0.0/8",
                    RTN_UNICAST,
                    0,
                    &[(RTA_GATEWAY, gateway("192.0.2.1")), oif.clone()],
                ),
                Some((Unicast, vec![nh(Some("192.0.2.1"), 2)])),
            ),
            (
                "connected",
                other_route("10.0.0.0/8", RTN_UNICAST, 0, slice::from_ref(&oif)),
                Some((Unicast, vec![nh(None, 2)])),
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
                "dead gateway",
                other_route(
                    "10.0.0.0/8",
                    RTN_UNICAST,
                    RTNH_F_DEAD.into(),
                    &[(RTA_GATEWAY, gateway("192.0.2.1")), oif.clone()],
                ),
                Some((Unicast, vec![])),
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
                Some((Unicast, vec![nh(Some("fe80::1"), 2)])),
            ),
            (
                "multipath",
                other_route("10.0.0.0/8", RTN_UNICAST, 0, &[(RTA_MULTIPATH, multipath)]),
                Some((
                    Unicast,
                    vec![
                        nh(Some("192.0.2.1"), 2),
                        ObservedNh {
                            weight: Weight::new(4).unwrap(),
                            ..nh(Some("192.0.2.2"), 3)
                        },
                    ],
                )),
            ),
            (
                "multipath with a dead gateway",
                other_route("10.0.0.0/8", RTN_UNICAST, 0, &[(RTA_MULTIPATH, one_dead)]),
                Some((Unicast, vec![nh(Some("192.0.2.1"), 2)])),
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
            ("one TOS", one_tos, None),
            ("one source prefix", one_source, None),
        ];
        for (name, payload, expected) in cases {
            let decoded = decode_route(&payload);
            if let Some(route) = &decoded {
                assert_eq!(route.prefix, net("10.0.0.0/8"), "{}", name);
                assert_eq!(route.metric, 100, "{}", name);
                assert!(!route.ours, "{}", name);
            }
            assert_eq!(
                decoded.map(|route| (route.kind, route.nhs_not_dead().cloned().collect())),
                expected,
                "{}",
                name
            );
        }
    }

    #[test]
    fn test_decode_dead_nhs() {
        let entry = |ifindex, gateway: &str, flags| {
            let mut entry = vec![0u8; RTNH_LEN];
            entry[2] = flags;
            entry[4..8].copy_from_slice(&u32::to_ne_bytes(ifindex));
            let gateway: IpAddr = gateway.parse().unwrap();
            match gateway {
                IpAddr::V4(addr) => push_attr(&mut entry, RTA_GATEWAY, &addr.octets()),
                IpAddr::V6(addr) => push_attr(&mut entry, RTA_GATEWAY, &addr.octets()),
            }
            let len = entry.len() as u16;
            entry[0..2].copy_from_slice(&len.to_ne_bytes());
            entry
        };
        let cases = [
            ("10.0.0.0/8", ["192.0.2.1", "192.0.2.2"]),
            ("2001:db8::/32", ["fe80::1", "fe80::2"]),
        ];
        for (prefix, [live, dead]) in cases {
            let nhs = [entry(2, live, 0), entry(3, dead, RTNH_F_DEAD)].concat();
            let payload = other_route(prefix, RTN_UNICAST, 0, &[(RTA_MULTIPATH, nhs)]);
            let route = decode_route(&payload).unwrap();
            let dead = ObservedNh {
                state: ObservedNhState::Dead,
                ..nh(Some(dead), 3)
            };
            assert_eq!(route.nhs, [nh(Some(live), 2), dead], "{}", prefix);
        }
    }

    #[test]
    fn test_decode_other_attrs() {
        // `RTNH_F_LINKDOWN`, missing from libc.
        let linkdown = 1 << 4;
        let src = |last: u8| (RTA_PREFSRC, vec![192, 0, 2, last]);
        let payload = |flags, extra: &[(u16, Vec<u8>)]| {
            let mut attrs = vec![(RTA_OIF, 2u32.to_ne_bytes().to_vec())];
            attrs.extend_from_slice(extra);
            other_route("192.0.2.0/24", RTN_UNICAST, flags, &attrs)
        };
        let with_header = |offset: usize, value| {
            let mut payload = payload(0, &[]);
            payload[offset] = value;
            payload
        };
        let multipath = |flags, encap: u8| {
            let mut encapsulated = rtnexthop(3, "192.0.2.2".parse().unwrap(), 1);
            push_attr(&mut encapsulated, RTA_ENCAP, &[encap; 4]);
            encapsulated[0] = encapsulated.len() as u8;
            encapsulated[2] = flags;
            let plain = rtnexthop(2, "192.0.2.1".parse().unwrap(), 1);
            let nhs = [plain, encapsulated].concat();
            other_route("192.0.2.0/24", RTN_UNICAST, 0, &[(RTA_MULTIPATH, nhs)])
        };
        let plain = payload(0, &[]);
        // (name, a route, another, whether they are the same)
        let cases = [
            ("same", payload(0, &[src(10)]), payload(0, &[src(10)]), true),
            ("no carrier", plain.clone(), payload(linkdown, &[]), true),
            (
                "age",
                payload(0, &[(RTA_CACHEINFO, vec![1; 32])]),
                payload(0, &[(RTA_CACHEINFO, vec![2; 32])]),
                true,
            ),
            (
                "source",
                payload(0, &[src(10)]),
                payload(0, &[src(11)]),
                false,
            ),
            ("no source", payload(0, &[src(10)]), plain.clone(), false),
            (
                "route metrics",
                plain.clone(),
                payload(0, &[(RTA_METRICS, vec![1; 8])]),
                false,
            ),
            (
                "protocol",
                plain.clone(),
                with_header(5, RTPROT_KERNEL),
                false,
            ),
            ("scope", plain, with_header(6, RT_SCOPE_LINK), false),
            (
                "multipath, no carrier",
                multipath(0, 1),
                multipath(linkdown as u8, 1),
                true,
            ),
            (
                "multipath, encapsulation",
                multipath(0, 1),
                multipath(0, 2),
                false,
            ),
        ];
        for (name, first, second, same) in cases {
            let first = decode_route(&first).unwrap();
            let second = decode_route(&second).unwrap();
            assert_eq!(first == second, same, "{}", name);
            assert_eq!(first.nhs, second.nhs, "{}", name);
        }
    }

    #[test]
    fn test_decode_connected() {
        let on_link = (RTA_OIF, 2u32.to_ne_bytes().to_vec());
        let gateway = (RTA_GATEWAY, vec![192, 0, 2, 1]);
        // (name, protocol, type, attributes, connected)
        let cases = [
            (
                "address's subnet",
                RTPROT_KERNEL,
                RTN_UNICAST,
                vec![on_link.clone()],
                true,
            ),
            (
                "address's subnet, dead",
                RTPROT_KERNEL,
                RTN_UNICAST,
                vec![(RTA_MULTIPATH, vec![8, 0, RTNH_F_DEAD, 0, 2, 0, 0, 0])],
                true,
            ),
            (
                "on-link prefix from a router advertisement",
                RTPROT_RA,
                RTN_UNICAST,
                vec![on_link.clone()],
                true,
            ),
            (
                "gateway from a router advertisement",
                RTPROT_RA,
                RTN_UNICAST,
                vec![on_link.clone(), gateway],
                false,
            ),
            (
                "static route out of an interface",
                RTPROT_STATIC,
                RTN_UNICAST,
                vec![on_link],
                false,
            ),
            (
                "unreachable from the kernel",
                RTPROT_KERNEL,
                RTN_UNREACHABLE,
                vec![],
                false,
            ),
        ];
        for (name, protocol, route_type, attrs, expected) in cases {
            let mut payload = other_route("10.0.0.0/8", route_type, 0, &attrs);
            payload[5] = protocol;
            let decoded = decode_route(&payload).unwrap();
            assert_eq!(decoded.connected, expected, "{}", name);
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
