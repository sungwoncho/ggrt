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

use std::iter;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use libc::{
    AF_INET, AF_INET6, NLMSG_DONE, NLMSG_ERROR, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL,
    NLM_F_REPLACE, NLM_F_REQUEST, RTA_CACHEINFO, RTA_DST, RTA_GATEWAY, RTA_MULTIPATH, RTA_OIF,
    RTA_PRIORITY, RTA_TABLE, RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR,
    RTMGRP_IPV6_ROUTE, RTMGRP_LINK, RTM_DELADDR, RTM_DELLINK, RTM_DELROUTE, RTM_F_CLONED,
    RTM_GETADDR, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE, RTN_BLACKHOLE,
    RTN_PROHIBIT, RTN_UNICAST, RTN_UNREACHABLE, RTPROT_KERNEL, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE,
    RT_TABLE_MAIN,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::sleep;
use tracing::warn;

use super::iface::{read_ifaces, IfaceIndex, IfaceInfo};
use super::kernel::{
    FibSnapshot, Gateway, IfaceChange, Kernel, KernelError, KernelEvent, NextHopGroupId, NextHopId,
    NextHopObject, NextHopObjectId, NextHopOutcome, ObservedNextHop, ObservedNextHopState,
    ObservedRoute, ObservedRouteKind, Via, WATCH_RETRY,
};
use super::linux_iface::{
    decode_iface_event, decode_iface_state, decode_ipv4_addr, IfaceTracker, IFADDRMSG_LEN,
    IFINFOMSG_LEN,
};
use super::linux_netlink::{
    align, encode_batch, io_error, nlmsgerr_result, parse_nlmsgs, parse_rtattrs, push_attr,
    read_batch_replies, read_u16, read_u32, write_header, NetlinkSocket, NLMSG_HDRLEN,
};
use super::linux_nh::{
    decode_nh, encode_delete_nh, encode_group, encode_nh, is_ours, NHMSG_LEN, RTM_DELNEXTHOP,
    RTM_GETNEXTHOP, RTM_NEWNEXTHOP,
};
use super::{linux_rules, IntendedNextHop, IntendedNextHops, IntendedRoute, Weight};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

/// Kernel protocol ID of our routes (`proto ggrt`).
pub const RTPROT_GGRT: u8 = 210;

/// Kernel protocol ID of routes from IPv6 router advertisements.
const RTPROT_RA: u8 = 9;

/// Size of `struct rtmsg`.
const RTMSG_LEN: usize = 12;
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
/// Changes to next hops and their groups.
const RTMGRP_NEXTHOP: u32 = 1 << 31;

/// Creates a next hop or group. Fails if the id is taken.
const CREATE_FLAGS: u16 = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL) as u16;
/// Replaces a next hop group. Fails if it is gone.
const REPLACE_FLAGS: u16 = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE) as u16;

/// Most requests sent at once.
const MAX_BATCH_REQUESTS: usize = 128;
/// Most bytes sent at once, unless one request is larger.
const MAX_BATCH_LEN: usize = 16 * 1024;

const RECV_BUF_LEN: usize = 64 * 1024;

/// Kernel receive buffer of the write socket, so the replies fit if every
/// request of a batch fails.
const WRITE_SOCKET_BUF_LEN: usize = 1024 * 1024;

/// Kernel receive buffer of the event socket, so a burst of others' route
/// changes fits.
const EVENT_SOCKET_BUF_LEN: usize = 32 * 1024 * 1024;

/// Netlink groups of link, address, route and next hop changes.
const EVENT_GROUPS: u32 =
    (RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE)
        as u32
        | RTMGRP_NEXTHOP;

/// The index of the loopback interface, in every network namespace.
const LOOPBACK_IFINDEX: u32 = 1;

/// Routes in the main table over netlink, and interfaces. We send routes in
/// batches, and read the replies before sending the next.
pub struct LinuxKernel {
    socket: NetlinkSocket,
    /// The write socket's port ID, shared with the watcher so its filter
    /// drops the events of our own writes.
    port_id: Arc<AtomicU32>,
    recv_buf: Vec<u8>,
    /// Asks the watcher to send every event that waits on its socket. None
    /// without one.
    catch_up_tx: Option<mpsc::UnboundedSender<oneshot::Sender<()>>>,
}

impl LinuxKernel {
    pub fn new() -> Result<Self, KernelError> {
        let socket = open_write_socket()?;
        let port_id = Arc::new(AtomicU32::new(socket.port_id()?));
        Ok(LinuxKernel {
            socket,
            port_id,
            recv_buf: vec![0u8; RECV_BUF_LEN],
            catch_up_tx: None,
        })
    }

    /// Waits until the watcher has sent krib the events of every change so far.
    async fn send_waiting_events(&self) {
        let Some(catch_up_tx) = &self.catch_up_tx else {
            return;
        };
        let (done_tx, done_rx) = oneshot::channel();
        if catch_up_tx.send(done_tx).is_ok() {
            let _ = done_rx.await;
        }
    }

    /// Reads the interfaces and their IPv4 addresses.
    async fn track_ifaces(&mut self) -> Result<IfaceTracker, KernelError> {
        let ifaces = self
            .dump(RTM_GETLINK, IFINFOMSG_LEN, RTM_NEWLINK, decode_iface_state)
            .await?;
        let addrs = self
            .dump(RTM_GETADDR, IFADDRMSG_LEN, RTM_NEWADDR, decode_ipv4_addr)
            .await?;
        Ok(IfaceTracker::new(ifaces, addrs))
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

    /// Sends requests in batches. Returns the result of each.
    async fn request_all(&mut self, requests: &[Vec<u8>]) -> Vec<Result<(), KernelError>> {
        let mut results = Vec::with_capacity(requests.len());
        for batch in batches(requests) {
            match self.request_batch(batch).await {
                Ok(replies) => results.extend(replies),
                // Any of them may have worked. Sent again, each tells.
                Err(err) => {
                    warn!(%err, "failed to write routes in a batch, writing them one by one");
                    for request in batch {
                        results.push(self.request(request).await);
                    }
                }
            }
        }
        results
    }

    /// Fails on a socket error: then we don't know which requests worked.
    async fn request_batch(
        &mut self,
        batch: &[Vec<u8>],
    ) -> Result<Vec<Result<(), KernelError>>, KernelError> {
        self.send(&encode_batch(batch)).await?;
        let mut results = vec![Ok(()); batch.len()];
        loop {
            let len = self.recv().await?;
            if read_batch_replies(&self.recv_buf[..len], &mut results) {
                return Ok(results);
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
        let opened = open_write_socket()
            .and_then(|socket| socket.port_id().map(|port_id| (socket, port_id)));
        match opened {
            Ok((socket, port_id)) => {
                self.socket = socket;
                self.port_id.store(port_id, Ordering::Relaxed);
            }
            Err(err) => warn!(%err, "failed to reopen netlink socket"),
        }
    }

    /// Waits until changes that the kernel is making to interfaces and IPv4
    /// routes are done and their events sent. An event can come before or after
    /// its change, but both happen under one lock, which this request takes too.
    async fn finish_changes(&mut self) -> Result<(), KernelError> {
        let mut message = vec![0u8; NLMSG_HDRLEN + IFINFOMSG_LEN];
        message[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8]
            .copy_from_slice(&LOOPBACK_IFINDEX.to_ne_bytes());
        write_header(
            &mut message,
            RTM_GETLINK,
            (NLM_F_REQUEST | NLM_F_ACK) as u16,
        );
        self.request(&message).await
    }

    /// Every route in the main table, IPv4 and IPv6.
    async fn dump_routes(&mut self) -> Result<Vec<ObservedRoute>, KernelError> {
        self.dump(RTM_GETROUTE, RTMSG_LEN, RTM_NEWROUTE, decode_route)
            .await
    }

    /// Sends a dump request with a zeroed body of `body_len` bytes: AF_UNSPEC,
    /// every family. Returns the replies of type `reply_type` that decode.
    async fn dump<T>(
        &mut self,
        request_type: u16,
        body_len: usize,
        reply_type: u16,
        decode: fn(&[u8]) -> Option<T>,
    ) -> Result<Vec<T>, KernelError> {
        let mut message = vec![0u8; NLMSG_HDRLEN + body_len];
        write_header(
            &mut message,
            request_type,
            (NLM_F_REQUEST | NLM_F_DUMP) as u16,
        );
        self.send(&message).await?;

        let mut decoded = Vec::new();
        loop {
            let len = self.recv().await?;
            for reply in parse_nlmsgs(&self.recv_buf[..len]) {
                match reply.msg_type {
                    t if t == NLMSG_DONE as u16 => return Ok(decoded),
                    t if t == NLMSG_ERROR as u16 => nlmsgerr_result(reply.payload)?,
                    t if t == reply_type => decoded.extend(decode(reply.payload)),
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
        routes: &[IntendedRoute],
    ) -> Vec<Result<(), KernelError>> {
        let requests = routes.iter().map(|route| encode_add(metric, route));
        self.request_all(&requests.collect::<Vec<_>>()).await
    }

    async fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        let requests = prefixes.iter().map(|prefix| encode_delete(metric, prefix));
        self.request_all(&requests.collect::<Vec<_>>()).await
    }

    /// The kernel sends a long list in chunks, and finds its place again by
    /// counting: all IPv6 routes, or the IPv4 ones with the same address. So a
    /// delete meanwhile makes it skip others. It doesn't tell, so we watch for
    /// deletes, and for interface changes, which delete IPv4 routes without an
    /// event.
    async fn fib_snapshot(&mut self) -> Result<FibSnapshot, KernelError> {
        let changes = NetlinkSocket::open(EVENT_GROUPS)?;
        changes.set_route_loss_filter()?;
        self.finish_changes().await?;
        saw_message(&changes, &mut self.recv_buf)?;
        let mut routes = self.dump_routes().await?;
        let tracker = self.track_ifaces().await?;
        for route in &mut routes {
            tracker.set_nh_states(route);
        }
        self.finish_changes().await?;
        let complete = !saw_message(&changes, &mut self.recv_buf)?;
        self.send_waiting_events().await;
        Ok(FibSnapshot { routes, complete })
    }

    /// Linux has next hops and groups since 5.3. Before that, this fails.
    async fn nh_objects(&mut self) -> Result<Vec<NextHopObject>, KernelError> {
        self.dump(RTM_GETNEXTHOP, NHMSG_LEN, RTM_NEWNEXTHOP, decode_nh)
            .await
    }

    async fn create_nh(&mut self, id: NextHopId, gateway: &Gateway) -> Result<(), KernelError> {
        self.request(&encode_nh(id, gateway, CREATE_FLAGS)).await
    }

    async fn create_nh_group(
        &mut self,
        id: NextHopGroupId,
        members: &[(NextHopId, Weight)],
    ) -> Result<(), KernelError> {
        self.request(&encode_group(id, members, CREATE_FLAGS)).await
    }

    async fn replace_nh_group(
        &mut self,
        id: NextHopGroupId,
        members: &[(NextHopId, Weight)],
    ) -> Result<(), KernelError> {
        self.request(&encode_group(id, members, REPLACE_FLAGS))
            .await
    }

    async fn delete_nh(&mut self, id: NextHopId) -> Result<(), KernelError> {
        self.request(&encode_delete_nh(id.into())).await
    }

    async fn delete_nh_group(&mut self, id: NextHopGroupId) -> Result<(), KernelError> {
        self.request(&encode_delete_nh(id.into())).await
    }

    fn nh_outcome(
        iface_change: IfaceChange,
        prefix: &IpNetwork,
        nh_id: Option<NextHopObjectId>,
    ) -> NextHopOutcome {
        linux_rules::nh_outcome(iface_change, prefix, nh_id)
    }

    async fn ifaces(&mut self) -> Result<Vec<IfaceInfo>, KernelError> {
        read_ifaces().map_err(io_error)
    }

    async fn subscribe(
        &mut self,
        kernel_event_tx: mpsc::UnboundedSender<KernelEvent>,
    ) -> Result<(), KernelError> {
        let socket = open_event_socket(self.port_id.load(Ordering::Relaxed))?;
        // After opening the socket, so that we miss no change.
        let tracker = self.track_ifaces().await?;
        let (catch_up_tx, catch_up_rx) = mpsc::unbounded_channel();
        self.catch_up_tx = Some(catch_up_tx);
        let watcher = Watcher {
            socket,
            tracker,
            own: self.port_id.clone(),
            kernel_event_tx,
        };
        tokio::spawn(watcher.run(catch_up_rx));
        Ok(())
    }
}

fn open_write_socket() -> Result<NetlinkSocket, KernelError> {
    let socket = NetlinkSocket::open(0)?;
    socket.set_receive_buffer(WRITE_SOCKET_BUF_LEN);
    Ok(socket)
}

/// Splits requests into those to send at once.
fn batches(requests: &[Vec<u8>]) -> impl Iterator<Item = &[Vec<u8>]> {
    let mut rest = requests;
    iter::from_fn(move || {
        let mut len = 0;
        let fitting = rest.iter().take(MAX_BATCH_REQUESTS).take_while(|request| {
            len += align(request.len());
            len <= MAX_BATCH_LEN
        });
        let count = fitting.count().max(1).min(rest.len());
        let (batch, others) = rest.split_at(count);
        rest = others;
        (!batch.is_empty()).then_some(batch)
    })
}

/// Takes the messages waiting on `socket`. Returns whether there were any.
fn saw_message(socket: &NetlinkSocket, buf: &mut [u8]) -> Result<bool, KernelError> {
    let mut seen = false;
    loop {
        match socket.try_recv(buf) {
            // ENOBUFS: more than fit.
            Ok(Some(_)) | Err(KernelError::Io(libc::ENOBUFS)) => seen = true,
            Ok(None) => return Ok(seen),
            Err(err) => return Err(err),
        }
    }
}

/// A socket for link, address, route and next hop events, without those of
/// writes on the socket with port ID `own`.
fn open_event_socket(own: u32) -> Result<NetlinkSocket, KernelError> {
    let socket = NetlinkSocket::open(EVENT_GROUPS)?;
    socket.set_receive_buffer(EVENT_SOCKET_BUF_LEN);
    socket.set_port_filter(own)?;
    Ok(socket)
}

/// Tells krib about each change to interfaces and each route change others
/// make, until krib is gone.
struct Watcher {
    socket: NetlinkSocket,
    tracker: IfaceTracker,
    /// The write socket's port ID.
    own: Arc<AtomicU32>,
    kernel_event_tx: mpsc::UnboundedSender<KernelEvent>,
}

impl Watcher {
    /// Also sends what waits on the socket whenever `catch_up_rx` asks for it.
    async fn run(mut self, mut catch_up_rx: mpsc::UnboundedReceiver<oneshot::Sender<()>>) {
        let mut filtered = self.own.load(Ordering::Relaxed);
        let mut buf = vec![0u8; RECV_BUF_LEN];
        while !self.kernel_event_tx.is_closed() {
            // Our write socket was opened again, with a new port ID.
            let current = self.own.load(Ordering::Relaxed);
            if current != filtered {
                match self.socket.set_port_filter(current) {
                    Ok(()) => filtered = current,
                    Err(err) => warn!(%err, "failed to filter route events"),
                }
            }
            let result = tokio::select! {
                result = self.socket.recv(&mut buf) => {
                    result.map(|len| self.send_events(&buf[..len]))
                }
                Some(done) = catch_up_rx.recv() => {
                    let result = self.send_waiting(&mut buf);
                    let _ = done.send(());
                    result
                }
            };
            match result {
                Ok(()) => {}
                Err(KernelError::Io(libc::ENOBUFS)) => self.events_lost().await,
                Err(err) => {
                    warn!(%err, "failed to watch the kernel, opening a new socket");
                    self.reopen(&mut catch_up_rx).await;
                    filtered = self.own.load(Ordering::Relaxed);
                }
            }
        }
    }

    fn send_events(&mut self, buf: &[u8]) {
        for event in decode_events(buf, &mut self.tracker) {
            let _ = self.kernel_event_tx.send(event);
        }
    }

    /// Sends the events that wait on the socket.
    fn send_waiting(&mut self, buf: &mut [u8]) -> Result<(), KernelError> {
        while let Some(len) = self.socket.try_recv(buf)? {
            self.send_events(&buf[..len]);
        }
        Ok(())
    }

    /// Some messages are missing: starts over with the interfaces as they are.
    async fn events_lost(&mut self) {
        let _ = self.kernel_event_tx.send(KernelEvent::EventsLost);
        match read_tracker().await {
            Ok(tracker) => self.tracker = tracker,
            Err(err) => warn!(%err, "failed to read interfaces"),
        }
    }

    /// Opens a new socket once that works.
    async fn reopen(&mut self, catch_up_rx: &mut mpsc::UnboundedReceiver<oneshot::Sender<()>>) {
        while !self.kernel_event_tx.is_closed() {
            sleep(WATCH_RETRY).await;
            // Nothing waits on the old socket, and krib must not wait for the
            // new one.
            while let Ok(done) = catch_up_rx.try_recv() {
                let _ = done.send(());
            }
            match open_event_socket(self.own.load(Ordering::Relaxed)) {
                Ok(socket) => {
                    self.socket = socket;
                    self.events_lost().await;
                    return;
                }
                Err(err) => warn!(%err, "failed to open watch socket"),
            }
        }
    }
}

/// Reads the interfaces on a socket of its own: krib may be using the other.
async fn read_tracker() -> Result<IfaceTracker, KernelError> {
    LinuxKernel::new()?.track_ifaces().await
}

/// The events in a datagram: route events and interface changes in order, and one
/// `NextHopGroupsChanged` for any about our next hops.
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
            }
            RTM_NEWNEXTHOP | RTM_DELNEXTHOP => nh_groups_changed |= is_ours(message.payload),
            RTM_NEWROUTE => {
                let event = if message.flags & NLM_F_REPLACE as u16 != 0 {
                    KernelEvent::RouteReplaced
                } else {
                    KernelEvent::RouteAdded
                };
                if let Some(mut route) = decode_route(message.payload) {
                    tracker.set_nh_states(&mut route);
                    events.push(event(route));
                }
            }
            RTM_DELROUTE => {
                events.extend(decode_route(message.payload).map(KernelEvent::RouteDeleted))
            }
            _ => {}
        }
    }
    if nh_groups_changed {
        events.push(KernelEvent::NextHopGroupsChanged);
    }
    events
}

/// An add or replace of our route with kernel metric `metric`. It names its
/// next hop group. Without one, its next hops go in `RTA_MULTIPATH`, even a
/// single one.
fn encode_add(metric: u32, route: &IntendedRoute) -> Vec<u8> {
    let mut buf = encode_rtmsg(metric, &route.prefix, RT_SCOPE_UNIVERSE, RTN_UNICAST);
    match &route.nhs {
        IntendedNextHops::Group(id) => push_attr(&mut buf, RTA_NH_ID, &id.get().to_ne_bytes()),
        IntendedNextHops::Inline(nhs) => {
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
fn push_rtnexthop(buf: &mut Vec<u8>, prefix: &IpNetwork, nh: &IntendedNextHop) {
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
fn decode_route(payload: &[u8]) -> Option<ObservedRoute> {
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
    let attrs = &payload[RTMSG_LEN..];
    for (attr_type, data) in parse_rtattrs(attrs) {
        match attr_type {
            RTA_DST => dst = Some(data),
            RTA_PRIORITY if data.len() >= 4 => metric = read_u32(data),
            RTA_TABLE if data.len() >= 4 => table = read_u32(data),
            RTA_MULTIPATH => multipath = Some(data),
            RTA_NH_ID if data.len() >= 4 => nh_id = NextHopObjectId::new(read_u32(data)),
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
    let nhs: Vec<ObservedNextHop> = match (kind, multipath) {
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
    let (tos, protocol, scope) = (payload[3], payload[5], payload[6]);
    let mut buf = vec![tos, protocol, scope];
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
) -> Option<ObservedNextHop> {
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
        ObservedNextHopState::Dead
    } else {
        ObservedNextHopState::Live
    };
    let via = match gateway {
        Some(addr) => Via::Gateway(Gateway {
            addr,
            ifindex,
            onlink: flags & RTNH_F_ONLINK != 0,
        }),
        None => Via::Iface(ifindex),
    };
    Some(ObservedNextHop { via, weight, state })
}

fn decode_multipath(data: &[u8]) -> Vec<ObservedNextHop> {
    let nhs = parse_rtnexthops(data).into_iter();
    nhs.filter_map(decode_rtnexthop).collect()
}

fn decode_rtnexthop(nh: &[u8]) -> Option<ObservedNextHop> {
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
    use crate::krib::kernel::LinkChange;
    use libc::{
        AF_BRIDGE, AF_UNSPEC, IFF_UP, RTA_METRICS, RTA_PREFSRC, RTPROT_KERNEL, RTPROT_STATIC,
        RT_SCOPE_LINK,
    };
    use std::slice;
    use ObservedRouteKind::{Blackhole, Prohibit, Unicast, Unreachable};

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(prefix: &str, gateway: &str, ifindex: u32) -> IntendedRoute {
        ecmp_route(prefix, &[(gateway, ifindex)])
    }

    /// A route through each of `nhs`: a gateway and its interface.
    fn ecmp_route(prefix: &str, nhs: &[(&str, u32)]) -> IntendedRoute {
        IntendedRoute {
            prefix: net(prefix),
            nhs: IntendedNextHops::Inline(
                nhs.iter()
                    .map(|(gateway, ifindex)| IntendedNextHop {
                        gateway: Gateway {
                            addr: gateway.parse().unwrap(),
                            ifindex: iface_index(*ifindex),
                            onlink: false,
                        },
                        weight: Weight::ONE,
                    })
                    .collect(),
            ),
        }
    }

    #[test]
    fn test_batches() {
        // (name, length of each request, requests per batch)
        let cases = [
            ("none", vec![], vec![]),
            ("few", vec![60; 3], vec![3]),
            ("many", vec![60; 300], vec![128, 128, 44]),
            ("long", vec![6000; 5], vec![2, 2, 1]),
            ("too long for a batch", vec![60, 20_000, 60], vec![1, 1, 1]),
        ];
        for (name, lens, expected) in cases {
            let requests: Vec<Vec<u8>> = lens.iter().map(|len| vec![0; *len]).collect();
            let sizes: Vec<usize> = batches(&requests).map(<[_]>::len).collect();
            assert_eq!(sizes, expected, "{}", name);
        }
    }

    #[test]
    fn test_batch_round_trip() {
        let requests = ["10.0.0.0/24", "10.0.1.0/25", "2001:db8::/32"]
            .map(|prefix| encode_delete(20, &net(prefix)));
        let batch = encode_batch(&requests);
        let messages = parse_nlmsgs(&batch);
        assert_eq!(messages.len(), requests.len());
        for (idx, (message, request)) in messages.iter().zip(&requests).enumerate() {
            assert_eq!(message.msg_type, RTM_DELROUTE);
            assert_eq!(message.sequence, idx as u32);
            let wants_ack = message.flags & NLM_F_ACK as u16 != 0;
            assert_eq!(wants_ack, idx == requests.len() - 1);
            assert_eq!(message.payload, &request[NLMSG_HDRLEN..]);
        }

        let reply = |idx: u32, errno: i32| {
            let mut buf = vec![0; NLMSG_HDRLEN];
            buf.extend_from_slice(&(-errno).to_ne_bytes());
            write_header(&mut buf, NLMSG_ERROR as u16, 0);
            buf[8..12].copy_from_slice(&idx.to_ne_bytes());
            buf
        };
        let mut results = vec![Ok(()); requests.len()];
        assert!(!read_batch_replies(&reply(1, libc::ESRCH), &mut results));
        assert!(read_batch_replies(&reply(2, 0), &mut results));
        assert_eq!(results, [Ok(()), Err(KernelError::NotFound), Ok(())]);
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
                nhs: IntendedNextHops::Inline(vec![
                    IntendedNextHop {
                        gateway: Gateway {
                            addr: "192.0.2.1".parse().unwrap(),
                            ifindex: iface_index(2),
                            onlink: false,
                        },
                        weight: Weight::ONE,
                    },
                    IntendedNextHop {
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
                nhs: IntendedNextHops::Group(NextHopGroupId::new(210_000_001).unwrap()),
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

    fn nh(gateway: Option<&str>, ifindex: u32) -> ObservedNextHop {
        let ifindex = iface_index(ifindex);
        ObservedNextHop::new(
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
    fn onlink(gateway: &str, ifindex: u32) -> ObservedNextHop {
        ObservedNextHop::new(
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
                nhs: IntendedNextHops::Inline(vec![IntendedNextHop {
                    gateway: Gateway {
                        addr: gateway.parse().unwrap(),
                        ifindex: iface_index(2),
                        onlink: true,
                    },
                    weight: Weight::ONE,
                }]),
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
        let message = |msg_type: u16, payload: &[u8]| {
            let mut msg = vec![0u8; NLMSG_HDRLEN];
            msg.extend_from_slice(payload);
            write_header(&mut msg, msg_type, 0);
            msg
        };
        // `struct ifinfomsg`: family, padding, type, index, flags, change.
        let link = |family: i32, index: u32| {
            let mut payload = vec![family as u8, 0, 0, 0];
            payload.extend_from_slice(&index.to_ne_bytes());
            payload.extend_from_slice(&[0; 8]);
            payload
        };
        let link_event =
            |change| KernelEvent::IfaceChanged(iface_index(3), IfaceChange::Link(change));
        let route = other_route("10.0.0.0/8", RTN_UNICAST, 0, &[]);
        let decoded = decode_route(&route).unwrap();
        let on_link = (RTA_OIF, 2u32.to_ne_bytes().to_vec());
        let no_carrier = other_route(
            "10.0.0.0/8",
            RTN_UNICAST,
            u32::from(RTNH_F_DEAD),
            &[on_link],
        );
        let mut link_no_carrier = link(AF_UNSPEC, 2);
        link_no_carrier[8..12].copy_from_slice(&(IFF_UP as u32).to_ne_bytes());
        let mut replaced = message(RTM_NEWROUTE, &route);
        write_header(&mut replaced, RTM_NEWROUTE, NLM_F_REPLACE as u16);
        let cases = [
            (
                "link message without an index",
                vec![message(RTM_NEWLINK, &[])],
                vec![],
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
                    message(RTM_NEWLINK, &link_no_carrier),
                    message(RTM_NEWROUTE, &no_carrier),
                ],
                vec![
                    KernelEvent::IfaceChanged(
                        iface_index(2),
                        IfaceChange::Link(LinkChange::CarrierDown),
                    ),
                    KernelEvent::RouteAdded(ObservedRoute {
                        nhs: vec![ObservedNextHop {
                            state: ObservedNextHopState::NoCarrier,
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
                vec![KernelEvent::NextHopGroupsChanged],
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
                        ObservedNextHop {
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
            let dead = ObservedNextHop {
                state: ObservedNextHopState::Dead,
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
            ("TOS", plain.clone(), with_header(3, 0x10), false),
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
