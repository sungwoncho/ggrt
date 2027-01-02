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

//! Netlink: requests and their replies, events, message framing and errors.

use std::io;
use std::iter;
use std::mem::{self, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{
    c_int, c_void, nlmsghdr, rtattr, sock_filter, sockaddr_nl, socklen_t, AF_NETLINK,
    NETLINK_ROUTE, NLMSG_DONE, NLMSG_ERROR, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST,
    RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK,
    RTM_GETADDR, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE, SOCK_CLOEXEC,
    SOCK_NONBLOCK, SOCK_RAW, SOL_SOCKET, SO_RCVBUF,
};
use tokio::io::unix::AsyncFd;
use tokio::time::sleep;
use tracing::warn;

use super::iface::{IfaceIndex, IfaceInfo};
use super::kernel::{KernelError, NhObject, ObservedRoute, WATCH_RETRY};
use super::linux::{decode_route, RTMSG_LEN};
use super::linux_bpf::set_filter;
use super::linux_iface::{
    add_addrs, decode_addr, decode_iface_state, decode_ipv4_addr, decode_link, IfaceState,
    Ipv4IfaceAddr, IFADDRMSG_LEN, IFINFOMSG_LEN,
};
use super::linux_nh::{decode_nh, NHMSG_LEN, RTM_GETNEXTHOP, RTM_NEWNEXTHOP};

pub(super) const NLMSG_HDRLEN: usize = size_of::<nlmsghdr>();
const RTA_HDRLEN: usize = size_of::<rtattr>();
/// Missing from libc, the same on every architecture we build for.
const SO_RCVBUFFORCE: c_int = 33;
/// Changes to next hops and their groups.
const RTMGRP_NEXTHOP: u32 = 1 << 31;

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

/// A netlink socket's address, which the kernel calls its port ID. Not a TCP or
/// UDP port. Events of writes made on the socket carry it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PortId(pub(super) u32);

/// A `NETLINK_ROUTE` socket.
struct NetlinkSocket {
    fd: AsyncFd<OwnedFd>,
}

impl NetlinkSocket {
    /// Opens a socket that joins the multicast `groups`. Without a
    /// `port_id`, the kernel picks one.
    fn open(groups: u32, port_id: Option<PortId>) -> Result<Self, KernelError> {
        // SAFETY: plain socket(2) call; the fd is owned below.
        let raw = unsafe {
            libc::socket(
                AF_NETLINK,
                SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
                NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io_error(io::Error::last_os_error()));
        }
        // SAFETY: `raw` is a fresh fd that nothing else owns.
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: all-zero is a valid sockaddr_nl.
        let mut addr: sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = AF_NETLINK as u16;
        addr.nl_groups = groups;
        // The kernel picks one for 0.
        addr.nl_pid = port_id.map_or(0, |port_id| port_id.0);
        // SAFETY: `addr` is a sockaddr_nl of the given size.
        let result = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                (&addr as *const sockaddr_nl).cast(),
                size_of::<sockaddr_nl>() as socklen_t,
            )
        };
        if result < 0 {
            return Err(io_error(io::Error::last_os_error()));
        }
        let fd = AsyncFd::new(owned).map_err(io_error)?;
        Ok(NetlinkSocket { fd })
    }

    fn port_id(&self) -> Result<PortId, KernelError> {
        // SAFETY: all-zero is a valid sockaddr_nl.
        let mut addr: sockaddr_nl = unsafe { mem::zeroed() };
        let mut len = size_of::<sockaddr_nl>() as socklen_t;
        // SAFETY: `addr` is a sockaddr_nl of `len` bytes.
        let result = unsafe {
            libc::getsockname(
                self.fd.as_raw_fd(),
                (&mut addr as *mut sockaddr_nl).cast(),
                &mut len,
            )
        };
        if result < 0 {
            return Err(io_error(io::Error::last_os_error()));
        }
        Ok(PortId(addr.nl_pid))
    }

    /// Sets the kernel receive buffer. Past the system's limit it needs
    /// CAP_NET_ADMIN; without it we get what the limit allows.
    fn set_receive_buffer(&self, len: usize) {
        let len = len as c_int;
        if set_option(&self.fd, SO_RCVBUFFORCE, &len).is_err() {
            if let Err(err) = set_option(&self.fd, SO_RCVBUF, &len) {
                warn!(%err, "failed to set netlink receive buffer");
            }
        }
    }

    async fn send(&self, buf: &[u8]) -> Result<(), KernelError> {
        loop {
            let mut guard = self.fd.writable().await.map_err(io_error)?;
            let result = guard.try_io(|inner| {
                // SAFETY: `buf` is valid for `buf.len()` bytes.
                let sent =
                    unsafe { libc::send(inner.as_raw_fd(), buf.as_ptr().cast(), buf.len(), 0) };
                if sent < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
            match result {
                Ok(result) => return result.map_err(io_error),
                Err(_would_block) => continue,
            }
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize, KernelError> {
        loop {
            let mut guard = self.fd.readable().await.map_err(io_error)?;
            match guard.try_io(|inner| recv_nonblocking(inner.get_ref(), buf)) {
                Ok(result) => return result.map_err(io_error),
                Err(_would_block) => continue,
            }
        }
    }

    /// Whether a message is waiting, or was dropped because too many were. Takes
    /// the message.
    fn has_message(&self) -> Result<bool, KernelError> {
        // The kernel cuts off what doesn't fit.
        let mut buf = [0u8; NLMSG_HDRLEN];
        match recv_nonblocking(self.fd.get_ref(), &mut buf) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => Ok(true),
            Err(err) => Err(io_error(err)),
        }
    }
}

/// Sends requests to the kernel and reads the replies. We send many requests in
/// batches, and read the replies before sending the next.
pub(super) struct NetlinkClient {
    /// None after a socket error, until the next request.
    socket: Option<NetlinkSocket>,
    /// Every socket we open has this one.
    port_id: PortId,
    recv_buf: Vec<u8>,
}

impl NetlinkClient {
    pub(super) fn new() -> Result<Self, KernelError> {
        // The kernel gives a socket the process ID if it is free, else a random
        // port ID. We want a random one: when we open our socket again, another
        // could have taken the process ID.
        let _process_id_holder = NetlinkSocket::open(0, None)?;
        let socket = open_write_socket(None)?;
        Ok(NetlinkClient {
            port_id: socket.port_id()?,
            socket: Some(socket),
            recv_buf: vec![0u8; RECV_BUF_LEN],
        })
    }

    /// The port ID of our writes. It never changes.
    pub(super) fn port_id(&self) -> PortId {
        self.port_id
    }

    /// Link, address, route and next hop events from here on that pass the socket
    /// filter `filter`.
    pub(super) fn subscribe(
        &self,
        filter: Vec<sock_filter>,
    ) -> Result<NetlinkEventHandle, KernelError> {
        NetlinkEventHandle::new(filter)
    }

    /// Every interface, with its addresses in the kernel's order.
    pub(super) async fn ifaces(&mut self) -> Result<Vec<IfaceInfo>, KernelError> {
        let links = self
            .dump(RTM_GETLINK, IFINFOMSG_LEN, RTM_NEWLINK, decode_link)
            .await?;
        let addrs = self
            .dump(RTM_GETADDR, IFADDRMSG_LEN, RTM_NEWADDR, decode_addr)
            .await?;
        Ok(add_addrs(links, addrs))
    }

    /// Every link.
    pub(super) async fn links(&mut self) -> Result<Vec<IfaceState>, KernelError> {
        self.dump(RTM_GETLINK, IFINFOMSG_LEN, RTM_NEWLINK, decode_iface_state)
            .await
    }

    /// Every IPv4 address, with its interface.
    pub(super) async fn ipv4_addrs(
        &mut self,
    ) -> Result<Vec<(IfaceIndex, Ipv4IfaceAddr)>, KernelError> {
        self.dump(RTM_GETADDR, IFADDRMSG_LEN, RTM_NEWADDR, decode_ipv4_addr)
            .await
    }

    /// If the kernel is changing an interface or IPv4 routes, waits until it is done
    /// and has sent the event. It holds a lock meanwhile, and a request for a link
    /// needs the same lock. We ask for loopback, which always exists.
    pub(super) async fn wait_for_kernel_changes(&mut self) -> Result<(), KernelError> {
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
    pub(super) async fn routes(&mut self) -> Result<Vec<ObservedRoute>, KernelError> {
        self.dump(RTM_GETROUTE, RTMSG_LEN, RTM_NEWROUTE, decode_route)
            .await
    }

    /// Every next hop and group of ours.
    pub(super) async fn nh_objects(&mut self) -> Result<Vec<NhObject>, KernelError> {
        self.dump(RTM_GETNEXTHOP, NHMSG_LEN, RTM_NEWNEXTHOP, decode_nh)
            .await
    }

    /// Sends a request and reads its ACK.
    pub(super) async fn request(&mut self, message: &[u8]) -> Result<(), KernelError> {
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
    pub(super) async fn request_all(
        &mut self,
        requests: &[Vec<u8>],
    ) -> Vec<Result<(), KernelError>> {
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

    /// Sends a message. After a socket error we close the socket, so no reply is
    /// left to be read as the next request's. The next request opens a new one.
    async fn send(&mut self, message: &[u8]) -> Result<(), KernelError> {
        let socket = match self.socket.take() {
            Some(socket) => socket,
            None => open_write_socket(Some(self.port_id))?,
        };
        socket.send(message).await?;
        self.socket = Some(socket);
        Ok(())
    }

    /// Reads replies into `recv_buf`. After a socket error we close the socket,
    /// as in `send`.
    async fn recv(&mut self) -> Result<usize, KernelError> {
        let Some(socket) = self.socket.take() else {
            return Err(KernelError::Io(libc::ENOTCONN));
        };
        let len = socket.recv(&mut self.recv_buf).await?;
        self.socket = Some(socket);
        Ok(len)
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

/// What the event socket received.
pub(super) enum NetlinkEvent {
    /// A datagram of netlink messages.
    Messages(Vec<u8>),
    /// Some messages are missing.
    Lost,
}

/// Events the kernel sends, on a socket of their own.
pub(super) struct NetlinkEventHandle {
    socket: NetlinkSocket,
    /// The socket's filter.
    filter: Vec<sock_filter>,
    recv_buf: Vec<u8>,
}

impl NetlinkEventHandle {
    fn new(mut filter: Vec<sock_filter>) -> Result<Self, KernelError> {
        Ok(NetlinkEventHandle {
            socket: open_event_socket(&mut filter)?,
            filter,
            recv_buf: vec![0u8; RECV_BUF_LEN],
        })
    }

    /// Waits for the next events. After a socket error we open a new socket, and
    /// the events in between are lost.
    pub(super) async fn recv(&mut self) -> NetlinkEvent {
        match self.socket.recv(&mut self.recv_buf).await {
            Ok(len) => NetlinkEvent::Messages(self.recv_buf[..len].to_vec()),
            Err(KernelError::Io(libc::ENOBUFS)) => NetlinkEvent::Lost,
            Err(err) => {
                warn!(%err, "failed to watch the kernel, opening a new socket");
                self.reopen().await;
                NetlinkEvent::Lost
            }
        }
    }

    /// Whether a message is waiting, or was dropped because too many were. Takes
    /// the message.
    pub(super) fn has_message(&self) -> Result<bool, KernelError> {
        self.socket.has_message()
    }

    /// Opens a new socket once that works.
    async fn reopen(&mut self) {
        loop {
            sleep(WATCH_RETRY).await;
            match open_event_socket(&mut self.filter) {
                Ok(socket) => {
                    self.socket = socket;
                    return;
                }
                Err(err) => warn!(%err, "failed to open watch socket"),
            }
        }
    }
}

fn open_event_socket(filter: &mut [sock_filter]) -> Result<NetlinkSocket, KernelError> {
    let socket = NetlinkSocket::open(EVENT_GROUPS, None)?;
    socket.set_receive_buffer(EVENT_SOCKET_BUF_LEN);
    set_filter(&socket.fd, filter)?;
    Ok(socket)
}

fn open_write_socket(port_id: Option<PortId>) -> Result<NetlinkSocket, KernelError> {
    let socket = NetlinkSocket::open(0, port_id)?;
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

/// Sets a `SOL_SOCKET` option.
pub(super) fn set_option<T>(
    socket: &impl AsRawFd,
    option: c_int,
    value: &T,
) -> Result<(), KernelError> {
    // SAFETY: `value` is valid for `size_of::<T>()` bytes; the kernel copies
    // it.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            SOL_SOCKET,
            option,
            (value as *const T).cast::<c_void>(),
            size_of::<T>() as socklen_t,
        )
    };
    if result < 0 {
        return Err(io_error(io::Error::last_os_error()));
    }
    Ok(())
}

fn recv_nonblocking(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is valid for `buf.len()` bytes.
    let len = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
    if len < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(len as usize)
    }
}

/// Fills in the netlink header at the start of `buf`.
pub(super) fn write_header(buf: &mut [u8], msg_type: u16, flags: u16) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    // Sequence number and port ID: unused, except in a batch of requests.
    buf[8..16].fill(0);
}

/// Requests as one message. Each has its index as sequence number, and only the
/// last asks for an ACK: the kernel always replies to those that fail.
fn encode_batch(requests: &[Vec<u8>]) -> Vec<u8> {
    let mut batch = Vec::with_capacity(requests.iter().map(|request| align(request.len())).sum());
    for (idx, request) in requests.iter().enumerate() {
        let start = batch.len();
        batch.extend_from_slice(request);
        batch.resize(align(batch.len()), 0);
        let mut flags = read_u16(&request[6..]) & !(NLM_F_ACK as u16);
        if idx + 1 == requests.len() {
            flags |= NLM_F_ACK as u16;
        }
        batch[start + 6..start + 8].copy_from_slice(&flags.to_ne_bytes());
        batch[start + 8..start + 12].copy_from_slice(&(idx as u32).to_ne_bytes());
    }
    batch
}

/// Saves the results in a datagram of replies to a batch. Returns true after the
/// reply to its last request.
fn read_batch_replies(buf: &[u8], results: &mut [Result<(), KernelError>]) -> bool {
    for reply in parse_nlmsgs(buf) {
        if reply.msg_type != NLMSG_ERROR as u16 {
            continue;
        }
        let idx = reply.sequence as usize;
        if let Some(result) = results.get_mut(idx) {
            *result = nlmsgerr_result(reply.payload);
        }
        if idx + 1 == results.len() {
            return true;
        }
    }
    false
}

pub(super) fn push_attr(buf: &mut Vec<u8>, attr_type: u16, data: &[u8]) {
    let len = (RTA_HDRLEN + data.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(align(buf.len()), 0);
}

pub(super) fn align(len: usize) -> usize {
    (len + 3) & !3
}

pub(super) struct NetlinkMessage<'a> {
    pub(super) msg_type: u16,
    pub(super) flags: u16,
    pub(super) sequence: u32,
    pub(super) payload: &'a [u8],
}

/// The netlink messages in a datagram.
pub(super) fn parse_nlmsgs(buf: &[u8]) -> Vec<NetlinkMessage<'_>> {
    let mut messages = Vec::new();
    let mut offset = 0;
    while offset + NLMSG_HDRLEN <= buf.len() {
        let len = read_u32(&buf[offset..]) as usize;
        if len < NLMSG_HDRLEN || offset + len > buf.len() {
            break;
        }
        messages.push(NetlinkMessage {
            msg_type: read_u16(&buf[offset + 4..]),
            flags: read_u16(&buf[offset + 6..]),
            sequence: read_u32(&buf[offset + 8..]),
            payload: &buf[offset + NLMSG_HDRLEN..offset + len],
        });
        offset += align(len);
    }
    messages
}

/// Attributes as (type, data).
pub(super) fn parse_rtattrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attrs = Vec::new();
    while buf.len() >= RTA_HDRLEN {
        let len = read_u16(buf) as usize;
        if len < RTA_HDRLEN || len > buf.len() {
            break;
        }
        attrs.push((read_u16(&buf[2..]), &buf[RTA_HDRLEN..len]));
        buf = &buf[align(len).min(buf.len())..];
    }
    attrs
}

/// The result an `NLMSG_ERROR` payload reports.
fn nlmsgerr_result(payload: &[u8]) -> Result<(), KernelError> {
    if payload.len() < 4 {
        return Err(KernelError::Io(libc::EIO));
    }
    match -(read_u32(payload) as i32) {
        0 => Ok(()),
        errno => Err(kernel_error(errno)),
    }
}

fn kernel_error(errno: i32) -> KernelError {
    match errno {
        libc::ENETUNREACH | libc::EHOSTUNREACH => KernelError::Unreachable,
        libc::EEXIST => KernelError::Exists,
        libc::ESRCH | libc::ENOENT => KernelError::NotFound,
        libc::EPERM | libc::EACCES => KernelError::Permission,
        errno => KernelError::Io(errno),
    }
}

pub(super) fn io_error(err: io::Error) -> KernelError {
    kernel_error(err.raw_os_error().unwrap_or(libc::EIO))
}

pub(super) fn read_u16(buf: &[u8]) -> u16 {
    u16::from_ne_bytes([buf[0], buf[1]])
}

pub(super) fn read_u32(buf: &[u8]) -> u32 {
    u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])
}

#[cfg(test)]
mod tests {
    use std::process;

    use libc::RTM_DELROUTE;

    use super::*;

    #[tokio::test]
    async fn test_client_keeps_port_id() {
        let mut client = NetlinkClient::new().unwrap();
        let port_id = client.port_id();
        assert_ne!(port_id, PortId(process::id()));

        // As after a socket error. Another socket opens before ours does again.
        client.socket = None;
        let _other = NetlinkSocket::open(0, None).unwrap();
        assert!(!client.links().await.unwrap().is_empty());
        let reopened = client.socket.as_ref().unwrap();
        assert_eq!(reopened.port_id().unwrap(), port_id);

        // Our port ID is taken: requests fail until it is free.
        client.socket = None;
        let taken = NetlinkSocket::open(0, Some(port_id)).unwrap();
        let err = client.links().await.err();
        assert_eq!(err, Some(KernelError::Io(libc::EADDRINUSE)));
        drop(taken);
        assert!(!client.links().await.unwrap().is_empty());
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
        // The second one needs padding.
        let requests = [4, 5, 16].map(|payload_len| {
            let mut request = vec![7u8; NLMSG_HDRLEN + payload_len];
            write_header(
                &mut request,
                RTM_DELROUTE,
                (NLM_F_REQUEST | NLM_F_ACK) as u16,
            );
            request
        });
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
    fn test_parse_nlmsgs() {
        let message = |msg_type: u16, payload: &[u8]| {
            let mut msg = vec![0u8; NLMSG_HDRLEN];
            msg.extend_from_slice(payload);
            write_header(&mut msg, msg_type, 0);
            msg.resize(align(msg.len()), 0);
            msg
        };
        let two = [message(1, &[7]), message(2, &[])].concat();
        let mut bad_len = message(1, &[]);
        bad_len[0..4].copy_from_slice(&4u32.to_ne_bytes());
        let mut past_end = message(1, &[]);
        past_end[0..4].copy_from_slice(&100u32.to_ne_bytes());
        let cases = [
            ("two messages", two.clone(), vec![(1, vec![7]), (2, vec![])]),
            ("empty", vec![], vec![]),
            ("short header", two[..NLMSG_HDRLEN - 1].to_vec(), vec![]),
            ("length below header", bad_len, vec![]),
            ("length past the end", past_end, vec![]),
        ];
        for (name, buf, expected) in cases {
            let parsed: Vec<(u16, Vec<u8>)> = parse_nlmsgs(&buf)
                .iter()
                .map(|msg| (msg.msg_type, msg.payload.to_vec()))
                .collect();
            assert_eq!(parsed, expected, "{}", name);
        }
    }

    #[test]
    fn test_parse_rtattrs() {
        let mut two = Vec::new();
        push_attr(&mut two, 1, &[1, 2, 3]);
        push_attr(&mut two, 2, &[4, 5, 6, 7]);
        let mut short_len = Vec::new();
        push_attr(&mut short_len, 1, &[1]);
        short_len[0..2].copy_from_slice(&2u16.to_ne_bytes());
        let mut past_end = Vec::new();
        push_attr(&mut past_end, 1, &[1]);
        past_end[0..2].copy_from_slice(&100u16.to_ne_bytes());
        let mut no_padding = Vec::new();
        push_attr(&mut no_padding, 1, &[1, 2, 3]);
        no_padding.truncate(RTA_HDRLEN + 3);
        let cases = [
            (
                "two attributes",
                two,
                vec![(1, vec![1, 2, 3]), (2, vec![4, 5, 6, 7])],
            ),
            ("empty", vec![], vec![]),
            ("short header", vec![4, 0, 1], vec![]),
            ("length below header", short_len, vec![]),
            ("length past the end", past_end, vec![]),
            ("last one unpadded", no_padding, vec![(1, vec![1, 2, 3])]),
        ];
        for (name, buf, expected) in cases {
            let parsed: Vec<(u16, Vec<u8>)> = parse_rtattrs(&buf)
                .into_iter()
                .map(|(attr_type, data)| (attr_type, data.to_vec()))
                .collect();
            assert_eq!(parsed, expected, "{}", name);
        }
    }

    #[test]
    fn test_nlmsgerr_result() {
        let ack = |errno: i32| (-errno).to_ne_bytes().to_vec();
        let cases = [
            ("ok", ack(0), Ok(())),
            (
                "unreachable",
                ack(libc::ENETUNREACH),
                Err(KernelError::Unreachable),
            ),
            (
                "host unreachable",
                ack(libc::EHOSTUNREACH),
                Err(KernelError::Unreachable),
            ),
            ("exists", ack(libc::EEXIST), Err(KernelError::Exists)),
            (
                "no such process",
                ack(libc::ESRCH),
                Err(KernelError::NotFound),
            ),
            ("no entry", ack(libc::ENOENT), Err(KernelError::NotFound)),
            (
                "not permitted",
                ack(libc::EPERM),
                Err(KernelError::Permission),
            ),
            (
                "access denied",
                ack(libc::EACCES),
                Err(KernelError::Permission),
            ),
            (
                "other",
                ack(libc::EINVAL),
                Err(KernelError::Io(libc::EINVAL)),
            ),
            ("short payload", vec![0, 0], Err(KernelError::Io(libc::EIO))),
        ];
        for (name, payload, expected) in cases {
            assert_eq!(nlmsgerr_result(&payload), expected, "{}", name);
        }
    }
}
