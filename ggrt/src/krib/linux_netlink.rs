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

//! Netlink: the socket, message framing and errors.

use std::io;
use std::mem::{self, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{
    c_int, c_void, nlmsghdr, rtattr, sock_filter, sock_fprog, sockaddr_nl, socklen_t, AF_NETLINK,
    BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, NETLINK_GET_STRICT_CHK,
    NETLINK_ROUTE, NLMSG_ERROR, NLM_F_ACK, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW, SOL_NETLINK,
    SOL_SOCKET, SO_RCVBUF,
};
use tokio::io::unix::AsyncFd;
use tracing::{debug, warn};

use super::kernel::KernelError;

pub(super) const NLMSG_HDRLEN: usize = size_of::<nlmsghdr>();
const RTA_HDRLEN: usize = size_of::<rtattr>();
/// Offset of `nlmsg_pid` in `struct nlmsghdr`.
const NLMSG_PID_OFFSET: u32 = 12;
/// Missing from libc, the same on every architecture we build for.
const SO_ATTACH_FILTER: c_int = 26;
const SO_RCVBUFFORCE: c_int = 33;

/// A `NETLINK_ROUTE` socket.
pub(super) struct NetlinkSocket {
    fd: AsyncFd<OwnedFd>,
}

impl NetlinkSocket {
    /// Opens a socket that joins the multicast `groups`. The kernel picks
    /// its port ID.
    pub(super) fn open(groups: u32) -> Result<Self, KernelError> {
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

    /// The port ID the kernel gave the socket. Events of writes made on
    /// this socket carry it.
    pub(super) fn port_id(&self) -> Result<u32, KernelError> {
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
        Ok(addr.nl_pid)
    }

    /// Sets the kernel receive buffer. Past the system's limit it needs
    /// CAP_NET_ADMIN; without it we get what the limit allows.
    pub(super) fn set_receive_buffer(&self, len: usize) {
        let len = len as c_int;
        if self.set_option(SOL_SOCKET, SO_RCVBUFFORCE, &len).is_err() {
            if let Err(err) = self.set_option(SOL_SOCKET, SO_RCVBUF, &len) {
                warn!(%err, "failed to set netlink receive buffer");
            }
        }
    }

    /// Drops, in the kernel, messages caused by writes on the socket with
    /// port ID `port_id`.
    pub(super) fn drop_messages_from(&self, port_id: u32) -> Result<(), KernelError> {
        let mut program = port_filter(port_id);
        let filter = sock_fprog {
            len: program.len() as u16,
            filter: program.as_mut_ptr(),
        };
        self.set_option(SOL_SOCKET, SO_ATTACH_FILTER, &filter)
    }

    /// Makes the kernel apply the filters in a dump request, such as the
    /// table. Linux before 4.20 can't, and sends everything.
    pub(super) fn filter_dumps(&self) {
        let on: c_int = 1;
        if let Err(err) = self.set_option(SOL_NETLINK, NETLINK_GET_STRICT_CHK, &on) {
            debug!(%err, "kernel can't filter netlink dumps");
        }
    }

    fn set_option<T>(&self, level: c_int, option: c_int, value: &T) -> Result<(), KernelError> {
        // SAFETY: `value` is valid for `size_of::<T>()` bytes; the kernel
        // copies it.
        let result = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                level,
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

    pub(super) async fn send(&self, buf: &[u8]) -> Result<(), KernelError> {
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

    pub(super) async fn recv(&self, buf: &mut [u8]) -> Result<usize, KernelError> {
        loop {
            let mut guard = self.fd.readable().await.map_err(io_error)?;
            let result = guard.try_io(|inner| {
                // SAFETY: `buf` is valid for `buf.len()` bytes.
                let len =
                    unsafe { libc::recv(inner.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                if len < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(len as usize)
                }
            });
            match result {
                Ok(result) => return result.map_err(io_error),
                Err(_would_block) => continue,
            }
        }
    }
}

/// A socket filter that drops messages whose `nlmsg_pid` is `port_id`.
fn port_filter(port_id: u32) -> [sock_filter; 4] {
    // Absolute loads read big-endian; netlink headers are in host order.
    let port_id = u32::from_be_bytes(port_id.to_ne_bytes());
    let statement = |code: u32, k: u32| sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    [
        statement(BPF_LD | BPF_W | BPF_ABS, NLMSG_PID_OFFSET),
        // Equal: next, drop. Else: skip to keep.
        sock_filter {
            code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: port_id,
        },
        statement(BPF_RET | BPF_K, 0),
        statement(BPF_RET | BPF_K, u32::MAX),
    ]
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
pub(super) fn encode_batch(requests: &[Vec<u8>]) -> Vec<u8> {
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
pub(super) fn read_batch_replies(buf: &[u8], results: &mut [Result<(), KernelError>]) -> bool {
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
pub(super) fn nlmsgerr_result(payload: &[u8]) -> Result<(), KernelError> {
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
    use super::*;

    #[test]
    fn test_port_filter() {
        let filter = port_filter(0x01020304);
        assert_eq!(filter[0].k, NLMSG_PID_OFFSET);
        assert_eq!(filter[1].k.to_be_bytes(), 0x01020304u32.to_ne_bytes());
        assert_eq!((filter[2].k, filter[3].k), (0, u32::MAX));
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
