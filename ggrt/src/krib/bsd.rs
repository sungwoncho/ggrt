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

//! BSD kernel: interface events over the routing socket. Route writes are
//! not supported yet.

use std::io;
use std::mem::offset_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{AF_UNSPEC, PF_ROUTE, RTM_DELADDR, RTM_IFINFO, RTM_NEWADDR, SOCK_RAW};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::time::sleep;
use tracing::warn;

use super::iface::{read_ifaces, IfaceIndex, IfaceInfo};
use super::kernel::{
    AddrChange, FibSnapshot, IfaceChange, Kernel, KernelError, KernelEvent, LinkChange,
    NextHopObjectId, RouteOutcome, WATCH_RETRY,
};
use super::IntendedRoute;
use crate::net::IpNetwork;

/// Offset of `rtm_type` in a routing message.
const RTM_TYPE_OFFSET: usize = 3;

const RECV_BUF_LEN: usize = 16 * 1024;

/// Interfaces from the kernel. Routes aren't supported: route calls fail
/// with `Unsupported`.
pub struct BsdKernel;

impl BsdKernel {
    pub async fn new() -> Result<Self, KernelError> {
        Ok(BsdKernel)
    }
}

impl Kernel for BsdKernel {
    async fn add_routes(
        &mut self,
        _metric: u32,
        routes: &[IntendedRoute],
    ) -> Vec<Result<(), KernelError>> {
        vec![Err(KernelError::Unsupported); routes.len()]
    }

    async fn delete_routes(
        &mut self,
        _metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        vec![Err(KernelError::Unsupported); prefixes.len()]
    }

    async fn fib_snapshot(&mut self) -> Result<FibSnapshot, KernelError> {
        Err(KernelError::Unsupported)
    }

    /// We don't read or write routes yet.
    fn route_outcome(
        _iface_change: IfaceChange,
        _prefix: &IpNetwork,
        _nh_id: Option<NextHopObjectId>,
    ) -> RouteOutcome {
        RouteOutcome::None
    }

    async fn ifaces(&mut self) -> Result<Vec<IfaceInfo>, KernelError> {
        read_ifaces().map_err(io_error)
    }

    async fn subscribe(
        &mut self,
        kernel_event_tx: mpsc::UnboundedSender<KernelEvent>,
    ) -> Result<(), KernelError> {
        let fd = open_route_socket()?;
        tokio::spawn(watch_ifaces(fd, kernel_event_tx));
        Ok(())
    }
}

/// A non-blocking routing socket.
fn open_route_socket() -> Result<AsyncFd<OwnedFd>, KernelError> {
    // SAFETY: plain socket(2) call; the fd is owned below.
    let raw = unsafe { libc::socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC) };
    if raw < 0 {
        return Err(io_error(io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a fresh fd that nothing else owns.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: plain fcntl(2) calls on our fd.
    let nonblocking = unsafe {
        let flags = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
    };
    if nonblocking < 0 {
        return Err(io_error(io::Error::last_os_error()));
    }
    AsyncFd::new(owned).map_err(io_error)
}

/// Tells krib about each interface change, until krib is gone. After a
/// socket error we open a new socket, and events may be lost.
async fn watch_ifaces(
    mut fd: AsyncFd<OwnedFd>,
    kernel_event_tx: mpsc::UnboundedSender<KernelEvent>,
) {
    let mut buf = vec![0u8; RECV_BUF_LEN];
    loop {
        let event = match recv(&fd, &mut buf).await {
            Ok(len) => match decode_event(&buf[..len]) {
                Some(event) => event,
                None => continue,
            },
            Err(KernelError::Io(libc::ENOBUFS)) => KernelEvent::EventsLost,
            Err(err) => {
                warn!(%err, "failed to watch interfaces, opening a new socket");
                loop {
                    sleep(WATCH_RETRY).await;
                    if kernel_event_tx.is_closed() {
                        return;
                    }
                    match open_route_socket() {
                        Ok(new) => break fd = new,
                        Err(err) => warn!(%err, "failed to open interface watch socket"),
                    }
                }
                KernelEvent::EventsLost
            }
        };
        if kernel_event_tx.send(event).is_err() {
            return;
        }
    }
}

/// The event in a routing message. None if it isn't about an interface.
fn decode_event(msg: &[u8]) -> Option<KernelEvent> {
    let (change, offset) = match i32::from(*msg.get(RTM_TYPE_OFFSET)?) {
        RTM_IFINFO => (
            IfaceChange::Link(LinkChange::Other),
            offset_of!(libc::if_msghdr, ifm_index),
        ),
        RTM_NEWADDR | RTM_DELADDR => (
            IfaceChange::Addr(AddrChange::Other),
            offset_of!(libc::ifa_msghdr, ifam_index),
        ),
        #[cfg(target_os = "freebsd")]
        libc::RTM_IFANNOUNCE => (
            IfaceChange::Link(LinkChange::Other),
            offset_of!(libc::if_announcemsghdr, ifan_index),
        ),
        _ => return None,
    };
    let index = msg.get(offset..offset + 2)?.try_into().ok()?;
    let ifindex = IfaceIndex::new(u16::from_ne_bytes(index).into())?;
    Some(KernelEvent::IfaceChanged(ifindex, change))
}

async fn recv(fd: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> Result<usize, KernelError> {
    loop {
        let mut guard = fd.readable().await.map_err(io_error)?;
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

fn io_error(err: io::Error) -> KernelError {
    KernelError::Io(err.raw_os_error().unwrap_or(libc::EIO))
}

#[cfg(test)]
mod tests {
    use IfaceChange::{Addr, Link};

    use super::*;
    use crate::krib::iface::iface_index;

    #[test]
    fn test_decode_event() {
        // A message about interface 3, with its index at `offset`.
        let message = |rtm_type: i32, offset: usize| {
            let mut msg = vec![0u8; 16];
            msg[RTM_TYPE_OFFSET] = rtm_type as u8;
            msg[offset..offset + 2].copy_from_slice(&3u16.to_ne_bytes());
            msg
        };
        let cases = [
            (
                "interface",
                message(RTM_IFINFO, 12),
                Some(Link(LinkChange::Other)),
            ),
            (
                "new address",
                message(RTM_NEWADDR, 12),
                Some(Addr(AddrChange::Other)),
            ),
            (
                "deleted address",
                message(RTM_DELADDR, 12),
                Some(Addr(AddrChange::Other)),
            ),
            ("route", message(libc::RTM_ADD, 12), None),
            ("too short", message(RTM_IFINFO, 12)[..12].to_vec(), None),
            ("empty", vec![], None),
            #[cfg(target_os = "freebsd")]
            (
                "interface arrival",
                message(libc::RTM_IFANNOUNCE, 4),
                Some(Link(LinkChange::Other)),
            ),
        ];
        for (name, msg, expected) in cases {
            let expected = expected.map(|change| KernelEvent::IfaceChanged(iface_index(3), change));
            assert_eq!(decode_event(&msg), expected, "{}", name);
        }
    }
}
