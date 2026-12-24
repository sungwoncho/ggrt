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
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{AF_UNSPEC, PF_ROUTE, RTM_DELADDR, RTM_IFINFO, RTM_NEWADDR, SOCK_RAW};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::UnboundedSender;
use tokio::time::sleep;
use tracing::warn;

use super::interface::{read_interfaces, InterfaceInfo};
use super::kernel::{FibRoute, Kernel, KernelError, KernelEvent, WATCH_RETRY};
use super::KernelRoute;
use crate::net::IpNetwork;

/// Offset of `rtm_type` in a routing message.
const RTM_TYPE_OFFSET: usize = 3;

const RECV_BUF_LEN: usize = 16 * 1024;

/// Interfaces from the kernel. Routes aren't supported: route calls fail
/// with `Unsupported`.
pub struct BsdKernel;

impl BsdKernel {
    pub fn new() -> Result<Self, KernelError> {
        Ok(BsdKernel)
    }
}

impl Kernel for BsdKernel {
    async fn add_routes(
        &mut self,
        _metric: u32,
        routes: &[KernelRoute],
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

    async fn delete_all_routes(&mut self) -> Result<(), KernelError> {
        Err(KernelError::Unsupported)
    }

    async fn routes(&mut self) -> Result<Vec<FibRoute>, KernelError> {
        Err(KernelError::Unsupported)
    }

    async fn interfaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError> {
        read_interfaces().map_err(io_error)
    }

    async fn route_interface(
        &mut self,
        _source: IpAddr,
        _dest: IpAddr,
    ) -> Result<u32, KernelError> {
        Err(KernelError::Unsupported)
    }

    fn subscribe(&mut self, events_tx: UnboundedSender<KernelEvent>) -> Result<(), KernelError> {
        let fd = open_route_socket()?;
        tokio::spawn(watch_interfaces(fd, events_tx));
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
/// socket error we open a new socket, and krib reads everything again since
/// events may be lost.
async fn watch_interfaces(mut fd: AsyncFd<OwnedFd>, events_tx: UnboundedSender<KernelEvent>) {
    let mut buf = vec![0u8; RECV_BUF_LEN];
    loop {
        match recv(&fd, &mut buf).await {
            Ok(len) if len > RTM_TYPE_OFFSET => {
                if !is_interface_change(buf[RTM_TYPE_OFFSET]) {
                    continue;
                }
            }
            Ok(_) => continue,
            // ENOBUFS: events were dropped, so read everything again.
            Err(KernelError::Io(libc::ENOBUFS)) => {}
            Err(err) => {
                warn!(%err, "failed to watch interfaces, opening a new socket");
                loop {
                    sleep(WATCH_RETRY).await;
                    if events_tx.is_closed() {
                        return;
                    }
                    match open_route_socket() {
                        Ok(new) => break fd = new,
                        Err(err) => warn!(%err, "failed to open interface watch socket"),
                    }
                }
            }
        }
        if events_tx.send(KernelEvent::InterfacesChanged).is_err() {
            return;
        }
    }
}

/// Whether a routing message of this type changes interfaces or addresses.
fn is_interface_change(rtm_type: u8) -> bool {
    let rtm_type = i32::from(rtm_type);
    #[cfg(target_os = "freebsd")]
    if rtm_type == libc::RTM_IFANNOUNCE {
        return true;
    }
    rtm_type == RTM_IFINFO || rtm_type == RTM_NEWADDR || rtm_type == RTM_DELADDR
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
    use super::*;

    #[test]
    fn test_is_interface_change() {
        let cases = [
            ("interface", RTM_IFINFO, true),
            ("new address", RTM_NEWADDR, true),
            ("deleted address", RTM_DELADDR, true),
            ("route", libc::RTM_ADD, false),
            #[cfg(target_os = "freebsd")]
            ("interface arrival", libc::RTM_IFANNOUNCE, true),
        ];
        for (name, rtm_type, expected) in cases {
            assert_eq!(is_interface_change(rtm_type as u8), expected, "{}", name);
        }
    }
}
