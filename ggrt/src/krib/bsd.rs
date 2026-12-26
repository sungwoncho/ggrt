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

use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

use libc::{
    c_uint, freeifaddrs, getifaddrs, if_nametoindex, ifaddrs, sockaddr_in, sockaddr_in6, AF_UNSPEC,
    IFF_RUNNING, IFF_UP, PF_ROUTE, RTM_DELADDR, RTM_IFINFO, RTM_NEWADDR, SOCK_RAW,
};
use tokio::io::unix::AsyncFd;
use tokio::time::sleep;
use tracing::warn;

use super::iface::{InterfaceIndex, InterfaceInfo};
use super::kernel::{FibRoute, Kernel, KernelError, KernelEvent, KernelEventSender, WATCH_RETRY};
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

    async fn ifaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError> {
        read_ifaces().map_err(io_error)
    }

    fn subscribe(&mut self, events_tx: KernelEventSender) -> Result<(), KernelError> {
        let fd = open_route_socket()?;
        tokio::spawn(watch_ifaces(fd, events_tx));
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
async fn watch_ifaces(mut fd: AsyncFd<OwnedFd>, events_tx: KernelEventSender) {
    let mut buf = vec![0u8; RECV_BUF_LEN];
    loop {
        match recv(&fd, &mut buf).await {
            Ok(len) if len > RTM_TYPE_OFFSET => {
                if !is_iface_change(buf[RTM_TYPE_OFFSET]) {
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
        if !events_tx.send(KernelEvent::InterfacesChanged) {
            return;
        }
    }
}

/// Whether a routing message of this type changes interfaces or addresses.
fn is_iface_change(rtm_type: u8) -> bool {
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

/// Every interface, with its addresses in the kernel's order.
fn read_ifaces() -> io::Result<Vec<InterfaceInfo>> {
    let mut list: *mut ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, freed below.
    if unsafe { getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ifaces: Vec<InterfaceInfo> = Vec::new();
    let mut current = list;
    while !current.is_null() {
        // SAFETY: `current` is an entry of the list getifaddrs returned.
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        // SAFETY: `ifa_name` is a NUL-terminated string.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) };
        let Ok(name_str) = name.to_str() else {
            continue;
        };
        let position = match ifaces.iter().position(|iface| iface.name == name_str) {
            Some(position) => position,
            None => {
                // SAFETY: `name` is a NUL-terminated string.
                let index = unsafe { if_nametoindex(name.as_ptr()) };
                let Some(index) = InterfaceIndex::new(index) else {
                    continue;
                };
                let up_flags = (IFF_UP | IFF_RUNNING) as c_uint;
                ifaces.push(InterfaceInfo {
                    index,
                    name: name_str.to_string(),
                    addrs: Vec::new(),
                    up: entry.ifa_flags & up_flags == up_flags,
                });
                ifaces.len() - 1
            }
        };
        // SAFETY: a non-null `ifa_addr` points to a sockaddr of its family.
        if let Some(addr) = unsafe { ip_addr(entry) } {
            ifaces[position].addrs.push(addr);
        }
    }

    // SAFETY: `list` came from getifaddrs and isn't used after this.
    unsafe { freeifaddrs(list) };
    Ok(ifaces)
}

/// The entry's IPv4 or IPv6 address.
///
/// # Safety
/// A non-null `ifa_addr` must point to a sockaddr of its family.
unsafe fn ip_addr(entry: &ifaddrs) -> Option<IpAddr> {
    if entry.ifa_addr.is_null() {
        return None;
    }
    match i32::from(unsafe { (*entry.ifa_addr).sa_family }) {
        libc::AF_INET => {
            let sockaddr = unsafe { &*entry.ifa_addr.cast::<sockaddr_in>() };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                sockaddr.sin_addr.s_addr,
            ))))
        }
        libc::AF_INET6 => {
            let sockaddr = unsafe { &*entry.ifa_addr.cast::<sockaddr_in6>() };
            Some(IpAddr::V6(Ipv6Addr::from(sockaddr.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

fn io_error(err: io::Error) -> KernelError {
    KernelError::Io(err.raw_os_error().unwrap_or(libc::EIO))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_ifaces_has_loopback() {
        let ifaces = read_ifaces().unwrap();
        let loopback = ifaces
            .iter()
            .find(|iface| iface.addrs.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .expect("loopback interface");
        assert!(loopback.up);
    }

    #[test]
    fn test_is_iface_change() {
        let cases = [
            ("interface", RTM_IFINFO, true),
            ("new address", RTM_NEWADDR, true),
            ("deleted address", RTM_DELADDR, true),
            ("route", libc::RTM_ADD, false),
            #[cfg(target_os = "freebsd")]
            ("interface arrival", libc::RTM_IFANNOUNCE, true),
        ];
        for (name, rtm_type, expected) in cases {
            assert_eq!(is_iface_change(rtm_type as u8), expected, "{}", name);
        }
    }
}
