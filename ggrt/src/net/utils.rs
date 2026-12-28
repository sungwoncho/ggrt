// Copyright 2026 bgpgg Authors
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

use std::ffi::CString;
use std::io;
use std::mem;
use std::os::unix::io::RawFd;
use std::ptr::{addr_of, addr_of_mut};

pub(super) fn setsockopt<T: Sized>(
    fd: RawFd,
    level: libc::c_int,
    opt: libc::c_int,
    val: T,
) -> io::Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            addr_of!(val) as *const libc::c_void,
            mem::size_of_val(&val) as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Sets the TTL of what a socket sends. An IPv6 socket gets the IPv4 TTL
/// too, for v4-mapped peers: Linux sends to them with the IPv4 TTL,
/// FreeBSD with the IPv6 hop limit.
pub fn set_outgoing_ttl(fd: RawFd, ttl: u8) -> io::Result<()> {
    let ttl = libc::c_int::from(ttl);
    if socket_is_ipv6(fd)? {
        setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, ttl)?;
    }
    setsockopt(fd, libc::IPPROTO_IP, libc::IP_TTL, ttl)
}

/// The index of the interface with this name.
pub fn iface_index(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: `name` is a NUL-terminated string.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// Whether the socket is an IPv6 socket.
pub(super) fn socket_is_ipv6(fd: RawFd) -> io::Result<bool> {
    let mut addr: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let mut len = mem::size_of_val(&addr) as libc::socklen_t;
    let ret = unsafe { libc::getsockname(fd, addr_of_mut!(addr) as *mut libc::sockaddr, &mut len) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(addr.ss_family as libc::c_int == libc::AF_INET6)
}

/// Enable TCP keep-alive on a socket (RFC 8210 Section 7).
pub fn set_tcp_keepalive(fd: RawFd) -> io::Result<()> {
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1 as libc::c_int)
}

#[cfg(test)]
pub(crate) fn getsockopt_int(fd: RawFd, level: libc::c_int, opt: libc::c_int) -> libc::c_int {
    let mut val: libc::c_int = 0;
    let mut len = mem::size_of_val(&val) as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            addr_of_mut!(val) as *mut libc::c_void,
            &mut len,
        );
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;
    use tokio::net::TcpSocket;

    #[test]
    fn test_setsockopt_roundtrip() {
        // Set IP_TTL and read it back to verify setsockopt/getsockopt work correctly.
        let socket = TcpSocket::new_v4().unwrap();
        let fd = socket.as_raw_fd();
        setsockopt(fd, libc::IPPROTO_IP, libc::IP_TTL, 128i32).unwrap();
        assert_eq!(getsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TTL), 128);
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    fn test_set_outgoing_ttl() {
        let ipv4_ttl = (libc::IPPROTO_IP, libc::IP_TTL);
        let hop_limit = (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS);
        // FreeBSD can't read back the IPv4 TTL of an IPv6 socket.
        #[cfg(target_os = "linux")]
        let ipv6_options = vec![hop_limit, ipv4_ttl];
        #[cfg(target_os = "freebsd")]
        let ipv6_options = vec![hop_limit];
        // (socket, the options that get the TTL)
        let cases = [
            (TcpSocket::new_v4().unwrap(), vec![ipv4_ttl]),
            (TcpSocket::new_v6().unwrap(), ipv6_options),
        ];
        for (socket, options) in cases {
            let fd = socket.as_raw_fd();
            set_outgoing_ttl(fd, 7).unwrap();
            for (level, opt) in options {
                assert_eq!(getsockopt_int(fd, level, opt), 7, "option {}", opt);
            }
        }
    }
}
