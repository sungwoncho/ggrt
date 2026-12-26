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

use super::utils::{setsockopt, socket_is_ipv6};
use super::TTL_MAX;
use std::io;
use std::mem;
use std::net::IpAddr;
use std::os::unix::io::RawFd;
use std::ptr::addr_of_mut;

const IPV6_HEADER_LEN: usize = 40;
const TCP_MIN_HEADER_LEN: usize = 20;
const TCPOPT_EOL: u8 = 0;
const TCPOPT_NOP: u8 = 1;
/// RFC 2385 Section 3.0
const TCPOPT_MD5SIG: u8 = 19;

/// struct tcp_md5sig (linux/tcp.h)
#[repr(C)]
struct TcpMd5sig {
    peer_addr: libc::sockaddr_storage,     // tcpm_addr
    flags: u8,                             // tcpm_flags: 0 for basic use
    prefixlen: u8,                         // tcpm_prefixlen: 0 = exact IP match
    keylen: u16,                           // tcpm_keylen
    ifindex: i32,                          // tcpm_ifindex: 0 = any interface
    key: [u8; libc::TCP_MD5SIG_MAXKEYLEN], // tcpm_key
}

// Builds a TcpMd5sig to pass to setsockopt(TCP_MD5SIG). The struct layout
// mirrors linux/tcp.h and is interpreted directly by the kernel.
fn tcp_md5sig(peer_addr: IpAddr, key: &[u8]) -> TcpMd5sig {
    let mut sig: TcpMd5sig = unsafe { mem::zeroed() };
    sig.keylen = key.len() as u16;
    sig.key[..key.len()].copy_from_slice(key);

    match peer_addr {
        // sin_port is left zero; the kernel matches MD5 keys by IP address only.
        IpAddr::V4(v4) => unsafe {
            let sa = addr_of_mut!(sig.peer_addr) as *mut libc::sockaddr_in;
            (*sa).sin_family = libc::AF_INET as u16;
            // octets() is already in network byte order; from_ne_bytes copies
            // the bytes as-is into s_addr without reordering.
            (*sa).sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
        },
        IpAddr::V6(v6) => unsafe {
            let sa = addr_of_mut!(sig.peer_addr) as *mut libc::sockaddr_in6;
            (*sa).sin6_family = libc::AF_INET6 as u16;
            (*sa).sin6_addr.s6_addr = v6.octets();
        },
    }

    sig
}

/// Enable GTSM (RFC 5082) on a socket for the given peer address.
///
/// Sets outgoing TTL to 255 (RFC 5082: sender must use TTL=255) and enforces
/// a minimum inbound TTL so that packets arriving with TTL < min_ttl are
/// dropped by the kernel.
pub fn apply_gtsm(fd: RawFd, addr: IpAddr, min_ttl: u8) -> io::Result<()> {
    match addr {
        IpAddr::V4(_) => {
            setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_TTL,
                libc::c_int::from(TTL_MAX),
            )?;
            setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_MINTTL,
                min_ttl as libc::c_int,
            )?;
        }
        IpAddr::V6(_) => {
            setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_UNICAST_HOPS,
                libc::c_int::from(TTL_MAX),
            )?;
            setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MINHOPCOUNT,
                min_ttl as libc::c_int,
            )?;
        }
    }
    Ok(())
}

/// Keeps the SYN of each connection a listener accepts.
pub fn save_syn(fd: RawFd) -> io::Result<()> {
    setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_SAVE_SYN, 1 as libc::c_int)
}

/// Whether the SYN that opened an accepted connection was signed (RFC 2385).
/// None if the kernel has no saved SYN, as with SYN cookies. The kernel
/// hands the SYN out once.
pub fn syn_has_md5(fd: RawFd) -> io::Result<Option<bool>> {
    let mut buf = [0u8; 512];
    let mut len = buf.len() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_SAVED_SYN,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    if len == 0 {
        return Ok(None);
    }
    let syn = buf.get(..len as usize).unwrap_or(&buf);
    Ok(Some(has_md5_option(syn).unwrap_or(false)))
}

/// Whether a segment, from its IP header on, has the TCP MD5 option. None if
/// it's malformed.
fn has_md5_option(segment: &[u8]) -> Option<bool> {
    let ip_header_len = match segment.first()? >> 4 {
        4 => usize::from(segment[0] & 0x0f) * 4,
        6 => IPV6_HEADER_LEN,
        _ => return None,
    };
    let tcp = segment.get(ip_header_len..)?;
    let tcp_header_len = usize::from(tcp.get(12)? >> 4) * 4;
    let mut options = tcp.get(TCP_MIN_HEADER_LEN..tcp_header_len)?;
    while let Some(&kind) = options.first() {
        let len = match kind {
            TCPOPT_EOL => break,
            TCPOPT_NOP => 1,
            TCPOPT_MD5SIG => return Some(true),
            _ => usize::from(*options.get(1)?).max(2),
        };
        options = options.get(len..)?;
    }
    Some(false)
}

/// Set TCP MD5 signature key on a socket for the given peer address (RFC 2385).
/// An IPv6 socket takes keys for IPv4 peers in v4-mapped form.
pub fn apply_tcp_md5(fd: RawFd, peer_addr: IpAddr, key: &[u8]) -> io::Result<()> {
    if key.len() > libc::TCP_MD5SIG_MAXKEYLEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MD5 key too long (max 80 bytes)",
        ));
    }
    let peer_addr = match peer_addr {
        IpAddr::V4(v4) if socket_is_ipv6(fd)? => IpAddr::V6(v4.to_ipv6_mapped()),
        _ => peer_addr,
    };
    let sig = tcp_md5sig(peer_addr, key);
    setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_MD5SIG, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::utils::getsockopt_int;
    use crate::net::{bind_listener_socket, LISTEN_BACKLOG};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::os::unix::io::AsRawFd;
    use std::ptr::addr_of;
    use tokio::net::TcpSocket;

    #[test]
    fn test_tcp_md5sig() {
        let key = b"secret";
        let cases: &[(IpAddr, u16, u32)] = &[
            (
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                libc::AF_INET as u16,
                u32::from_ne_bytes([10, 0, 0, 1]),
            ),
            (
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                libc::AF_INET as u16,
                u32::from_ne_bytes([192, 168, 1, 1]),
            ),
        ];
        for (addr, expected_family, expected_s_addr) in cases {
            let sig = tcp_md5sig(*addr, key);
            assert_eq!(sig.keylen, key.len() as u16);
            assert_eq!(&sig.key[..key.len()], key.as_slice());
            unsafe {
                let sa = addr_of!(sig.peer_addr) as *const libc::sockaddr_in;
                assert_eq!((*sa).sin_family, *expected_family);
                assert_eq!((*sa).sin_addr.s_addr, *expected_s_addr);
            }
        }
    }

    #[test]
    fn test_apply_tcp_md5_key_too_long() {
        let socket = TcpSocket::new_v4().unwrap();
        let peer_addr: IpAddr = "127.0.0.1".parse().unwrap();
        let key = vec![0u8; 81]; // exceeds TCP_MD5SIG_MAXKEYLEN
        let result = apply_tcp_md5(socket.as_raw_fd(), peer_addr, &key);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_apply_tcp_md5_ipv4_peer() {
        let peer_addr: IpAddr = "127.0.0.1".parse().unwrap();
        let key = b"test-bgp-md5-key";
        for socket in [TcpSocket::new_v4().unwrap(), TcpSocket::new_v6().unwrap()] {
            let result = apply_tcp_md5(socket.as_raw_fd(), peer_addr, key);
            assert!(result.is_ok(), "apply_tcp_md5 failed: {:?}", result.err());
        }
    }

    #[test]
    fn test_apply_gtsm_v4() {
        for min_ttl in [255u8, 254] {
            let socket = TcpSocket::new_v4().unwrap();
            let fd = socket.as_raw_fd();
            apply_gtsm(fd, "127.0.0.1".parse().unwrap(), min_ttl).unwrap();
            assert_eq!(
                getsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TTL),
                libc::c_int::from(TTL_MAX)
            );
            assert_eq!(
                getsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MINTTL),
                min_ttl as libc::c_int,
            );
        }
    }

    #[test]
    fn test_apply_gtsm_v6() {
        let socket = TcpSocket::new_v6().unwrap();
        let fd = socket.as_raw_fd();
        apply_gtsm(fd, "::1".parse().unwrap(), 254).unwrap();
        assert_eq!(
            getsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS),
            libc::c_int::from(TTL_MAX),
        );
        assert_eq!(
            getsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MINHOPCOUNT),
            254,
        );
    }

    #[tokio::test]
    async fn test_syn_has_md5() {
        // (listen address, connect to)
        let cases = [
            ("127.0.0.1:0", "127.0.0.1"),
            ("[::1]:0", "::1"),
            ("[::]:0", "127.0.0.1"),
        ];
        for (listen, connect_ip) in cases {
            for key in [None, Some(b"bgp-secret")] {
                let peer_ip: IpAddr = connect_ip.parse().unwrap();
                let socket = bind_listener_socket(listen.parse().unwrap()).unwrap();
                let client = if peer_ip.is_ipv4() {
                    TcpSocket::new_v4().unwrap()
                } else {
                    TcpSocket::new_v6().unwrap()
                };
                if let Some(key) = key {
                    apply_tcp_md5(socket.as_raw_fd(), peer_ip, key).unwrap();
                    apply_tcp_md5(client.as_raw_fd(), peer_ip, key).unwrap();
                }
                let listener = socket.listen(LISTEN_BACKLOG).unwrap();
                let port = listener.local_addr().unwrap().port();
                let _client = client
                    .connect(SocketAddr::new(peer_ip, port))
                    .await
                    .unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let fd = stream.as_raw_fd();
                assert_eq!(syn_has_md5(fd).unwrap(), Some(key.is_some()), "{listen}");
                assert_eq!(syn_has_md5(fd).unwrap(), None, "{listen}");
            }
        }
    }

    #[test]
    fn test_has_md5_option() {
        let segment = |ip_header: &[u8], options: &[u8]| {
            let mut tcp = [0u8; TCP_MIN_HEADER_LEN];
            tcp[12] = (((TCP_MIN_HEADER_LEN + options.len()) / 4) as u8) << 4;
            [ip_header, &tcp, options].concat()
        };
        let mut ipv4 = [0u8; 24];
        ipv4[0] = 0x46;
        let mut ipv6 = [0u8; IPV6_HEADER_LEN];
        ipv6[0] = 0x60;
        let mss_md5 = [&[2, 4, 5, 180, 1, 1, 19, 18][..], &[0; 16]].concat();
        let cases = [
            (segment(&ipv4, &mss_md5), Some(true)),
            (segment(&ipv6, &mss_md5), Some(true)),
            (segment(&ipv4, &[]), Some(false)),
            // 19 as the value of another option, then after the end of options
            (segment(&ipv4, &[2, 4, 19, 19]), Some(false)),
            (segment(&ipv4, &[0, 19, 18, 0]), Some(false)),
            // Options that run past the header
            (segment(&ipv4, &[1, 1, 1, 2]), None),
            (segment(&ipv4, &[2, 40, 0, 0]), None),
            (ipv4[..10].to_vec(), None),
            (vec![], None),
        ];
        for (segment, expected) in cases {
            assert_eq!(has_md5_option(&segment), expected, "{segment:?}");
        }
    }
}
