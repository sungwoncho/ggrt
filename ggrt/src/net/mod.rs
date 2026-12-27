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

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use std::os::unix::io::{AsRawFd, RawFd};

#[cfg(target_os = "freebsd")]
mod bsd;
#[cfg(target_os = "linux")]
mod linux;
mod prefix_map;
mod special;
mod trie;
mod utils;

#[cfg(target_os = "freebsd")]
pub use bsd::apply_gtsm;
#[cfg(target_os = "linux")]
pub use linux::apply_gtsm;

#[cfg(target_os = "freebsd")]
pub use bsd::apply_tcp_md5;
#[cfg(target_os = "linux")]
pub use linux::apply_tcp_md5;

#[cfg(target_os = "freebsd")]
pub use bsd::remove_tcp_md5;

/// The highest IP TTL. GTSM (RFC 5082) sends with it.
pub const TTL_MAX: u8 = 255;
/// A TTL that reaches only the next hop.
pub const TTL_ONE_HOP: u8 = 1;

pub use prefix_map::PrefixMap;
pub use special::is_martian;
pub use trie::Prefix;
pub(crate) use trie::PrefixTrie;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub use utils::set_outgoing_ttl;
pub use utils::set_tcp_keepalive;
use utils::setsockopt;

/// BGP protocol port number
pub const BGP_PORT: u16 = 179;

/// IP network prefix (IPv4 or IPv6)
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
pub enum IpNetwork {
    V4(Ipv4Net),
    V6(Ipv6Net),
}

impl IpNetwork {
    /// The /32 or /128 of an address.
    pub fn host(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(addr) => IpNetwork::V4(Ipv4Net {
                addr,
                prefix_length: 32,
            }),
            IpAddr::V6(addr) => IpNetwork::V6(Ipv6Net {
                addr,
                prefix_length: 128,
            }),
        }
    }

    /// Get the prefix length of this network
    pub fn prefix_len(&self) -> u8 {
        match self {
            IpNetwork::V4(net) => net.prefix_length,
            IpNetwork::V6(net) => net.prefix_length,
        }
    }

    /// Check if another prefix is contained within this network
    pub fn contains(&self, other: &IpNetwork) -> bool {
        match (self, other) {
            (IpNetwork::V4(net), IpNetwork::V4(p)) => {
                let net_addr = u32::from_be_bytes(net.addr.octets());
                let p_addr = u32::from_be_bytes(p.addr.octets());
                let mask = u32::MAX.checked_shl(32 - u32::from(net.prefix_length));
                let mask = mask.unwrap_or(0);
                (net_addr & mask) == (p_addr & mask)
            }
            (IpNetwork::V6(net), IpNetwork::V6(p)) => {
                let net_addr = u128::from_be_bytes(net.addr.octets());
                let p_addr = u128::from_be_bytes(p.addr.octets());
                let mask = u128::MAX.checked_shl(128 - u32::from(net.prefix_length));
                let mask = mask.unwrap_or(0);
                (net_addr & mask) == (p_addr & mask)
            }
            _ => false, // IPv4 vs IPv6 mismatch
        }
    }
}

impl std::fmt::Display for IpNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpNetwork::V4(net) => write!(f, "{}/{}", net.addr, net.prefix_length),
            IpNetwork::V6(net) => write!(f, "{}/{}", net.addr, net.prefix_length),
        }
    }
}

/// IPv4 network prefix
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
pub struct Ipv4Net {
    pub addr: Ipv4Addr,
    pub prefix_length: u8,
}

impl Ipv4Net {
    /// Returns true if this is a multicast prefix (224.0.0.0/4).
    pub fn is_multicast(&self) -> bool {
        self.addr.octets()[0] >= 224 && self.addr.octets()[0] <= 239
    }
}

/// IPv6 network prefix
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
pub struct Ipv6Net {
    pub addr: Ipv6Addr,
    pub prefix_length: u8,
}

impl Ipv6Net {
    /// Returns true if this prefix is within ff00::/8.
    pub fn is_multicast(&self) -> bool {
        self.prefix_length >= 8 && self.addr.is_multicast()
    }

    /// Returns true if this prefix is within fe80::/10.
    pub fn is_link_local(&self) -> bool {
        self.prefix_length >= 10 && self.addr.is_unicast_link_local()
    }
}

/// Parse CIDR notation string into IpNetwork
impl std::str::FromStr for IpNetwork {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split('/').collect();
        if parts.len() != 2 {
            return Err(format!(
                "invalid CIDR format '{}' (expected address/length)",
                s
            ));
        }

        let addr = parts[0];
        let prefix_len = parts[1]
            .parse::<u8>()
            .map_err(|_| format!("invalid prefix length '{}'", parts[1]))?;

        // Try IPv4 first
        if let Ok(ipv4_addr) = addr.parse::<Ipv4Addr>() {
            if prefix_len > 32 {
                return Err(format!("IPv4 prefix length {} exceeds 32", prefix_len));
            }
            return Ok(IpNetwork::V4(Ipv4Net {
                addr: ipv4_addr,
                prefix_length: prefix_len,
            }));
        }

        // Try IPv6
        if let Ok(ipv6_addr) = addr.parse::<Ipv6Addr>() {
            if prefix_len > 128 {
                return Err(format!("IPv6 prefix length {} exceeds 128", prefix_len));
            }
            return Ok(IpNetwork::V6(Ipv6Net {
                addr: ipv6_addr,
                prefix_length: prefix_len,
            }));
        }

        Err(format!("invalid IP address '{}'", addr))
    }
}

/// Extract IPv4 address from a SocketAddr, returns None for IPv6.
pub fn ipv4_from_sockaddr(addr: SocketAddr) -> Option<Ipv4Addr> {
    match addr.ip() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

/// Extract IPv6 address from a SocketAddr, returns None for IPv4.
pub fn ipv6_from_sockaddr(addr: SocketAddr) -> Option<Ipv6Addr> {
    match addr.ip() {
        IpAddr::V6(ip) => Some(ip),
        IpAddr::V4(_) => None,
    }
}

/// Create and bind a TCP socket for outgoing BGP connections
///
/// This helper creates an appropriate socket (IPv4 or IPv6) based on the remote address,
/// binds it to `local_ip` if given, and connects to the remote address.
///
/// # Arguments
/// * `local_ip` - Source IP. None lets the OS pick it.
/// * `remote_addr` - Remote address to connect to (IP:179 for BGP)
/// * `md5_key` - Optional TCP MD5 key bytes (RFC 2385, Linux and FreeBSD)
/// * `ttl` - TTL of what we send (Linux and FreeBSD)
/// * `ttl_min` - Optional GTSM minimum inbound TTL (RFC 5082, Linux and FreeBSD)
/// * `if_index` - Optional kernel interface index for link-local IPv6 addresses
///
/// # Returns
/// `TcpStream` on success, or an `io::Error` on failure
pub async fn create_and_bind_tcp_socket(
    local_ip: Option<IpAddr>,
    remote_addr: SocketAddr,
    md5_key: Option<&[u8]>,
    ttl: u8,
    ttl_min: Option<u8>,
    if_index: Option<u32>,
) -> io::Result<TcpStream> {
    // For link-local IPv6, set the if_index so the kernel knows which interface to use
    let remote_addr = match (remote_addr, if_index) {
        (SocketAddr::V6(v6), Some(idx)) => {
            SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), v6.flowinfo(), idx))
        }
        _ => remote_addr,
    };

    // Create appropriate socket based on remote address type
    let socket = if remote_addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };

    if let Some(ip) = local_ip {
        socket.bind(SocketAddr::new(ip, 0))?;
    }

    // Apply TCP MD5 key before connect
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let Some(key) = md5_key {
        apply_tcp_md5(socket.as_raw_fd(), remote_addr.ip(), key)?;
    }

    // Before connect, so the SYN has it too.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    set_outgoing_ttl(socket.as_raw_fd(), ttl)?;

    // Connect to remote peer
    let stream = socket.connect(remote_addr).await?;

    // Apply GTSM after the TCP handshake completes. Setting IP_MINTTL before
    // connect() causes the kernel to drop the SYN-ACK from the listener (which
    // uses the OS default TTL). Applying it after connect protects BGP data while
    // leaving the handshake unaffected.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let Some(min_ttl) = ttl_min {
        apply_gtsm(stream.as_raw_fd(), remote_addr.ip(), min_ttl)?;
    }

    Ok(stream)
}

/// Listener for BGP connections. One on `[::]` also accepts IPv4 connections.
pub struct BgpListener {
    listener: TcpListener,
    /// Takes the IPv4 connections of a `[::]` listener on FreeBSD, where an
    /// IPv6 socket can't enforce GTSM for an IPv4 peer.
    ipv4: Option<TcpListener>,
}

impl BgpListener {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        if !cfg!(target_os = "freebsd") || addr.ip() != Ipv6Addr::UNSPECIFIED {
            return Ok(Self {
                listener: create_tcp_listener(addr, false)?,
                ipv4: None,
            });
        }
        let listener = create_tcp_listener(addr, true)?;
        let port = listener.local_addr()?.port();
        let ipv4_addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port);
        let ipv4 = match create_tcp_listener(ipv4_addr, false) {
            Ok(ipv4) => Some(ipv4),
            // A jail or a kernel without IPv4.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPROTONOSUPPORT | libc::EAFNOSUPPORT)
                ) =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        Ok(Self { listener, ipv4 })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The next connection. Cancel safe.
    pub async fn accept(&self) -> io::Result<TcpStream> {
        let (stream, _) = match &self.ipv4 {
            Some(ipv4) => tokio::select! {
                accepted = self.listener.accept() => accepted?,
                accepted = ipv4.accept() => accepted?,
            },
            None => self.listener.accept().await?,
        };
        Ok(stream)
    }

    pub fn fds(&self) -> ListenerFds {
        ListenerFds {
            listener: self.listener.as_raw_fd(),
            ipv4: self.ipv4.as_ref().map(AsRawFd::as_raw_fd),
        }
    }
}

/// The sockets of a `BgpListener`.
#[derive(Debug, Clone, Copy)]
pub struct ListenerFds {
    listener: RawFd,
    ipv4: Option<RawFd>,
}

impl ListenerFds {
    /// The socket that accepts connections from `peer_ip`.
    pub fn for_peer(&self, peer_ip: IpAddr) -> RawFd {
        match self.ipv4 {
            Some(ipv4) if peer_ip.is_ipv4() => ipv4,
            _ => self.listener,
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = RawFd> {
        [Some(self.listener), self.ipv4].into_iter().flatten()
    }
}

/// TCP listener on `addr`. An IPv6 listener also accepts IPv4 connections
/// unless `v6only`.
fn create_tcp_listener(addr: SocketAddr, v6only: bool) -> io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        let socket = TcpSocket::new_v6()?;
        setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            libc::c_int::from(v6only),
        )?;
        socket
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

/// Extract the local IP address from a TcpStream.
/// Returns None if local_addr() fails.
pub fn local_ip(stream: &TcpStream) -> Option<IpAddr> {
    stream.local_addr().ok().map(|addr| addr.ip())
}

/// Parse address string into SocketAddr with optional default port.
/// Accepts formats: "IP:PORT" or "IP" (uses default_port).
pub fn parse_sockaddr(addr: &str, default_port: u16) -> Result<SocketAddr, String> {
    addr.parse()
        .or_else(|_| format!("{}:{}", addr, default_port).parse())
        .map_err(|e| format!("invalid address: {}", e))
}

/// Helper to create IPv4 IpAddr for tests
#[cfg(test)]
pub(crate) const fn ipv4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use tokio::net::TcpListener;

    #[test]
    fn test_ipv4_from_sockaddr() {
        let cases = [
            (
                SocketAddr::new(ipv4(192, 168, 1, 1), 179),
                Some(Ipv4Addr::new(192, 168, 1, 1)),
            ),
            (
                SocketAddr::new(ipv4(127, 0, 0, 1), 0),
                Some(Ipv4Addr::LOCALHOST),
            ),
            (SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 179), None),
        ];
        for (addr, expected) in cases {
            assert_eq!(ipv4_from_sockaddr(addr), expected);
        }
    }

    #[test]
    fn test_ipv6_from_sockaddr() {
        let cases = [
            (
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 179),
                Some(Ipv6Addr::LOCALHOST),
            ),
            (
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                    0,
                ),
                Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ),
            (SocketAddr::new(ipv4(127, 0, 0, 1), 179), None),
        ];
        for (addr, expected) in cases {
            assert_eq!(ipv6_from_sockaddr(addr), expected);
        }
    }

    #[test]
    fn test_parse_sockaddr() {
        let cases = [
            (
                "127.0.0.1:179",
                179,
                Ok(SocketAddr::new(ipv4(127, 0, 0, 1), 179)),
            ),
            (
                "127.0.0.1",
                179,
                Ok(SocketAddr::new(ipv4(127, 0, 0, 1), 179)),
            ),
            (
                "10.0.0.1:8080",
                179,
                Ok(SocketAddr::new(ipv4(10, 0, 0, 1), 8080)),
            ),
            (
                "10.0.0.1",
                8080,
                Ok(SocketAddr::new(ipv4(10, 0, 0, 1), 8080)),
            ),
        ];
        for (addr, default_port, expected) in cases {
            assert_eq!(parse_sockaddr(addr, default_port), expected);
        }

        assert!(parse_sockaddr("invalid", 179).is_err());
        assert!(parse_sockaddr("999.999.999.999", 179).is_err());
    }

    #[tokio::test]
    async fn test_local_ip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server_stream, _) = listener.accept().await.unwrap();

        assert_eq!(local_ip(&server_stream), Some(ipv4(127, 0, 0, 1)));

        let client_stream = client.await.unwrap();
        assert_eq!(local_ip(&client_stream), Some(ipv4(127, 0, 0, 1)));
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[tokio::test]
    async fn test_connect_sets_ttl() {
        use utils::getsockopt_int;
        // (listen address, TTL, socket option that holds it)
        let cases = [
            ("127.0.0.1:0", TTL_ONE_HOP, (libc::IPPROTO_IP, libc::IP_TTL)),
            ("127.0.0.1:0", TTL_MAX, (libc::IPPROTO_IP, libc::IP_TTL)),
            (
                "[::1]:0",
                TTL_ONE_HOP,
                (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS),
            ),
            (
                "[::1]:0",
                255,
                (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS),
            ),
        ];
        for (listen, ttl, (level, opt)) in cases {
            let listener = TcpListener::bind(listen).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let stream = create_and_bind_tcp_socket(None, addr, None, ttl, None, None)
                .await
                .unwrap();
            assert_eq!(
                getsockopt_int(stream.as_raw_fd(), level, opt),
                libc::c_int::from(ttl),
                "{} ttl {}",
                listen,
                ttl
            );
        }
    }

    #[test]
    fn test_ipv4net_is_multicast() {
        let multicast = Ipv4Net {
            addr: Ipv4Addr::new(224, 0, 0, 1),
            prefix_length: 24,
        };
        assert!(multicast.is_multicast());

        let unicast = Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        };
        assert!(!unicast.is_multicast());
    }

    #[test]
    fn test_ipv6net_scope() {
        // (addr, prefix length, multicast, link-local)
        let cases = [
            ("ff00::", 8, true, false),
            ("ff02::1", 128, true, false),
            ("ff00::", 7, false, false),
            ("fe80::", 10, false, true),
            ("febf::1", 128, false, true),
            ("fe80::", 9, false, false),
            ("fec0::", 10, false, false),
            ("2001:db8::", 32, false, false),
            ("::", 0, false, false),
        ];
        for (addr, prefix_length, multicast, link_local) in cases {
            let net = Ipv6Net {
                addr: addr.parse().unwrap(),
                prefix_length,
            };
            assert_eq!(net.is_multicast(), multicast, "{addr}/{prefix_length}");
            assert_eq!(net.is_link_local(), link_local, "{addr}/{prefix_length}");
        }
    }

    #[test]
    fn test_ipnetwork_from_str() {
        use std::str::FromStr;

        // Valid IPv4
        assert_eq!(
            IpNetwork::from_str("10.0.0.0/24").unwrap(),
            IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix_length: 24,
            })
        );

        // Valid IPv6
        assert_eq!(
            IpNetwork::from_str("2001:db8::/32").unwrap(),
            IpNetwork::V6(Ipv6Net {
                addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                prefix_length: 32,
            })
        );

        // Invalid format
        assert!(IpNetwork::from_str("10.0.0.0").is_err());
        assert!(IpNetwork::from_str("10.0.0.0/24/32").is_err());

        // Invalid prefix length
        assert!(IpNetwork::from_str("10.0.0.0/33").is_err());
        assert!(IpNetwork::from_str("2001:db8::/129").is_err());

        // Invalid IP
        assert!(IpNetwork::from_str("999.999.999.999/24").is_err());
    }

    #[test]
    fn test_ipnetwork_contains() {
        // (network, prefix, whether it is inside)
        let cases = [
            ("0.0.0.0/0", "10.1.2.3/32", true),
            ("10.0.0.0/8", "10.1.0.0/16", true),
            ("10.0.0.0/8", "11.0.0.0/16", false),
            ("10.1.2.3/32", "10.1.2.3/32", true),
            ("::/0", "2001:db8::1/128", true),
            ("2001:db8::/32", "2001:db8:1::/48", true),
            ("2001:db8::/32", "2001:db9::/48", false),
            ("::/0", "10.1.2.3/32", false),
        ];
        for (network, prefix, expected) in cases {
            let net: IpNetwork = network.parse().unwrap();
            let inside = net.contains(&prefix.parse().unwrap());
            assert_eq!(inside, expected, "{} in {}", prefix, network);
        }
    }

    #[test]
    fn test_ipnetwork_prefix_len() {
        let v4 = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        });
        assert_eq!(v4.prefix_len(), 24);

        let v6 = IpNetwork::V6(Ipv6Net {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 48,
        });
        assert_eq!(v6.prefix_len(), 48);
    }
}
