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

//! TCP MD5 keys for the connections we accept (RFC 2385).
//!
//! Linux keeps a key per peer on the listener. FreeBSD keeps a key per pair of
//! addresses, ours and the peer's, so we store one for each of our addresses,
//! and more when we get new ones. It accepts unsigned connections between
//! addresses without a key; we close those.

use super::BgpServer;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::bgp::log::error;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::conf::bgp::PeerConfig;
#[cfg(target_os = "freebsd")]
use crate::krib::read_ifaces;
#[cfg(any(target_os = "freebsd", test))]
use crate::krib::{InterfaceIndex, InterfaceInfo};
#[cfg(target_os = "linux")]
use crate::net::apply_tcp_md5;
#[cfg(target_os = "freebsd")]
use crate::net::{add_tcp_md5_key, enable_tcp_md5, is_tcp_md5_signed, remove_tcp_md5_key};
use std::net::IpAddr;
#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
use std::net::SocketAddr;
#[cfg(any(target_os = "freebsd", test))]
use std::net::SocketAddrV6;
#[cfg(target_os = "freebsd")]
use std::os::unix::io::AsRawFd;
use tokio::net::TcpStream;

/// Our address and the peer's, with port 0.
#[cfg(any(target_os = "freebsd", test))]
pub(super) type AddrPair = (SocketAddr, SocketAddr);

#[cfg(target_os = "linux")]
impl BgpServer {
    /// Sets the peer's key, if it has one, on the listener.
    pub(super) fn set_listener_md5_key(&mut self, peer_cfg: &PeerConfig) {
        let (Some(fd), Some(peer_ip)) = (self.listener_fd, peer_cfg.ip()) else {
            return;
        };
        let result = match peer_cfg.read_md5_key() {
            Ok(Some(key)) => apply_tcp_md5(fd, SocketAddr::new(peer_ip, 0), &key),
            Ok(None) => return,
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => {
                self.listener_md5_peers.insert(peer_ip);
            }
            Err(e) => {
                error!(peer = %peer_ip, error = %e, "failed to set TCP MD5 on listener");
            }
        }
    }
}

#[cfg(not(target_os = "freebsd"))]
impl BgpServer {
    /// Whether the kernel checked the signatures of an accepted connection.
    pub(super) fn is_md5_authenticated(&self, _stream: &TcpStream, peer_ip: IpAddr) -> bool {
        self.listener_md5_peers.contains(&peer_ip)
    }

    pub(super) fn remove_listener_md5_keys(&mut self, peer_ip: IpAddr) {
        self.listener_md5_peers.remove(&peer_ip);
    }
}

#[cfg(target_os = "freebsd")]
impl BgpServer {
    /// Stores the peer's key, if it has one, for each of our addresses.
    pub(super) fn set_listener_md5_key(&mut self, peer_cfg: &PeerConfig) {
        if peer_cfg.md5_key_file.is_none() {
            return;
        }
        // Before we read them, so that we don't miss a change.
        self.watch_krib();
        match read_ifaces() {
            Ok(ifaces) => self.add_listener_md5_pairs(peer_cfg, &ifaces),
            Err(e) => error!(error = %e, "failed to read our addresses for TCP MD5"),
        }
    }

    /// Stores the peers' keys for the addresses we got since the last time.
    /// Keys for an address that is gone stay: it may come back while the
    /// session is still up.
    pub(super) fn update_listener_md5_keys(&mut self, ifaces: &[InterfaceInfo]) {
        let peer_cfgs: Vec<PeerConfig> = self
            .config
            .peers
            .iter()
            .filter(|peer_cfg| peer_cfg.md5_key_file.is_some())
            .cloned()
            .collect();
        for peer_cfg in &peer_cfgs {
            self.add_listener_md5_pairs(peer_cfg, ifaces);
        }
    }

    fn add_listener_md5_pairs(&mut self, peer_cfg: &PeerConfig, ifaces: &[InterfaceInfo]) {
        let (Some(fd), Some(peer_ip)) = (self.listener_fd, peer_cfg.ip()) else {
            return;
        };
        let stored = self.md5_pairs.entry(peer_ip).or_default();
        let new_pairs: Vec<AddrPair> =
            md5_pairs(self.local_addr, peer_ip, peer_cfg.interface(), ifaces)
                .into_iter()
                .filter(|pair| !stored.contains(pair))
                .collect();
        if new_pairs.is_empty() {
            return;
        }
        let result = peer_cfg.read_md5_key().and_then(|key| {
            let Some(key) = key else {
                return Ok(());
            };
            enable_tcp_md5(fd)?;
            for (local, peer) in new_pairs {
                add_tcp_md5_key(local, peer, &key)?;
                stored.insert((local, peer));
            }
            Ok(())
        });
        if let Err(e) = result {
            error!(peer = %peer_ip, error = %e, "failed to set TCP MD5 on listener");
        }
    }

    /// Whether the kernel checked the signatures of an accepted connection.
    pub(super) fn is_md5_authenticated(&self, stream: &TcpStream, _peer_ip: IpAddr) -> bool {
        is_tcp_md5_signed(stream.as_raw_fd()).unwrap_or(false)
    }

    pub(super) fn remove_listener_md5_keys(&mut self, peer_ip: IpAddr) {
        for (local, peer) in self.md5_pairs.remove(&peer_ip).unwrap_or_default() {
            if let Err(e) = remove_tcp_md5_key(local, peer) {
                error!(peer = %peer_ip, error = %e, "failed to remove TCP MD5 from listener");
            }
        }
    }
}

/// The address pairs of connections from `peer_ip` to a listener on
/// `listen_ip`. A link-local peer reaches only the addresses of `peer_iface`,
/// or of any interface if None.
#[cfg(any(target_os = "freebsd", test))]
fn md5_pairs(
    listen_ip: IpAddr,
    peer_ip: IpAddr,
    peer_iface: Option<&str>,
    ifaces: &[InterfaceInfo],
) -> Vec<AddrPair> {
    let listen_ip = listen_ip.to_canonical();
    let peer_link_local = is_link_local(peer_ip);
    let mut pairs = Vec::new();
    for iface in ifaces {
        if peer_link_local && peer_iface.is_some_and(|name| name != iface.name) {
            continue;
        }
        for local_ip in &iface.addrs {
            if local_ip.is_ipv4() != peer_ip.is_ipv4()
                || (is_link_local(*local_ip) && !peer_link_local)
                || (!listen_ip.is_unspecified() && listen_ip != *local_ip)
            {
                continue;
            }
            pairs.push((
                scoped_addr(*local_ip, iface.index),
                scoped_addr(peer_ip, iface.index),
            ));
        }
    }
    pairs
}

#[cfg(any(target_os = "freebsd", test))]
fn is_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
}

/// The address with port 0, and with the interface if it is link-local.
#[cfg(any(target_os = "freebsd", test))]
fn scoped_addr(ip: IpAddr, iface_idx: InterfaceIndex) -> SocketAddr {
    match ip {
        IpAddr::V6(ip) if ip.is_unicast_link_local() => {
            SocketAddrV6::new(ip, 0, 0, iface_idx.get()).into()
        }
        ip => SocketAddr::new(ip, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_md5_pairs() {
        let iface = |idx: u32, name: &str, addrs: &[&str]| InterfaceInfo {
            index: InterfaceIndex::new(idx).unwrap(),
            name: name.to_string(),
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            up: true,
        };
        let ifaces = [
            iface(1, "lo0", &["127.0.0.1", "::1"]),
            iface(
                2,
                "eth0",
                &["10.0.0.1", "10.0.0.2", "2001:db8::1", "fe80::1"],
            ),
            iface(3, "eth1", &["10.1.0.1", "fe80::1"]),
        ];
        // (listen address, peer, peer's interface, our addresses, peer's scope)
        let cases = [
            (
                "0.0.0.0",
                "10.0.0.9",
                None,
                vec!["127.0.0.1:0", "10.0.0.1:0", "10.0.0.2:0", "10.1.0.1:0"],
                "10.0.0.9:0",
            ),
            (
                "::",
                "10.0.0.9",
                None,
                vec!["127.0.0.1:0", "10.0.0.1:0", "10.0.0.2:0", "10.1.0.1:0"],
                "10.0.0.9:0",
            ),
            (
                "10.0.0.2",
                "10.0.0.9",
                None,
                vec!["10.0.0.2:0"],
                "10.0.0.9:0",
            ),
            ("10.0.0.7", "10.0.0.9", None, vec![], ""),
            (
                "::",
                "2001:db8::9",
                None,
                vec!["[::1]:0", "[2001:db8::1]:0"],
                "[2001:db8::9]:0",
            ),
            (
                "::",
                "fe80::9",
                Some("eth0"),
                vec!["[2001:db8::1]:0", "[fe80::1%2]:0"],
                "[fe80::9%2]:0",
            ),
            (
                "::",
                "fe80::9",
                Some("eth1"),
                vec!["[fe80::1%3]:0"],
                "[fe80::9%3]:0",
            ),
        ];
        for (listen, peer, peer_iface, local, peer_addr) in cases {
            let expected: Vec<AddrPair> = local
                .iter()
                .map(|local| (local.parse().unwrap(), peer_addr.parse().unwrap()))
                .collect();
            let pairs = md5_pairs(
                listen.parse().unwrap(),
                peer.parse().unwrap(),
                peer_iface,
                &ifaces,
            );
            assert_eq!(pairs, expected, "{} -> {}", peer, listen);
        }
    }
}
