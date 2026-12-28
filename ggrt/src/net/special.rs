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

use super::IpNetwork;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// RFC 6890 Section 2.2.2 blocks with Forwardable or Destination false.
const BLOCKED_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
    (Ipv4Addr::new(255, 255, 255, 255), 32),
];

/// RFC 6890 Section 2.2.2 blocks inside a blocked one that are forwardable.
const ALLOWED_V4: &[(Ipv4Addr, u8)] = &[(Ipv4Addr::new(192, 0, 0, 0), 29)];

/// RFC 6890 Section 2.2.3 blocks with Forwardable or Destination false.
const BLOCKED_V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 128),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
];

/// RFC 6890 Section 2.2.3 blocks inside a blocked one that are forwardable.
const ALLOWED_V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2001, 0x2, 0, 0, 0, 0, 0, 0), 48),
];

fn in_v4(addr: Ipv4Addr, blocks: &[(Ipv4Addr, u8)]) -> bool {
    blocks.iter().any(|(net, len)| {
        let mask = u32::MAX.checked_shl(32 - u32::from(*len)).unwrap_or(0);
        u32::from(addr) & mask == u32::from(*net) & mask
    })
}

fn in_v6(addr: Ipv6Addr, blocks: &[(Ipv6Addr, u8)]) -> bool {
    blocks.iter().any(|(net, len)| {
        let mask = u128::MAX.checked_shl(128 - u32::from(*len)).unwrap_or(0);
        u128::from(addr) & mask == u128::from(*net) & mask
    })
}

/// True for an address in an RFC 6890 special-purpose block whose
/// Forwardable or Destination attribute is false (a "martian").
pub fn is_martian(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => in_v4(v4, BLOCKED_V4) && !in_v4(v4, ALLOWED_V4),
        IpAddr::V6(v6) => in_v6(v6, BLOCKED_V6) && !in_v6(v6, ALLOWED_V6),
    }
}

/// Source address for routes in the kernel. Never unspecified, loopback,
/// multicast, IPv4 broadcast or IPv6 link-local.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "IpAddr", into = "IpAddr")]
pub struct SourceAddr(IpAddr);

impl SourceAddr {
    /// Whether the address has the same family as `prefix`.
    pub fn fits(&self, prefix: &IpNetwork) -> bool {
        self.0.is_ipv4() == matches!(prefix, IpNetwork::V4(_))
    }
}

impl TryFrom<IpAddr> for SourceAddr {
    type Error = String;

    fn try_from(addr: IpAddr) -> Result<Self, Self::Error> {
        let unusable = match addr {
            IpAddr::V4(addr) => addr.is_broadcast(),
            IpAddr::V6(addr) => addr.is_unicast_link_local(),
        };
        if unusable || addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
            return Err(format!("'{}' can't be a source address", addr));
        }
        Ok(SourceAddr(addr))
    }
}

impl From<SourceAddr> for IpAddr {
    fn from(source: SourceAddr) -> Self {
        source.0
    }
}

impl FromStr for SourceAddr {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let addr: IpAddr = value
            .parse()
            .map_err(|_| format!("'{}' is not an IP address", value))?;
        addr.try_into()
    }
}

impl fmt::Display for SourceAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_source_addr() {
        // (address, whether it can be a source address)
        let cases = [
            ("192.0.2.10", true),
            ("fd00::1", true),
            ("0.0.0.0", false),
            ("127.0.0.1", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("::", false),
            ("::1", false),
            ("ff02::1", false),
            ("fe80::1", false),
            ("eth0", false),
        ];
        for (addr, valid) in cases {
            assert_eq!(addr.parse::<SourceAddr>().is_ok(), valid, "{}", addr);
        }
    }

    #[test]
    fn test_is_martian() {
        let cases = [
            ("0.1.2.3", true),
            ("10.0.0.1", false),
            ("100.64.0.1", false),
            ("127.0.0.1", true),
            ("169.254.1.1", true),
            ("172.16.0.1", false),
            ("192.0.0.1", false),
            ("192.0.0.8", true),
            ("192.0.2.1", true),
            ("192.88.99.1", false),
            ("192.168.1.1", false),
            ("198.18.0.1", false),
            ("198.51.100.1", true),
            ("203.0.113.1", true),
            ("240.0.0.1", true),
            ("255.255.255.255", true),
            ("8.8.8.8", false),
            ("::1", true),
            ("::", true),
            ("::ffff:10.0.0.1", true),
            ("64:ff9b::1", false),
            ("100::1", false),
            ("2001::1", false),
            ("2001:2::1", false),
            ("2001:10::1", true),
            ("2001:1ff::1", true),
            ("2001:db8::1", true),
            ("2002::1", false),
            ("fc00::1", false),
            ("fe80::1", true),
            ("2600::1", false),
        ];
        for (addr, want) in cases {
            let ip: IpAddr = addr.parse().unwrap();
            assert_eq!(is_martian(ip), want, "{addr}");
        }
    }
}
