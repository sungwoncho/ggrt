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

//! EVPN NLRI (AFI 25, SAFI 70): RFC 7432 Section 7 and RFC 9136 Section 3.

use super::byte_reader::{ByteReader, Truncated};
use super::route_distinguisher::RouteDistinguisher;
use crate::bgp::log::warn;
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};
use std::fmt;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// EVPN route type codes.
pub mod route_type {
    pub const ETHERNET_AD: u8 = 1;
    pub const MAC_IP: u8 = 2;
    pub const INCLUSIVE_MULTICAST: u8 = 3;
    pub const ETHERNET_SEGMENT: u8 = 4;
    pub const IP_PREFIX: u8 = 5;
}

const MAC_LEN_BITS: u8 = 48;

/// Ethernet Segment Identifier (RFC 7432 Section 5), as on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Esi(pub [u8; 10]);

impl fmt::Display for Esi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_octets(f, &self.0)
    }
}

/// MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct MacAddr(pub [u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_octets(f, &self.0)
    }
}

fn fmt_hex_octets(f: &mut fmt::Formatter<'_>, octets: &[u8]) -> fmt::Result {
    for (index, byte) in octets.iter().enumerate() {
        if index > 0 {
            write!(f, ":")?;
        }
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

/// A 3-octet MPLS Label field. With VXLAN it carries a 24-bit VNI instead
/// (RFC 8365 Section 5.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct LabelField(pub u32);

impl LabelField {
    fn read(reader: &mut ByteReader) -> Result<Self, Truncated> {
        let [b0, b1, b2] = reader.array::<3>()?;
        Ok(LabelField(u32::from_be_bytes([0, b0, b1, b2])))
    }

    fn write(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.0.to_be_bytes()[1..]);
    }
}

/// One EVPN route.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EvpnNlri {
    pub rd: RouteDistinguisher,
    pub route: EvpnRoute,
}

/// The route type specific fields after the RD.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EvpnRoute {
    /// Type 1, RFC 7432 Section 7.1.
    EthernetAd {
        esi: Esi,
        ethernet_tag: u32,
        label: LabelField,
    },
    /// Type 2, RFC 7432 Section 7.2.
    MacIp {
        esi: Esi,
        ethernet_tag: u32,
        mac: MacAddr,
        ip: Option<IpAddr>,
        label1: LabelField,
        label2: Option<LabelField>,
    },
    /// Type 3, RFC 7432 Section 7.3.
    InclusiveMulticast {
        ethernet_tag: u32,
        originator: IpAddr,
    },
    /// Type 4, RFC 7432 Section 7.4.
    EthernetSegment { esi: Esi, originator: IpAddr },
    /// Type 5, RFC 9136 Section 3.1. The gateway is the same family as the
    /// prefix.
    IpPrefix {
        esi: Esi,
        ethernet_tag: u32,
        prefix: IpNetwork,
        gateway: IpAddr,
        label: LabelField,
    },
}

impl EvpnRoute {
    pub fn route_type(&self) -> u8 {
        match self {
            EvpnRoute::EthernetAd { .. } => route_type::ETHERNET_AD,
            EvpnRoute::MacIp { .. } => route_type::MAC_IP,
            EvpnRoute::InclusiveMulticast { .. } => route_type::INCLUSIVE_MULTICAST,
            EvpnRoute::EthernetSegment { .. } => route_type::ETHERNET_SEGMENT,
            EvpnRoute::IpPrefix { .. } => route_type::IP_PREFIX,
        }
    }
}

/// The fields of an EVPN route that aren't part of its route key, kept with
/// each path (RFC 7432 Sections 7.1 and 7.2, RFC 9136 Section 3.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct EvpnRouteAttrs {
    pub esi: Esi,
    pub label: LabelField,
    pub label2: Option<LabelField>,
    pub gateway: Option<IpAddr>,
}

/// Why an EVPN NLRI of a known type can't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvpnNlriError {
    /// The NLRI's length is past the end of the field.
    Truncated,
    /// The length doesn't fit the route type.
    Length { route_type: u8, len: usize },
    /// A MAC, IP address or prefix length the route type doesn't allow.
    FieldLength {
        route_type: u8,
        field: &'static str,
        bits: u8,
    },
}

impl fmt::Display for EvpnNlriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvpnNlriError::Truncated => write!(f, "EVPN NLRI truncated"),
            EvpnNlriError::Length { route_type, len } => {
                write!(f, "EVPN route type {route_type} with length {len}")
            }
            EvpnNlriError::FieldLength {
                route_type,
                field,
                bits,
            } => write!(f, "EVPN route type {route_type} with {field} length {bits}"),
        }
    }
}

impl From<Truncated> for EvpnNlriError {
    fn from(_: Truncated) -> Self {
        EvpnNlriError::Truncated
    }
}

/// Parse the EVPN NLRI of an MP_REACH_NLRI or MP_UNREACH_NLRI attribute.
///
/// A length past the end of the field, or one that doesn't fit a known
/// route type, makes the attribute malformed (RFC 7606 Section 5.3).
/// Routes of unknown types are discarded (RFC 7606 Section 5.4).
pub fn parse_evpn_nlri_list(bytes: &[u8]) -> Result<Vec<EvpnNlri>, EvpnNlriError> {
    let mut reader = ByteReader::new(bytes);
    let mut routes = Vec::new();
    while !reader.is_empty() {
        let route_type = reader.u8()?;
        let len = reader.u8()?;
        let body = reader.bytes(len.into())?;
        // A field past the end of a framed route is a wrong length
        let parsed = parse_route(route_type, body).map_err(|err| match err {
            EvpnNlriError::Truncated => EvpnNlriError::Length {
                route_type,
                len: body.len(),
            },
            err => err,
        })?;
        match parsed {
            Some(nlri) => routes.push(nlri),
            None => warn!(route_type, "discarding EVPN route of unknown type"),
        }
    }
    Ok(routes)
}

/// One route's fields after Route Type and Length. None for unknown types.
fn parse_route(route_type: u8, body: &[u8]) -> Result<Option<EvpnNlri>, EvpnNlriError> {
    let length_error = EvpnNlriError::Length {
        route_type,
        len: body.len(),
    };
    let field_error = |field, bits| EvpnNlriError::FieldLength {
        route_type,
        field,
        bits,
    };
    if !(route_type::ETHERNET_AD..=route_type::IP_PREFIX).contains(&route_type) {
        return Ok(None);
    }
    let mut reader = ByteReader::new(body);
    let rd = RouteDistinguisher(reader.array()?);
    let route = match (route_type, body.len()) {
        (route_type::ETHERNET_AD, 25) => EvpnRoute::EthernetAd {
            esi: Esi(reader.array()?),
            ethernet_tag: reader.u32()?,
            label: LabelField::read(&mut reader)?,
        },
        (route_type::MAC_IP, 33..) => {
            let esi = Esi(reader.array()?);
            let ethernet_tag = reader.u32()?;
            let mac_bits = reader.u8()?;
            if mac_bits != MAC_LEN_BITS {
                return Err(field_error("MAC address", mac_bits));
            }
            let mac = MacAddr(reader.array()?);
            let ip_bits = reader.u8()?;
            let ip = match ip_bits {
                0 => None,
                32 | 128 => Some(read_ip(&mut reader, ip_bits)?),
                _ => return Err(field_error("IP address", ip_bits)),
            };
            let label1 = LabelField::read(&mut reader)?;
            let label2 = match reader.len() {
                0 => None,
                3 => Some(LabelField::read(&mut reader)?),
                _ => return Err(length_error),
            };
            EvpnRoute::MacIp {
                esi,
                ethernet_tag,
                mac,
                ip,
                label1,
                label2,
            }
        }
        (route_type::INCLUSIVE_MULTICAST, 17 | 29) => {
            let ethernet_tag = reader.u32()?;
            let originator = read_originator(&mut reader, route_type)?;
            EvpnRoute::InclusiveMulticast {
                ethernet_tag,
                originator,
            }
        }
        (route_type::ETHERNET_SEGMENT, 23 | 35) => {
            let esi = Esi(reader.array()?);
            let originator = read_originator(&mut reader, route_type)?;
            EvpnRoute::EthernetSegment { esi, originator }
        }
        (route_type::IP_PREFIX, len @ (34 | 58)) => {
            let esi = Esi(reader.array()?);
            let ethernet_tag = reader.u32()?;
            let prefix_len = reader.u8()?;
            let (prefix, gateway) = if len == 34 {
                if prefix_len > 32 {
                    return Err(field_error("IP prefix", prefix_len));
                }
                let addr = Ipv4Addr::from(reader.array::<4>()?);
                let prefix = IpNetwork::V4(Ipv4Net {
                    addr,
                    prefix_length: prefix_len,
                });
                (prefix, IpAddr::V4(Ipv4Addr::from(reader.array::<4>()?)))
            } else {
                if prefix_len > 128 {
                    return Err(field_error("IP prefix", prefix_len));
                }
                let addr = Ipv6Addr::from(reader.array::<16>()?);
                let prefix = IpNetwork::V6(Ipv6Net {
                    addr,
                    prefix_length: prefix_len,
                });
                (prefix, IpAddr::V6(Ipv6Addr::from(reader.array::<16>()?)))
            };
            EvpnRoute::IpPrefix {
                esi,
                ethernet_tag,
                prefix,
                gateway,
                label: LabelField::read(&mut reader)?,
            }
        }
        _ => return Err(length_error),
    };
    if !reader.is_empty() {
        return Err(length_error);
    }
    Ok(Some(EvpnNlri { rd, route }))
}

/// An IP address of `bits` (32 or 128) bits.
fn read_ip(reader: &mut ByteReader, bits: u8) -> Result<IpAddr, Truncated> {
    if bits == 32 {
        Ok(IpAddr::V4(Ipv4Addr::from(reader.array::<4>()?)))
    } else {
        Ok(IpAddr::V6(Ipv6Addr::from(reader.array::<16>()?)))
    }
}

/// Originating Router's IP Address with its length in bits, which must
/// match what is left of the route.
fn read_originator(reader: &mut ByteReader, route_type: u8) -> Result<IpAddr, EvpnNlriError> {
    let bits = reader.u8()?;
    match (bits, reader.len()) {
        (32, 4) | (128, 16) => Ok(read_ip(reader, bits)?),
        _ => Err(EvpnNlriError::FieldLength {
            route_type,
            field: "originating router's IP address",
            bits,
        }),
    }
}

fn write_ip(buf: &mut Vec<u8>, addr: &IpAddr) {
    match addr {
        IpAddr::V4(v4) => buf.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => buf.extend_from_slice(&v6.octets()),
    }
}

fn ip_bits(addr: &IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// Encode EVPN NLRI for MP_REACH_NLRI or MP_UNREACH_NLRI.
pub fn write_evpn_nlri_list(nlri: &[EvpnNlri]) -> Vec<u8> {
    let mut buf = Vec::new();
    for route in nlri {
        route.write(&mut buf);
    }
    buf
}

impl EvpnNlri {
    /// The route key, with the other fields cleared, and those fields.
    pub fn split(mut self) -> (EvpnNlri, EvpnRouteAttrs) {
        let mut attrs = EvpnRouteAttrs::default();
        match &mut self.route {
            EvpnRoute::EthernetAd { label, .. } => {
                attrs.label = mem::take(label);
            }
            EvpnRoute::MacIp {
                esi,
                label1,
                label2,
                ..
            } => {
                attrs.esi = mem::take(esi);
                attrs.label = mem::take(label1);
                attrs.label2 = label2.take();
            }
            EvpnRoute::InclusiveMulticast { .. } | EvpnRoute::EthernetSegment { .. } => {}
            EvpnRoute::IpPrefix {
                esi,
                prefix,
                gateway,
                label,
                ..
            } => {
                attrs.esi = mem::take(esi);
                attrs.label = mem::take(label);
                let unspecified = match prefix {
                    IpNetwork::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpNetwork::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                };
                attrs.gateway = Some(mem::replace(gateway, unspecified));
            }
        }
        (self, attrs)
    }

    /// The route with `attrs` put back into a key from `split`.
    pub fn with_attrs(&self, attrs: &EvpnRouteAttrs) -> EvpnNlri {
        let mut nlri = self.clone();
        match &mut nlri.route {
            EvpnRoute::EthernetAd { label, .. } => *label = attrs.label,
            EvpnRoute::MacIp {
                esi,
                label1,
                label2,
                ..
            } => {
                *esi = attrs.esi;
                *label1 = attrs.label;
                *label2 = attrs.label2;
            }
            EvpnRoute::InclusiveMulticast { .. } | EvpnRoute::EthernetSegment { .. } => {}
            EvpnRoute::IpPrefix {
                esi,
                gateway,
                label,
                ..
            } => {
                *esi = attrs.esi;
                *label = attrs.label;
                if let Some(addr) = attrs.gateway {
                    *gateway = addr;
                }
            }
        }
        nlri
    }

    /// Append Route Type, Length and the route's fields.
    pub fn write(&self, buf: &mut Vec<u8>) {
        let mut body = self.rd.0.to_vec();
        match &self.route {
            EvpnRoute::EthernetAd {
                esi,
                ethernet_tag,
                label,
            } => {
                body.extend_from_slice(&esi.0);
                body.extend_from_slice(&ethernet_tag.to_be_bytes());
                label.write(&mut body);
            }
            EvpnRoute::MacIp {
                esi,
                ethernet_tag,
                mac,
                ip,
                label1,
                label2,
            } => {
                body.extend_from_slice(&esi.0);
                body.extend_from_slice(&ethernet_tag.to_be_bytes());
                body.push(MAC_LEN_BITS);
                body.extend_from_slice(&mac.0);
                match ip {
                    Some(addr) => {
                        body.push(ip_bits(addr));
                        write_ip(&mut body, addr);
                    }
                    None => body.push(0),
                }
                label1.write(&mut body);
                if let Some(label) = label2 {
                    label.write(&mut body);
                }
            }
            EvpnRoute::InclusiveMulticast {
                ethernet_tag,
                originator,
            } => {
                body.extend_from_slice(&ethernet_tag.to_be_bytes());
                body.push(ip_bits(originator));
                write_ip(&mut body, originator);
            }
            EvpnRoute::EthernetSegment { esi, originator } => {
                body.extend_from_slice(&esi.0);
                body.push(ip_bits(originator));
                write_ip(&mut body, originator);
            }
            EvpnRoute::IpPrefix {
                esi,
                ethernet_tag,
                prefix,
                gateway,
                label,
            } => {
                body.extend_from_slice(&esi.0);
                body.extend_from_slice(&ethernet_tag.to_be_bytes());
                body.push(prefix.prefix_len());
                match prefix {
                    IpNetwork::V4(net) => body.extend_from_slice(&net.addr.octets()),
                    IpNetwork::V6(net) => body.extend_from_slice(&net.addr.octets()),
                }
                write_ip(&mut body, gateway);
                label.write(&mut body);
            }
        }
        buf.push(self.route.route_type());
        // At most 8 + 10 + 4 + 1 + 6 + 1 + 16 + 3 + 3 = 52 octets
        buf.push(body.len() as u8);
        buf.extend_from_slice(&body);
    }
}

impl fmt::Display for EvpnNlri {
    /// `[type]:[rd]:` then the route's fields in brackets, lengths in bits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}]:[{}]", self.route.route_type(), self.rd)?;
        match &self.route {
            EvpnRoute::EthernetAd {
                esi, ethernet_tag, ..
            } => write!(f, ":[{esi}]:[{ethernet_tag}]"),
            EvpnRoute::MacIp {
                ethernet_tag,
                mac,
                ip,
                ..
            } => {
                write!(f, ":[{ethernet_tag}]:[{MAC_LEN_BITS}]:[{mac}]")?;
                match ip {
                    Some(addr) => write!(f, ":[{}]:[{addr}]", ip_bits(addr)),
                    None => write!(f, ":[0]"),
                }
            }
            EvpnRoute::InclusiveMulticast {
                ethernet_tag,
                originator,
            } => write!(
                f,
                ":[{ethernet_tag}]:[{}]:[{originator}]",
                ip_bits(originator)
            ),
            EvpnRoute::EthernetSegment { esi, originator } => {
                write!(f, ":[{esi}]:[{}]:[{originator}]", ip_bits(originator))
            }
            EvpnRoute::IpPrefix {
                ethernet_tag,
                prefix,
                ..
            } => write!(f, ":[{ethernet_tag}]:[{prefix}]"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RD: [u8; 8] = [0, 0, 0xfd, 0xe8, 0, 0, 0, 1];
    const ESI: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    const MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0, 0, 1];

    /// Route Type, Length, then the RD and `fields`.
    fn wire(route_type: u8, fields: &[&[u8]]) -> Vec<u8> {
        let body: Vec<u8> = [&RD[..]]
            .iter()
            .chain(fields)
            .flat_map(|field| field.iter().copied())
            .collect();
        let mut out = vec![route_type, body.len() as u8];
        out.extend(body);
        out
    }

    fn nlri(route: EvpnRoute) -> EvpnNlri {
        EvpnNlri {
            rd: RouteDistinguisher(RD),
            route,
        }
    }

    #[test]
    fn test_evpn_nlri_roundtrip() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let tag = 100u32.to_be_bytes();
        let cases = vec![
            (
                "type 1",
                wire(1, &[&ESI, &tag, &[0x00, 0x27, 0x11]]),
                nlri(EvpnRoute::EthernetAd {
                    esi: Esi(ESI),
                    ethernet_tag: 100,
                    label: LabelField(0x2711),
                }),
                "[1]:[65000:1]:[00:01:02:03:04:05:06:07:08:09]:[100]",
            ),
            (
                "type 2, MAC only",
                wire(2, &[&[0; 10], &tag, &[48], &MAC, &[0], &[0, 0, 10]]),
                nlri(EvpnRoute::MacIp {
                    esi: Esi::default(),
                    ethernet_tag: 100,
                    mac: MacAddr(MAC),
                    ip: None,
                    label1: LabelField(10),
                    label2: None,
                }),
                "[2]:[65000:1]:[100]:[48]:[aa:bb:cc:00:00:01]:[0]",
            ),
            (
                "type 2, IPv4 and two labels",
                wire(
                    2,
                    &[
                        &ESI,
                        &tag,
                        &[48],
                        &MAC,
                        &[32],
                        &[192, 0, 2, 1],
                        &[0, 0, 10],
                        &[0, 0, 20],
                    ],
                ),
                nlri(EvpnRoute::MacIp {
                    esi: Esi(ESI),
                    ethernet_tag: 100,
                    mac: MacAddr(MAC),
                    ip: Some(v4),
                    label1: LabelField(10),
                    label2: Some(LabelField(20)),
                }),
                "[2]:[65000:1]:[100]:[48]:[aa:bb:cc:00:00:01]:[32]:[192.0.2.1]",
            ),
            (
                "type 2, IPv6",
                wire(
                    2,
                    &[&ESI, &tag, &[48], &MAC, &[128], &v6_octets(), &[0, 0, 10]],
                ),
                nlri(EvpnRoute::MacIp {
                    esi: Esi(ESI),
                    ethernet_tag: 100,
                    mac: MacAddr(MAC),
                    ip: Some(v6),
                    label1: LabelField(10),
                    label2: None,
                }),
                "[2]:[65000:1]:[100]:[48]:[aa:bb:cc:00:00:01]:[128]:[2001:db8::1]",
            ),
            (
                "type 3, IPv4",
                wire(3, &[&tag, &[32], &[192, 0, 2, 1]]),
                nlri(EvpnRoute::InclusiveMulticast {
                    ethernet_tag: 100,
                    originator: v4,
                }),
                "[3]:[65000:1]:[100]:[32]:[192.0.2.1]",
            ),
            (
                "type 3, IPv6",
                wire(3, &[&tag, &[128], &v6_octets()]),
                nlri(EvpnRoute::InclusiveMulticast {
                    ethernet_tag: 100,
                    originator: v6,
                }),
                "[3]:[65000:1]:[100]:[128]:[2001:db8::1]",
            ),
            (
                "type 4",
                wire(4, &[&ESI, &[32], &[192, 0, 2, 1]]),
                nlri(EvpnRoute::EthernetSegment {
                    esi: Esi(ESI),
                    originator: v4,
                }),
                "[4]:[65000:1]:[00:01:02:03:04:05:06:07:08:09]:[32]:[192.0.2.1]",
            ),
            (
                "type 5, IPv4",
                wire(
                    5,
                    &[
                        &[0; 10],
                        &tag,
                        &[24],
                        &[10, 1, 2, 0],
                        &[0; 4],
                        &[0, 0x13, 0x88],
                    ],
                ),
                nlri(EvpnRoute::IpPrefix {
                    esi: Esi::default(),
                    ethernet_tag: 100,
                    prefix: "10.1.2.0/24".parse().unwrap(),
                    gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    label: LabelField(0x1388),
                }),
                "[5]:[65000:1]:[100]:[10.1.2.0/24]",
            ),
            (
                "type 5, IPv6",
                wire(
                    5,
                    &[&ESI, &tag, &[64], &v6_octets(), &v6_octets(), &[0, 0, 1]],
                ),
                nlri(EvpnRoute::IpPrefix {
                    esi: Esi(ESI),
                    ethernet_tag: 100,
                    prefix: "2001:db8::1/64".parse().unwrap(),
                    gateway: v6,
                    label: LabelField(1),
                }),
                "[5]:[65000:1]:[100]:[2001:db8::1/64]",
            ),
        ];
        for (name, bytes, want, display) in cases {
            let parsed = parse_evpn_nlri_list(&bytes).unwrap();
            assert_eq!(parsed, vec![want.clone()], "{name}");
            assert_eq!(want.to_string(), display, "{name}");
            let mut out = Vec::new();
            want.write(&mut out);
            assert_eq!(out, bytes, "{name}");
            let (key, attrs) = want.clone().split();
            assert_eq!(key.with_attrs(&attrs), want, "{name}");
            assert_eq!(key.clone().split().0, key, "{name}");
        }
    }

    #[test]
    fn test_evpn_route_key() {
        let mac_ip = |esi: [u8; 10], label: u32, label2: Option<LabelField>| {
            nlri(EvpnRoute::MacIp {
                esi: Esi(esi),
                ethernet_tag: 100,
                mac: MacAddr(MAC),
                ip: None,
                label1: LabelField(label),
                label2,
            })
        };
        let ip_prefix = |gateway: IpAddr, label: u32| {
            nlri(EvpnRoute::IpPrefix {
                esi: Esi(ESI),
                ethernet_tag: 100,
                prefix: "10.1.2.0/24".parse().unwrap(),
                gateway,
                label: LabelField(label),
            })
        };
        let ethernet_ad = |label: u32| {
            nlri(EvpnRoute::EthernetAd {
                esi: Esi(ESI),
                ethernet_tag: 100,
                label: LabelField(label),
            })
        };
        let gateway = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        // (name, a, b, same key)
        let cases = vec![
            ("type 1 label", ethernet_ad(10), ethernet_ad(20), true),
            (
                "type 1 ESI",
                ethernet_ad(10),
                nlri(EvpnRoute::EthernetAd {
                    esi: Esi::default(),
                    ethernet_tag: 100,
                    label: LabelField(10),
                }),
                false,
            ),
            (
                "type 2 ESI and labels",
                mac_ip(ESI, 10, Some(LabelField(20))),
                mac_ip([0; 10], 30, None),
                true,
            ),
            (
                "type 5 gateway and label",
                ip_prefix(gateway, 10),
                ip_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 20),
                true,
            ),
            (
                "type 2 RD",
                mac_ip(ESI, 10, None),
                EvpnNlri {
                    rd: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 2]),
                    ..mac_ip(ESI, 10, None)
                },
                false,
            ),
        ];
        for (name, a, b, same) in cases {
            assert_eq!(a.split().0 == b.split().0, same, "{name}");
        }
    }

    fn v6_octets() -> [u8; 16] {
        "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()
    }

    #[test]
    fn test_evpn_nlri_list() {
        let type3 = wire(3, &[&[0; 4], &[32], &[192, 0, 2, 1]]);
        let unknown = vec![9, 3, 1, 2, 3];
        let bytes = [type3.clone(), unknown, type3.clone()].concat();
        let parsed = parse_evpn_nlri_list(&bytes).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parse_evpn_nlri_list(&[]).unwrap(), vec![]);
    }

    #[test]
    fn test_evpn_nlri_errors() {
        let tag = [0u8; 4];
        let cases: Vec<(&str, Vec<u8>, EvpnNlriError)> = vec![
            ("header only", vec![2], EvpnNlriError::Truncated),
            (
                "length past the end",
                vec![1, 25, 0, 0],
                EvpnNlriError::Truncated,
            ),
            (
                "unknown type past the end",
                vec![9, 4, 0],
                EvpnNlriError::Truncated,
            ),
            (
                "type 1 too long",
                wire(1, &[&ESI, &tag, &[0, 0, 1], &[0]]),
                EvpnNlriError::Length {
                    route_type: 1,
                    len: 26,
                },
            ),
            (
                "too short for an RD",
                vec![4, 3, 0, 0, 0],
                EvpnNlriError::Length {
                    route_type: 4,
                    len: 3,
                },
            ),
            (
                "type 2 MAC length",
                wire(2, &[&ESI, &tag, &[47], &MAC, &[0], &[0, 0, 1]]),
                EvpnNlriError::FieldLength {
                    route_type: 2,
                    field: "MAC address",
                    bits: 47,
                },
            ),
            (
                "type 2 IP length",
                wire(2, &[&ESI, &tag, &[48], &MAC, &[24], &[0, 0, 0], &[0, 0, 1]]),
                EvpnNlriError::FieldLength {
                    route_type: 2,
                    field: "IP address",
                    bits: 24,
                },
            ),
            (
                "type 2 IPv4 length with IPv6 bytes",
                wire(
                    2,
                    &[&ESI, &tag, &[48], &MAC, &[32], &v6_octets(), &[0, 0, 1]],
                ),
                EvpnNlriError::Length {
                    route_type: 2,
                    len: 49,
                },
            ),
            (
                "type 2 too short",
                wire(2, &[&ESI, &tag, &[48], &MAC, &[32], &[0; 4]]),
                EvpnNlriError::Length {
                    route_type: 2,
                    len: 34,
                },
            ),
            (
                "type 3 length doesn't match the address",
                wire(3, &[&tag, &[128], &[192, 0, 2, 1]]),
                EvpnNlriError::FieldLength {
                    route_type: 3,
                    field: "originating router's IP address",
                    bits: 128,
                },
            ),
            (
                "type 4 length",
                wire(4, &[&ESI, &[32], &[192, 0, 2, 1], &[0]]),
                EvpnNlriError::Length {
                    route_type: 4,
                    len: 24,
                },
            ),
            (
                "type 5 IPv4 prefix length",
                wire(5, &[&ESI, &tag, &[33], &[0; 4], &[0; 4], &[0, 0, 1]]),
                EvpnNlriError::FieldLength {
                    route_type: 5,
                    field: "IP prefix",
                    bits: 33,
                },
            ),
            (
                "type 5 IPv6 prefix length",
                wire(5, &[&ESI, &tag, &[129], &[0; 16], &[0; 16], &[0, 0, 1]]),
                EvpnNlriError::FieldLength {
                    route_type: 5,
                    field: "IP prefix",
                    bits: 129,
                },
            ),
            (
                "type 5 length",
                wire(5, &[&ESI, &tag, &[24], &[0; 4], &[0; 4], &[0, 0, 1], &[0]]),
                EvpnNlriError::Length {
                    route_type: 5,
                    len: 35,
                },
            ),
        ];
        for (name, bytes, want) in cases {
            assert_eq!(parse_evpn_nlri_list(&bytes), Err(want), "{name}");
        }
    }
}
