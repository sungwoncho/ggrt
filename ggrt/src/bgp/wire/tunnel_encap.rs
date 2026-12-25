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

//! Tunnel Encapsulation attribute (RFC 9012).

use super::byte_reader::{exact, ByteReader, Truncated};
use crate::net::is_martian;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Tunnel type codes (RFC 9012 Section 14.4).
pub const L2TPV3: u16 = 1;
pub const GRE: u16 = 2;
pub const IP_IN_IP: u16 = 7;
pub const VXLAN: u16 = 8;
pub const NVGRE: u16 = 9;
pub const MPLS_IN_GRE: u16 = 11;
pub const MPLS_IN_UDP: u16 = 13;

/// Tunnel types we decode and config can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelType {
    L2tpv3,
    Gre,
    IpInIp,
    Vxlan,
    Nvgre,
    MplsInGre,
    MplsInUdp,
}

impl TunnelType {
    pub const ALL: [TunnelType; 7] = [
        TunnelType::L2tpv3,
        TunnelType::Gre,
        TunnelType::IpInIp,
        TunnelType::Vxlan,
        TunnelType::Nvgre,
        TunnelType::MplsInGre,
        TunnelType::MplsInUdp,
    ];

    /// Tunnel type code (RFC 9012 Section 14.4).
    pub fn code(self) -> u16 {
        match self {
            TunnelType::L2tpv3 => L2TPV3,
            TunnelType::Gre => GRE,
            TunnelType::IpInIp => IP_IN_IP,
            TunnelType::Vxlan => VXLAN,
            TunnelType::Nvgre => NVGRE,
            TunnelType::MplsInGre => MPLS_IN_GRE,
            TunnelType::MplsInUdp => MPLS_IN_UDP,
        }
    }

    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|tunnel_type| tunnel_type.code() == code)
    }

    /// Config name.
    pub fn name(self) -> &'static str {
        match self {
            TunnelType::L2tpv3 => "l2tpv3",
            TunnelType::Gre => "gre",
            TunnelType::IpInIp => "ip-in-ip",
            TunnelType::Vxlan => "vxlan",
            TunnelType::Nvgre => "nvgre",
            TunnelType::MplsInGre => "mpls-in-gre",
            TunnelType::MplsInUdp => "mpls-in-udp",
        }
    }

    /// Tunnels with a UDP header (RFC 9012 Section 3.3.2).
    pub fn uses_udp(self) -> bool {
        matches!(self, TunnelType::Vxlan | TunnelType::MplsInUdp)
    }

    /// Tunnels with a virtual network identifier (RFC 9012 Section 9.2).
    pub fn uses_vn_id(self) -> bool {
        matches!(self, TunnelType::Vxlan | TunnelType::Nvgre)
    }

    /// Tunnels with a GRE key (RFC 9012 Sections 3.2.4 and 3.2.5).
    pub fn uses_gre_key(self) -> bool {
        matches!(self, TunnelType::Gre | TunnelType::MplsInGre)
    }

    /// Whether a Protocol Type counts (RFC 9012 Section 3.4.1): an X-in-Y
    /// tunnel carries only X.
    pub fn carries(self, ethertype: u16) -> bool {
        match self {
            TunnelType::IpInIp => matches!(ethertype, ETHERTYPE_IPV4 | ETHERTYPE_IPV6),
            TunnelType::MplsInGre | TunnelType::MplsInUdp => {
                matches!(ethertype, ETHERTYPE_MPLS | ETHERTYPE_MPLS_MULTICAST)
            }
            _ => true,
        }
    }
}

impl FromStr for TunnelType {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|tunnel_type| tunnel_type.name() == name)
            .ok_or_else(|| {
                let names: Vec<&str> = Self::ALL.iter().map(|known| known.name()).collect();
                format!(
                    "invalid tunnel type '{}': expected one of {}",
                    name,
                    names.join(", ")
                )
            })
    }
}

impl fmt::Display for TunnelType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// Sub-TLV type codes we decode (RFC 9012 Section 14.6).
pub mod sub_tlv_code {
    /// RFC 9012 Section 3.2
    pub const ENCAPSULATION: u8 = 1;
    /// RFC 9012 Section 3.4.1
    pub const PROTOCOL_TYPE: u8 = 2;
    /// RFC 9012 Section 3.4.2
    pub const COLOR: u8 = 4;
    /// RFC 9012 Section 3.1
    pub const EGRESS_ENDPOINT: u8 = 6;
    /// RFC 9012 Section 3.3.1
    pub const DS: u8 = 7;
    /// RFC 9012 Section 3.3.2
    pub const UDP_DEST_PORT: u8 = 8;
    /// RFC 9012 Section 3.5
    pub const EMBEDDED_LABEL_HANDLING: u8 = 9;
    /// RFC 9012 Section 3.6
    pub const MPLS_LABEL_STACK: u8 = 10;
    /// RFC 9012 Section 3.7
    pub const PREFIX_SID: u8 = 11;
}

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const ETHERTYPE_MPLS: u16 = 0x8847;
pub const ETHERTYPE_MPLS_MULTICAST: u16 = 0x8848;
const AFI_IPV4: u16 = 1;
const AFI_IPV6: u16 = 2;
/// Color extended community type and subtype (RFC 9012 Section 4.3).
const COLOR_EXT_COMMUNITY: [u8; 2] = [0x03, 0x0b];
/// Reserved field and Address Family of an egress endpoint.
const ENDPOINT_HEADER_LEN: usize = 6;
/// V and M flags of a VXLAN or NVGRE Encapsulation sub-TLV (RFC 9012
/// Sections 14.7 and 14.8).
const FLAG_VN_ID: u8 = 0x80;
const FLAG_MAC: u8 = 0x40;
/// Longest L2TPv3 cookie (RFC 9012 Section 3.2.3).
const MAX_COOKIE_LEN: usize = 8;
/// Prefix-SID TLV types (RFC 8669 Section 3).
const PREFIX_SID_LABEL_INDEX: u8 = 1;
const PREFIX_SID_ORIGINATOR_SRGB: u8 = 3;
/// Default TTL of a label stack entry (RFC 9012 Section 3.6).
const LABEL_TTL: u8 = 255;

/// Path attribute 23.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TunnelEncap {
    pub tunnels: Vec<Tunnel>,
}

/// One Tunnel TLV (RFC 9012 Section 2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tunnel {
    pub tunnel_type: u16,
    sub_tlvs: Vec<SubTlv>,
}

/// One sub-TLV. `raw` is what goes on the wire; `value` is a view of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubTlv {
    code: u8,
    raw: Vec<u8>,
    value: SubTlvValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SubTlvValue {
    EgressEndpoint(TunnelEndpoint),
    Encapsulation(Encapsulation),
    ProtocolType(u16),
    Color(u32),
    Ds(u8),
    UdpDestPort(u16),
    EmbeddedLabelHandling(LabelHandling),
    MplsLabelStack(Vec<LabelStackEntry>),
    PrefixSid(PrefixSid),
    /// Malformed: kept and passed on, but not used (RFC 9012 Section 13).
    Malformed,
    /// Not decoded: other codes, other tunnel types.
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TunnelEndpoint {
    /// Address Family 0: the route's next hop.
    NextHop,
    Addr(IpAddr),
    /// An address family we don't recognize (RFC 9012 Section 3.1).
    Other {
        afi: u16,
    },
}

/// Encapsulation sub-TLV (RFC 9012 Section 3.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Encapsulation {
    /// VXLAN or NVGRE (Sections 3.2.1 and 3.2.2). None where the V or M
    /// flag is clear.
    VirtualNetwork {
        vn_id: Option<u32>,
        mac: Option<[u8; 6]>,
    },
    /// L2TPv3 (Section 3.2.3).
    L2tpv3 { session_id: u32, cookie: Vec<u8> },
    /// GRE or MPLS-in-GRE (Sections 3.2.4 and 3.2.5).
    GreKey(u32),
}

/// Embedded Label Handling sub-TLV (RFC 9012 Section 3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LabelHandling {
    /// 1: the embedded label tops the payload's label stack.
    Payload,
    /// 2: the embedded label goes in the virtual network identifier.
    VirtualNetwork,
}

/// One entry of an MPLS Label Stack sub-TLV (RFC 9012 Section 3.6). The S
/// bit is ignored on receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LabelStackEntry {
    pub label: u32,
    pub tc: u8,
    pub ttl: u8,
}

/// Prefix-SID sub-TLV (RFC 9012 Section 3.7): the TLVs of RFC 8669 we read.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct PrefixSid {
    pub label_index: Option<u32>,
    /// Originator SRGB: (first label, number of labels) per range.
    pub srgb: Vec<(u32, u32)>,
}

/// What counts in a tunnel of a type we decode (RFC 9012 Section 13): the
/// first of each sub-TLV that may occur once, sub-TLVs the type uses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelInfo {
    pub endpoint: Option<TunnelEndpoint>,
    pub encapsulation: Option<Encapsulation>,
    pub colors: Vec<u32>,
    pub protocols: Vec<u16>,
    pub ds: Option<u8>,
    pub udp_port: Option<u16>,
    pub label_handling: Option<LabelHandling>,
    pub label_stack: Option<Vec<LabelStackEntry>>,
    pub prefix_sid: Option<PrefixSid>,
}

impl TunnelEncap {
    /// Decode the attribute value. None when a TLV or sub-TLV overruns its
    /// container (RFC 9012 Section 13).
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        let mut reader = ByteReader::new(data);
        let mut tunnels = Vec::new();
        while !reader.is_empty() {
            tunnels.push(read_tunnel(&mut reader).ok()?);
        }
        Some(TunnelEncap { tunnels })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for tunnel in &self.tunnels {
            let mut value = Vec::new();
            for sub_tlv in &tunnel.sub_tlvs {
                sub_tlv.write(&mut value);
            }
            bytes.extend_from_slice(&tunnel.tunnel_type.to_be_bytes());
            bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&value);
        }
        bytes
    }

    /// Whether any tunnel is valid. False is treat-as-withdraw (RFC 9012
    /// Section 13).
    pub fn is_valid(&self) -> bool {
        self.tunnels.iter().any(valid_tunnel)
    }

    /// Remove tunnels of types we decode whose egress endpoint is malformed
    /// or not exactly one (RFC 9012 Sections 3.1 and 13). Returns how many.
    pub fn remove_invalid_tunnels(&mut self) -> usize {
        let before = self.tunnels.len();
        self.tunnels.retain(valid_tunnel);
        before - self.tunnels.len()
    }
}

impl Tunnel {
    /// A tunnel of `tunnel_type` to `endpoint`.
    pub fn new(tunnel_type: TunnelType, endpoint: TunnelEndpoint) -> Self {
        let mut tunnel = Tunnel {
            tunnel_type: tunnel_type.code(),
            sub_tlvs: Vec::new(),
        };
        tunnel.push(sub_tlv_code::EGRESS_ENDPOINT, endpoint.to_bytes());
        tunnel
    }

    /// An IP-in-IP tunnel to `endpoint`.
    pub fn new_ip_in_ip(endpoint: TunnelEndpoint) -> Self {
        Self::new(TunnelType::IpInIp, endpoint)
    }

    pub fn with_encapsulation(mut self, encapsulation: &Encapsulation) -> Self {
        self.push(sub_tlv_code::ENCAPSULATION, encapsulation.to_bytes());
        self
    }

    pub fn with_color(mut self, color: u32) -> Self {
        let mut raw = COLOR_EXT_COMMUNITY.to_vec();
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&color.to_be_bytes());
        self.push(sub_tlv_code::COLOR, raw);
        self
    }

    pub fn with_protocol(mut self, ethertype: u16) -> Self {
        self.push(
            sub_tlv_code::PROTOCOL_TYPE,
            ethertype.to_be_bytes().to_vec(),
        );
        self
    }

    pub fn with_ds(mut self, ds: u8) -> Self {
        self.push(sub_tlv_code::DS, vec![ds]);
        self
    }

    pub fn with_udp_port(mut self, port: u16) -> Self {
        self.push(sub_tlv_code::UDP_DEST_PORT, port.to_be_bytes().to_vec());
        self
    }

    pub fn with_label_handling(mut self, handling: LabelHandling) -> Self {
        self.push(sub_tlv_code::EMBEDDED_LABEL_HANDLING, vec![handling.code()]);
        self
    }

    /// An MPLS Label Stack sub-TLV, topmost first, TC 0 and TTL 255 (RFC
    /// 9012 Section 3.6).
    pub fn with_label_stack(mut self, labels: &[u32]) -> Self {
        let raw = labels
            .iter()
            .flat_map(|label| {
                let entry = LabelStackEntry {
                    label: *label,
                    tc: 0,
                    ttl: LABEL_TTL,
                };
                entry.to_bytes()
            })
            .collect();
        self.push(sub_tlv_code::MPLS_LABEL_STACK, raw);
        self
    }

    pub fn with_prefix_sid(mut self, prefix_sid: &PrefixSid) -> Self {
        self.push(sub_tlv_code::PREFIX_SID, prefix_sid.to_bytes());
        self
    }

    fn push(&mut self, code: u8, raw: Vec<u8>) {
        let value = match TunnelType::from_code(self.tunnel_type) {
            Some(tunnel_type) => decode_sub_tlv(tunnel_type, code, &raw),
            None => SubTlvValue::Raw,
        };
        self.sub_tlvs.push(SubTlv { code, raw, value });
    }

    pub fn sub_tlvs(&self) -> &[SubTlv] {
        &self.sub_tlvs
    }

    /// What counts in the tunnel (RFC 9012 Section 13); None for types we
    /// don't decode.
    pub fn info(&self) -> Option<TunnelInfo> {
        let tunnel_type = TunnelType::from_code(self.tunnel_type)?;
        let mut info = TunnelInfo::default();
        for sub_tlv in &self.sub_tlvs {
            match &sub_tlv.value {
                SubTlvValue::EgressEndpoint(endpoint) => {
                    info.endpoint.get_or_insert_with(|| endpoint.clone());
                }
                SubTlvValue::Encapsulation(encapsulation) => {
                    info.encapsulation
                        .get_or_insert_with(|| encapsulation.clone());
                }
                SubTlvValue::Color(color) => info.colors.push(*color),
                SubTlvValue::ProtocolType(ethertype) if tunnel_type.carries(*ethertype) => {
                    info.protocols.push(*ethertype)
                }
                SubTlvValue::Ds(ds) => {
                    info.ds.get_or_insert(*ds);
                }
                SubTlvValue::UdpDestPort(port) => {
                    info.udp_port.get_or_insert(*port);
                }
                SubTlvValue::EmbeddedLabelHandling(handling) => {
                    info.label_handling.get_or_insert(*handling);
                }
                SubTlvValue::MplsLabelStack(stack) => {
                    info.label_stack.get_or_insert_with(|| stack.clone());
                }
                SubTlvValue::PrefixSid(prefix_sid) => {
                    info.prefix_sid.get_or_insert_with(|| prefix_sid.clone());
                }
                _ => {}
            }
        }
        Some(info)
    }
}

impl SubTlv {
    pub fn code(&self) -> u8 {
        self.code
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn value(&self) -> &SubTlvValue {
        &self.value
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.code);
        // RFC 9012 Section 2: 2-octet length for codes 128-255
        if self.code >= 128 {
            out.extend_from_slice(&(self.raw.len() as u16).to_be_bytes());
        } else {
            out.push(self.raw.len() as u8);
        }
        out.extend_from_slice(&self.raw);
    }
}

impl TunnelEndpoint {
    /// Address family number (RFC 9012 Section 3.1).
    pub fn afi(&self) -> u16 {
        match self {
            TunnelEndpoint::NextHop => 0,
            TunnelEndpoint::Addr(IpAddr::V4(_)) => AFI_IPV4,
            TunnelEndpoint::Addr(IpAddr::V6(_)) => AFI_IPV6,
            TunnelEndpoint::Other { afi } => *afi,
        }
    }

    /// The Tunnel Egress Endpoint sub-TLV value, reserved bytes zero.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = vec![0; 4];
        raw.extend_from_slice(&self.afi().to_be_bytes());
        match self {
            TunnelEndpoint::Addr(IpAddr::V4(addr)) => raw.extend_from_slice(&addr.octets()),
            TunnelEndpoint::Addr(IpAddr::V6(addr)) => raw.extend_from_slice(&addr.octets()),
            TunnelEndpoint::NextHop | TunnelEndpoint::Other { .. } => {}
        }
        raw
    }
}

impl Encapsulation {
    /// The Encapsulation sub-TLV value, flags and reserved bytes zero
    /// unless set.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Encapsulation::VirtualNetwork { vn_id, mac } => {
                let mut flags = 0;
                if vn_id.is_some() {
                    flags |= FLAG_VN_ID;
                }
                if mac.is_some() {
                    flags |= FLAG_MAC;
                }
                let vn_id = vn_id.unwrap_or_default().to_be_bytes();
                let mut raw = vec![flags, vn_id[1], vn_id[2], vn_id[3]];
                raw.extend_from_slice(&mac.unwrap_or_default());
                raw.extend_from_slice(&[0, 0]);
                raw
            }
            Encapsulation::L2tpv3 { session_id, cookie } => {
                let mut raw = session_id.to_be_bytes().to_vec();
                raw.extend_from_slice(cookie);
                raw
            }
            Encapsulation::GreKey(key) => key.to_be_bytes().to_vec(),
        }
    }
}

impl LabelHandling {
    pub fn code(self) -> u8 {
        match self {
            LabelHandling::Payload => 1,
            LabelHandling::VirtualNetwork => 2,
        }
    }
}

impl LabelStackEntry {
    /// RFC 3032 Section 2.1, S bit clear.
    fn to_bytes(self) -> [u8; 4] {
        ((self.label & 0xf_ffff) << 12 | u32::from(self.tc & 0x7) << 9 | u32::from(self.ttl))
            .to_be_bytes()
    }
}

impl PrefixSid {
    /// The value of a BGP Prefix-SID attribute (RFC 8669 Section 3), flags
    /// and reserved bytes zero.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = Vec::new();
        if let Some(index) = self.label_index {
            raw.extend_from_slice(&[PREFIX_SID_LABEL_INDEX, 0, 7, 0, 0, 0]);
            raw.extend_from_slice(&index.to_be_bytes());
        }
        if !self.srgb.is_empty() {
            let len = 2 + 6 * self.srgb.len();
            raw.push(PREFIX_SID_ORIGINATOR_SRGB);
            raw.extend_from_slice(&(len as u16).to_be_bytes());
            raw.extend_from_slice(&[0, 0]);
            for (first, count) in &self.srgb {
                raw.extend_from_slice(&first.to_be_bytes()[1..]);
                raw.extend_from_slice(&count.to_be_bytes()[1..]);
            }
        }
        raw
    }
}

fn read_tunnel(reader: &mut ByteReader) -> Result<Tunnel, Truncated> {
    let tunnel_type = reader.u16()?;
    let len = reader.u16()?;
    let mut value = reader.take(len.into())?;
    let mut tunnel = Tunnel {
        tunnel_type,
        sub_tlvs: Vec::new(),
    };
    while !value.is_empty() {
        let code = value.u8()?;
        let len = match code {
            0..=127 => value.u8()?.into(),
            _ => value.u16()?,
        };
        tunnel.push(code, value.bytes(len.into())?.to_vec());
    }
    Ok(tunnel)
}

/// A sub-TLV of a tunnel type we decode. One that doesn't apply to the
/// type is Raw (RFC 9012 Sections 3.3 and 13).
fn decode_sub_tlv(tunnel_type: TunnelType, code: u8, raw: &[u8]) -> SubTlvValue {
    let value = match code {
        sub_tlv_code::EGRESS_ENDPOINT => return decode_endpoint(raw),
        sub_tlv_code::ENCAPSULATION => return decode_encapsulation(tunnel_type, raw),
        // RFC 9012 Section 3.4.1: 0xFFFF is reserved, malformed
        sub_tlv_code::PROTOCOL_TYPE => match exact(raw).map(u16::from_be_bytes) {
            Ok(0xffff) | Err(_) => None,
            Ok(ethertype) => Some(SubTlvValue::ProtocolType(ethertype)),
        },
        // RFC 9012 Section 3.4.2
        sub_tlv_code::COLOR => match raw.strip_prefix(&COLOR_EXT_COMMUNITY[..]) {
            Some([_, _, color @ ..]) => exact(color)
                .ok()
                .map(|octets| SubTlvValue::Color(u32::from_be_bytes(octets))),
            _ => None,
        },
        sub_tlv_code::DS => match raw {
            [ds] => Some(SubTlvValue::Ds(*ds)),
            _ => None,
        },
        sub_tlv_code::UDP_DEST_PORT if !tunnel_type.uses_udp() => return SubTlvValue::Raw,
        // RFC 9012 Section 3.3.2: port 0 is malformed
        sub_tlv_code::UDP_DEST_PORT => match exact(raw).map(u16::from_be_bytes) {
            Ok(0) | Err(_) => None,
            Ok(port) => Some(SubTlvValue::UdpDestPort(port)),
        },
        // RFC 9012 Section 3.5: disregarded without a VN-ID
        sub_tlv_code::EMBEDDED_LABEL_HANDLING if !tunnel_type.uses_vn_id() => {
            return SubTlvValue::Raw
        }
        sub_tlv_code::EMBEDDED_LABEL_HANDLING => match raw {
            [1] => Some(SubTlvValue::EmbeddedLabelHandling(LabelHandling::Payload)),
            [2] => Some(SubTlvValue::EmbeddedLabelHandling(
                LabelHandling::VirtualNetwork,
            )),
            _ => None,
        },
        sub_tlv_code::MPLS_LABEL_STACK => decode_label_stack(raw).map(SubTlvValue::MplsLabelStack),
        sub_tlv_code::PREFIX_SID => decode_prefix_sid(raw).map(SubTlvValue::PrefixSid),
        _ => return SubTlvValue::Raw,
    };
    value.unwrap_or(SubTlvValue::Malformed)
}

/// RFC 9012 Section 3.2. Raw for types without an Encapsulation sub-TLV.
fn decode_encapsulation(tunnel_type: TunnelType, raw: &[u8]) -> SubTlvValue {
    let encapsulation = match tunnel_type {
        TunnelType::Vxlan | TunnelType::Nvgre => {
            exact::<12>(raw)
                .ok()
                .map(|value| Encapsulation::VirtualNetwork {
                    vn_id: (value[0] & FLAG_VN_ID != 0)
                        .then(|| u32::from_be_bytes([0, value[1], value[2], value[3]])),
                    mac: (value[0] & FLAG_MAC != 0)
                        .then(|| [value[4], value[5], value[6], value[7], value[8], value[9]]),
                })
        }
        // Section 3.2.3: a non-zero Session ID, a cookie of up to 8 octets
        TunnelType::L2tpv3 => match raw.split_first_chunk::<4>() {
            Some((session_id, cookie)) if cookie.len() <= MAX_COOKIE_LEN => {
                match u32::from_be_bytes(*session_id) {
                    0 => None,
                    session_id => Some(Encapsulation::L2tpv3 {
                        session_id,
                        cookie: cookie.to_vec(),
                    }),
                }
            }
            _ => None,
        },
        TunnelType::Gre | TunnelType::MplsInGre => exact(raw)
            .ok()
            .map(|key| Encapsulation::GreKey(u32::from_be_bytes(key))),
        TunnelType::IpInIp | TunnelType::MplsInUdp => return SubTlvValue::Raw,
    };
    encapsulation.map_or(SubTlvValue::Malformed, SubTlvValue::Encapsulation)
}

/// RFC 9012 Section 3.6: a multiple of 4 octets.
fn decode_label_stack(raw: &[u8]) -> Option<Vec<LabelStackEntry>> {
    let (entries, []) = raw.as_chunks::<4>() else {
        return None;
    };
    let stack = entries
        .iter()
        .map(|entry| {
            let entry = u32::from_be_bytes(*entry);
            LabelStackEntry {
                label: entry >> 12,
                tc: ((entry >> 9) & 0x7) as u8,
                ttl: (entry & 0xff) as u8,
            }
        })
        .collect();
    Some(stack)
}

/// RFC 9012 Section 3.7: the value of a BGP Prefix-SID attribute, RFC 8669
/// Section 3: one or more TLVs. Repeated ones (RFC 8669 Section 6) and other
/// types are ignored.
fn decode_prefix_sid(raw: &[u8]) -> Option<PrefixSid> {
    if raw.is_empty() {
        return None;
    }
    let mut reader = ByteReader::new(raw);
    let mut prefix_sid = PrefixSid::default();
    while !reader.is_empty() {
        let tlv_type = reader.u8().ok()?;
        let len = reader.u16().ok()?;
        let value = reader.bytes(len.into()).ok()?;
        match tlv_type {
            // RFC 8669 Section 3.1: Reserved, Flags, Label Index
            PREFIX_SID_LABEL_INDEX => {
                let value = exact::<7>(value).ok()?;
                prefix_sid
                    .label_index
                    .get_or_insert(u32::from_be_bytes([value[3], value[4], value[5], value[6]]));
            }
            // RFC 8669 Section 3.2: Flags, then 6-octet ranges
            PREFIX_SID_ORIGINATOR_SRGB => {
                let (ranges, []) = value.get(2..)?.as_chunks::<6>() else {
                    return None;
                };
                if ranges.is_empty() {
                    return None;
                }
                if prefix_sid.srgb.is_empty() {
                    prefix_sid.srgb = ranges
                        .iter()
                        .map(|range| {
                            (
                                u32::from_be_bytes([0, range[0], range[1], range[2]]),
                                u32::from_be_bytes([0, range[3], range[4], range[5]]),
                            )
                        })
                        .collect();
                }
            }
            _ => {}
        }
    }
    Some(prefix_sid)
}

/// RFC 9012 Section 3.1.
fn decode_endpoint(raw: &[u8]) -> SubTlvValue {
    let Some((header, addr)) = raw.split_at_checked(ENDPOINT_HEADER_LEN) else {
        return SubTlvValue::Malformed;
    };
    let afi = u16::from_be_bytes([header[4], header[5]]);
    let endpoint = match (afi, addr.len()) {
        (0, 0) => TunnelEndpoint::NextHop,
        (AFI_IPV4, 4) => {
            let octets: [u8; 4] = addr.try_into().unwrap_or_default();
            TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        (AFI_IPV6, 16) => {
            let octets: [u8; 16] = addr.try_into().unwrap_or_default();
            TunnelEndpoint::Addr(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        (0 | AFI_IPV4 | AFI_IPV6, _) => return SubTlvValue::Malformed,
        (afi, _) => TunnelEndpoint::Other { afi },
    };
    SubTlvValue::EgressEndpoint(endpoint)
}

/// RFC 9012 Sections 3.1 and 13: a tunnel of a type we decode needs exactly
/// one egress endpoint, well formed and not a martian. Other types are
/// valid.
fn valid_tunnel(tunnel: &Tunnel) -> bool {
    if TunnelType::from_code(tunnel.tunnel_type).is_none() {
        return true;
    }
    let mut endpoints = tunnel
        .sub_tlvs
        .iter()
        .filter(|sub_tlv| sub_tlv.code == sub_tlv_code::EGRESS_ENDPOINT);
    let (Some(endpoint), None) = (endpoints.next(), endpoints.next()) else {
        return false;
    };
    match &endpoint.value {
        SubTlvValue::EgressEndpoint(TunnelEndpoint::Addr(addr)) => !is_martian(*addr),
        SubTlvValue::EgressEndpoint(_) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::slice;

    /// A tunnel type we don't decode.
    const GENEVE: u16 = 19;

    fn tlv(tunnel_type: u16, sub_tlvs: &[Vec<u8>]) -> Vec<u8> {
        let value = sub_tlvs.concat();
        let mut bytes = tunnel_type.to_be_bytes().to_vec();
        bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&value);
        bytes
    }

    fn sub(code: u8, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![code];
        if code >= 128 {
            bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
        } else {
            bytes.push(value.len() as u8);
        }
        bytes.extend_from_slice(value);
        bytes
    }

    fn endpoint(afi: u16, addr: &[u8]) -> Vec<u8> {
        let mut value = vec![0, 0, 0, 0];
        value.extend_from_slice(&afi.to_be_bytes());
        value.extend_from_slice(addr);
        sub(sub_tlv_code::EGRESS_ENDPOINT, &value)
    }

    fn endpoint_v4(octets: [u8; 4]) -> Vec<u8> {
        endpoint(AFI_IPV4, &octets)
    }

    fn values(encap: &TunnelEncap) -> Vec<Vec<SubTlvValue>> {
        encap
            .tunnels
            .iter()
            .map(|tunnel| {
                tunnel
                    .sub_tlvs()
                    .iter()
                    .map(|sub_tlv| sub_tlv.value().clone())
                    .collect()
            })
            .collect()
    }

    fn v4(octets: [u8; 4]) -> SubTlvValue {
        SubTlvValue::EgressEndpoint(TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::from(octets))))
    }

    #[test]
    fn test_round_trip() {
        let v6: Ipv6Addr = "2600::1".parse().unwrap();
        let cases = vec![
            ("empty attribute", vec![], vec![]),
            (
                "ipv4 endpoint",
                tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1])]),
                vec![vec![v4([10, 0, 0, 1])]],
            ),
            (
                "ipv6 endpoint",
                tlv(IP_IN_IP, &[endpoint(AFI_IPV6, &v6.octets())]),
                vec![vec![SubTlvValue::EgressEndpoint(TunnelEndpoint::Addr(
                    IpAddr::V6(v6),
                ))]],
            ),
            (
                "next hop endpoint",
                tlv(IP_IN_IP, &[endpoint(0, &[])]),
                vec![vec![SubTlvValue::EgressEndpoint(TunnelEndpoint::NextHop)]],
            ),
            (
                // RFC 9012 Section 3.1: Reserved propagated unchanged
                "reserved bytes kept",
                tlv(
                    IP_IN_IP,
                    &[sub(
                        sub_tlv_code::EGRESS_ENDPOINT,
                        &[1, 2, 3, 4, 0, 1, 10, 0, 0, 1],
                    )],
                ),
                vec![vec![v4([10, 0, 0, 1])]],
            ),
            (
                "protocol, color with flags, ds",
                tlv(
                    IP_IN_IP,
                    &[
                        endpoint_v4([10, 0, 0, 1]),
                        sub(sub_tlv_code::PROTOCOL_TYPE, &[0x86, 0xdd]),
                        sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0x80, 0x01, 0, 0, 0, 10]),
                        sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0, 0, 0, 0, 0, 20]),
                        sub(sub_tlv_code::DS, &[46]),
                    ],
                ),
                vec![vec![
                    v4([10, 0, 0, 1]),
                    SubTlvValue::ProtocolType(ETHERTYPE_IPV6),
                    SubTlvValue::Color(10),
                    SubTlvValue::Color(20),
                    SubTlvValue::Ds(46),
                ]],
            ),
            (
                "unknown sub-TLV",
                tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1]), sub(99, &[1, 2, 3])]),
                vec![vec![v4([10, 0, 0, 1]), SubTlvValue::Raw]],
            ),
            (
                // RFC 9012 Section 2: 2-octet length for codes 128-255
                "2-octet sub-TLV length",
                tlv(IP_IN_IP, &[sub(200, &[7; 300]), endpoint_v4([10, 0, 0, 1])]),
                vec![vec![SubTlvValue::Raw, v4([10, 0, 0, 1])]],
            ),
            (
                "unknown tunnel type",
                tlv(
                    GENEVE,
                    &[endpoint_v4([10, 0, 0, 1]), sub(sub_tlv_code::DS, &[1])],
                ),
                vec![vec![SubTlvValue::Raw, SubTlvValue::Raw]],
            ),
            (
                // RFC 9012 Section 3.2.1: reserved flags and bytes kept
                "vxlan: vn-id, mac, udp port",
                tlv(
                    VXLAN,
                    &[
                        endpoint_v4([10, 0, 0, 1]),
                        sub(
                            sub_tlv_code::ENCAPSULATION,
                            &[0xc1, 0, 0, 100, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0xff, 0xff],
                        ),
                        sub(sub_tlv_code::UDP_DEST_PORT, &[0x12, 0xb6]),
                        sub(sub_tlv_code::EMBEDDED_LABEL_HANDLING, &[2]),
                    ],
                ),
                vec![vec![
                    v4([10, 0, 0, 1]),
                    SubTlvValue::Encapsulation(Encapsulation::VirtualNetwork {
                        vn_id: Some(100),
                        mac: Some([0xaa, 0xbb, 0xcc, 0, 0, 1]),
                    }),
                    SubTlvValue::UdpDestPort(4790),
                    SubTlvValue::EmbeddedLabelHandling(LabelHandling::VirtualNetwork),
                ]],
            ),
            (
                // RFC 9012 Section 3.2.2: fields without their flag disregarded
                "nvgre: no flags",
                tlv(
                    NVGRE,
                    &[sub(
                        sub_tlv_code::ENCAPSULATION,
                        &[0, 0, 0, 7, 1, 2, 3, 4, 5, 6, 0, 0],
                    )],
                ),
                vec![vec![SubTlvValue::Encapsulation(
                    Encapsulation::VirtualNetwork {
                        vn_id: None,
                        mac: None,
                    },
                )]],
            ),
            (
                "l2tpv3: session and cookie",
                tlv(
                    L2TPV3,
                    &[sub(sub_tlv_code::ENCAPSULATION, &[0, 0, 0, 9, 0xde, 0xad])],
                ),
                vec![vec![SubTlvValue::Encapsulation(Encapsulation::L2tpv3 {
                    session_id: 9,
                    cookie: vec![0xde, 0xad],
                })]],
            ),
            (
                "gre and mpls-in-gre: key",
                [
                    tlv(GRE, &[sub(sub_tlv_code::ENCAPSULATION, &[0, 0, 0, 42])]),
                    tlv(
                        MPLS_IN_GRE,
                        &[sub(sub_tlv_code::ENCAPSULATION, &[0, 0, 1, 0])],
                    ),
                ]
                .concat(),
                vec![
                    vec![SubTlvValue::Encapsulation(Encapsulation::GreKey(42))],
                    vec![SubTlvValue::Encapsulation(Encapsulation::GreKey(256))],
                ],
            ),
            (
                // RFC 9012 Sections 3.6 and 3.7, unknown Prefix-SID TLV kept
                "mpls-in-udp: labels and prefix-sid",
                tlv(
                    MPLS_IN_UDP,
                    &[
                        sub(
                            sub_tlv_code::MPLS_LABEL_STACK,
                            &[0, 1, 0, 0xff, 0, 1, 0x13, 0x40],
                        ),
                        sub(
                            sub_tlv_code::PREFIX_SID,
                            &[
                                1, 0, 7, 0, 0, 0, 0, 0, 0, 5, //
                                3, 0, 8, 0, 0, 0, 0x3e, 0x80, 0, 0x1f, 0x40, //
                                99, 0, 1, 7,
                            ],
                        ),
                    ],
                ),
                vec![vec![
                    SubTlvValue::MplsLabelStack(vec![
                        LabelStackEntry {
                            label: 16,
                            tc: 0,
                            ttl: 255,
                        },
                        LabelStackEntry {
                            label: 17,
                            tc: 1,
                            ttl: 64,
                        },
                    ]),
                    SubTlvValue::PrefixSid(PrefixSid {
                        label_index: Some(5),
                        srgb: vec![(16000, 8000)],
                    }),
                ]],
            ),
            (
                // RFC 8669 Section 6: the first of each TLV counts
                "repeated prefix-sid TLVs",
                tlv(
                    GRE,
                    &[sub(
                        sub_tlv_code::PREFIX_SID,
                        &[
                            1, 0, 7, 0, 0, 0, 0, 0, 0, 5, //
                            1, 0, 7, 0, 0, 0, 0, 0, 0, 6, //
                            3, 0, 8, 0, 0, 0, 0x3e, 0x80, 0, 0x1f, 0x40, //
                            3, 0, 8, 0, 0, 0, 0xc3, 0x50, 0, 0, 10,
                        ],
                    )],
                ),
                vec![vec![SubTlvValue::PrefixSid(PrefixSid {
                    label_index: Some(5),
                    srgb: vec![(16000, 8000)],
                })]],
            ),
            (
                // RFC 9012 Sections 3.2 and 3.3: not used by the type
                "sub-TLVs the type doesn't use",
                [
                    tlv(
                        IP_IN_IP,
                        &[
                            sub(sub_tlv_code::ENCAPSULATION, &[0, 0, 0, 1]),
                            sub(sub_tlv_code::UDP_DEST_PORT, &[0x12, 0xb5]),
                        ],
                    ),
                    tlv(
                        MPLS_IN_UDP,
                        &[sub(sub_tlv_code::ENCAPSULATION, &[0, 0, 0, 1])],
                    ),
                    tlv(
                        GRE,
                        &[
                            sub(sub_tlv_code::UDP_DEST_PORT, &[0x12, 0xb5]),
                            sub(sub_tlv_code::EMBEDDED_LABEL_HANDLING, &[1]),
                        ],
                    ),
                ]
                .concat(),
                vec![
                    vec![SubTlvValue::Raw, SubTlvValue::Raw],
                    vec![SubTlvValue::Raw],
                    vec![SubTlvValue::Raw, SubTlvValue::Raw],
                ],
            ),
            (
                "two tunnels",
                [
                    tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1])]),
                    tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 2])]),
                ]
                .concat(),
                vec![vec![v4([10, 0, 0, 1])], vec![v4([10, 0, 0, 2])]],
            ),
        ];
        for (name, bytes, want) in cases {
            let encap = TunnelEncap::from_bytes(&bytes).unwrap();
            assert_eq!(values(&encap), want, "{name}");
            assert_eq!(encap.to_bytes(), bytes, "{name}");
        }
    }

    #[test]
    fn test_truncated() {
        // RFC 9012 Section 13: a TLV must end with its last sub-TLV
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("short TLV header", vec![0, 7, 0]),
            ("TLV overruns attribute", vec![0, 7, 0, 12, 6, 10, 0, 0]),
            (
                "sub-TLV overruns TLV",
                tlv(IP_IN_IP, &[vec![6, 10, 0, 0, 0, 0]]),
            ),
            (
                "sub-TLV header cut",
                tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1]), vec![7]]),
            ),
            ("2-octet length cut", tlv(IP_IN_IP, &[vec![200, 0]])),
            (
                "bytes after a TLV",
                [tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1])]), vec![0]].concat(),
            ),
        ];
        for (name, bytes) in cases {
            assert_eq!(TunnelEncap::from_bytes(&bytes), None, "{name}");
        }
    }

    #[test]
    fn test_validate() {
        let good = endpoint_v4([10, 0, 0, 1]);
        // (name, attribute, tunnels kept, removed)
        let cases: Vec<(&str, Vec<u8>, usize, usize)> = vec![
            (
                "Section 3.1: ipv4 endpoint",
                tlv(IP_IN_IP, slice::from_ref(&good)),
                1,
                0,
            ),
            (
                "Section 3.1: next hop endpoint",
                tlv(IP_IN_IP, &[endpoint(0, &[])]),
                1,
                0,
            ),
            (
                "Section 3.1: ipv4 endpoint of 9 octets",
                tlv(IP_IN_IP, &[endpoint(AFI_IPV4, &[10, 0, 0])]),
                0,
                1,
            ),
            (
                "Section 3.1: ipv6 endpoint of 21 octets",
                tlv(IP_IN_IP, &[endpoint(AFI_IPV6, &[0x26; 15])]),
                0,
                1,
            ),
            (
                "Section 3.1: next hop endpoint with an address",
                tlv(IP_IN_IP, &[endpoint(0, &[10, 0, 0, 1])]),
                0,
                1,
            ),
            (
                "Section 3.1: endpoint shorter than its header",
                tlv(
                    IP_IN_IP,
                    &[sub(sub_tlv_code::EGRESS_ENDPOINT, &[0, 0, 0, 0, 0])],
                ),
                0,
                1,
            ),
            (
                "Section 3.1: martian ipv4 endpoint",
                tlv(IP_IN_IP, &[endpoint_v4([127, 0, 0, 1])]),
                0,
                1,
            ),
            (
                "Section 3.1: martian ipv6 endpoint",
                tlv(
                    IP_IN_IP,
                    &[endpoint(AFI_IPV6, &Ipv6Addr::LOCALHOST.octets())],
                ),
                0,
                1,
            ),
            (
                "Section 3.1: unrecognized address family kept",
                tlv(IP_IN_IP, &[endpoint(25, &[1, 2])]),
                1,
                0,
            ),
            (
                "Section 13: no endpoint",
                tlv(IP_IN_IP, &[sub(sub_tlv_code::DS, &[1])]),
                0,
                1,
            ),
            (
                "Section 13: two endpoints",
                tlv(IP_IN_IP, &[good.clone(), endpoint_v4([10, 0, 0, 2])]),
                0,
                1,
            ),
            (
                "Section 13: unknown tunnel type kept",
                tlv(GENEVE, &[]),
                1,
                0,
            ),
            ("Section 13: vxlan without endpoint", tlv(VXLAN, &[]), 0, 1),
            (
                "Section 3.1: martian gre endpoint",
                tlv(GRE, &[endpoint_v4([0, 0, 0, 1])]),
                0,
                1,
            ),
            (
                "Section 13: every type we decode needs one endpoint",
                TunnelType::ALL
                    .iter()
                    .flat_map(|tunnel_type| tlv(tunnel_type.code(), slice::from_ref(&good)))
                    .collect(),
                TunnelType::ALL.len(),
                0,
            ),
            (
                "Section 13: bad tunnel removed, good one kept",
                [tlv(IP_IN_IP, &[]), tlv(IP_IN_IP, slice::from_ref(&good))].concat(),
                1,
                1,
            ),
            (
                "Section 13: malformed sub-TLVs kept",
                tlv(
                    IP_IN_IP,
                    &[
                        good.clone(),
                        sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0, 0, 0, 0, 1]),
                        sub(sub_tlv_code::DS, &[1, 2]),
                    ],
                ),
                1,
                0,
            ),
            ("Section 13: no TLV", vec![], 0, 0),
        ];
        for (name, bytes, kept, removed) in cases {
            let mut encap = TunnelEncap::from_bytes(&bytes).unwrap();
            assert_eq!(encap.is_valid(), kept > 0, "{name}");
            assert_eq!(encap.remove_invalid_tunnels(), removed, "{name}");
            assert_eq!(encap.tunnels.len(), kept, "{name}");
        }
    }

    #[test]
    fn test_sub_tlvs_that_dont_count_are_kept() {
        // RFC 9012 Section 13: kept and passed on, but not used
        let cases = vec![
            (
                "Section 3.4.1: MPLS in IP-in-IP",
                sub(sub_tlv_code::PROTOCOL_TYPE, &[0x88, 0x47]),
                SubTlvValue::ProtocolType(0x8847),
            ),
            (
                "Section 3.4.1: reserved 0xFFFF",
                sub(sub_tlv_code::PROTOCOL_TYPE, &[0xff, 0xff]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 3.4.1: protocol of 1 octet",
                sub(sub_tlv_code::PROTOCOL_TYPE, &[0x08]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 3.4.2: not a Color community",
                sub(sub_tlv_code::COLOR, &[0x03, 0x0c, 0, 0, 0, 0, 0, 1]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 3.4.2: Color of 7 octets",
                sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0, 0, 0, 0, 1]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 3.3.1: DS of 2 octets",
                sub(sub_tlv_code::DS, &[1, 2]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 13: second DS",
                sub(sub_tlv_code::DS, &[9]),
                SubTlvValue::Ds(9),
            ),
        ];
        for (name, extra, value) in cases {
            let bytes = tlv(
                IP_IN_IP,
                &[
                    endpoint_v4([10, 0, 0, 1]),
                    sub(sub_tlv_code::DS, &[46]),
                    extra,
                ],
            );
            let encap = TunnelEncap::from_bytes(&bytes).unwrap();
            assert_eq!(encap.tunnels[0].sub_tlvs()[2].value(), &value, "{name}");
            let info = encap.tunnels[0].info().unwrap();
            assert_eq!(info.ds, Some(46), "{name}");
            assert!(
                info.colors.is_empty() && info.protocols.is_empty(),
                "{name}"
            );
            assert_eq!(encap.to_bytes(), bytes, "{name}");
        }
    }

    #[test]
    fn test_constructors() {
        let v6: Ipv6Addr = "2600::1".parse().unwrap();
        let tunnels = vec![
            Tunnel::new_ip_in_ip(TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
                .with_color(10)
                .with_color(20)
                .with_protocol(ETHERTYPE_IPV4)
                .with_ds(46),
            Tunnel::new_ip_in_ip(TunnelEndpoint::Addr(IpAddr::V6(v6))),
            Tunnel::new_ip_in_ip(TunnelEndpoint::NextHop),
        ];
        let encap = TunnelEncap { tunnels };
        let decoded = TunnelEncap::from_bytes(&encap.to_bytes()).unwrap();
        assert_eq!(decoded, encap);
        assert_eq!(
            encap.tunnels[0].info(),
            Some(TunnelInfo {
                endpoint: Some(TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))),
                colors: vec![10, 20],
                protocols: vec![ETHERTYPE_IPV4],
                ds: Some(46),
                ..Default::default()
            })
        );
        assert_eq!(
            encap.tunnels[1].info().unwrap().endpoint,
            Some(TunnelEndpoint::Addr(IpAddr::V6(v6)))
        );
        let other = TunnelEncap::from_bytes(&tlv(GENEVE, &[])).unwrap();
        assert_eq!(other.tunnels[0].info(), None);

        let endpoint = TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        let vn = Encapsulation::VirtualNetwork {
            vn_id: Some(100),
            mac: Some([0xaa, 0xbb, 0xcc, 0, 0, 1]),
        };
        let prefix_sid = PrefixSid {
            label_index: Some(5),
            srgb: vec![(16000, 8000), (100000, 10)],
        };
        let vxlan = Tunnel::new(TunnelType::Vxlan, endpoint.clone())
            .with_encapsulation(&vn)
            .with_udp_port(4790)
            .with_label_handling(LabelHandling::Payload)
            .with_label_stack(&[16, 0xf_ffff])
            .with_prefix_sid(&prefix_sid);
        let l2tpv3 = Tunnel::new(TunnelType::L2tpv3, endpoint.clone()).with_encapsulation(
            &Encapsulation::L2tpv3 {
                session_id: 9,
                cookie: vec![1; 8],
            },
        );
        let encap = TunnelEncap {
            tunnels: vec![vxlan, l2tpv3],
        };
        let decoded = TunnelEncap::from_bytes(&encap.to_bytes()).unwrap();
        assert_eq!(decoded, encap);
        assert!(decoded.is_valid());
        assert_eq!(
            decoded.tunnels[0].info(),
            Some(TunnelInfo {
                endpoint: Some(endpoint),
                encapsulation: Some(vn),
                udp_port: Some(4790),
                label_handling: Some(LabelHandling::Payload),
                label_stack: Some(vec![
                    LabelStackEntry {
                        label: 16,
                        tc: 0,
                        ttl: 255,
                    },
                    LabelStackEntry {
                        label: 0xf_ffff,
                        tc: 0,
                        ttl: 255,
                    },
                ]),
                prefix_sid: Some(prefix_sid),
                ..Default::default()
            })
        );
    }

    #[test]
    fn test_malformed_sub_tlvs() {
        // RFC 9012 Section 13: kept and passed on, but not used
        let cases = vec![
            (
                "Section 3.2.1: vxlan encapsulation of 11 octets",
                VXLAN,
                sub(sub_tlv_code::ENCAPSULATION, &[0x80; 11]),
            ),
            (
                "Section 3.2.2: nvgre encapsulation of 13 octets",
                NVGRE,
                sub(sub_tlv_code::ENCAPSULATION, &[0x80; 13]),
            ),
            (
                "Section 3.2.3: l2tpv3 session id 0",
                L2TPV3,
                sub(sub_tlv_code::ENCAPSULATION, &[0, 0, 0, 0]),
            ),
            (
                "Section 3.2.3: l2tpv3 cookie of 9 octets",
                L2TPV3,
                sub(sub_tlv_code::ENCAPSULATION, &[1; 13]),
            ),
            (
                "Section 3.2.3: l2tpv3 encapsulation of 3 octets",
                L2TPV3,
                sub(sub_tlv_code::ENCAPSULATION, &[1; 3]),
            ),
            (
                "Section 3.2.4: gre key of 5 octets",
                GRE,
                sub(sub_tlv_code::ENCAPSULATION, &[1; 5]),
            ),
            (
                "Section 3.2.5: mpls-in-gre key of 3 octets",
                MPLS_IN_GRE,
                sub(sub_tlv_code::ENCAPSULATION, &[1; 3]),
            ),
            (
                "Section 3.3.2: udp port 0",
                VXLAN,
                sub(sub_tlv_code::UDP_DEST_PORT, &[0, 0]),
            ),
            (
                "Section 3.3.2: udp port of 3 octets",
                MPLS_IN_UDP,
                sub(sub_tlv_code::UDP_DEST_PORT, &[0, 0, 1]),
            ),
            (
                "Section 3.5: label handling 3",
                VXLAN,
                sub(sub_tlv_code::EMBEDDED_LABEL_HANDLING, &[3]),
            ),
            (
                "Section 3.5: label handling of 2 octets",
                VXLAN,
                sub(sub_tlv_code::EMBEDDED_LABEL_HANDLING, &[1, 1]),
            ),
            (
                "Section 3.6: label stack of 5 octets",
                GRE,
                sub(sub_tlv_code::MPLS_LABEL_STACK, &[0, 1, 0, 0xff, 0]),
            ),
            (
                "Section 3.7: prefix-sid without a TLV",
                GRE,
                sub(sub_tlv_code::PREFIX_SID, &[]),
            ),
            (
                "Section 3.7: label index of 6 octets",
                GRE,
                sub(sub_tlv_code::PREFIX_SID, &[1, 0, 6, 0, 0, 0, 0, 0, 5]),
            ),
            (
                "Section 3.7: srgb without a range",
                GRE,
                sub(sub_tlv_code::PREFIX_SID, &[3, 0, 2, 0, 0]),
            ),
            (
                "Section 3.7: srgb of 9 octets",
                GRE,
                sub(
                    sub_tlv_code::PREFIX_SID,
                    &[3, 0, 9, 0, 0, 0, 0, 1, 0, 0, 1, 0],
                ),
            ),
            (
                "Section 3.7: prefix-sid TLV overruns",
                GRE,
                sub(sub_tlv_code::PREFIX_SID, &[1, 0, 7, 0, 0, 0]),
            ),
        ];
        for (name, tunnel_type, extra) in cases {
            let bytes = tlv(tunnel_type, &[endpoint_v4([10, 0, 0, 1]), extra]);
            let mut encap = TunnelEncap::from_bytes(&bytes).unwrap();
            let tunnel = &encap.tunnels[0];
            assert_eq!(
                tunnel.sub_tlvs()[1].value(),
                &SubTlvValue::Malformed,
                "{name}"
            );
            let info = tunnel.info().unwrap();
            assert_eq!(
                info,
                TunnelInfo {
                    endpoint: info.endpoint.clone(),
                    ..Default::default()
                },
                "{name}"
            );
            assert_eq!(encap.remove_invalid_tunnels(), 0, "{name}");
            assert_eq!(encap.to_bytes(), bytes, "{name}");
        }
    }

    #[test]
    fn test_info_counts_first_and_used() {
        // RFC 9012 Section 13: first of each, Protocol Type and Color all
        let endpoint = endpoint_v4([10, 0, 0, 1]);
        let repeated = [
            endpoint.clone(),
            sub(
                sub_tlv_code::ENCAPSULATION,
                &[0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            sub(
                sub_tlv_code::ENCAPSULATION,
                &[0x80, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            sub(sub_tlv_code::UDP_DEST_PORT, &[0, 0]),
            sub(sub_tlv_code::UDP_DEST_PORT, &[0x12, 0xb6]),
            sub(sub_tlv_code::UDP_DEST_PORT, &[0x12, 0xb7]),
            sub(sub_tlv_code::EMBEDDED_LABEL_HANDLING, &[1]),
            sub(sub_tlv_code::EMBEDDED_LABEL_HANDLING, &[2]),
            sub(sub_tlv_code::MPLS_LABEL_STACK, &[0, 1, 0, 0xff]),
            sub(sub_tlv_code::MPLS_LABEL_STACK, &[0, 2, 0, 0xff]),
            sub(sub_tlv_code::PROTOCOL_TYPE, &[0x08, 0x00]),
            sub(sub_tlv_code::PROTOCOL_TYPE, &[0x88, 0x47]),
            sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0, 0, 0, 0, 0, 1]),
            sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0, 0, 0, 0, 0, 2]),
        ];
        let encap = TunnelEncap::from_bytes(&tlv(VXLAN, &repeated)).unwrap();
        let info = encap.tunnels[0].info().unwrap();
        assert_eq!(
            info.encapsulation,
            Some(Encapsulation::VirtualNetwork {
                vn_id: Some(1),
                mac: None
            })
        );
        assert_eq!(info.udp_port, Some(4790));
        assert_eq!(info.label_handling, Some(LabelHandling::Payload));
        assert_eq!(info.label_stack.map(|stack| stack[0].label), Some(16));
        assert_eq!(info.protocols, vec![ETHERTYPE_IPV4, ETHERTYPE_MPLS]);
        assert_eq!(info.colors, vec![1, 2]);

        // Section 3.4.1: an X-in-Y tunnel carries only X. Section 3.5:
        // label handling counts only with a VN-ID.
        let others = [
            endpoint,
            sub(sub_tlv_code::PROTOCOL_TYPE, &[0x08, 0x00]),
            sub(sub_tlv_code::PROTOCOL_TYPE, &[0x88, 0x47]),
            sub(sub_tlv_code::EMBEDDED_LABEL_HANDLING, &[1]),
        ];
        let cases = [
            (GRE, vec![ETHERTYPE_IPV4, ETHERTYPE_MPLS], None),
            (
                NVGRE,
                vec![ETHERTYPE_IPV4, ETHERTYPE_MPLS],
                Some(LabelHandling::Payload),
            ),
            (MPLS_IN_GRE, vec![ETHERTYPE_MPLS], None),
            (MPLS_IN_UDP, vec![ETHERTYPE_MPLS], None),
            (IP_IN_IP, vec![ETHERTYPE_IPV4], None),
        ];
        for (tunnel_type, protocols, handling) in cases {
            let encap = TunnelEncap::from_bytes(&tlv(tunnel_type, &others)).unwrap();
            let info = encap.tunnels[0].info().unwrap();
            assert_eq!(info.protocols, protocols, "type {tunnel_type}");
            assert_eq!(info.label_handling, handling, "type {tunnel_type}");
        }
    }

    #[test]
    fn test_tunnel_type_names() {
        let names = [
            (L2TPV3, "l2tpv3"),
            (GRE, "gre"),
            (IP_IN_IP, "ip-in-ip"),
            (VXLAN, "vxlan"),
            (NVGRE, "nvgre"),
            (MPLS_IN_GRE, "mpls-in-gre"),
            (MPLS_IN_UDP, "mpls-in-udp"),
        ];
        for (code, name) in names {
            let tunnel_type = TunnelType::from_code(code).unwrap();
            assert_eq!(tunnel_type.code(), code);
            assert_eq!(name.parse::<TunnelType>(), Ok(tunnel_type));
            assert_eq!(tunnel_type.to_string(), name);
        }
        assert_eq!(TunnelType::from_code(GENEVE), None);
        assert!("geneve".parse::<TunnelType>().is_err());
    }
}
