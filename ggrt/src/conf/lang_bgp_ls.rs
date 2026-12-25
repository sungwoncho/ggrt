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

//! `originate-ls` blocks: BGP-LS routes (RFC 9552).

use crate::conf::lang::{
    expect_word, lines, parse_err, parse_items, stmts, write_block, Item, ParseError, Token,
};
use crate::conf::lang_bgp::{
    check_once, open_block, parse_line_from_str, parse_line_value, parse_list, parse_number_list,
    quote_word, to_strings,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `originate-ls <type> { ... }` block: a BGP-LS route we originate. Its
/// Identifier is the `bgp-ls` instance-id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OriginateLsRoute {
    pub nlri_type: LsNlriKind,
    /// Protocol-ID, RFC 9552 Section 5.2.
    pub protocol: u8,
    pub nexthop: IpAddr,
    /// RFC 2545 link-local next hop, sent beside the global `nexthop`.
    pub link_local: Option<Ipv6Addr>,
    pub local_node: LsNodeBlock,
    /// Link NLRI only.
    pub remote_node: LsNodeBlock,
    /// Link NLRI only.
    pub link: LsLinkBlock,
    /// Prefix NLRI only.
    pub prefix: LsPrefixBlock,
    /// TLVs of the BGP-LS attribute, in order. None for no attribute.
    pub attribute: Option<Vec<LsAttrItem>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LsNlriKind {
    Node,
    Link,
    PrefixV4,
    PrefixV6,
}

impl LsNlriKind {
    fn as_str(self) -> &'static str {
        match self {
            LsNlriKind::Node => "node",
            LsNlriKind::Link => "link",
            LsNlriKind::PrefixV4 => "prefix-v4",
            LsNlriKind::PrefixV6 => "prefix-v6",
        }
    }
}

/// Protocol-ID names, RFC 9552 Section 5.2.
const LS_PROTOCOLS: [(u8, &str); 6] = [
    (1, "isis-l1"),
    (2, "isis-l2"),
    (3, "ospfv2"),
    (4, "direct"),
    (5, "static"),
    (6, "ospfv3"),
];

/// A TLV kept as type and raw value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsTlvEntry {
    pub tlv_type: u16,
    pub value: Vec<u8>,
}

/// `local-node` / `remote-node` block: Node Descriptor sub-TLVs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsNodeBlock {
    pub as_number: Option<u32>,
    pub bgp_ls_id: Option<u32>,
    pub ospf_area_id: Option<u32>,
    pub igp_router_id: Option<Vec<u8>>,
    pub tlvs: Vec<LsTlvEntry>,
}

/// `link` block: Link Descriptor TLVs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsLinkBlock {
    /// Link Local and Remote Identifiers.
    pub ids: Option<(u32, u32)>,
    pub ipv4_interface: Option<Ipv4Addr>,
    pub ipv4_neighbor: Option<Ipv4Addr>,
    pub ipv6_interface: Option<Ipv6Addr>,
    pub ipv6_neighbor: Option<Ipv6Addr>,
    pub multi_topology_id: Vec<u16>,
    pub tlvs: Vec<LsTlvEntry>,
}

/// `prefix` block: Prefix Descriptor TLVs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsPrefixBlock {
    pub multi_topology_id: Vec<u16>,
    pub ospf_route_type: Option<u8>,
    /// IP Reachability Information: prefix length and prefix bytes.
    pub ip_reachability: Option<Vec<u8>>,
    pub tlvs: Vec<LsTlvEntry>,
}

/// One TLV of the BGP-LS attribute, RFC 9552 Section 5.3. Bandwidths are
/// IEEE floats kept as their bits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LsAttrItem {
    NodeFlags(u8),
    NodeOpaque(Vec<u8>),
    NodeName(String),
    IsisAreaId(Vec<u8>),
    LocalIpv4RouterId(Ipv4Addr),
    LocalIpv6RouterId(Ipv6Addr),
    RemoteIpv4RouterId(Ipv4Addr),
    RemoteIpv6RouterId(Ipv6Addr),
    AdminGroup(u32),
    MaxBandwidth(u32),
    MaxReservableBandwidth(u32),
    UnreservedBandwidth([u32; 8]),
    TeDefaultMetric(u32),
    LinkProtection(u16),
    MplsProtocolMask(u8),
    IgpMetric(u32),
    Srlg(Vec<u32>),
    LinkOpaque(Vec<u8>),
    LinkName(String),
    IgpFlags(u8),
    RouteTag(Vec<u32>),
    ExtendedRouteTag(Vec<u64>),
    PrefixMetric(u32),
    OspfForwardingAddress(IpAddr),
    PrefixOpaque(Vec<u8>),
    Tlv(LsTlvEntry),
}

impl fmt::Display for LsAttrItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let join = |values: Vec<String>| values.join(",");
        match self {
            LsAttrItem::NodeFlags(val) => write!(f, "node-flags {}", val),
            LsAttrItem::NodeOpaque(val) => write!(f, "node-opaque {}", format_hex(val)),
            LsAttrItem::NodeName(val) => write!(f, "node-name {}", quote_word(val)),
            LsAttrItem::IsisAreaId(val) => write!(f, "isis-area-id {}", format_hex(val)),
            LsAttrItem::LocalIpv4RouterId(val) => write!(f, "local-ipv4-router-id {}", val),
            LsAttrItem::LocalIpv6RouterId(val) => write!(f, "local-ipv6-router-id {}", val),
            LsAttrItem::RemoteIpv4RouterId(val) => write!(f, "remote-ipv4-router-id {}", val),
            LsAttrItem::RemoteIpv6RouterId(val) => write!(f, "remote-ipv6-router-id {}", val),
            LsAttrItem::AdminGroup(val) => write!(f, "admin-group {}", val),
            LsAttrItem::MaxBandwidth(val) => write!(f, "max-bandwidth {}", format_float(*val)),
            LsAttrItem::MaxReservableBandwidth(val) => {
                write!(f, "max-reservable-bandwidth {}", format_float(*val))
            }
            LsAttrItem::UnreservedBandwidth(vals) => write!(
                f,
                "unreserved-bandwidth {}",
                join(vals.iter().map(|val| format_float(*val)).collect())
            ),
            LsAttrItem::TeDefaultMetric(val) => write!(f, "te-default-metric {}", val),
            LsAttrItem::LinkProtection(val) => write!(f, "link-protection {}", val),
            LsAttrItem::MplsProtocolMask(val) => write!(f, "mpls-protocol-mask {}", val),
            LsAttrItem::IgpMetric(val) => write!(f, "igp-metric {}", val),
            LsAttrItem::Srlg(vals) => write!(f, "srlg {}", join(to_strings(vals))),
            LsAttrItem::LinkOpaque(val) => write!(f, "link-opaque {}", format_hex(val)),
            LsAttrItem::LinkName(val) => write!(f, "link-name {}", quote_word(val)),
            LsAttrItem::IgpFlags(val) => write!(f, "igp-flags {}", val),
            LsAttrItem::RouteTag(vals) => write!(f, "route-tag {}", join(to_strings(vals))),
            LsAttrItem::ExtendedRouteTag(vals) => {
                write!(f, "extended-route-tag {}", join(to_strings(vals)))
            }
            LsAttrItem::PrefixMetric(val) => write!(f, "prefix-metric {}", val),
            LsAttrItem::OspfForwardingAddress(val) => {
                write!(f, "ospf-forwarding-address {}", val)
            }
            LsAttrItem::PrefixOpaque(val) => write!(f, "prefix-opaque {}", format_hex(val)),
            LsAttrItem::Tlv(tlv) => write!(f, "tlv {} {}", tlv.tlv_type, format_hex(&tlv.value)),
        }
    }
}

/// `originate-ls <type> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct OriginateLsBlock {
    pub nlri_type: LsNlriKind,
    pub items: Vec<Item<OriginateLsStmt>>,
}

/// A statement of an `originate-ls` block.
#[derive(Debug, Clone, PartialEq)]
pub enum OriginateLsStmt {
    Protocol(u8),
    Nexthop(IpAddr),
    LinkLocal(Ipv6Addr),
    LocalNode(Vec<Item<LsNodeStmt>>),
    RemoteNode(Vec<Item<LsNodeStmt>>),
    Link(Vec<Item<LsLinkStmt>>),
    Prefix(Vec<Item<LsPrefixStmt>>),
    Attribute(Vec<Item<LsAttrItem>>),
}

/// A statement of a `local-node` or `remote-node` block.
#[derive(Debug, Clone, PartialEq)]
pub enum LsNodeStmt {
    As(u32),
    BgpLsId(u32),
    OspfAreaId(u32),
    IgpRouterId(Vec<u8>),
    Tlv(LsTlvEntry),
}

/// A statement of a `link` block.
#[derive(Debug, Clone, PartialEq)]
pub enum LsLinkStmt {
    LocalId(u32),
    RemoteId(u32),
    Ipv4Iface(Ipv4Addr),
    Ipv4Neighbor(Ipv4Addr),
    Ipv6Iface(Ipv6Addr),
    Ipv6Neighbor(Ipv6Addr),
    MultiTopologyId(Vec<u16>),
    Tlv(LsTlvEntry),
}

/// A statement of a `prefix` block.
#[derive(Debug, Clone, PartialEq)]
pub enum LsPrefixStmt {
    MultiTopologyId(Vec<u16>),
    OspfRouteType(u8),
    /// Prefix length and prefix bytes, and whether the prefix is IPv6.
    IpReachability(Vec<u8>, bool),
    Tlv(LsTlvEntry),
}

impl OriginateLsBlock {
    /// The route the block describes.
    pub fn route(&self) -> OriginateLsRoute {
        let mut route = OriginateLsRoute {
            nlri_type: self.nlri_type,
            protocol: 0,
            nexthop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            link_local: None,
            local_node: LsNodeBlock::default(),
            remote_node: LsNodeBlock::default(),
            link: LsLinkBlock::default(),
            prefix: LsPrefixBlock::default(),
            attribute: None,
        };
        for stmt in stmts(&self.items) {
            match stmt {
                OriginateLsStmt::Protocol(value) => route.protocol = *value,
                OriginateLsStmt::Nexthop(value) => route.nexthop = *value,
                OriginateLsStmt::LinkLocal(value) => route.link_local = Some(*value),
                OriginateLsStmt::LocalNode(items) => route.local_node = node_block(items),
                OriginateLsStmt::RemoteNode(items) => route.remote_node = node_block(items),
                OriginateLsStmt::Link(items) => route.link = link_block(items),
                OriginateLsStmt::Prefix(items) => route.prefix = prefix_block(items),
                OriginateLsStmt::Attribute(items) => {
                    route.attribute = Some(stmts(items).cloned().collect())
                }
            }
        }
        route
    }
}

impl From<&OriginateLsRoute> for OriginateLsBlock {
    fn from(route: &OriginateLsRoute) -> Self {
        let mut stmts = vec![OriginateLsStmt::Protocol(route.protocol)];
        if route.nexthop != IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
            stmts.push(OriginateLsStmt::Nexthop(route.nexthop));
        }
        if let Some(addr) = route.link_local {
            stmts.push(OriginateLsStmt::LinkLocal(addr));
        }
        let node = node_stmts(&route.local_node);
        if !node.is_empty() {
            stmts.push(OriginateLsStmt::LocalNode(lines(node)));
        }
        let node = node_stmts(&route.remote_node);
        if !node.is_empty() {
            stmts.push(OriginateLsStmt::RemoteNode(lines(node)));
        }
        let link = link_stmts(&route.link);
        if !link.is_empty() {
            stmts.push(OriginateLsStmt::Link(lines(link)));
        }
        let v6 = route.nlri_type == LsNlriKind::PrefixV6;
        let prefix = prefix_stmts(&route.prefix, v6);
        if !prefix.is_empty() {
            stmts.push(OriginateLsStmt::Prefix(lines(prefix)));
        }
        if let Some(attribute) = &route.attribute {
            stmts.push(OriginateLsStmt::Attribute(lines(attribute.iter().cloned())));
        }
        OriginateLsBlock {
            nlri_type: route.nlri_type,
            items: lines(stmts),
        }
    }
}

fn node_block(items: &[Item<LsNodeStmt>]) -> LsNodeBlock {
    let mut node = LsNodeBlock::default();
    for stmt in stmts(items) {
        match stmt {
            LsNodeStmt::As(value) => node.as_number = Some(*value),
            LsNodeStmt::BgpLsId(value) => node.bgp_ls_id = Some(*value),
            LsNodeStmt::OspfAreaId(value) => node.ospf_area_id = Some(*value),
            LsNodeStmt::IgpRouterId(value) => node.igp_router_id = Some(value.clone()),
            LsNodeStmt::Tlv(tlv) => node.tlvs.push(tlv.clone()),
        }
    }
    node
}

fn link_block(items: &[Item<LsLinkStmt>]) -> LsLinkBlock {
    let mut link = LsLinkBlock::default();
    let mut local_id = 0;
    let mut remote_id = 0;
    for stmt in stmts(items) {
        match stmt {
            LsLinkStmt::LocalId(value) => local_id = *value,
            LsLinkStmt::RemoteId(value) => remote_id = *value,
            LsLinkStmt::Ipv4Iface(value) => link.ipv4_interface = Some(*value),
            LsLinkStmt::Ipv4Neighbor(value) => link.ipv4_neighbor = Some(*value),
            LsLinkStmt::Ipv6Iface(value) => link.ipv6_interface = Some(*value),
            LsLinkStmt::Ipv6Neighbor(value) => link.ipv6_neighbor = Some(*value),
            LsLinkStmt::MultiTopologyId(value) => link.multi_topology_id = value.clone(),
            LsLinkStmt::Tlv(tlv) => link.tlvs.push(tlv.clone()),
        }
    }
    if stmts(items).any(|stmt| matches!(stmt, LsLinkStmt::LocalId(_))) {
        link.ids = Some((local_id, remote_id));
    }
    link
}

fn prefix_block(items: &[Item<LsPrefixStmt>]) -> LsPrefixBlock {
    let mut prefix = LsPrefixBlock::default();
    for stmt in stmts(items) {
        match stmt {
            LsPrefixStmt::MultiTopologyId(value) => prefix.multi_topology_id = value.clone(),
            LsPrefixStmt::OspfRouteType(value) => prefix.ospf_route_type = Some(*value),
            LsPrefixStmt::IpReachability(value, _) => prefix.ip_reachability = Some(value.clone()),
            LsPrefixStmt::Tlv(tlv) => prefix.tlvs.push(tlv.clone()),
        }
    }
    prefix
}

fn node_stmts(node: &LsNodeBlock) -> Vec<LsNodeStmt> {
    let mut stmts = Vec::new();
    if let Some(asn) = node.as_number {
        stmts.push(LsNodeStmt::As(asn));
    }
    if let Some(id) = node.bgp_ls_id {
        stmts.push(LsNodeStmt::BgpLsId(id));
    }
    if let Some(area) = node.ospf_area_id {
        stmts.push(LsNodeStmt::OspfAreaId(area));
    }
    if let Some(id) = &node.igp_router_id {
        stmts.push(LsNodeStmt::IgpRouterId(id.clone()));
    }
    stmts.extend(node.tlvs.iter().cloned().map(LsNodeStmt::Tlv));
    stmts
}

fn link_stmts(link: &LsLinkBlock) -> Vec<LsLinkStmt> {
    let mut stmts = Vec::new();
    if let Some((local, remote)) = link.ids {
        stmts.push(LsLinkStmt::LocalId(local));
        stmts.push(LsLinkStmt::RemoteId(remote));
    }
    if let Some(addr) = link.ipv4_interface {
        stmts.push(LsLinkStmt::Ipv4Iface(addr));
    }
    if let Some(addr) = link.ipv4_neighbor {
        stmts.push(LsLinkStmt::Ipv4Neighbor(addr));
    }
    if let Some(addr) = link.ipv6_interface {
        stmts.push(LsLinkStmt::Ipv6Iface(addr));
    }
    if let Some(addr) = link.ipv6_neighbor {
        stmts.push(LsLinkStmt::Ipv6Neighbor(addr));
    }
    if !link.multi_topology_id.is_empty() {
        stmts.push(LsLinkStmt::MultiTopologyId(link.multi_topology_id.clone()));
    }
    stmts.extend(link.tlvs.iter().cloned().map(LsLinkStmt::Tlv));
    stmts
}

fn prefix_stmts(prefix: &LsPrefixBlock, v6: bool) -> Vec<LsPrefixStmt> {
    let mut stmts = Vec::new();
    if !prefix.multi_topology_id.is_empty() {
        stmts.push(LsPrefixStmt::MultiTopologyId(
            prefix.multi_topology_id.clone(),
        ));
    }
    if let Some(route_type) = prefix.ospf_route_type {
        stmts.push(LsPrefixStmt::OspfRouteType(route_type));
    }
    if let Some(bytes) = &prefix.ip_reachability {
        stmts.push(LsPrefixStmt::IpReachability(bytes.clone(), v6));
    }
    stmts.extend(prefix.tlvs.iter().cloned().map(LsPrefixStmt::Tlv));
    stmts
}

impl fmt::Display for OriginateLsBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header = format!("originate-ls {}", self.nlri_type.as_str());
        write_block(f, &header, &self.items)
    }
}

impl fmt::Display for OriginateLsStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OriginateLsStmt::Protocol(id) => {
                let protocol = LS_PROTOCOLS
                    .iter()
                    .find(|(known, _)| known == id)
                    .map_or_else(|| id.to_string(), |(_, name)| name.to_string());
                write!(f, "protocol {}", protocol)
            }
            OriginateLsStmt::Nexthop(addr) => write!(f, "nexthop {}", addr),
            OriginateLsStmt::LinkLocal(addr) => write!(f, "link-local {}", addr),
            OriginateLsStmt::LocalNode(items) => write_block(f, "local-node", items),
            OriginateLsStmt::RemoteNode(items) => write_block(f, "remote-node", items),
            OriginateLsStmt::Link(items) => write_block(f, "link", items),
            OriginateLsStmt::Prefix(items) => write_block(f, "prefix", items),
            OriginateLsStmt::Attribute(items) => write_block(f, "attribute", items),
        }
    }
}

impl fmt::Display for LsTlvEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tlv {} {}", self.tlv_type, format_hex(&self.value))
    }
}

impl fmt::Display for LsNodeStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LsNodeStmt::As(value) => write!(f, "as {}", value),
            LsNodeStmt::BgpLsId(value) => write!(f, "bgp-ls-id {}", value),
            LsNodeStmt::OspfAreaId(value) => write!(f, "ospf-area-id {}", value),
            LsNodeStmt::IgpRouterId(value) => write!(f, "igp-router-id {}", format_hex(value)),
            LsNodeStmt::Tlv(tlv) => write!(f, "{}", tlv),
        }
    }
}

impl fmt::Display for LsLinkStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LsLinkStmt::LocalId(value) => write!(f, "local-id {}", value),
            LsLinkStmt::RemoteId(value) => write!(f, "remote-id {}", value),
            LsLinkStmt::Ipv4Iface(addr) => write!(f, "ipv4-interface {}", addr),
            LsLinkStmt::Ipv4Neighbor(addr) => write!(f, "ipv4-neighbor {}", addr),
            LsLinkStmt::Ipv6Iface(addr) => write!(f, "ipv6-interface {}", addr),
            LsLinkStmt::Ipv6Neighbor(addr) => write!(f, "ipv6-neighbor {}", addr),
            LsLinkStmt::MultiTopologyId(ids) => {
                write!(f, "multi-topology-id {}", to_strings(ids).join(","))
            }
            LsLinkStmt::Tlv(tlv) => write!(f, "{}", tlv),
        }
    }
}

impl fmt::Display for LsPrefixStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LsPrefixStmt::MultiTopologyId(ids) => {
                write!(f, "multi-topology-id {}", to_strings(ids).join(","))
            }
            LsPrefixStmt::OspfRouteType(value) => write!(f, "ospf-route-type {}", value),
            LsPrefixStmt::IpReachability(bytes, v6) => {
                write!(f, "ip-reachability {}", format_reachability(bytes, *v6))
            }
            LsPrefixStmt::Tlv(tlv) => write!(f, "{}", tlv),
        }
    }
}

/// `0x` and lowercase hex digits.
pub(super) fn format_hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{:02x}", byte)).collect();
    format!("0x{}", digits)
}

pub(super) fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let digits = text.strip_prefix("0x")?;
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    (0..digits.len())
        .step_by(2)
        .map(|idx| u8::from_str_radix(digits.get(idx..idx + 2)?, 16).ok())
        .collect()
}

/// An IEEE float as a decimal, or its bits in hex when the decimal doesn't
/// parse back to the same bits.
fn format_float(bits: u32) -> String {
    let text = f32::from_bits(bits).to_string();
    match text.parse::<f32>() {
        Ok(value) if value.to_bits() == bits => text,
        _ => format!("0x{:08x}", bits),
    }
}

fn parse_float(text: &str) -> Option<u32> {
    match text.strip_prefix("0x") {
        Some(digits) => u32::from_str_radix(digits, 16).ok(),
        None => text.parse::<f32>().ok().map(f32::to_bits),
    }
}

/// IP Reachability Information as `<addr>/<len>`, or hex when the bytes
/// aren't a prefix of that family.
fn format_reachability(bytes: &[u8], v6: bool) -> String {
    let max_len = if v6 { 128 } else { 32 };
    let Some((&len, prefix)) = bytes.split_first() else {
        return format_hex(bytes);
    };
    if len > max_len || prefix.len() != (len as usize).div_ceil(8) {
        return format_hex(bytes);
    }
    let mut octets = [0u8; 16];
    octets[..prefix.len()].copy_from_slice(prefix);
    if v6 {
        format!("{}/{}", Ipv6Addr::from(octets), len)
    } else {
        let addr = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        format!("{}/{}", addr, len)
    }
}

fn parse_reachability(text: &str) -> Option<Vec<u8>> {
    if text.starts_with("0x") {
        return parse_hex(text);
    }
    let (addr, len) = text.split_once('/')?;
    let len: u8 = len.parse().ok()?;
    let (octets, max_len) = match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(addr) => (addr.octets().to_vec(), 32),
        IpAddr::V6(addr) => (addr.octets().to_vec(), 128),
    };
    if len > max_len {
        return None;
    }
    let mut bytes = vec![len];
    bytes.extend_from_slice(&octets[..(len as usize).div_ceil(8)]);
    Some(bytes)
}

/// The rest of a `tlv <type> <hex>` line.
fn parse_tlv_line(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<LsTlvEntry, ParseError> {
    let tlv_type = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "tlv requires a type and a value"))?
        .0;
    let tlv_type = tlv_type
        .parse()
        .map_err(|_| parse_err(line, format!("invalid tlv type '{}'", tlv_type)))?;
    let value = parse_line_value("tlv", line, tokens, pos, parse_hex)?;
    Ok(LsTlvEntry { tlv_type, value })
}

/// Consume the body of an `originate-ls <type> { ... }` block after its
/// opening brace.
pub(super) fn parse_originate_ls_block(
    kind: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<OriginateLsBlock, ParseError> {
    let nlri_type = match kind {
        "node" => LsNlriKind::Node,
        "link" => LsNlriKind::Link,
        "prefix-v4" => LsNlriKind::PrefixV4,
        "prefix-v6" => LsNlriKind::PrefixV6,
        _ => {
            return Err(parse_err(
                line,
                format!(
                    "originate-ls type must be node, link, prefix-v4 or prefix-v6, got '{}'",
                    kind
                ),
            ))
        }
    };
    let is_link = nlri_type == LsNlriKind::Link;
    let is_prefix = matches!(nlri_type, LsNlriKind::PrefixV4 | LsNlriKind::PrefixV6);
    let v6 = nlri_type == LsNlriKind::PrefixV6;
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "originate-ls", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        let sub_block = |tokens: &[Token], pos: &mut usize, allowed: bool| {
            if !allowed {
                return Err(parse_err(
                    line,
                    format!("'{}' is not allowed in originate-ls {}", key, kind),
                ));
            }
            open_block(tokens, pos)
        };
        let stmt = match key {
            "protocol" => {
                OriginateLsStmt::Protocol(parse_line_value(key, line, tokens, pos, |value| {
                    LS_PROTOCOLS
                        .iter()
                        .find(|(_, name)| *name == value)
                        .map(|(id, _)| *id)
                        .or_else(|| value.parse().ok())
                })?)
            }
            "nexthop" => OriginateLsStmt::Nexthop(parse_line_from_str(key, line, tokens, pos)?),
            "link-local" => {
                OriginateLsStmt::LinkLocal(parse_line_from_str(key, line, tokens, pos)?)
            }
            "local-node" => {
                sub_block(tokens, pos, true)?;
                OriginateLsStmt::LocalNode(parse_ls_node_block(key, tokens, pos)?)
            }
            "remote-node" => {
                sub_block(tokens, pos, is_link)?;
                OriginateLsStmt::RemoteNode(parse_ls_node_block(key, tokens, pos)?)
            }
            "link" => {
                sub_block(tokens, pos, is_link)?;
                OriginateLsStmt::Link(parse_ls_link_block(tokens, pos)?)
            }
            "prefix" => {
                sub_block(tokens, pos, is_prefix)?;
                OriginateLsStmt::Prefix(parse_ls_prefix_block(v6, tokens, pos)?)
            }
            "attribute" => {
                sub_block(tokens, pos, true)?;
                OriginateLsStmt::Attribute(parse_items(
                    tokens,
                    pos,
                    "attribute",
                    parse_ls_attribute,
                )?)
            }
            _ => {
                return Err(parse_err(
                    line,
                    format!("unknown originate-ls directive '{}'", key),
                ))
            }
        };
        Ok(stmt)
    })?;
    if !seen.iter().any(|key| key == "protocol") {
        return Err(parse_err(line, "originate-ls requires a protocol"));
    }
    Ok(OriginateLsBlock { nlri_type, items })
}

fn parse_ls_node_block(
    block: &str,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<LsNodeStmt>>, ParseError> {
    let mut seen = Vec::new();
    parse_items(tokens, pos, block, |key, line, tokens, pos| {
        if key == "tlv" {
            return Ok(LsNodeStmt::Tlv(parse_tlv_line(line, tokens, pos)?));
        }
        check_once(&mut seen, key, line)?;
        Ok(match key {
            "as" => LsNodeStmt::As(parse_line_from_str(key, line, tokens, pos)?),
            "bgp-ls-id" => LsNodeStmt::BgpLsId(parse_line_from_str(key, line, tokens, pos)?),
            "ospf-area-id" => LsNodeStmt::OspfAreaId(parse_line_from_str(key, line, tokens, pos)?),
            "igp-router-id" => {
                LsNodeStmt::IgpRouterId(parse_line_value(key, line, tokens, pos, parse_hex)?)
            }
            _ => {
                return Err(parse_err(
                    line,
                    format!("unknown {} directive '{}'", block, key),
                ))
            }
        })
    })
}

fn parse_ls_link_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<LsLinkStmt>>, ParseError> {
    let mut seen = Vec::new();
    let mut ids_line = 0;
    let items = parse_items(tokens, pos, "link", |key, line, tokens, pos| {
        if key == "tlv" {
            return Ok(LsLinkStmt::Tlv(parse_tlv_line(line, tokens, pos)?));
        }
        check_once(&mut seen, key, line)?;
        Ok(match key {
            "local-id" => {
                ids_line = line;
                LsLinkStmt::LocalId(parse_line_from_str(key, line, tokens, pos)?)
            }
            "remote-id" => {
                ids_line = line;
                LsLinkStmt::RemoteId(parse_line_from_str(key, line, tokens, pos)?)
            }
            "ipv4-interface" => LsLinkStmt::Ipv4Iface(parse_line_from_str(key, line, tokens, pos)?),
            "ipv4-neighbor" => {
                LsLinkStmt::Ipv4Neighbor(parse_line_from_str(key, line, tokens, pos)?)
            }
            "ipv6-interface" => LsLinkStmt::Ipv6Iface(parse_line_from_str(key, line, tokens, pos)?),
            "ipv6-neighbor" => {
                LsLinkStmt::Ipv6Neighbor(parse_line_from_str(key, line, tokens, pos)?)
            }
            "multi-topology-id" => LsLinkStmt::MultiTopologyId(parse_line_value(
                key,
                line,
                tokens,
                pos,
                parse_number_list,
            )?),
            _ => return Err(parse_err(line, format!("unknown link directive '{}'", key))),
        })
    })?;
    let has = |key: &str| seen.iter().any(|other| other == key);
    if has("local-id") != has("remote-id") {
        return Err(parse_err(
            ids_line,
            "local-id and remote-id must be set together",
        ));
    }
    Ok(items)
}

fn parse_ls_prefix_block(
    v6: bool,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<LsPrefixStmt>>, ParseError> {
    let mut seen = Vec::new();
    parse_items(tokens, pos, "prefix", |key, line, tokens, pos| {
        if key == "tlv" {
            return Ok(LsPrefixStmt::Tlv(parse_tlv_line(line, tokens, pos)?));
        }
        check_once(&mut seen, key, line)?;
        Ok(match key {
            "multi-topology-id" => LsPrefixStmt::MultiTopologyId(parse_line_value(
                key,
                line,
                tokens,
                pos,
                parse_number_list,
            )?),
            "ospf-route-type" => {
                LsPrefixStmt::OspfRouteType(parse_line_from_str(key, line, tokens, pos)?)
            }
            "ip-reachability" => LsPrefixStmt::IpReachability(
                parse_line_value(key, line, tokens, pos, parse_reachability)?,
                v6,
            ),
            _ => {
                return Err(parse_err(
                    line,
                    format!("unknown prefix directive '{}'", key),
                ))
            }
        })
    })
}

/// A line of an `attribute { ... }` block. A TLV can repeat.
fn parse_ls_attribute(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<LsAttrItem, ParseError> {
    let value = |parse: fn(&str) -> Option<LsAttrItem>, tokens: &[Token], pos: &mut usize| {
        parse_line_value(key, line, tokens, pos, parse)
    };
    let item = match key {
        "node-flags" => value(
            |val| val.parse().ok().map(LsAttrItem::NodeFlags),
            tokens,
            pos,
        )?,
        "node-opaque" => value(
            |val| parse_hex(val).map(LsAttrItem::NodeOpaque),
            tokens,
            pos,
        )?,
        "node-name" => value(
            |val| Some(LsAttrItem::NodeName(val.to_string())),
            tokens,
            pos,
        )?,
        "isis-area-id" => value(
            |val| parse_hex(val).map(LsAttrItem::IsisAreaId),
            tokens,
            pos,
        )?,
        "local-ipv4-router-id" => value(
            |val| val.parse().ok().map(LsAttrItem::LocalIpv4RouterId),
            tokens,
            pos,
        )?,
        "local-ipv6-router-id" => value(
            |val| val.parse().ok().map(LsAttrItem::LocalIpv6RouterId),
            tokens,
            pos,
        )?,
        "remote-ipv4-router-id" => value(
            |val| val.parse().ok().map(LsAttrItem::RemoteIpv4RouterId),
            tokens,
            pos,
        )?,
        "remote-ipv6-router-id" => value(
            |val| val.parse().ok().map(LsAttrItem::RemoteIpv6RouterId),
            tokens,
            pos,
        )?,
        "admin-group" => value(
            |val| val.parse().ok().map(LsAttrItem::AdminGroup),
            tokens,
            pos,
        )?,
        "max-bandwidth" => value(
            |val| parse_float(val).map(LsAttrItem::MaxBandwidth),
            tokens,
            pos,
        )?,
        "max-reservable-bandwidth" => value(
            |val| parse_float(val).map(LsAttrItem::MaxReservableBandwidth),
            tokens,
            pos,
        )?,
        "unreserved-bandwidth" => value(
            |val| {
                let bandwidths = parse_list(val, parse_float)?;
                bandwidths
                    .try_into()
                    .ok()
                    .map(LsAttrItem::UnreservedBandwidth)
            },
            tokens,
            pos,
        )?,
        "te-default-metric" => value(
            |val| val.parse().ok().map(LsAttrItem::TeDefaultMetric),
            tokens,
            pos,
        )?,
        "link-protection" => value(
            |val| val.parse().ok().map(LsAttrItem::LinkProtection),
            tokens,
            pos,
        )?,
        "mpls-protocol-mask" => value(
            |val| val.parse().ok().map(LsAttrItem::MplsProtocolMask),
            tokens,
            pos,
        )?,
        "igp-metric" => value(
            |val| {
                let metric: u32 = val.parse().ok()?;
                (metric < 1 << 24).then_some(LsAttrItem::IgpMetric(metric))
            },
            tokens,
            pos,
        )?,
        "srlg" => value(
            |val| parse_number_list(val).map(LsAttrItem::Srlg),
            tokens,
            pos,
        )?,
        "link-opaque" => value(
            |val| parse_hex(val).map(LsAttrItem::LinkOpaque),
            tokens,
            pos,
        )?,
        "link-name" => value(
            |val| Some(LsAttrItem::LinkName(val.to_string())),
            tokens,
            pos,
        )?,
        "igp-flags" => value(
            |val| val.parse().ok().map(LsAttrItem::IgpFlags),
            tokens,
            pos,
        )?,
        "route-tag" => value(
            |val| parse_number_list(val).map(LsAttrItem::RouteTag),
            tokens,
            pos,
        )?,
        "extended-route-tag" => value(
            |val| parse_number_list(val).map(LsAttrItem::ExtendedRouteTag),
            tokens,
            pos,
        )?,
        "prefix-metric" => value(
            |val| val.parse().ok().map(LsAttrItem::PrefixMetric),
            tokens,
            pos,
        )?,
        "ospf-forwarding-address" => value(
            |val| val.parse().ok().map(LsAttrItem::OspfForwardingAddress),
            tokens,
            pos,
        )?,
        "prefix-opaque" => value(
            |val| parse_hex(val).map(LsAttrItem::PrefixOpaque),
            tokens,
            pos,
        )?,
        "tlv" => LsAttrItem::Tlv(parse_tlv_line(line, tokens, pos)?),
        _ => {
            return Err(parse_err(
                line,
                format!("unknown attribute directive '{}'", key),
            ))
        }
    };

    Ok(item)
}

/// A config with an `originate-ls` block of each type and every keyword.
#[cfg(test)]
pub(crate) const ORIGINATE_LS_EXAMPLE: &str = "\
service bgp {
  asn 1
  router-id 1.1.1.1

  originate-ls node {
    protocol isis-l2
    nexthop 10.0.0.1
    local-node {
      as 65001
      bgp-ls-id 7
      ospf-area-id 0
      igp-router-id 0x0a000001
      tlv 600 0x01
    }
    attribute {
      node-flags 128
      node-opaque 0x0102
      node-name \"core 1\"
      isis-area-id 0x490001
      local-ipv4-router-id 1.1.1.1
      local-ipv6-router-id 2001:db8::1
      tlv 1099 0x
    }
  }

  originate-ls link {
    protocol ospfv2
    nexthop 2001:db8::1
    link-local fe80::1
    local-node {
      igp-router-id 0x0a000001
    }
    remote-node {
      igp-router-id 0x0a000002
    }
    link {
      local-id 1
      remote-id 2
      ipv4-interface 10.0.0.1
      ipv4-neighbor 10.0.0.2
      ipv6-interface 2001:db8::1
      ipv6-neighbor 2001:db8::2
      multi-topology-id 0,2
      tlv 300 0xff
    }
    attribute {
      remote-ipv4-router-id 2.2.2.2
      remote-ipv6-router-id 2001:db8::2
      admin-group 3
      max-bandwidth 125000000
      max-reservable-bandwidth 0x7fc00001
      unreserved-bandwidth 1,2,3,4,5,6,7,0.5
      te-default-metric 20
      link-protection 4
      mpls-protocol-mask 192
      igp-metric 10
      srlg 1,2
      link-opaque 0xab
      link-name eth0
    }
  }

  originate-ls prefix-v4 {
    protocol 200
    local-node {
      as 65001
    }
    prefix {
      multi-topology-id 2
      ospf-route-type 1
      ip-reachability 10.1.0.0/16
      tlv 400 0x00
    }
    attribute {
      igp-flags 1
      route-tag 10,20
      extended-route-tag 30
      prefix-metric 5
      ospf-forwarding-address 10.0.0.9
      prefix-opaque 0x
    }
  }

  originate-ls prefix-v6 {
    protocol direct
    prefix {
      ip-reachability 2001:db8:1::/48
    }
    attribute {
    }
  }

  originate-ls prefix-v4 {
    protocol static
    prefix {
      ip-reachability 0x2101
    }
  }
}";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::lang::parse;

    #[test]
    fn test_originate_ls_round_trip() {
        let input = ORIGINATE_LS_EXAMPLE;
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.originate_ls().count(), 5);
        let link = body.originate_ls().nth(1).unwrap().route();
        assert_eq!(link.link.ids, Some((1, 2)));
        assert_eq!(link.link_local, Some("fe80::1".parse().unwrap()));
        assert_eq!(
            body.originate_ls()
                .nth(2)
                .unwrap()
                .route()
                .prefix
                .ip_reachability,
            Some(vec![16, 10, 1])
        );
        assert_eq!(
            body.originate_ls().nth(3).unwrap().route().attribute,
            Some(vec![])
        );
        assert_eq!(body.to_string(), input);
    }

    #[test]
    fn test_parse_originate_ls_bad() {
        let cases = [
            ("originate-ls router {\n protocol static\n}", "originate-ls type must be"),
            ("originate-ls node {\n}", "requires a protocol"),
            ("originate-ls node {\n protocol rip\n}", "invalid protocol 'rip'"),
            ("originate-ls node {\n protocol static\n protocol static\n}", "duplicate 'protocol'"),
            ("originate-ls node {\n protocol static\n color 1\n}", "unknown originate-ls directive"),
            ("originate-ls node {\n protocol static\n link {\n }\n}", "'link' is not allowed in originate-ls node"),
            ("originate-ls link {\n protocol static\n prefix {\n }\n}", "'prefix' is not allowed"),
            ("originate-ls node {\n protocol static\n local-node {\n as x\n }\n}", "invalid as 'x'"),
            ("originate-ls node {\n protocol static\n local-node {\n igp-router-id 0a00\n }\n}", "invalid igp-router-id"),
            ("originate-ls node {\n protocol static\n local-node {\n igp-router-id 0x0a0\n }\n}", "invalid igp-router-id"),
            ("originate-ls node {\n protocol static\n local-node {\n tlv x 0x00\n }\n}", "invalid tlv type"),
            ("originate-ls link {\n protocol static\n link {\n local-id 1\n }\n}", "must be set together"),
            ("originate-ls prefix-v4 {\n protocol static\n prefix {\n ip-reachability 10.0.0.0/33\n }\n}", "invalid ip-reachability"),
            ("originate-ls node {\n protocol static\n attribute {\n igp-metric 16777216\n }\n}", "invalid igp-metric"),
            ("originate-ls node {\n protocol static\n attribute {\n unreserved-bandwidth 1,2\n }\n}", "invalid unreserved-bandwidth"),
            ("originate-ls node {\n protocol static\n attribute {\n srlg 1,x\n }\n}", "invalid srlg"),
            ("originate-ls node {\n protocol static\n attribute {\n color 1\n }\n}", "unknown attribute directive"),
        ];
        for (block, want) in cases {
            let input = format!("service bgp {{\n asn 1\n router-id 1.1.1.1\n {}\n}}", block);
            let err = parse(&input).unwrap_err();
            assert!(err.message.contains(want), "{}: {}", block, err.message);
        }
    }
}
