// Copyright 2025 bgpgg Authors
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

//! Builders for raw BGP messages, valid or malformed.

use ggrt::bgp::wire::mp::{Afi, Safi};
use ggrt::bgp::wire::msg::{MessageType, BGP_MARKER};
use ggrt::bgp::wire::msg_update::{attr_flags, attr_type_code, Origin as MsgOrigin};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// Build raw BGP message from components
pub fn build_raw_message(
    marker: [u8; 16],
    length_override: Option<u16>,
    msg_type: u8,
    body: &[u8],
) -> Vec<u8> {
    let mut msg = marker.to_vec();
    msg.extend_from_slice(&[0x00, 0x00]); // Placeholder for length
    msg.push(msg_type);
    msg.extend_from_slice(body);

    // Fix the length field (unless overridden)
    let len = length_override.unwrap_or(msg.len() as u16);
    msg[16] = (len >> 8) as u8;
    msg[17] = (len & 0xff) as u8;

    msg
}

// Build a raw update message.
pub fn build_raw_update(
    withdrawn: &[u8],
    attrs: &[&[u8]],
    nlri: &[u8],
    total_attr_len_override: Option<u16>,
) -> Vec<u8> {
    let mut body = Vec::new();

    // Withdrawn routes
    body.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    body.extend_from_slice(withdrawn);

    // Total path attributes length - use override if provided, else calculate correctly
    let total_attr_len = total_attr_len_override
        .unwrap_or_else(|| attrs.iter().map(|a| a.len()).sum::<usize>() as u16);
    body.extend_from_slice(&total_attr_len.to_be_bytes());

    // Path attributes
    for attr in attrs {
        body.extend_from_slice(attr);
    }

    // NLRI
    body.extend_from_slice(nlri);

    build_raw_message(BGP_MARKER, None, MessageType::Update.as_u8(), &body)
}

/// MP_REACH_NLRI for IPv6 Unicast with a 16-byte next hop.
pub fn attr_mp_reach_ipv6(nh: Ipv6Addr, nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&2u16.to_be_bytes()); // AFI = IPv6
    value.push(1); // SAFI = Unicast
    value.push(16); // Next hop length
    value.extend_from_slice(&nh.octets());
    value.push(0); // Reserved
    value.extend_from_slice(nlri);
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MP_REACH_NLRI,
        value.len() as u8,
        &value,
    )
}

/// A prefix in NLRI encoding, with an ADD-PATH path ID if given.
pub fn nlri(prefix: &str, path_id: Option<u32>) -> Vec<u8> {
    let (addr, len) = prefix.split_once('/').unwrap();
    let len: u8 = len.parse().unwrap();
    let octets = match addr.parse::<IpAddr>().unwrap() {
        IpAddr::V4(addr) => addr.octets().to_vec(),
        IpAddr::V6(addr) => addr.octets().to_vec(),
    };
    let mut bytes = path_id
        .map(|id| id.to_be_bytes().to_vec())
        .unwrap_or_default();
    bytes.push(len);
    bytes.extend_from_slice(&octets[..len.div_ceil(8) as usize]);
    bytes
}

/// MP_UNREACH_NLRI withdrawing `nlri` from the given family.
pub fn mp_unreach(afi: Afi, safi: Safi, nlri: &[u8]) -> Vec<u8> {
    let mut value = (afi as u16).to_be_bytes().to_vec();
    value.push(safi as u8);
    value.extend_from_slice(nlri);
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MP_UNREACH_NLRI,
        value.len() as u8,
        &value,
    )
}

/// MP_REACH_NLRI announcing `nlri` in the given family, next hop 10.0.0.1
/// or 2001:db8::1.
pub fn mp_reach(afi: Afi, safi: Safi, nlri: &[u8]) -> Vec<u8> {
    let nh = match afi {
        Afi::Ipv6 => "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
        _ => Ipv4Addr::new(10, 0, 0, 1).octets().to_vec(),
    };
    let mut value = (afi as u16).to_be_bytes().to_vec();
    value.push(safi as u8);
    value.push(nh.len() as u8);
    value.extend_from_slice(&nh);
    value.push(0); // Reserved
    value.extend_from_slice(nlri);
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MP_REACH_NLRI,
        value.len() as u8,
        &value,
    )
}

/// UPDATE withdrawing `prefix` from the given family.
pub fn withdraw(afi: Afi, safi: Safi, prefix: &str, path_id: Option<u32>) -> Vec<u8> {
    let mp_unreach = mp_unreach(afi, safi, &nlri(prefix, path_id));
    build_raw_update(&[], &[&mp_unreach], &[], None)
}

/// Build raw MP_REACH_NLRI attribute with 32-byte IPv6 next-hop (global + link-local).
pub fn attr_mp_reach_ipv6_with_link_local(
    global: Ipv6Addr,
    link_local: Ipv6Addr,
    prefix_len: u8,
    prefix_bytes: &[u8],
) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&2u16.to_be_bytes()); // AFI = IPv6
    value.push(1); // SAFI = Unicast
    value.push(32); // Next hop length = 32 (global + link-local)
    value.extend_from_slice(&global.octets());
    value.extend_from_slice(&link_local.octets());
    value.push(0); // Reserved
    value.push(prefix_len);
    value.extend_from_slice(prefix_bytes);

    // Flags: Optional, non-transitive, extended-length not needed for small payloads
    let mut attr = vec![
        attr_flags::OPTIONAL,
        attr_type_code::MP_REACH_NLRI,
        value.len() as u8,
    ];
    attr.extend_from_slice(&value);
    attr
}

// Build raw attribute bytes
pub fn build_attr_bytes(flags: u8, attr_type: u8, length: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![flags, attr_type, length];
    bytes.extend_from_slice(value);
    bytes
}

pub fn attr_origin_igp() -> Vec<u8> {
    build_attr_bytes(
        attr_flags::TRANSITIVE,
        attr_type_code::ORIGIN,
        1,
        &[MsgOrigin::IGP as u8],
    )
}

pub fn attr_as_path_empty() -> Vec<u8> {
    build_attr_bytes(attr_flags::TRANSITIVE, attr_type_code::AS_PATH, 0, &[])
}

pub fn attr_nh(ip: Ipv4Addr) -> Vec<u8> {
    let octets = ip.octets();
    build_attr_bytes(attr_flags::TRANSITIVE, attr_type_code::NEXT_HOP, 4, &octets)
}

pub fn attr_med(value: u32) -> Vec<u8> {
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MULTI_EXIT_DISC,
        4,
        &value.to_be_bytes(),
    )
}

pub fn attr_local_pref(value: u32) -> Vec<u8> {
    build_attr_bytes(
        attr_flags::TRANSITIVE,
        attr_type_code::LOCAL_PREF,
        4,
        &value.to_be_bytes(),
    )
}

/// Build AGGREGATOR attribute with 4-byte ASN encoding (RFC 6793)
pub fn attr_aggregator(asn: u32, ip: Ipv4Addr) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&asn.to_be_bytes());
    value.extend_from_slice(&ip.octets());
    build_attr_bytes(
        attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        attr_type_code::AGGREGATOR,
        8,
        &value,
    )
}

pub fn attr_originator_id(ip: Ipv4Addr) -> Vec<u8> {
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::ORIGINATOR_ID,
        4,
        &ip.octets(),
    )
}

pub fn attr_cluster_list(ids: &[Ipv4Addr]) -> Vec<u8> {
    let mut value = Vec::new();
    for id in ids {
        value.extend_from_slice(&id.octets());
    }
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::CLUSTER_LIST,
        value.len() as u8,
        &value,
    )
}

/// Build AS_PATH attribute with 2-byte ASN encoding (legacy/OLD speaker)
pub fn attr_as_path_2byte(asns: Vec<u16>) -> Vec<u8> {
    let mut value = Vec::new();
    value.push(2); // AS_SEQUENCE
    value.push(asns.len() as u8);
    for asn in asns {
        value.extend_from_slice(&asn.to_be_bytes());
    }
    build_attr_bytes(
        attr_flags::TRANSITIVE,
        attr_type_code::AS_PATH,
        value.len() as u8,
        &value,
    )
}

/// Build AS_PATH attribute with 4-byte ASN encoding (RFC 6793)
pub fn attr_as_path_4byte(asns: Vec<u32>) -> Vec<u8> {
    let mut value = Vec::new();
    value.push(2); // AS_SEQUENCE
    value.push(asns.len() as u8);
    for asn in asns {
        value.extend_from_slice(&asn.to_be_bytes());
    }
    build_attr_bytes(
        attr_flags::TRANSITIVE,
        attr_type_code::AS_PATH,
        value.len() as u8,
        &value,
    )
}

pub fn attr_comms(comms: &[u32]) -> Vec<u8> {
    let mut value = Vec::new();
    for &comm in comms {
        value.extend_from_slice(&comm.to_be_bytes());
    }
    build_attr_bytes(
        attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        attr_type_code::COMMUNITIES,
        value.len() as u8,
        &value,
    )
}

/// Build a minimal eBGP UPDATE with the given communities and NLRI prefix.
/// `from_asn` is 2-byte encoded.
pub fn build_ebgp_update_with_comms(
    from_asn: u16,
    nh: Ipv4Addr,
    comms: &[u32],
    nlri: &[u8],
) -> Vec<u8> {
    let mut attrs: Vec<Vec<u8>> = vec![
        attr_origin_igp(),
        attr_as_path_2byte(vec![from_asn]),
        attr_nh(nh),
    ];
    if !comms.is_empty() {
        attrs.push(attr_comms(comms));
    }
    let attr_refs: Vec<&[u8]> = attrs.iter().map(|a| a.as_slice()).collect();
    build_raw_update(&[], &attr_refs, nlri, None)
}

/// Build capability 65 (4-byte ASN support) for use with build_raw_open
pub fn build_capability_4byte_asn(asn: u32) -> Vec<u8> {
    let mut cap = vec![65u8, 4u8]; // Type 65, Length 4
    cap.extend_from_slice(&asn.to_be_bytes());
    cap
}

/// Optional parameters for building raw OPEN messages
#[derive(Default)]
pub struct RawOpenOptions {
    pub version_override: Option<u8>,
    pub marker_override: Option<[u8; 16]>,
    pub length_override: Option<u16>,
    pub msg_type_override: Option<u8>,
    pub capabilities: Option<Vec<Vec<u8>>>,
    /// Use the RFC 9072 extended Optional Parameters format.
    pub extended_params: bool,
}

// Build raw OPEN message with optional custom version, marker, length, message type, and capabilities
pub fn build_raw_open(
    asn: u16,
    hold_time: u16,
    router_id: u32,
    options: RawOpenOptions,
) -> Vec<u8> {
    let version = options.version_override.unwrap_or(4);
    let marker = options.marker_override.unwrap_or(BGP_MARKER);
    let msg_type = options
        .msg_type_override
        .unwrap_or(MessageType::Open.as_u8());

    let mut body = Vec::new();
    body.push(version);
    body.extend_from_slice(&asn.to_be_bytes());
    body.extend_from_slice(&hold_time.to_be_bytes());
    body.extend_from_slice(&router_id.to_be_bytes());

    // Build optional parameters for capabilities
    if let Some(caps) = options.capabilities {
        let mut opt_params = Vec::new();
        for cap in caps {
            // Optional parameter type 2 = Capabilities
            opt_params.push(2u8);
            if options.extended_params {
                opt_params.extend_from_slice(&(cap.len() as u16).to_be_bytes());
            } else {
                opt_params.push(cap.len() as u8);
            }
            opt_params.extend_from_slice(&cap);
        }
        if options.extended_params {
            body.extend_from_slice(&[255, 255]);
            body.extend_from_slice(&(opt_params.len() as u16).to_be_bytes());
        } else {
            body.push(opt_params.len() as u8); // Optional parameters length
        }
        body.extend_from_slice(&opt_params);
    } else {
        body.push(0); // Optional parameters length = 0
    }

    build_raw_message(marker, options.length_override, msg_type, &body)
}

// Build raw KEEPALIVE message with optional custom length
pub fn build_raw_keepalive(length_override: Option<u16>) -> Vec<u8> {
    let body = Vec::new(); // KEEPALIVE has no body
    build_raw_message(
        BGP_MARKER,
        length_override,
        MessageType::Keepalive.as_u8(),
        &body,
    )
}

// Build raw NOTIFICATION message with optional custom length
pub fn build_raw_notification(
    error_code: u8,
    error_subcode: u8,
    data: &[u8],
    length_override: Option<u16>,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(error_code);
    body.push(error_subcode);
    body.extend_from_slice(data);

    build_raw_message(
        BGP_MARKER,
        length_override,
        MessageType::Notification.as_u8(),
        &body,
    )
}

/// Build GR capability bytes for OPEN message
/// RFC 4724: Restart Flags (4 bits) + Restart Time (12 bits) + AFI/SAFI tuples
pub fn build_gr_capability(restart_time_secs: u16, restart_flag: bool) -> Vec<u8> {
    build_gr_capability_with_fbit(restart_time_secs, restart_flag, true)
}

/// Build GR capability bytes with configurable F-bit (forwarding state)
/// restart_flag: R-bit - indicates speaker is restarting
/// forwarding_flag: F-bit - indicates forwarding state was preserved
pub fn build_gr_capability_with_fbit(
    restart_time_secs: u16,
    restart_flag: bool,
    forwarding_flag: bool,
) -> Vec<u8> {
    let mut cap = vec![64u8]; // Capability code 64 = Graceful Restart
    cap.push(6); // Length: 2 (flags+time) + 4 (one AFI/SAFI tuple)

    // Restart Flags (high 4 bits) + Restart Time (low 12 bits)
    let flags_and_time = if restart_flag {
        0x8000 | (restart_time_secs & 0x0FFF) // R flag = bit 15
    } else {
        restart_time_secs & 0x0FFF
    };
    cap.extend_from_slice(&flags_and_time.to_be_bytes());

    // AFI/SAFI tuple: IPv4 Unicast
    cap.push(0); // AFI high byte
    cap.push(1); // AFI low byte (IPv4)
    cap.push(1); // SAFI (Unicast)
    cap.push(if forwarding_flag { 0x80 } else { 0x00 }); // F-bit

    cap
}

/// Build Multiprotocol Extensions capability (RFC 4760) for IPv4 Unicast
pub fn build_multiprotocol_capability_ipv4_unicast() -> Vec<u8> {
    vec![
        1, // Capability code 1 = Multiprotocol Extensions
        4, // Length: 4 bytes
        0, 1, // AFI = 1 (IPv4)
        0, // Reserved
        1, // SAFI = 1 (Unicast)
    ]
}

/// Build Multiprotocol Extensions capability (RFC 4760) for IPv6 Unicast
pub fn build_multiprotocol_capability_ipv6_unicast() -> Vec<u8> {
    vec![
        1, // Capability code 1 = Multiprotocol Extensions
        4, // Length: 4 bytes
        0, 2, // AFI = 2 (IPv6)
        0, // Reserved
        1, // SAFI = 1 (Unicast)
    ]
}

/// Build ADD-PATH capability (RFC 7911) for IPv4 Unicast, send+receive
pub fn build_addpath_capability_ipv4_unicast() -> Vec<u8> {
    vec![
        69, // Capability code 69 = ADD-PATH
        4,  // Length: 4 bytes
        0, 1, // AFI = 1 (IPv4)
        1, // SAFI = 1 (Unicast)
        3, // Send + Receive
    ]
}

/// Build ADD-PATH capability (RFC 7911) for IPv6 Unicast, send+receive
pub fn build_addpath_capability_ipv6_unicast() -> Vec<u8> {
    vec![
        69, // Capability code 69 = ADD-PATH
        4,  // Length: 4 bytes
        0, 2, // AFI = 2 (IPv6)
        1, // SAFI = 1 (Unicast)
        3, // Send + Receive
    ]
}

/// Build LLGR capability bytes (RFC 9494) for IPv4 Unicast
/// f_bit: forwarding state preserved
/// stale_time_secs: 24-bit LLST value
pub fn build_llgr_capability(f_bit: bool, stale_time_secs: u32) -> Vec<u8> {
    let mut cap = vec![71u8]; // Capability code 71 = LLGR
    cap.push(7); // Length: 7 bytes (one AFI/SAFI tuple)

    // AFI/SAFI tuple: IPv4 Unicast
    cap.push(0); // AFI high byte
    cap.push(1); // AFI low byte (IPv4)
    cap.push(1); // SAFI (Unicast)
    cap.push(if f_bit { 0x80 } else { 0x00 }); // Flags (F-bit)

    // Stale time: 3 bytes big-endian
    cap.push((stale_time_secs >> 16) as u8);
    cap.push((stale_time_secs >> 8) as u8);
    cap.push(stale_time_secs as u8);

    cap
}

/// Build Enhanced Route Refresh capability (RFC 7313, code 70, zero-length)
pub fn build_enhanced_route_refresh_capability() -> Vec<u8> {
    vec![70, 0] // Capability code 70, Length 0
}

/// Build a raw ROUTE-REFRESH message with the given AFI, subtype, and SAFI
pub fn build_raw_route_refresh(afi: u16, subtype: u8, safi: u8) -> Vec<u8> {
    let mut msg = Vec::with_capacity(23);
    msg.extend_from_slice(&[0xff; 16]); // Marker
    msg.extend_from_slice(&23u16.to_be_bytes()); // Length
    msg.push(5); // Type: ROUTE_REFRESH
    msg.extend_from_slice(&afi.to_be_bytes()); // AFI
    msg.push(subtype); // Subtype
    msg.push(safi); // SAFI
    msg
}
