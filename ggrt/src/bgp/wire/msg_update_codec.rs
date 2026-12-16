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

use super::comm::Community;
use super::ls_attr::parse_ls_attr;
use super::mp::{Afi, AfiSafi, Safi};
use super::msg::MessageFormat;
use super::msg_notification::{BgpError, UpdateMessageError};
use super::msg_update_as_path::{
    read_attr_aggregator, read_attr_as4_aggregator, read_attr_as4_path, read_attr_as_path,
};
use super::msg_update_mp::{
    read_attr_mp_reach_nlri, read_attr_mp_unreach_nlri, valid_mp_nh, validate_nlri_afi,
    write_attr_mp_reach_nlri, write_attr_mp_unreach_nlri,
};
use super::msg_update_types::{
    attr_type_code, malformed_attr_action, AttrType, LargeCommunity, NextHopAddr, Nlri, Origin,
    PathAttrError, PathAttrFlag, PathAttrValue, PathAttribute,
};
use super::reader::{exact, ByteReader, Truncated, WrongLength};
use super::tunnel::TunnelEncap;
use super::utils::{is_valid_unicast_ipv4, ParserError};
use crate::bgp::log::{debug, warn};
use crate::conf::bgp::Asn;
use crate::net::IpNetwork;
use std::collections::HashSet;
use std::net::Ipv4Addr;

pub(super) fn validate_attribute_flags(
    flags: u8,
    attr_type: &AttrType,
    attr_type_code: u8,
    attr_len: u16,
) -> Result<(), ParserError> {
    let expected = attr_type.expected_flags();
    let mask = PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE;

    // Validate Optional and Transitive bits match the attribute type
    if (flags & mask) != expected {
        let mut data = vec![flags, attr_type_code];
        if flags & PathAttrFlag::EXTENDED_LENGTH != 0 {
            data.extend_from_slice(&attr_len.to_be_bytes());
        } else {
            data.push(attr_len as u8);
        }
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::AttributeFlagsError),
            data,
        });
    }

    // Partial bit must be 0 for well-known attributes
    if attr_type.is_well_known() && (flags & PathAttrFlag::PARTIAL != 0) {
        let mut data = vec![flags, attr_type_code];
        if flags & PathAttrFlag::EXTENDED_LENGTH != 0 {
            data.extend_from_slice(&attr_len.to_be_bytes());
        } else {
            data.push(attr_len as u8);
        }
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::AttributeFlagsError),
            data,
        });
    }

    Ok(())
}

pub(super) fn validate_attribute_length(
    attr_type: &AttrType,
    attr_len: u16,
    attr_bytes: &[u8],
    use_4byte_asn: bool,
) -> Result<(), ParserError> {
    let valid = match attr_type {
        AttrType::Origin => attr_len == 1,
        AttrType::NextHop => attr_len == 4, // Only IPv4 per RFC 4271
        AttrType::MultiExtiDisc => attr_len == 4,
        AttrType::LocalPref => attr_len == 4,
        AttrType::AtomicAggregate => attr_len == 0,
        // RFC 7606 Section 7.7: 6 bytes without 4-byte ASN, 8 bytes with
        AttrType::Aggregator if use_4byte_asn => attr_len == 8,
        AttrType::Aggregator => attr_len == 6,
        AttrType::AsPath => true, // Variable length
        AttrType::Communities => attr_len > 0 && attr_len.is_multiple_of(4), // RFC 7606 Section 7.8
        // RFC 4456: ORIGINATOR_ID is 4 bytes (IPv4 address)
        AttrType::OriginatorId => attr_len == 4,
        // RFC 7606 Section 7.10: non-zero multiple of 4
        AttrType::ClusterList => attr_len > 0 && attr_len.is_multiple_of(4),
        AttrType::MpReachNlri => true,   // Variable length
        AttrType::MpUnreachNlri => true, // Variable length
        AttrType::ExtendedCommunities => attr_len > 0 && attr_len.is_multiple_of(8), // RFC 7606 Section 7.14
        AttrType::As4Path => true,       // Variable length (RFC 6793)
        AttrType::As4Aggregator => true, // Variable length - validation in parser (RFC 6793)
        AttrType::LinkState => true,     // Variable length (RFC 9552)
        AttrType::TunnelEncap => true,   // Validated when decoded (RFC 9012 Section 13)
        AttrType::LargeCommunities => attr_len > 0 && attr_len.is_multiple_of(12), // Non-zero multiple of 12
    };

    if !valid {
        // RFC 4271 Section 6.3: for recognized optional attributes, use OptionalAttributeError
        let error = if attr_type.is_optional() {
            UpdateMessageError::OptionalAttributeError
        } else {
            UpdateMessageError::AttributeLengthError
        };
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(error),
            data: attr_bytes.to_vec(),
        });
    }

    Ok(())
}

/// `has_classic_nlri`: whether the classic NLRI field holds routes.
pub(super) fn validate_well_known_mandatory_attributes(
    path_attributes: &[PathAttribute],
    has_classic_nlri: bool,
) -> bool {
    let has_origin = path_attributes
        .iter()
        .any(|attr| matches!(attr.value, PathAttrValue::Origin(_)));
    let has_as_path = path_attributes
        .iter()
        .any(|attr| matches!(attr.value, PathAttrValue::AsPath(_)));
    let has_nh = path_attributes
        .iter()
        .any(|attr| matches!(attr.value, PathAttrValue::NextHop(_)));

    if !has_origin {
        warn!("missing ORIGIN attribute, treat-as-withdraw per RFC 7606");
        return false;
    }

    if !has_as_path {
        warn!("missing AS_PATH attribute, treat-as-withdraw per RFC 7606");
        return false;
    }

    // RFC 4760 Section 3: NEXT_HOP is required when the classic NLRI field
    // is not empty, even if MP_REACH_NLRI is present (RFC 7606 Section 3(d)).
    if !has_nh && has_classic_nlri {
        warn!("missing NEXT_HOP attribute, treat-as-withdraw");
        return false;
    }

    true
}

/// Check the NEXT_HOP address, which only the classic NLRI field uses
/// (RFC 4760 Section 3). Without classic NLRI an unusable one is ignored and
/// removed. Returns false if the classic NLRI's NEXT_HOP is unusable
/// (RFC 4271 Section 6.3), which is treat-as-withdraw.
pub(super) fn check_classic_nh(
    path_attributes: &mut Vec<PathAttribute>,
    has_classic_nlri: bool,
) -> bool {
    let usable = |attr: &PathAttribute| match attr.value {
        PathAttrValue::NextHop(NextHopAddr::Ipv4(addr)) => is_valid_unicast_ipv4(u32::from(addr)),
        _ => true,
    };
    if path_attributes.iter().all(usable) {
        return true;
    }
    if has_classic_nlri {
        warn!("invalid NEXT_HOP, treat-as-withdraw per RFC 7606");
        return false;
    }
    debug!("ignoring invalid NEXT_HOP in UPDATE without classic NLRI per RFC 4760 Section 3");
    path_attributes.retain(usable);
    true
}

/// Format bytes as space-separated hex for RFC 7606 Section 8 logging.
/// Truncates at 256 bytes with a "... (N total)" suffix.
pub(super) fn format_bytes_hex(bytes: &[u8]) -> String {
    const MAX_BYTES: usize = 256;
    if bytes.len() <= MAX_BYTES {
        bytes
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        let truncated: String = bytes
            .iter()
            .take(MAX_BYTES)
            .map(|byte| format!("{:02x}", byte))
            .collect::<Vec<_>>()
            .join(" ");
        format!("{}... ({} total)", truncated, bytes.len())
    }
}

pub(super) fn optional_attribute_error(attr_bytes: &[u8]) -> ParserError {
    ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
        data: attr_bytes.to_vec(),
    }
}

pub(super) fn attribute_length_error() -> ParserError {
    ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::AttributeLengthError),
        data: Vec::new(),
    }
}

pub(super) fn parse_attr_type(
    attr_bytes: &[u8],
    flags: &PathAttrFlag,
    attr_type_code: u8,
) -> Result<Option<AttrType>, ParserError> {
    match AttrType::try_from(attr_type_code) {
        Ok(attr_type) => Ok(Some(attr_type)),
        Err(_) => {
            // Unrecognized well-known attribute (OPTIONAL=0)
            // RFC 4271 Section 6.3: return error with full attribute data
            if flags.0 & PathAttrFlag::OPTIONAL == 0 {
                Err(ParserError::BgpError {
                    error: BgpError::UpdateMessageError(
                        UpdateMessageError::UnrecognizedWellKnownAttribute,
                    ),
                    data: attr_bytes.to_vec(),
                })
            } else {
                // RFC 4271 Section 6.3: optional attributes (transitive or non-transitive)
                // Return None to signal this should be stored as Unknown variant
                Ok(None)
            }
        }
    }
}

/// NEXT_HOP is exactly 4 bytes (RFC 4271 Section 5.1.3).
pub(super) fn read_attr_nh(bytes: &[u8]) -> Result<Ipv4Addr, WrongLength> {
    exact::<4>(bytes).map(Ipv4Addr::from)
}

pub(super) fn read_attr_comms(bytes: &[u8]) -> Result<Vec<Community>, ParserError> {
    // Length must be multiple of 4 (each community is 4 octets)
    if !bytes.len().is_multiple_of(4) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
            data: Vec::new(),
        });
    }

    let comms = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| Community(u32::from_be_bytes(*chunk)))
        .collect();

    Ok(comms)
}

pub(super) fn read_attr_ext_comms(bytes: &[u8]) -> Result<Vec<u64>, ParserError> {
    // Length must be multiple of 8 (each extended community is 8 octets)
    if !bytes.len().is_multiple_of(8) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
            data: Vec::new(),
        });
    }

    let ext_comms = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_be_bytes(*chunk))
        .collect();

    Ok(ext_comms)
}

pub(super) fn read_attr_large_comms(bytes: &[u8]) -> Result<Vec<LargeCommunity>, ParserError> {
    // Length must be multiple of 12 (each large community is 12 octets)
    if !bytes.len().is_multiple_of(12) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
            data: Vec::new(),
        });
    }

    let large_comms = bytes
        .as_chunks::<12>()
        .0
        .iter()
        .map(|chunk| LargeCommunity::from_bytes(*chunk))
        .collect();

    Ok(large_comms)
}

/// RFC 4456: Read ORIGINATOR_ID attribute (4 bytes = IPv4 address)
pub(super) fn read_attr_originator_id(bytes: &[u8]) -> Result<Ipv4Addr, WrongLength> {
    exact::<4>(bytes).map(Ipv4Addr::from)
}

/// RFC 4456: Read CLUSTER_LIST attribute (N*4 bytes = list of IPv4 addresses)
pub(super) fn read_attr_cluster_list(bytes: &[u8]) -> Vec<Ipv4Addr> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| Ipv4Addr::from(*chunk))
        .collect()
}

/// Parse a single path attribute from the byte stream.
///
/// Parse the value of a known attribute type.
///
/// Returns Some(value) on success, None if the attribute is malformed.
fn parse_attr_value(
    attr_type: &AttrType,
    attr_data: &[u8],
    format: MessageFormat,
) -> Option<PathAttrValue> {
    let use_4byte_asn = format.use_4byte_asn;

    let value = match attr_type {
        AttrType::Origin => match attr_data {
            [0] => PathAttrValue::Origin(Origin::IGP),
            [1] => PathAttrValue::Origin(Origin::EGP),
            [2] => PathAttrValue::Origin(Origin::INCOMPLETE),
            value => {
                warn!(
                    "invalid ORIGIN value {:?}, treat-as-withdraw per RFC 7606",
                    value
                );
                return None;
            }
        },
        AttrType::AsPath => match read_attr_as_path(attr_data, use_4byte_asn) {
            Ok(as_path) => PathAttrValue::AsPath(as_path),
            Err(_) => {
                warn!("malformed AS_PATH per RFC 7606");
                return None;
            }
        },
        AttrType::NextHop => match read_attr_nh(attr_data) {
            Ok(addr) => PathAttrValue::NextHop(NextHopAddr::Ipv4(addr)),
            Err(_) => {
                warn!("invalid NEXT_HOP per RFC 7606");
                return None;
            }
        },
        AttrType::MultiExtiDisc => match exact(attr_data).map(u32::from_be_bytes) {
            Ok(med) => PathAttrValue::MultiExtiDisc(med),
            Err(_) => {
                warn!("malformed MED per RFC 7606");
                return None;
            }
        },
        AttrType::LocalPref => {
            if format.is_ebgp {
                warn!("discarding LOCAL_PREF from eBGP peer");
                return None;
            }
            match exact(attr_data).map(u32::from_be_bytes) {
                Ok(local_pref) => PathAttrValue::LocalPref(local_pref),
                Err(_) => {
                    warn!("malformed LOCAL_PREF per RFC 7606");
                    return None;
                }
            }
        }
        AttrType::AtomicAggregate => PathAttrValue::AtomicAggregate,
        AttrType::Aggregator => match read_attr_aggregator(attr_data) {
            Some(aggregator) => PathAttrValue::Aggregator(aggregator),
            None => {
                warn!("malformed AGGREGATOR per RFC 7606");
                return None;
            }
        },
        AttrType::Communities => match read_attr_comms(attr_data) {
            Ok(comms) => PathAttrValue::Communities(comms),
            Err(_) => {
                warn!("malformed COMMUNITIES per RFC 7606");
                return None;
            }
        },
        AttrType::OriginatorId => {
            if format.is_ebgp {
                warn!("discarding ORIGINATOR_ID from eBGP peer");
                return None;
            }
            match read_attr_originator_id(attr_data) {
                Ok(originator_id) => PathAttrValue::OriginatorId(originator_id),
                Err(_) => {
                    warn!("malformed ORIGINATOR_ID per RFC 7606");
                    return None;
                }
            }
        }
        AttrType::ClusterList => {
            if format.is_ebgp {
                warn!("discarding CLUSTER_LIST from eBGP peer");
                return None;
            }
            PathAttrValue::ClusterList(read_attr_cluster_list(attr_data))
        }
        AttrType::MpReachNlri => match read_attr_mp_reach_nlri(attr_data, format) {
            Ok(mp_reach) if validate_nlri_afi(&mp_reach.afi, &mp_reach.nlri) => {
                PathAttrValue::MpReachNlri(mp_reach)
            }
            _ => {
                warn!("malformed MP_REACH_NLRI per RFC 7606");
                return None;
            }
        },
        AttrType::MpUnreachNlri => match read_attr_mp_unreach_nlri(attr_data, format) {
            Ok(mp_unreach) if validate_nlri_afi(&mp_unreach.afi, &mp_unreach.withdrawn_routes) => {
                PathAttrValue::MpUnreachNlri(mp_unreach)
            }
            _ => {
                warn!("malformed MP_UNREACH_NLRI per RFC 7606");
                return None;
            }
        },
        AttrType::ExtendedCommunities => match read_attr_ext_comms(attr_data) {
            Ok(ext_comms) => PathAttrValue::ExtendedCommunities(ext_comms),
            Err(_) => {
                warn!("malformed EXTENDED_COMMUNITIES per RFC 7606");
                return None;
            }
        },
        AttrType::LargeCommunities => match read_attr_large_comms(attr_data) {
            Ok(large_comms) => PathAttrValue::LargeCommunities(large_comms),
            Err(_) => {
                warn!("malformed LARGE_COMMUNITIES per RFC 7606");
                return None;
            }
        },
        AttrType::As4Path => match read_attr_as4_path(attr_data) {
            Ok(as4_path) => PathAttrValue::As4Path(as4_path),
            Err(_) => {
                warn!("malformed AS4_PATH per RFC 6793");
                return None;
            }
        },
        AttrType::As4Aggregator => match read_attr_as4_aggregator(attr_data) {
            Ok(as4_aggregator) => PathAttrValue::As4Aggregator(as4_aggregator),
            Err(_) => {
                warn!("malformed AS4_AGGREGATOR per RFC 6793");
                return None;
            }
        },
        AttrType::TunnelEncap => match TunnelEncap::from_bytes(attr_data) {
            Some(tunnel_encap) => PathAttrValue::TunnelEncap(tunnel_encap),
            None => {
                warn!("malformed Tunnel Encapsulation attribute per RFC 9012 Section 13");
                return None;
            }
        },
        AttrType::LinkState => match parse_ls_attr(attr_data) {
            Some(ls_attr) => PathAttrValue::LsAttr(ls_attr),
            None => {
                warn!("malformed BGP-LS attribute per RFC 9552 Section 8.2");
                return None;
            }
        },
    };

    Some(value)
}

/// Result of parsing a single path attribute per RFC 7606.
#[derive(Debug, PartialEq)]
pub(super) enum PathAttrResult {
    /// Successfully parsed attribute.
    Parsed(PathAttribute),
    /// Malformed attribute with RFC 7606 error action.
    Malformed(PathAttrError),
    /// MP_REACH_NLRI with an invalid next hop. Kept so its NLRI can be
    /// withdrawn.
    InvalidNextHop(PathAttribute),
    /// MP_REACH_NLRI or MP_UNREACH_NLRI for an AFI/SAFI that wasn't
    /// negotiated, discarded. Holds the type code.
    Unnegotiated(u8),
    /// Attribute whose type is in the skip list, discarded unparsed.
    Skipped,
}

impl PathAttrResult {
    #[cfg(test)]
    pub(in crate::bgp::wire) fn unwrap(self) -> PathAttribute {
        match self {
            PathAttrResult::Parsed(attr) => attr,
            other => panic!("expected Parsed, got {:?}", other),
        }
    }
}

/// The AFI/SAFI of an MP_REACH_NLRI or MP_UNREACH_NLRI attribute if it is
/// known but not negotiated. Unknown codes are left to the attribute parser.
fn unnegotiated_mp_afi_safi(
    attr_type: &AttrType,
    attr_data: &[u8],
    format: MessageFormat,
) -> Option<AfiSafi> {
    if !matches!(attr_type, AttrType::MpReachNlri | AttrType::MpUnreachNlri) {
        return None;
    }
    let mut reader = ByteReader::new(attr_data);
    let afi = Afi::try_from(reader.u16().ok()?).ok()?;
    let safi = Safi::try_from(reader.u8().ok()?).ok()?;
    let afi_safi = AfiSafi::new(afi, safi);
    (!format.afi_safis.contains(&afi_safi)).then_some(afi_safi)
}

/// Read an attribute header: flags, type code and length (1 or 2 bytes,
/// RFC 4271 Section 4.3).
fn read_attr_header(reader: &mut ByteReader) -> Result<(PathAttrFlag, u8, u16), Truncated> {
    let flags = PathAttrFlag(reader.u8()?);
    let type_code = reader.u8()?;
    let len = match flags.extended_len() {
        true => reader.u16()?,
        false => reader.u8()?.into(),
    };
    Ok((flags, type_code, len))
}

/// Returns `(result, bytes_consumed)`. Attributes whose type is in
/// `skip_attrs` are skipped without being parsed.
///
/// Only returns Err for session-reset-level errors (unrecognized well-known
/// attributes, or malformed MP_REACH_NLRI per RFC 7606 Section 7.11).
pub(super) fn read_path_attribute(
    bytes: &[u8],
    format: MessageFormat,
    skip_attrs: &[u8],
) -> Result<(PathAttrResult, u16), ParserError> {
    let mut reader = ByteReader::new(bytes);

    // RFC 7606 Section 4: remaining bytes must fit the attribute header
    let Ok((attribute_flag, attr_type_code, attr_len)) = read_attr_header(&mut reader) else {
        warn!(
            remaining = bytes.len(),
            attr_hex = %format_bytes_hex(bytes),
            "truncated attribute header, treat-as-withdraw per RFC 7606 Section 4"
        );
        return Ok((
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw),
            bytes.len() as u16,
        ));
    };
    let header_len = attribute_flag.header_len();
    let total_offset = header_len + usize::from(attr_len);

    // RFC 7606 Section 4: attribute length exceeds remaining buffer
    let Ok(attr_data) = reader.bytes(attr_len.into()) else {
        warn!(
            attr_type_code,
            claimed = total_offset,
            available = bytes.len(),
            attr_hex = %format_bytes_hex(bytes),
            "attribute length overrun, treat-as-withdraw per RFC 7606 Section 4"
        );
        return Ok((
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw),
            bytes.len() as u16,
        ));
    };
    // Header and value, for NOTIFICATION data and logs
    let attr_bytes = bytes.get(..total_offset).unwrap_or(bytes);

    if skip_attrs.contains(&attr_type_code) {
        return Ok((PathAttrResult::Skipped, total_offset as u16));
    }

    // Unrecognized well-known attribute -> always session reset
    let known_type = parse_attr_type(attr_bytes, &attribute_flag, attr_type_code)?;

    let attr_val = match known_type {
        Some(attr_type) => {
            // RFC 7606 Section 3(c): flag errors SHOULD use treat-as-withdraw,
            // except ATOMIC_AGGREGATE/AGGREGATOR which use attribute-discard per Section 3(f).
            if let Err(err) =
                validate_attribute_flags(attribute_flag.0, &attr_type, attr_type_code, attr_len)
            {
                warn!(
                    type_code = attr_type_code,
                    attr_hex = %format_bytes_hex(attr_bytes),
                    "attribute flag error per RFC 7606 Section 3(c)"
                );
                if attr_type_code == attr_type_code::MP_REACH_NLRI {
                    return Err(err);
                }
                let action = match attr_type_code {
                    attr_type_code::ATOMIC_AGGREGATE | attr_type_code::AGGREGATOR => {
                        PathAttrError::Discard
                    }
                    _ => PathAttrError::TreatAsWithdraw,
                };
                return Ok((PathAttrResult::Malformed(action), total_offset as u16));
            }

            // Length errors use per-attribute actions from malformed_attr_action()
            if let Err(err) =
                validate_attribute_length(&attr_type, attr_len, attr_bytes, format.use_4byte_asn)
            {
                warn!(
                    type_code = attr_type_code,
                    attr_hex = %format_bytes_hex(attr_bytes),
                    "malformed attribute length per RFC 7606"
                );
                if attr_type_code == attr_type_code::MP_REACH_NLRI {
                    return Err(err);
                }
                let malformed_result = PathAttrResult::Malformed(malformed_attr_action(
                    attr_type_code,
                    format.is_ebgp,
                ));
                return Ok((malformed_result, total_offset as u16));
            }

            if let Some(afi_safi) = unnegotiated_mp_afi_safi(&attr_type, attr_data, format) {
                warn!(type_code = attr_type_code, afi = ?afi_safi.afi, safi = ?afi_safi.safi,
                      "discarding MP attribute for AFI/SAFI not negotiated per RFC 4760 Section 6");
                return Ok((
                    PathAttrResult::Unnegotiated(attr_type_code),
                    total_offset as u16,
                ));
            }

            match parse_attr_value(&attr_type, attr_data, format) {
                Some(value) => value,
                None => {
                    // RFC 7606 Section 7.11: MP_REACH_NLRI -> session reset
                    if attr_type_code == attr_type_code::MP_REACH_NLRI {
                        return Err(optional_attribute_error(attr_bytes));
                    }
                    let malformed_result = PathAttrResult::Malformed(malformed_attr_action(
                        attr_type_code,
                        format.is_ebgp,
                    ));
                    return Ok((malformed_result, total_offset as u16));
                }
            }
        }
        None => {
            // Unknown optional attribute
            // RFC 4271 Section 6.3: set PARTIAL bit for transitive, store raw data
            let data = attr_data.to_vec();

            let mut flags = attribute_flag.0;
            if flags & PathAttrFlag::TRANSITIVE != 0 {
                flags |= PathAttrFlag::PARTIAL;
            }

            PathAttrValue::Unknown {
                type_code: attr_type_code,
                flags,
                data,
            }
        }
    };

    // Update PathAttribute flags if PARTIAL bit was set for unknown transitive
    let final_flags = match &attr_val {
        PathAttrValue::Unknown { flags, .. } => PathAttrFlag(*flags),
        _ => attribute_flag,
    };

    let attribute = PathAttribute {
        flags: final_flags,
        value: attr_val,
    };

    if let PathAttrValue::MpReachNlri(mp_reach) = &attribute.value {
        if !valid_mp_nh(mp_reach) {
            warn!(next_hop = ?mp_reach.next_hop, "invalid MP_REACH_NLRI next hop, treat-as-withdraw");
            return Ok((
                PathAttrResult::InvalidNextHop(attribute),
                total_offset as u16,
            ));
        }
    }

    Ok((PathAttrResult::Parsed(attribute), total_offset as u16))
}

/// Record an attribute's type code. Returns false for a duplicate, which is
/// discarded (RFC 7606 Section 3(g)), and Err for a duplicate MP attribute.
fn first_of_type(seen_type_codes: &mut HashSet<u8>, type_code: u8) -> Result<bool, ParserError> {
    if seen_type_codes.insert(type_code) {
        return Ok(true);
    }
    if matches!(
        type_code,
        attr_type_code::MP_REACH_NLRI | attr_type_code::MP_UNREACH_NLRI
    ) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList),
            data: Vec::new(),
        });
    }
    warn!(type_code, "discarded duplicate attribute per RFC 7606");
    Ok(false)
}

/// Parse all path attributes from the byte stream.
///
/// Returns `(attributes, treat_as_withdraw)`. The flag is set if any
/// per-attribute error escalated to treat-as-withdraw.
///
/// Only returns Err for session-reset-level errors.
pub(super) fn read_path_attributes(
    bytes: &[u8],
    format: MessageFormat,
    skip_attrs: &[u8],
) -> Result<(Vec<PathAttribute>, bool), ParserError> {
    let mut reader = ByteReader::new(bytes);
    let mut path_attributes: Vec<PathAttribute> = Vec::new();
    let mut seen_type_codes: HashSet<u8> = HashSet::new();
    let mut treat_as_withdraw = false;

    while !reader.is_empty() {
        let (result, consumed) = read_path_attribute(reader.rest(), format, skip_attrs)?;
        // read_path_attribute consumes at least one byte and never more than it got
        if consumed == 0 || reader.bytes(consumed.into()).is_err() {
            break;
        }

        match result {
            PathAttrResult::Parsed(attribute) => {
                if first_of_type(&mut seen_type_codes, attribute.type_code())? {
                    path_attributes.push(attribute);
                }
            }
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw) => {
                treat_as_withdraw = true;
            }
            PathAttrResult::InvalidNextHop(attribute) => {
                if first_of_type(&mut seen_type_codes, attribute.type_code())? {
                    path_attributes.push(attribute);
                }
                treat_as_withdraw = true;
            }
            PathAttrResult::Malformed(PathAttrError::Discard) | PathAttrResult::Skipped => {}
            PathAttrResult::Unnegotiated(type_code) => {
                first_of_type(&mut seen_type_codes, type_code)?;
            }
        }
    }

    Ok((path_attributes, treat_as_withdraw))
}

/// Encode NLRI entries to wire format. Each entry's optional path_id (RFC 7911)
/// is prepended when present.
pub(super) fn write_nlri_list(nlri_list: &[Nlri]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for nlri in nlri_list {
        if let Some(pid) = nlri.path_id {
            bytes.extend_from_slice(&pid.to_be_bytes());
        }
        match &nlri.prefix {
            IpNetwork::V4(net) => {
                bytes.push(net.prefix_length);
                let octets = net.addr.octets();
                let num_octets = net.prefix_length.div_ceil(8) as usize;
                bytes.extend_from_slice(&octets[..num_octets]);
            }
            IpNetwork::V6(net) => {
                bytes.push(net.prefix_length);
                let octets = net.addr.octets();
                let num_octets = net.prefix_length.div_ceil(8) as usize;
                bytes.extend_from_slice(&octets[..num_octets]);
            }
        }
    }
    bytes
}

fn encode_asn(asn: Asn, use_4byte_asn: bool) -> Vec<u8> {
    if use_4byte_asn {
        asn.get().to_be_bytes().to_vec()
    } else {
        asn.to_2byte().to_be_bytes().to_vec()
    }
}

/// Max ASNs in one AS_PATH segment: the length field is 1 octet (RFC 4271
/// Section 4.3). Longer segments are split on encode (RFC 4271 Section 5.1.2).
const MAX_AS_PATH_SEGMENT_LEN: usize = 255;

pub(super) fn write_path_attribute(attr: &PathAttribute, use_4byte_asn: bool) -> Vec<u8> {
    let mut bytes = Vec::new();

    // Serialize attribute value first to determine length
    let attr_value_bytes = match &attr.value {
        PathAttrValue::Origin(origin) => {
            vec![*origin as u8]
        }
        PathAttrValue::AsPath(as_path) => {
            let mut path_bytes = Vec::new();
            for segment in &as_path.segments {
                for chunk in segment.asn_list.chunks(MAX_AS_PATH_SEGMENT_LEN) {
                    path_bytes.push(segment.segment_type as u8);
                    path_bytes.push(chunk.len() as u8);
                    for asn in chunk {
                        path_bytes.extend_from_slice(&encode_asn(*asn, use_4byte_asn));
                    }
                }
            }
            path_bytes
        }
        PathAttrValue::NextHop(nh) => match nh {
            NextHopAddr::Ipv4(addr) => addr.octets().to_vec(),
            NextHopAddr::Ipv6(addr) => addr.octets().to_vec(),
            NextHopAddr::Ipv6WithLinkLocal(_, _) => {
                // NEXT_HOP attr is IPv4-only (RFC 4271). IPv6 uses MP_REACH_NLRI.
                // This is a logic bug if reached — skip rather than send a malformed attribute.
                warn!("attempted to write Ipv6WithLinkLocal as NEXT_HOP attribute, skipping");
                return vec![];
            }
        },
        PathAttrValue::MultiExtiDisc(value) => value.to_be_bytes().to_vec(),
        PathAttrValue::LocalPref(value) => value.to_be_bytes().to_vec(),
        PathAttrValue::AtomicAggregate => vec![],
        PathAttrValue::Aggregator(agg) => {
            let mut agg_bytes = encode_asn(agg.asn, use_4byte_asn);
            agg_bytes.extend_from_slice(&agg.ip_addr.octets());
            agg_bytes
        }
        PathAttrValue::Communities(comms) => {
            let mut comm_bytes = Vec::new();
            for &comm in comms {
                comm_bytes.extend_from_slice(&comm.0.to_be_bytes());
            }
            comm_bytes
        }
        PathAttrValue::OriginatorId(originator_id) => originator_id.octets().to_vec(),
        PathAttrValue::ClusterList(cluster_list) => {
            let mut cluster_bytes = Vec::new();
            for &cluster_id in cluster_list {
                cluster_bytes.extend_from_slice(&cluster_id.octets());
            }
            cluster_bytes
        }
        PathAttrValue::MpReachNlri(mp_reach) => write_attr_mp_reach_nlri(mp_reach),
        PathAttrValue::MpUnreachNlri(mp_unreach) => write_attr_mp_unreach_nlri(mp_unreach),
        PathAttrValue::ExtendedCommunities(ext_comms) => {
            let mut ext_comm_bytes = Vec::new();
            for &ext_comm in ext_comms {
                ext_comm_bytes.extend_from_slice(&ext_comm.to_be_bytes());
            }
            ext_comm_bytes
        }
        PathAttrValue::LargeCommunities(large_comms) => {
            let mut large_comm_bytes = Vec::new();
            for lc in large_comms {
                large_comm_bytes.extend_from_slice(&lc.to_bytes());
            }
            large_comm_bytes
        }
        PathAttrValue::As4Path(as_path) => {
            // RFC 6793: AS4_PATH always uses 4-byte ASN encoding
            let mut path_bytes = Vec::new();
            for segment in &as_path.segments {
                for chunk in segment.asn_list.chunks(MAX_AS_PATH_SEGMENT_LEN) {
                    path_bytes.push(segment.segment_type as u8);
                    path_bytes.push(chunk.len() as u8);
                    for asn in chunk {
                        path_bytes.extend_from_slice(&asn.get().to_be_bytes());
                    }
                }
            }
            path_bytes
        }
        PathAttrValue::As4Aggregator(agg) => {
            // RFC 6793: AS4_AGGREGATOR always uses 4-byte ASN encoding
            let mut agg_bytes = Vec::new();
            let asn_4byte = agg.asn.get().to_be_bytes();
            agg_bytes.extend_from_slice(&asn_4byte);
            agg_bytes.extend_from_slice(&agg.ip_addr.octets());
            agg_bytes
        }
        PathAttrValue::LsAttr(ls_attr) => ls_attr.raw.clone(),
        PathAttrValue::TunnelEncap(tunnel_encap) => tunnel_encap.to_bytes(),
        PathAttrValue::Unknown { data, .. } => data.clone(),
    };

    // Set EXTENDED_LENGTH when the value exceeds 255 bytes (Unknown keeps its own flags).
    let base_flags = match &attr.value {
        PathAttrValue::Unknown { flags, .. } => *flags,
        _ => attr.flags.0,
    };
    let extended_len =
        attr_value_bytes.len() > 255 || base_flags & PathAttrFlag::EXTENDED_LENGTH != 0;
    let flags = if extended_len {
        base_flags | PathAttrFlag::EXTENDED_LENGTH
    } else {
        base_flags
    };
    bytes.push(flags);

    // Write attribute type (Unknown stores its own type)
    let attr_type = match &attr.value {
        PathAttrValue::Origin(_) => AttrType::Origin as u8,
        PathAttrValue::AsPath(_) => AttrType::AsPath as u8,
        PathAttrValue::NextHop(_) => AttrType::NextHop as u8,
        PathAttrValue::MultiExtiDisc(_) => AttrType::MultiExtiDisc as u8,
        PathAttrValue::LocalPref(_) => AttrType::LocalPref as u8,
        PathAttrValue::AtomicAggregate => AttrType::AtomicAggregate as u8,
        PathAttrValue::Aggregator(_) => AttrType::Aggregator as u8,
        PathAttrValue::Communities(_) => AttrType::Communities as u8,
        PathAttrValue::OriginatorId(_) => AttrType::OriginatorId as u8,
        PathAttrValue::ClusterList(_) => AttrType::ClusterList as u8,
        PathAttrValue::MpReachNlri(_) => AttrType::MpReachNlri as u8,
        PathAttrValue::MpUnreachNlri(_) => AttrType::MpUnreachNlri as u8,
        PathAttrValue::ExtendedCommunities(_) => AttrType::ExtendedCommunities as u8,
        PathAttrValue::As4Path(_) => AttrType::As4Path as u8,
        PathAttrValue::As4Aggregator(_) => AttrType::As4Aggregator as u8,
        PathAttrValue::LargeCommunities(_) => AttrType::LargeCommunities as u8,
        PathAttrValue::LsAttr(_) => AttrType::LinkState as u8,
        PathAttrValue::TunnelEncap(_) => AttrType::TunnelEncap as u8,
        PathAttrValue::Unknown { type_code, .. } => *type_code,
    };
    bytes.push(attr_type);

    // Write length
    let attr_len = attr_value_bytes.len();
    if extended_len {
        bytes.extend_from_slice(&(attr_len as u16).to_be_bytes());
    } else {
        bytes.push(attr_len as u8);
    }

    // Write attribute value
    bytes.extend_from_slice(&attr_value_bytes);

    bytes
}

pub(super) fn write_path_attributes(
    path_attributes: &[PathAttribute],
    use_4byte_asn: bool,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    for attr in path_attributes {
        bytes.extend_from_slice(&write_path_attribute(attr, use_4byte_asn));
    }
    bytes
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bgp::wire::comm::{NO_ADVERTISE, NO_EXPORT, NO_EXPORT_SUBCONFED};
    use crate::bgp::wire::ls::LsTlv;
    use crate::bgp::wire::ls_attr::{build_ls_attr, LinkAttrTlv, LsAttr, LsAttrTlv, NodeAttrTlv};
    use crate::bgp::wire::msg_update_types::{
        Aggregator, AsPath, AsPathSegment, AsPathSegmentType,
    };
    use crate::bgp::wire::{
        DEFAULT_FORMAT, PATH_ATTR_COMMUNITIES_TWO, PATH_ATTR_EXTENDED_COMMUNITIES_TWO,
    };

    const PATH_ATTR_ORIGIN_EGP: &[u8] =
        &[PathAttrFlag::TRANSITIVE, AttrType::Origin as u8, 0x01, 1];

    #[test]
    fn test_read_path_attribute_origin() {
        let (result, offset) =
            read_path_attribute(PATH_ATTR_ORIGIN_EGP, DEFAULT_FORMAT, &[]).unwrap();
        let attribute = result.unwrap();

        assert_eq!(
            attribute,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Origin(Origin::try_from(1).unwrap()),
            }
        );
        assert_eq!(offset, 4);
    }

    #[test]
    fn test_read_path_attribute_origin_invalid_value() {
        let input: &[u8] = &[PathAttrFlag::TRANSITIVE, AttrType::Origin as u8, 0x01, 0x03];

        // RFC 7606: invalid ORIGIN value -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 4);
    }

    #[test]
    fn test_read_path_attribute_comms() {
        let (result, offset) =
            read_path_attribute(PATH_ATTR_COMMUNITIES_TWO, DEFAULT_FORMAT, &[]).unwrap();
        let attr = result.unwrap();

        assert_eq!(
            attr,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Communities(vec![Community(0x00010064), NO_EXPORT]),
            }
        );
        assert_eq!(offset, 11);
    }

    #[test]
    fn test_write_path_attribute_comms() {
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::Communities(vec![Community(0x00010064), NO_EXPORT]),
        };

        let bytes = write_path_attribute(&attr, false);
        assert_eq!(bytes, PATH_ATTR_COMMUNITIES_TWO);
    }

    #[test]
    fn test_comms_roundtrip() {
        let original_comms = vec![Community(0x00010064), NO_EXPORT, NO_ADVERTISE];
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::Communities(original_comms.clone()),
        };

        let bytes = write_path_attribute(&attr, false);
        let (result, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
        let parsed_attr = result.unwrap();

        if let PathAttrValue::Communities(comms) = parsed_attr.value {
            assert_eq!(comms, original_comms);
        } else {
            panic!("Expected Communities attribute after roundtrip");
        }
    }

    const PATH_ATTR_COMMUNITIES_EMPTY: &[u8] = &[
        PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
        AttrType::Communities as u8,
        0x00, // Length: 0
    ];

    const PATH_ATTR_COMMUNITIES_WELL_KNOWN: &[u8] = &[
        PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
        AttrType::Communities as u8,
        0x0c, // Length: 12 bytes (3 communities)
        0xFF,
        0xFF,
        0xFF,
        0x01, // NO_EXPORT
        0xFF,
        0xFF,
        0xFF,
        0x02, // NO_ADVERTISE
        0xFF,
        0xFF,
        0xFF,
        0x03, // NO_EXPORT_SUBCONFED
    ];

    #[test]
    fn test_read_path_attribute_comms_empty() {
        // RFC 7606 Section 7.8: length must be non-zero multiple of 4
        let (result, offset) =
            read_path_attribute(PATH_ATTR_COMMUNITIES_EMPTY, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 3);
    }

    #[test]
    fn test_read_path_attribute_comms_well_known() {
        let (result, _) =
            read_path_attribute(PATH_ATTR_COMMUNITIES_WELL_KNOWN, DEFAULT_FORMAT, &[]).unwrap();
        let attr = result.unwrap();

        if let PathAttrValue::Communities(comms) = attr.value {
            assert_eq!(comms.len(), 3);
            assert_eq!(comms[0], NO_EXPORT);
            assert_eq!(comms[1], NO_ADVERTISE);
            assert_eq!(comms[2], NO_EXPORT_SUBCONFED);
        } else {
            panic!("Expected Communities attribute");
        }
    }

    #[test]
    fn test_read_path_attribute_comms_invalid_length() {
        // Length not multiple of 4
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
            AttrType::Communities as u8,
            0x03, // Invalid length: 3 bytes (not multiple of 4)
            0x00,
            0x01,
            0x00,
        ];

        // RFC 7606: COMMUNITIES length error -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 6);
    }

    #[test]
    fn test_write_path_attribute_comms_empty() {
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::Communities(vec![]),
        };

        let bytes = write_path_attribute(&attr, false);
        assert_eq!(bytes, PATH_ATTR_COMMUNITIES_EMPTY);
    }

    #[test]
    fn test_write_path_attribute_ext_comms() {
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::ExtendedCommunities(vec![
                0x0002FDE800000064, // rt:65000:100
                0x0102C0A801010064, // rt:192.168.1.1:100
            ]),
        };

        let bytes = write_path_attribute(&attr, false);
        assert_eq!(bytes, PATH_ATTR_EXTENDED_COMMUNITIES_TWO);
    }

    #[test]
    fn test_ext_comms_roundtrip() {
        use crate::bgp::wire::msg_update_types::{
            from_ipv4, from_two_octet_as, SUBTYPE_ROUTE_TARGET,
        };

        let original_ext_comms = vec![
            from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65000, 100),
            from_ipv4(
                SUBTYPE_ROUTE_TARGET,
                u32::from(Ipv4Addr::new(192, 168, 1, 1)),
                100,
            ),
        ];
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::ExtendedCommunities(original_ext_comms.clone()),
        };

        let bytes = write_path_attribute(&attr, false);
        let (result, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
        let parsed_attr = result.unwrap();

        if let PathAttrValue::ExtendedCommunities(ext_comms) = parsed_attr.value {
            assert_eq!(ext_comms, original_ext_comms);
        } else {
            panic!("Expected ExtendedCommunities attribute after roundtrip");
        }
    }

    // AS_PATH attribute tests
    const PATH_ATTR_AS_PATH: &[u8] = &[
        PathAttrFlag::TRANSITIVE,
        AttrType::AsPath as u8,
        0x0a, // 1 + 1 + 2*4 = 10 bytes (4-byte ASN)
        AsPathSegmentType::AsSet as u8,
        0x02,
        0x00,
        0x00,
        0x00,
        0x10, // ASN 16
        0x00,
        0x00,
        0x01,
        0x12, // ASN 274
    ];

    #[test]
    fn test_read_path_attribute_as_path() {
        let (result, offset) = read_path_attribute(PATH_ATTR_AS_PATH, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        let segments = vec![AsPathSegment {
            segment_type: AsPathSegmentType::AsSet,
            asn_list: vec![Asn::new(16).unwrap(), Asn::new(274).unwrap()],
        }];

        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath { segments }),
            }
        );
        assert_eq!(offset, 13);
    }

    #[test]
    fn test_write_as_path_splits_segments_over_255() {
        let sequence = |asn_list: Vec<Asn>| AsPathSegment {
            segment_type: AsPathSegmentType::AsSequence,
            asn_list,
        };
        let segment = sequence((1..=256).map(|asn| Asn::new(asn).unwrap()).collect());
        // 255 ASNs fit one segment, the 256th starts a second
        let expected = vec![
            sequence((1..=255).map(|asn| Asn::new(asn).unwrap()).collect()),
            sequence(vec![Asn::new(256).unwrap()]),
        ];
        let attrs = [
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath {
                    segments: vec![segment.clone()],
                }),
            },
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::As4Path(AsPath {
                    segments: vec![segment],
                }),
            },
        ];

        for attr in &attrs {
            let bytes = write_path_attribute(attr, true);
            let (parsed, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
            let segments = match parsed.unwrap().value {
                PathAttrValue::AsPath(p) | PathAttrValue::As4Path(p) => p.segments,
                other => panic!("unexpected attribute {:?}", other),
            };
            assert_eq!(segments, expected);
        }
    }

    #[test]
    fn test_read_path_attribute_as_path_truncated_header() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AsPath as u8,
            0x01,
            AsPathSegmentType::AsSet as u8,
        ];

        // RFC 7606: malformed AS_PATH -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 4);
    }

    #[test]
    fn test_read_path_attribute_as_path_truncated_asn_data() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AsPath as u8,
            0x04,
            AsPathSegmentType::AsSequence as u8,
            0x02,
            0x00,
            0x10,
        ];

        // RFC 7606: malformed AS_PATH -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 7);
    }

    #[test]
    fn test_read_path_attribute_as_path_empty() {
        let input: &[u8] = &[PathAttrFlag::TRANSITIVE, AttrType::AsPath as u8, 0x00];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath { segments: vec![] }),
            }
        );
        assert_eq!(offset, 3);
    }

    #[test]
    fn test_read_path_attribute_as_path_multiple_segments() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AsPath as u8,
            0x10, // 10 + 6 = 16 bytes (4-byte ASN)
            AsPathSegmentType::AsSequence as u8,
            0x02,
            0x00,
            0x00,
            0x00,
            0x0a, // ASN 10
            0x00,
            0x00,
            0x00,
            0x14, // ASN 20
            AsPathSegmentType::AsSet as u8,
            0x01,
            0x00,
            0x00,
            0x00,
            0x1e, // ASN 30
        ];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath {
                    segments: vec![
                        AsPathSegment {
                            segment_type: AsPathSegmentType::AsSequence,
                            asn_list: vec![Asn::new(10).unwrap(), Asn::new(20).unwrap()],
                        },
                        AsPathSegment {
                            segment_type: AsPathSegmentType::AsSet,
                            asn_list: vec![Asn::new(30).unwrap()],
                        }
                    ]
                }),
            }
        );
        assert_eq!(offset, 19);
    }

    // NEXT_HOP attribute tests
    const PATH_ATTR_NEXT_HOP_IPV4: &[u8] = &[
        PathAttrFlag::TRANSITIVE,
        AttrType::NextHop as u8,
        0x04,
        0xc8,
        0xc9,
        0xca,
        0xcb,
    ];

    #[test]
    fn test_read_path_attribute_nh_ipv4() {
        let (result, offset) =
            read_path_attribute(PATH_ATTR_NEXT_HOP_IPV4, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::NextHop(NextHopAddr::Ipv4(Ipv4Addr::new(200, 201, 202, 203))),
            }
        );
        assert_eq!(offset, 7);
    }

    #[test]
    fn test_read_path_attribute_nh_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::NextHop as u8,
            0x05,
            0x0a,
            0x0b,
            0x0c,
            0x0d,
            0x0e,
        ];

        // RFC 7606: NEXT_HOP length error -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 8);
    }

    #[test]
    fn test_check_classic_nh() {
        // (name, NEXT_HOP, has classic NLRI, expected result, NEXT_HOP kept)
        let test_cases = vec![
            ("valid", Ipv4Addr::new(10, 0, 0, 1), true, true, true),
            (
                "valid, mp only",
                Ipv4Addr::new(10, 0, 0, 1),
                false,
                true,
                true,
            ),
            ("0.0.0.0", Ipv4Addr::UNSPECIFIED, true, false, true),
            ("255.255.255.255", Ipv4Addr::BROADCAST, true, false, true),
            ("224.0.0.1", Ipv4Addr::new(224, 0, 0, 1), true, false, true),
            (
                "239.255.255.255",
                Ipv4Addr::new(239, 255, 255, 255),
                true,
                false,
                true,
            ),
            (
                "0.0.0.0, mp only",
                Ipv4Addr::UNSPECIFIED,
                false,
                true,
                false,
            ),
            (
                "224.0.0.1, mp only",
                Ipv4Addr::new(224, 0, 0, 1),
                false,
                true,
                false,
            ),
        ];

        for (name, addr, has_classic_nlri, expected, kept) in test_cases {
            let next_hop = PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::NextHop(NextHopAddr::Ipv4(addr)),
            };
            let origin = PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Origin(Origin::IGP),
            };
            let mut attrs = vec![origin.clone(), next_hop.clone()];
            assert_eq!(
                check_classic_nh(&mut attrs, has_classic_nlri),
                expected,
                "{name}"
            );
            let expected_attrs = match kept {
                true => vec![origin, next_hop],
                false => vec![origin],
            };
            assert_eq!(attrs, expected_attrs, "{name}");
        }
    }

    // MED attribute tests
    #[test]
    fn test_read_path_attribute_multi_exit_disc() {
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL,
            AttrType::MultiExtiDisc as u8,
            0x04,
            0x00,
            0x01,
            0x00,
            0x01,
        ];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MultiExtiDisc(65537),
            }
        );
        assert_eq!(offset, 7);
    }

    #[test]
    fn test_read_path_attribute_optional_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL,
            AttrType::MultiExtiDisc as u8,
            0x03,
            0x00,
            0x00,
            0x01,
        ];

        // RFC 7606 Section 7.4: MED error -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 6);
    }

    // LOCAL_PREF attribute tests
    #[test]
    fn test_read_path_attribute_local_pref() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::LocalPref as u8,
            0x04,
            0x00,
            0x00,
            0x0f,
            0x01,
        ];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::LocalPref(3841),
            }
        );
        assert_eq!(offset, 7);
    }

    #[test]
    fn test_read_path_attribute_local_pref_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::LocalPref as u8,
            0x03,
            0x00,
            0x00,
            0x0f,
        ];

        // RFC 7606: LOCAL_PREF length error -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 6);
    }

    // ATOMIC_AGGREGATE attribute tests
    #[test]
    fn test_read_path_attribute_atomic_aggregate() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AtomicAggregate as u8,
            0x00,
        ];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AtomicAggregate,
            }
        );
        assert_eq!(offset, 3);
    }

    #[test]
    fn test_read_path_attribute_atomic_aggregate_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AtomicAggregate as u8,
            0x01,
            0x00,
        ];

        // RFC 7606: ATOMIC_AGGREGATE length error -> attribute-discard (not treat-as-withdraw)
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::Discard)
        ));
        assert_eq!(offset, 4);
    }

    // AGGREGATOR attribute tests
    #[test]
    fn test_read_path_attribute_aggregator_ipv4() {
        use std::str::FromStr;

        // 2-byte ASN format (6 bytes) with a non-4byte-ASN session
        let format_2byte = MessageFormat {
            use_4byte_asn: false,
            ..DEFAULT_FORMAT
        };

        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
            AttrType::Aggregator as u8,
            0x06,
            0x00,
            0x10,
            0x0a,
            0x0b,
            0x0c,
            0x0d,
        ];

        let (result, offset) = read_path_attribute(input, format_2byte, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Aggregator(Aggregator {
                    asn: Asn::new(16).unwrap(),
                    ip_addr: Ipv4Addr::from_str("10.11.12.13").unwrap(),
                }),
            }
        );
        assert_eq!(offset, 9);
    }

    #[test]
    fn test_read_path_attribute_aggregator_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
            AttrType::Aggregator as u8,
            0x03,
            0x00,
            0x10,
            0x0a,
        ];

        // RFC 7606: AGGREGATOR length error -> attribute-discard (not treat-as-withdraw)
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::Discard)
        ));
        assert_eq!(offset, 6);
    }

    #[test]
    fn test_read_path_attribute_ext_comms() {
        let (result, offset) =
            read_path_attribute(PATH_ATTR_EXTENDED_COMMUNITIES_TWO, DEFAULT_FORMAT, &[]).unwrap();
        let attr = result.unwrap();

        assert_eq!(
            attr,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::ExtendedCommunities(vec![
                    0x0002FDE800000064, // rt:65000:100
                    0x0102C0A801010064, // rt:192.168.1.1:100
                ]),
            }
        );
        assert_eq!(offset, 19);
    }

    #[test]
    fn test_large_comms_roundtrip() {
        let original_large_comms = vec![
            LargeCommunity::new(65536, 100, 200),
            LargeCommunity::new(4200000000, 1, 2),
            LargeCommunity::new(0, 0, 0),
        ];
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::LargeCommunities(original_large_comms.clone()),
        };

        let bytes = write_path_attribute(&attr, false);
        let (result, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
        let parsed_attr = result.unwrap();

        if let PathAttrValue::LargeCommunities(large_comms) = parsed_attr.value {
            assert_eq!(large_comms, original_large_comms);
        } else {
            panic!("Expected LargeCommunities attribute after roundtrip");
        }
    }

    #[test]
    fn test_large_attribute_sets_extended_length() {
        // 30 large communities = 360 bytes. Encoder must set EXTENDED_LENGTH
        // even though the caller's flags don't, or the length truncates.
        let original_large_comms: Vec<LargeCommunity> = (0..30)
            .map(|i| LargeCommunity::new(i, i * 2, i * 3))
            .collect();
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::LargeCommunities(original_large_comms.clone()),
        };

        let bytes = write_path_attribute(&attr, false);

        // Flag byte must carry EXTENDED_LENGTH, length must be the real 2-byte value.
        assert_ne!(bytes[0] & PathAttrFlag::EXTENDED_LENGTH, 0);
        assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]), 360);

        let (result, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
        let parsed_attr = result.unwrap();
        if let PathAttrValue::LargeCommunities(large_comms) = parsed_attr.value {
            assert_eq!(large_comms, original_large_comms);
        } else {
            panic!("Expected LargeCommunities attribute after roundtrip");
        }
    }

    #[test]
    fn test_read_attr_large_comms() {
        // Wire format: [GA:4][LD1:4][LD2:4] for each community
        let bytes = vec![
            0x00, 0x01, 0x00, 0x00, // GA = 65536
            0x00, 0x00, 0x00, 0x64, // LD1 = 100
            0x00, 0x00, 0x00, 0xC8, // LD2 = 200
            0xFA, 0x56, 0xEA, 0x00, // GA = 4200000000
            0x00, 0x00, 0x00, 0x01, // LD1 = 1
            0x00, 0x00, 0x00, 0x02, // LD2 = 2
        ];

        let large_comms = read_attr_large_comms(&bytes).unwrap();
        assert_eq!(large_comms.len(), 2);

        assert_eq!(large_comms[0], LargeCommunity::new(65536, 100, 200));
        assert_eq!(large_comms[1], LargeCommunity::new(4200000000, 1, 2));

        // Verify field extraction
        assert_eq!(large_comms[0].global_admin, 65536);
        assert_eq!(large_comms[0].local_data_1, 100);
        assert_eq!(large_comms[0].local_data_2, 200);
    }

    #[test]
    fn test_read_attr_large_comms_invalid_length() {
        // Length not multiple of 12
        let bytes = vec![0x00, 0x01, 0x00, 0x00, 0x00];

        let result = read_attr_large_comms(&bytes);
        assert!(result.is_err());
        match result {
            Err(ParserError::BgpError { error, .. }) => {
                assert_eq!(
                    error,
                    BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError)
                );
            }
            _ => panic!("Expected OptionalAttributeError for invalid length"),
        }
    }

    #[test]
    fn test_ls_attribute_roundtrip() {
        let cases: Vec<(&str, LsAttr)> = vec![
            (
                "with TLVs",
                build_ls_attr(vec![
                    LsAttrTlv::Node(NodeAttrTlv::Name("router1".to_string())),
                    LsAttrTlv::Link(LinkAttrTlv::IgpMetric(10)),
                ]),
            ),
            ("empty", build_ls_attr(vec![])),
            (
                "unknown TLV preserved",
                build_ls_attr(vec![LsAttrTlv::Unknown(LsTlv {
                    tlv_type: 60000,
                    value: vec![0xCA, 0xFE],
                })]),
            ),
        ];

        for (name, ls_attr) in cases {
            let attr = PathAttribute::new(
                PathAttrFlag(PathAttrFlag::OPTIONAL),
                PathAttrValue::LsAttr(ls_attr.clone()),
            );
            let wire = write_path_attribute(&attr, true);
            let (result, consumed) = read_path_attribute(&wire, DEFAULT_FORMAT, &[]).unwrap();
            assert_eq!(consumed as usize, wire.len(), "{name}: all bytes consumed");
            let parsed = result.unwrap();
            assert_eq!(parsed.value, PathAttrValue::LsAttr(ls_attr), "{name}");
        }
    }

    #[test]
    fn test_ls_attribute_malformed_discard() {
        // Type 29 with truncated TLV inside -- should trigger Attribute Discard
        let mut value = Vec::new();
        value.extend_from_slice(&1026u16.to_be_bytes()); // TLV type
        value.extend_from_slice(&100u16.to_be_bytes()); // length claims 100 bytes
        value.extend_from_slice(&[0x01, 0x02]); // only 2 bytes available

        let mut wire = Vec::new();
        wire.push(PathAttrFlag::OPTIONAL); // flags
        wire.push(AttrType::LinkState as u8); // type 29
        wire.push(value.len() as u8); // length
        wire.extend_from_slice(&value);

        let (result, _) = read_path_attribute(&wire, DEFAULT_FORMAT, &[]).unwrap();
        assert_eq!(result, PathAttrResult::Malformed(PathAttrError::Discard));
    }

    #[test]
    fn test_nh_with_mp_reach_ignored() {
        // RFC 4760 Section 3: when MP_REACH_NLRI is present, NEXT_HOP is ignored.
        // NEXT_HOP says 10.10.10.10, MP_REACH says 192.168.1.1 -- MP_REACH wins.
        let mut attrs_bytes = Vec::new();

        // NEXT_HOP attribute with a different address than MP_REACH
        attrs_bytes.extend_from_slice(&[
            0x40, // flags: TRANSITIVE
            0x03, // type: NEXT_HOP
            0x04, // length: 4
            10, 10, 10, 10, // next_hop: 10.10.10.10
        ]);

        // MP_REACH_NLRI with next_hop 192.168.1.1
        attrs_bytes.extend_from_slice(&[
            0x80,                             // flags: OPTIONAL
            0x0e,                             // type: MP_REACH_NLRI
            MP_REACH_IPV4_SAMPLE.len() as u8, // length
        ]);
        attrs_bytes.extend_from_slice(MP_REACH_IPV4_SAMPLE);

        let (attrs, _) = read_path_attributes(&attrs_bytes, DEFAULT_FORMAT, &[]).unwrap();

        // MP_REACH next-hop is used, not the NEXT_HOP attribute
        let mp_reach = attrs.iter().find_map(|attr| match &attr.value {
            PathAttrValue::MpReachNlri(mp) => Some(mp),
            _ => None,
        });
        assert_eq!(
            mp_reach.unwrap().next_hop,
            NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn test_skipped_attr_is_not_parsed() {
        // A malformed Tunnel Encapsulation attribute is treat-as-withdraw
        // (RFC 9012 Section 13) unless it is skipped.
        let mut attrs_bytes = vec![0xc0, attr_type_code::TUNNEL_ENCAPSULATION, 2, 0xff, 0xff];
        attrs_bytes.extend_from_slice(&[0x40, attr_type_code::ORIGIN, 1, 0]);

        // (skip_attrs, expected type codes, treat-as-withdraw)
        let cases: [(&[u8], Vec<u8>, bool); 2] = [
            (&[attr_type_code::TUNNEL_ENCAPSULATION], vec![1], false),
            (&[], vec![1], true),
        ];
        for (skip_attrs, expected_types, expected_withdraw) in cases {
            let (attrs, treat_as_withdraw) =
                read_path_attributes(&attrs_bytes, DEFAULT_FORMAT, skip_attrs).unwrap();
            let types: Vec<u8> = attrs.iter().map(|attr| attr.type_code()).collect();
            assert_eq!(types, expected_types, "skip {skip_attrs:?}");
            assert_eq!(treat_as_withdraw, expected_withdraw, "skip {skip_attrs:?}");
        }
    }

    // RFC 6793 Attribute Discard Tests

    #[test]
    fn test_malformed_as4_path_aggreator_attributes_discarded() {
        struct TestCase {
            name: &'static str,
            input: &'static [u8],
            expected_offset: Option<u16>,
        }

        let tests = vec![
            TestCase {
                name: "AS4_PATH truncated - segment length claims 2 ASNs but only 1 present",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x06, // Length: 6 bytes
                    AsPathSegmentType::AsSequence as u8,
                    0x02, // Segment length claims 2 ASNs (but we only have data for 1)
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // First ASN: 10 (second ASN missing)
                ],
                expected_offset: Some(9),
            },
            TestCase {
                name: "AS4_PATH invalid segment type",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x06, // Length: 6 bytes
                    0xFF, // Invalid segment type (255)
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                ],
                expected_offset: None,
            },
            TestCase {
                name: "AS4_AGGREGATOR wrong length",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Aggregator as u8,
                    0x06, // Length: 6 bytes (should be 8)
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                    0xc0,
                    0xa8, // IP incomplete
                ],
                expected_offset: Some(9),
            },
            TestCase {
                name: "AS4_PATH too short",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x04, // Length: 4 bytes (too short - need at least 6)
                    AsPathSegmentType::AsSequence as u8,
                    0x00, // Segment length: 0
                    0x00,
                    0x00,
                ],
                expected_offset: None,
            },
            TestCase {
                name: "AS4_PATH odd length",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x07, // Length: 7 bytes (not multiple of 2)
                    AsPathSegmentType::AsSequence as u8,
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                    0x00, // Extra odd byte
                ],
                expected_offset: None,
            },
            TestCase {
                name: "AS4_PATH with AS 0",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x06,
                    AsPathSegmentType::AsSequence as u8,
                    0x01,
                    0x00,
                    0x00,
                    0x00,
                    0x00, // ASN: 0
                ],
                expected_offset: Some(9),
            },
            TestCase {
                name: "AS4_AGGREGATOR with AS 0",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Aggregator as u8,
                    0x08,
                    0x00,
                    0x00,
                    0x00,
                    0x00, // ASN: 0
                    0x0a,
                    0x00,
                    0x00,
                    0x01,
                ],
                expected_offset: Some(11),
            },
            TestCase {
                name: "AS4_PATH zero segment length",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x06, // Length: 6 bytes
                    AsPathSegmentType::AsSequence as u8,
                    0x00, // Segment length: 0 (invalid)
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                ],
                expected_offset: None,
            },
        ];

        for test in tests {
            let result = read_path_attribute(test.input, DEFAULT_FORMAT, &[]);
            assert!(result.is_ok(), "{}: should return Ok", test.name);
            let (result, offset) = result.unwrap();
            assert!(
                !matches!(result, PathAttrResult::Parsed(_)),
                "{}: malformed attribute should be discarded",
                test.name
            );
            if let Some(expected) = test.expected_offset {
                assert_eq!(offset, expected, "{}: offset mismatch", test.name);
            }
        }
    }

    #[test]
    fn test_as4_path_well_formed_accepted() {
        // Well-formed AS4_PATH should still be accepted
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
            AttrType::As4Path as u8,
            0x0a, // Length: 10 bytes
            AsPathSegmentType::AsSequence as u8,
            0x02, // Segment length: 2 ASNs
            0x00,
            0x00,
            0x00,
            0x0a, // First ASN: 10
            0x00,
            0x00,
            0x00,
            0x14, // Second ASN: 20
        ];

        let (result, _) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let attr = result.unwrap();
        if let PathAttrValue::As4Path(as_path) = attr.value {
            assert_eq!(as_path.segments.len(), 1);
            assert_eq!(
                as_path.segments[0].asn_list,
                vec![Asn::new(10).unwrap(), Asn::new(20).unwrap()]
            );
        } else {
            panic!("Expected As4Path attribute");
        }
    }

    #[test]
    fn test_validate_attribute_length() {
        // (name, attr_type, attr_len, use_4byte_asn, expect_ok)
        let tests: Vec<(&str, AttrType, u16, bool, bool)> = vec![
            // Origin: must be exactly 1
            ("origin valid", AttrType::Origin, 1, true, true),
            ("origin too short", AttrType::Origin, 0, true, false),
            ("origin too long", AttrType::Origin, 2, true, false),
            // NextHop: must be exactly 4
            ("nexthop valid", AttrType::NextHop, 4, true, true),
            ("nexthop too short", AttrType::NextHop, 3, true, false),
            ("nexthop too long", AttrType::NextHop, 5, true, false),
            // MED: must be exactly 4
            ("med valid", AttrType::MultiExtiDisc, 4, true, true),
            ("med too short", AttrType::MultiExtiDisc, 3, true, false),
            // LocalPref: must be exactly 4
            ("localpref valid", AttrType::LocalPref, 4, true, true),
            ("localpref too long", AttrType::LocalPref, 5, true, false),
            // AtomicAggregate: must be exactly 0
            ("atomic_agg valid", AttrType::AtomicAggregate, 0, true, true),
            (
                "atomic_agg nonzero",
                AttrType::AtomicAggregate,
                1,
                true,
                false,
            ),
            // RFC 7606 Section 7.7: AGGREGATOR length depends on 4-byte ASN
            (
                "aggregator 8 with 4byte",
                AttrType::Aggregator,
                8,
                true,
                true,
            ),
            (
                "aggregator 6 with 4byte",
                AttrType::Aggregator,
                6,
                true,
                false,
            ),
            (
                "aggregator 6 without 4byte",
                AttrType::Aggregator,
                6,
                false,
                true,
            ),
            (
                "aggregator 8 without 4byte",
                AttrType::Aggregator,
                8,
                false,
                false,
            ),
            ("aggregator 7", AttrType::Aggregator, 7, true, false),
            ("aggregator 0", AttrType::Aggregator, 0, true, false),
            // AsPath: variable length, always valid
            ("aspath empty", AttrType::AsPath, 0, true, true),
            ("aspath any", AttrType::AsPath, 100, true, true),
            // Communities: non-zero multiple of 4
            ("communities 4", AttrType::Communities, 4, true, true),
            ("communities 8", AttrType::Communities, 8, true, true),
            ("communities 0", AttrType::Communities, 0, true, false),
            ("communities 3", AttrType::Communities, 3, true, false),
            ("communities 5", AttrType::Communities, 5, true, false),
            // OriginatorId: must be exactly 4
            ("originator_id valid", AttrType::OriginatorId, 4, true, true),
            (
                "originator_id short",
                AttrType::OriginatorId,
                3,
                true,
                false,
            ),
            // ClusterList: non-zero multiple of 4
            ("cluster_list 4", AttrType::ClusterList, 4, true, true),
            ("cluster_list 8", AttrType::ClusterList, 8, true, true),
            ("cluster_list 0", AttrType::ClusterList, 0, true, false),
            ("cluster_list 5", AttrType::ClusterList, 5, true, false),
            // ExtendedCommunities: non-zero multiple of 8
            ("ext_comm 8", AttrType::ExtendedCommunities, 8, true, true),
            ("ext_comm 16", AttrType::ExtendedCommunities, 16, true, true),
            ("ext_comm 0", AttrType::ExtendedCommunities, 0, true, false),
            ("ext_comm 7", AttrType::ExtendedCommunities, 7, true, false),
            // LargeCommunities: non-zero multiple of 12
            ("large_comm 12", AttrType::LargeCommunities, 12, true, true),
            ("large_comm 24", AttrType::LargeCommunities, 24, true, true),
            ("large_comm 0", AttrType::LargeCommunities, 0, true, false),
            ("large_comm 11", AttrType::LargeCommunities, 11, true, false),
            // Variable length types: always valid
            ("mp_reach", AttrType::MpReachNlri, 50, true, true),
            ("mp_unreach", AttrType::MpUnreachNlri, 50, true, true),
            ("as4_path", AttrType::As4Path, 10, true, true),
            ("as4_aggregator", AttrType::As4Aggregator, 8, true, true),
        ];

        for (name, attr_type, attr_len, use_4byte_asn, expect_ok) in &tests {
            let result = validate_attribute_length(attr_type, *attr_len, &[], *use_4byte_asn);
            assert_eq!(result.is_ok(), *expect_ok, "{name}");
        }
    }

    #[test]
    fn test_validate_attribute_length_error_subcodes() {
        // Well-known attribute (Origin) -> AttributeLengthError
        let result = validate_attribute_length(&AttrType::Origin, 0, &[], true);
        if let Err(ParserError::BgpError { error, .. }) = result {
            assert_eq!(
                error,
                BgpError::UpdateMessageError(UpdateMessageError::AttributeLengthError),
            );
        } else {
            panic!("Expected AttributeLengthError for well-known Origin");
        }

        // Optional attribute (MED) -> OptionalAttributeError
        let result = validate_attribute_length(&AttrType::MultiExtiDisc, 3, &[], true);
        if let Err(ParserError::BgpError { error, .. }) = result {
            assert_eq!(
                error,
                BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
            );
        } else {
            panic!("Expected OptionalAttributeError for optional MED");
        }
    }

    #[test]
    fn test_read_attr_originator_id() {
        assert_eq!(
            read_attr_originator_id(&[192, 168, 1, 1]),
            Ok(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(
            read_attr_originator_id(&[10, 0, 0, 1]),
            Ok(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert!(read_attr_originator_id(&[10, 0, 0]).is_err());
        assert!(read_attr_originator_id(&[10, 0, 0, 1, 0]).is_err());
    }

    #[test]
    fn test_read_attr_cluster_list() {
        assert_eq!(
            read_attr_cluster_list(&[192, 168, 1, 1]),
            vec![Ipv4Addr::new(192, 168, 1, 1)]
        );
        assert_eq!(
            read_attr_cluster_list(&[192, 168, 1, 1, 10, 0, 0, 1, 172, 16, 0, 1]),
            vec![
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(172, 16, 0, 1),
            ]
        );
        assert!(read_attr_cluster_list(&[]).is_empty());
    }

    // Sample MP_REACH_NLRI for IPv4 (192.168.1.1, NLRI=10.0.0.0/8)
    pub(crate) const MP_REACH_IPV4_SAMPLE: &[u8] = &[
        0x00, 0x01, // AFI = IPv4 (1)
        0x01, // SAFI = 1 (unicast)
        0x04, // Next hop length = 4
        0xc0, 0xa8, 0x01, 0x01, // Next hop 192.168.1.1
        0x00, // Reserved
        0x08, 0x0a, // NLRI: 10.0.0.0/8
    ];

    #[test]
    fn test_attribute_flags_well_known_wrong_optional_bit() {
        // RFC 7606: flag errors on well-known attrs -> treat-as-withdraw (not session reset)
        let test_cases = vec![
            ("origin", AttrType::Origin as u8, vec![0x01, 0x00]),
            ("as_path", AttrType::AsPath as u8, vec![0x00]),
            (
                "next_hop",
                AttrType::NextHop as u8,
                vec![0x04, 0x0a, 0x00, 0x00, 0x01],
            ),
            (
                "local_pref",
                AttrType::LocalPref as u8,
                vec![0x04, 0x00, 0x00, 0x00, 0x64],
            ),
        ];

        for (name, attr_type, attr_data) in test_cases {
            let mut input = vec![PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE, attr_type];
            input.extend_from_slice(&attr_data);

            let (result, _) = read_path_attribute(&input, DEFAULT_FORMAT, &[]).unwrap();
            assert!(
                !matches!(result, PathAttrResult::Parsed(_)),
                "Failed for {}",
                name
            );
        }

        // ATOMIC_AGGREGATE -> attribute-discard
        let input = vec![
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
            AttrType::AtomicAggregate as u8,
            0x00,
        ];
        let (result, _) = read_path_attribute(&input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(!matches!(result, PathAttrResult::Parsed(_)));
    }

    #[test]
    fn test_attribute_flags_well_known_partial_bit_set() {
        // RFC 7606: flag errors on well-known attrs -> attribute discarded
        let test_cases = vec![
            ("origin", AttrType::Origin as u8, vec![0x01, 0x00]),
            ("as_path", AttrType::AsPath as u8, vec![0x00]),
            (
                "next_hop",
                AttrType::NextHop as u8,
                vec![0x04, 0x0a, 0x00, 0x00, 0x01],
            ),
            (
                "local_pref",
                AttrType::LocalPref as u8,
                vec![0x04, 0x00, 0x00, 0x00, 0x64],
            ),
        ];

        for (name, attr_type, attr_data) in test_cases {
            let mut input = vec![PathAttrFlag::TRANSITIVE | PathAttrFlag::PARTIAL, attr_type];
            input.extend_from_slice(&attr_data);

            let (result, _) = read_path_attribute(&input, DEFAULT_FORMAT, &[]).unwrap();
            assert!(
                !matches!(result, PathAttrResult::Parsed(_)),
                "Failed for {}",
                name
            );
        }

        // ATOMIC_AGGREGATE -> attribute-discard
        let input = vec![
            PathAttrFlag::TRANSITIVE | PathAttrFlag::PARTIAL,
            AttrType::AtomicAggregate as u8,
            0x00,
        ];
        let (result, _) = read_path_attribute(&input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(!matches!(result, PathAttrResult::Parsed(_)));
    }

    #[test]
    fn test_attribute_flags_optional_wrong_flags() {
        // RFC 7606: flag errors on optional attrs -> attribute discarded
        let test_cases = vec![
            (
                "med_missing_optional",
                AttrType::MultiExtiDisc as u8,
                PathAttrFlag::TRANSITIVE,
                vec![0x04, 0x00, 0x00, 0x00, 0x01],
            ),
            (
                "aggregator_missing_optional",
                AttrType::Aggregator as u8,
                PathAttrFlag::TRANSITIVE,
                vec![0x06, 0x00, 0x10, 0x0a, 0x0b, 0x0c, 0x0d],
            ),
        ];

        for (name, attr_type, wrong_flags, attr_data) in test_cases {
            let mut input = vec![wrong_flags, attr_type];
            input.extend_from_slice(&attr_data);

            let (result, _) = read_path_attribute(&input, DEFAULT_FORMAT, &[]).unwrap();
            assert!(
                !matches!(result, PathAttrResult::Parsed(_)),
                "Failed for {}",
                name
            );
        }
    }

    #[test]
    fn test_attribute_flags_extended_length_data() {
        // RFC 7606: ORIGIN flag error -> attribute discarded
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::EXTENDED_LENGTH,
            AttrType::Origin as u8,
            0x00,
            0x01,
            0x00,
        ];

        let (result, _) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(!matches!(result, PathAttrResult::Parsed(_)));
    }

    #[test]
    fn test_attribute_flags_aggregator_partial_bit_allowed() {
        // 2-byte ASN format (6 bytes) requires non-4byte-ASN session
        let format_2byte = MessageFormat {
            use_4byte_asn: false,
            ..DEFAULT_FORMAT
        };

        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE | PathAttrFlag::PARTIAL,
            AttrType::Aggregator as u8,
            0x06,
            0x00,
            0x10,
            0x0a,
            0x0b,
            0x0c,
            0x0d,
        ];

        let (result, offset) = read_path_attribute(input, format_2byte, &[]).unwrap();
        let attr = result.unwrap();
        assert_eq!(
            attr.flags.0,
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE | PathAttrFlag::PARTIAL
        );
        assert_eq!(offset, 9);
    }

    #[test]
    fn test_attribute_flags_med_partial_bit_allowed() {
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::PARTIAL,
            AttrType::MultiExtiDisc as u8,
            0x04,
            0x00,
            0x00,
            0x00,
            0x01,
        ];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let attr = result.unwrap();
        assert_eq!(attr.flags.0, PathAttrFlag::OPTIONAL | PathAttrFlag::PARTIAL);
        assert_eq!(offset, 7);
    }

    #[test]
    fn test_unrecognized_well_known_attribute() {
        // Well-known attribute (OPTIONAL=0) with unrecognized type code
        let flags = PathAttrFlag::TRANSITIVE;
        let attr_type = 200u8;
        let attr_len = 2u8;
        let attr_value = vec![0xaa, 0xbb];

        let mut input = vec![flags, attr_type, attr_len];
        input.extend_from_slice(&attr_value);

        let result = read_path_attribute(&input, DEFAULT_FORMAT, &[]);

        match result {
            Err(ParserError::BgpError { error, data }) => {
                assert_eq!(
                    error,
                    BgpError::UpdateMessageError(
                        UpdateMessageError::UnrecognizedWellKnownAttribute
                    )
                );
                assert_eq!(data, input);
            }
            _ => panic!("Expected UnrecognizedWellKnownAttribute error"),
        }
    }

    #[test]
    fn test_unknown_optional_attributes() {
        let test_cases = vec![
            (
                PathAttrFlag::OPTIONAL,
                200u8,
                vec![0x01, 0x02, 0x03],
                PathAttrFlag::OPTIONAL, // Non-transitive: PARTIAL bit NOT set
            ),
            (
                PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                201u8,
                vec![0xde, 0xad, 0xbe, 0xef],
                PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE | PathAttrFlag::PARTIAL, // Transitive: PARTIAL bit set
            ),
        ];

        for (input_flags, attr_type, attr_value, expected_flags) in test_cases {
            let mut input = vec![input_flags, attr_type, attr_value.len() as u8];
            input.extend_from_slice(&attr_value);

            let (result, offset) = read_path_attribute(&input, DEFAULT_FORMAT, &[]).unwrap();
            let attr = result.unwrap();

            assert_eq!(
                attr,
                PathAttribute {
                    flags: PathAttrFlag(expected_flags),
                    value: PathAttrValue::Unknown {
                        type_code: attr_type,
                        flags: expected_flags,
                        data: attr_value.clone(),
                    },
                }
            );
            assert_eq!(offset as usize, input.len());

            // Roundtrip test
            let output = write_path_attribute(&attr, false);
            let (result, _) = read_path_attribute(&output, DEFAULT_FORMAT, &[]).unwrap();
            let parsed_attr = result.unwrap();
            assert_eq!(parsed_attr, attr);
        }
    }
}
