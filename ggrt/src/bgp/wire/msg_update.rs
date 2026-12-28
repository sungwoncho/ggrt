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

// Re-export public types
pub use super::msg_update_types::{
    attr_flags, attr_type_code, Aggregator, AsPath, AsPathSegment, AsPathSegmentType,
    LargeCommunity, NextHopAddr, Origin, PathAttrFlag, PathAttrValue, PathAttribute,
};

use super::comm::Community;
use super::comm_ext::is_tunnel_comm;
use super::evpn_nlri::EvpnNlri;
use super::ls_attr::LsAttr;
use super::ls_nlri::LsNlri;
use super::mp::{Afi, AfiSafi, Safi};
use super::msg::{Message, MessageFormat, MessageType};
use super::msg_notification::{BgpError, UpdateMessageError};
use super::msg_update_codec::{
    format_bytes_hex, read_path_attributes, validate_well_known_mandatory_attributes,
    write_nlri_list, write_path_attributes,
};
use super::msg_update_types::Nlri;
use super::reader::ByteReader;
use super::tunnel::TunnelEncap;
use super::utils::{parse_nlri_list, ParserError};
use crate::bgp::log::{debug, warn};
use crate::conf::bgp::Asn;
use crate::net::IpNetwork;
use std::collections::HashSet;

fn malformed_attribute_list() -> ParserError {
    ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList),
        data: Vec::new(),
    }
}

impl UpdateMessage {
    pub fn nlri_prefixes(&self) -> Vec<IpNetwork> {
        let mut prefixes: Vec<IpNetwork> = self.nlri_list.iter().map(|nlri| nlri.prefix).collect();

        // Add NLRI from MP_REACH_NLRI if present
        for attr in &self.path_attributes {
            if let PathAttrValue::MpReachNlri(ref mp_reach) = attr.value {
                prefixes.extend(mp_reach.nlri.iter().map(|nlri| nlri.prefix));
            }
        }

        prefixes
    }

    /// Returns all NLRI entries with their path identifiers (RFC 7911).
    pub fn nlri_list(&self) -> Vec<Nlri> {
        let mut nlri = self.nlri_list.clone();

        for attr in &self.path_attributes {
            if let PathAttrValue::MpReachNlri(ref mp_reach) = attr.value {
                nlri.extend_from_slice(&mp_reach.nlri);
            }
        }

        nlri
    }

    pub fn withdrawn_routes(&self) -> Vec<Nlri> {
        let mut withdrawn = self.withdrawn_routes.clone();

        // Add withdrawn routes from MP_UNREACH_NLRI if present
        for attr in &self.path_attributes {
            if let PathAttrValue::MpUnreachNlri(ref mp_unreach) = attr.value {
                withdrawn.extend(mp_unreach.withdrawn_routes.clone());
            }
        }

        withdrawn
    }

    /// Returns all BGP-LS NLRIs from MP_REACH_NLRI attributes.
    pub fn ls_nlri_list(&self) -> Vec<LsNlri> {
        let mut ls_nlri = Vec::new();
        for attr in &self.path_attributes {
            if let PathAttrValue::MpReachNlri(ref mp_reach) = attr.value {
                if mp_reach.afi == Afi::LinkState {
                    ls_nlri.extend(mp_reach.ls_nlri.clone());
                }
            }
        }
        ls_nlri
    }

    /// Returns all BGP-LS withdrawn NLRIs from MP_UNREACH_NLRI attributes.
    pub fn ls_withdrawn_list(&self) -> Vec<LsNlri> {
        let mut ls_withdrawn = Vec::new();
        for attr in &self.path_attributes {
            if let PathAttrValue::MpUnreachNlri(ref mp_unreach) = attr.value {
                if mp_unreach.afi == Afi::LinkState {
                    ls_withdrawn.extend(mp_unreach.ls_withdrawn.clone());
                }
            }
        }
        ls_withdrawn
    }

    /// EVPN routes in MP_REACH_NLRI.
    pub fn evpn_nlri_list(&self) -> Vec<EvpnNlri> {
        self.path_attributes
            .iter()
            .filter_map(|attr| match &attr.value {
                PathAttrValue::MpReachNlri(mp_reach) => Some(mp_reach.evpn_nlri.iter()),
                _ => None,
            })
            .flatten()
            .cloned()
            .collect()
    }

    /// EVPN routes in MP_UNREACH_NLRI.
    pub fn evpn_withdrawn_list(&self) -> Vec<EvpnNlri> {
        self.path_attributes
            .iter()
            .filter_map(|attr| match &attr.value {
                PathAttrValue::MpUnreachNlri(mp_unreach) => Some(mp_unreach.evpn_withdrawn.iter()),
                _ => None,
            })
            .flatten()
            .cloned()
            .collect()
    }

    pub fn origin(&self) -> Option<Origin> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::Origin(origin) = attr.value {
                Some(origin)
            } else {
                None
            }
        })
    }

    pub fn as_path(&self) -> Option<Vec<AsPathSegment>> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::AsPath(ref as_path) = attr.value {
                Some(as_path.segments.clone())
            } else {
                None
            }
        })
    }

    /// RFC 6793: Extract AS4_PATH attribute if present
    pub fn as4_path(&self) -> Option<Vec<AsPathSegment>> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::As4Path(ref as4_path) = attr.value {
                Some(as4_path.segments.clone())
            } else {
                None
            }
        })
    }

    /// RFC 6793: Extract AGGREGATOR attribute if present
    pub fn aggregator(&self) -> Option<Aggregator> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::Aggregator(ref aggregator) = attr.value {
                Some(aggregator.clone())
            } else {
                None
            }
        })
    }

    /// RFC 6793: Extract AS4_AGGREGATOR attribute if present
    pub fn as4_aggregator(&self) -> Option<Aggregator> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::As4Aggregator(ref as4_aggregator) = attr.value {
                Some(as4_aggregator.clone())
            } else {
                None
            }
        })
    }

    /// RFC 6793: Transform AS_PATH for old speakers (2-byte ASN only)
    /// Returns replacement attributes: AS_PATH with AS_TRANS + AS4_PATH
    fn transform_as_path_for_old_speaker(
        attr: &PathAttribute,
        as_path: &AsPath,
    ) -> Vec<PathAttribute> {
        // Check if any ASN > 65535
        let has_large_asn = as_path
            .segments
            .iter()
            .any(|seg| seg.asn_list.iter().any(|asn| asn.as_u16().is_none()));

        if !has_large_asn {
            // No large ASNs, keep as-is
            return vec![attr.clone()];
        }

        let mut result = Vec::new();

        // Create AS_PATH with AS_TRANS substitution
        let mut segments_2byte = Vec::new();
        for seg in &as_path.segments {
            let asn_list_2byte: Vec<Asn> =
                seg.asn_list.iter().map(|asn| asn.with_as_trans()).collect();
            segments_2byte.push(AsPathSegment {
                segment_type: seg.segment_type,
                asn_list: asn_list_2byte,
            });
        }

        result.push(PathAttribute {
            flags: attr.flags.clone(),
            value: PathAttrValue::AsPath(AsPath {
                segments: segments_2byte,
            }),
        });

        // Generate AS4_PATH (exclude confederation segments per RFC 6793)
        let segments_4byte: Vec<AsPathSegment> = as_path
            .segments
            .iter()
            .filter(|seg| {
                !matches!(
                    seg.segment_type,
                    AsPathSegmentType::AsConfedSequence | AsPathSegmentType::AsConfedSet
                )
            })
            .cloned()
            .collect();

        if !segments_4byte.is_empty() {
            result.push(PathAttribute {
                flags: PathAttrFlag(attr_flags::OPTIONAL | attr_flags::TRANSITIVE),
                value: PathAttrValue::As4Path(AsPath {
                    segments: segments_4byte,
                }),
            });
        }

        result
    }

    /// RFC 6793: Transform AGGREGATOR for old speakers (2-byte ASN only)
    /// Returns replacement attributes: AGGREGATOR with AS_TRANS + AS4_AGGREGATOR
    fn transform_aggregator_for_old_speaker(
        attr: &PathAttribute,
        agg: &Aggregator,
    ) -> Vec<PathAttribute> {
        if agg.asn.as_u16().is_some() {
            // ASN fits in 2 bytes, keep as-is
            return vec![attr.clone()];
        }

        vec![
            // AGGREGATOR with AS_TRANS
            PathAttribute {
                flags: attr.flags.clone(),
                value: PathAttrValue::Aggregator(Aggregator {
                    asn: agg.asn.with_as_trans(),
                    ip_addr: agg.ip_addr,
                }),
            },
            // AS4_AGGREGATOR with real ASN
            PathAttribute {
                flags: PathAttrFlag(attr_flags::OPTIONAL | attr_flags::TRANSITIVE),
                value: PathAttrValue::As4Aggregator(agg.clone()),
            },
        ]
    }

    /// RFC 6793 Section 4.1: Strip AS4_PATH/AS4_AGGREGATOR from NEW speakers
    /// NEW speakers MUST NOT send these attributes to other NEW speakers
    /// This method discards them when received (protocol violation)
    pub fn strip_as4_attributes(&mut self) {
        self.path_attributes.retain(|attr| {
            !matches!(
                attr.value,
                PathAttrValue::As4Path(_) | PathAttrValue::As4Aggregator(_)
            )
        });
    }

    /// Remove Encapsulation and Router's MAC extended communities.
    pub fn strip_tunnel_comms(&mut self) {
        for attr in &mut self.path_attributes {
            if let PathAttrValue::ExtendedCommunities(comms) = &mut attr.value {
                comms.retain(|extcomm| !is_tunnel_comm(*extcomm));
            }
        }
    }

    pub fn path_attributes(&self) -> &[PathAttribute] {
        &self.path_attributes
    }

    /// Returns the leftmost AS in the AS_PATH attribute.
    pub fn leftmost_as(&self) -> Option<Asn> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::AsPath(ref as_path) = attr.value {
                as_path.leftmost_as()
            } else {
                None
            }
        })
    }

    /// Routes in the classic NLRI field, which use NEXT_HOP (RFC 4760 Section 3).
    pub fn classic_nlri(&self) -> &[Nlri] {
        &self.nlri_list
    }

    /// Routes in MP_REACH_NLRI.
    pub fn mp_reach_nlri(&self) -> Vec<Nlri> {
        let mut nlri = Vec::new();
        for attr in &self.path_attributes {
            if let PathAttrValue::MpReachNlri(ref mp_reach) = attr.value {
                nlri.extend_from_slice(&mp_reach.nlri);
            }
        }
        nlri
    }

    /// The NEXT_HOP attribute.
    pub fn nh_attr(&self) -> Option<NextHopAddr> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::NextHop(ref nh) = attr.value {
                Some(*nh)
            } else {
                None
            }
        })
    }

    /// The next hop in MP_REACH_NLRI.
    pub fn mp_reach_nh(&self) -> Option<NextHopAddr> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::MpReachNlri(ref mp_reach) = attr.value {
                Some(mp_reach.next_hop)
            } else {
                None
            }
        })
    }

    pub fn nh(&self) -> Option<NextHopAddr> {
        // First check for MP_REACH_NLRI
        for attr in &self.path_attributes {
            if let PathAttrValue::MpReachNlri(ref mp_reach) = attr.value {
                return Some(mp_reach.next_hop);
            }
        }

        // Fall back to traditional NEXT_HOP attribute
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::NextHop(ref nh) = attr.value {
                Some(*nh)
            } else {
                None
            }
        })
    }

    pub fn local_pref(&self) -> Option<u32> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::LocalPref(pref) = attr.value {
                Some(pref)
            } else {
                None
            }
        })
    }

    pub fn med(&self) -> Option<u32> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::MultiExtiDisc(med) = attr.value {
                Some(med)
            } else {
                None
            }
        })
    }

    pub fn atomic_aggregate(&self) -> bool {
        self.path_attributes
            .iter()
            .any(|attr| attr.value == PathAttrValue::AtomicAggregate)
    }

    /// Type codes of recognized optional transitive attributes received with
    /// Partial set.
    pub fn partial_attrs(&self) -> Vec<u8> {
        let partial = PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE | PathAttrFlag::PARTIAL;
        self.path_attributes
            .iter()
            .filter(|attr| {
                !matches!(attr.value, PathAttrValue::Unknown { .. })
                    && attr.flags.0 & partial == partial
            })
            .map(PathAttribute::type_code)
            .collect()
    }

    pub fn unknown_attrs(&self) -> Vec<PathAttribute> {
        self.path_attributes
            .iter()
            .filter_map(|attr| {
                if matches!(attr.value, PathAttrValue::Unknown { .. }) {
                    Some(attr.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn comms(&self) -> Option<Vec<Community>> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::Communities(ref comms) = attr.value {
                Some(comms.clone())
            } else {
                None
            }
        })
    }

    pub fn ext_comms(&self) -> Option<Vec<u64>> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::ExtendedCommunities(ref ext_comms) = attr.value {
                Some(ext_comms.clone())
            } else {
                None
            }
        })
    }

    pub fn large_comms(&self) -> Option<Vec<LargeCommunity>> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::LargeCommunities(ref large_comms) = attr.value {
                Some(large_comms.clone())
            } else {
                None
            }
        })
    }

    /// RFC 4456: Get ORIGINATOR_ID attribute if present
    pub fn originator_id(&self) -> Option<std::net::Ipv4Addr> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::OriginatorId(originator_id) = attr.value {
                Some(originator_id)
            } else {
                None
            }
        })
    }

    /// RFC 4456: Get CLUSTER_LIST attribute if present
    pub fn cluster_list(&self) -> Option<Vec<std::net::Ipv4Addr>> {
        self.path_attributes.iter().find_map(|attr| {
            if let PathAttrValue::ClusterList(ref cluster_list) = attr.value {
                Some(cluster_list.clone())
            } else {
                None
            }
        })
    }

    /// RFC 9012: Get Tunnel Encapsulation attribute (type 23) if present
    pub fn tunnel_encap(&self) -> Option<TunnelEncap> {
        self.path_attributes
            .iter()
            .find_map(|attr| match &attr.value {
                PathAttrValue::TunnelEncap(tunnel_encap) => Some(tunnel_encap.clone()),
                _ => None,
            })
    }

    /// RFC 9552: Get BGP-LS Attribute (type 29) if present
    pub fn ls_attr(&self) -> Option<LsAttr> {
        self.path_attributes
            .iter()
            .find_map(|attr| match &attr.value {
                PathAttrValue::LsAttr(ls_attr) => Some(ls_attr.clone()),
                _ => None,
            })
    }

    pub fn use_4byte_asn(&self) -> bool {
        self.format.use_4byte_asn
    }

    /// Parse an UPDATE body. Attributes whose type is in `skip_attrs` are
    /// skipped without being parsed.
    pub fn from_bytes(
        bytes: Vec<u8>,
        format: MessageFormat,
        skip_attrs: &[u8],
    ) -> Result<UpdateMessage, ParserError> {
        let data = bytes.as_slice();

        // Standard withdrawn/NLRI fields are always IPv4 Unicast (RFC 4271)
        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv4_add_path = format.add_path.contains(&ipv4_unicast);

        // RFC 4271 Section 4.3 layout. Length fields that don't fit the body
        // are Malformed Attribute List (RFC 4271 Section 6.3).
        let mut body = ByteReader::new(data);
        let withdrawn_routes_len = body.u16().map_err(|_| malformed_attribute_list())?;
        let withdrawn = body
            .bytes(withdrawn_routes_len.into())
            .map_err(|_| malformed_attribute_list())?;
        let total_path_attributes_len = body.u16().map_err(|_| malformed_attribute_list())?;
        let attrs = body
            .bytes(total_path_attributes_len.into())
            .map_err(|_| malformed_attribute_list())?;
        let nlri = body.rest();

        // RFC 7606 Section 3(j): a malformed Withdrawn Routes field resets the session.
        let withdrawn_routes = parse_nlri_list(withdrawn, ipv4_add_path)?;

        let (mut path_attributes, mut treat_as_withdraw) =
            read_path_attributes(attrs, format, skip_attrs)?;

        let nlri_list: Vec<Nlri> = match total_path_attributes_len {
            0 => vec![],
            _ => parse_nlri_list(nlri, ipv4_add_path)?,
        };

        // RFC 4271 Section 5 + RFC 4760 Section 3: ORIGIN and AS_PATH must
        // be present when advertising routes via either NLRI field or MP_REACH_NLRI.
        let has_mp_reach_nlri = path_attributes.iter().any(|attr| {
            matches!(&attr.value, PathAttrValue::MpReachNlri(mp)
                if !mp.nlri.is_empty() || !mp.evpn_nlri.is_empty())
        });
        if !nlri_list.is_empty() || has_mp_reach_nlri {
            treat_as_withdraw |=
                !validate_well_known_mandatory_attributes(&path_attributes, !nlri_list.is_empty());
        }
        if !nlri_list.is_empty() || has_tunnel_encap_mp_reach(&path_attributes) {
            treat_as_withdraw |= !validate_tunnel_encap(&path_attributes);
            remove_invalid_tunnels(&mut path_attributes);
        }

        if treat_as_withdraw {
            if should_escalate_to_session_reset(
                &nlri_list,
                has_mp_reach_nlri,
                &path_attributes,
                total_path_attributes_len.into(),
            ) {
                warn!("treat-as-withdraw with no reachable NLRI, escalating to session reset per RFC 7606 Section 5.2");
                return Err(malformed_attribute_list());
            }

            // Collect all routes from every source into withdrawals
            let mut all_withdrawn: HashSet<Nlri> = HashSet::from_iter(withdrawn_routes);
            all_withdrawn.extend(nlri_list);
            all_withdrawn.extend(collect_mp_nlri(&path_attributes));
            let evpn_withdrawn = collect_evpn_nlri(&path_attributes);

            // RFC 7606 Section 6: log the full UPDATE body for debugging
            warn!(
                route_count = all_withdrawn.len() + evpn_withdrawn.len(),
                update_hex = %format_bytes_hex(data),
                "treat-as-withdraw per RFC 7606"
            );

            Ok(Self::new_withdraw(
                all_withdrawn.into_iter().collect(),
                evpn_withdrawn,
                format,
            ))
        } else {
            remove_invalid_ipv6_prefixes(&mut path_attributes);
            Ok(UpdateMessage {
                withdrawn_routes_len,
                withdrawn_routes,
                total_path_attributes_len,
                path_attributes,
                nlri_list,
                format,
            })
        }
    }

    /// Check if this UPDATE is an End-of-RIB marker (RFC 4724)
    pub fn is_eor(&self) -> bool {
        self.eor_afi_safi().is_some()
    }

    /// Extract the AFI/SAFI from an End-of-RIB marker (RFC 4724).
    /// - IPv4 Unicast: empty UPDATE (no withdrawn, no path attributes, no NLRI)
    /// - Other AFI/SAFI: only MP_UNREACH_NLRI with empty withdrawn routes
    pub fn eor_afi_safi(&self) -> Option<AfiSafi> {
        if !self.withdrawn_routes.is_empty() || !self.nlri_list.is_empty() {
            return None;
        }

        // IPv4 Unicast EoR: completely empty UPDATE (RFC 4724 Section 2), not
        // one whose attributes were all discarded
        if self.path_attributes.is_empty() && self.total_path_attributes_len == 0 {
            return Some(AfiSafi::new(Afi::Ipv4, Safi::Unicast));
        }

        // Other AFI/SAFI EoR: single MP_UNREACH_NLRI with empty withdrawn
        // routes, not one whose routes were all discarded
        if self.path_attributes.len() == 1 {
            if let PathAttrValue::MpUnreachNlri(ref mp_unreach) = self.path_attributes[0].value {
                if mp_unreach.is_eor {
                    return Some(AfiSafi::new(mp_unreach.afi, mp_unreach.safi));
                }
            }
        }

        None
    }
}

/// Where an UPDATE carries reachable routes. Each has its own next hop
/// (RFC 4760 Section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NlriField {
    /// The classic NLRI field, with the NEXT_HOP attribute.
    Classic,
    /// MP_REACH_NLRI, with the next hop in that attribute.
    MpReach,
}

#[derive(Debug, PartialEq, Clone)]
pub struct UpdateMessage {
    pub(super) withdrawn_routes_len: u16,
    /// Each withdrawn route carries its own optional path_id for ADD-PATH
    pub(super) withdrawn_routes: Vec<Nlri>,
    pub(super) total_path_attributes_len: u16,
    pub(super) path_attributes: Vec<PathAttribute>,
    pub(super) nlri_list: Vec<Nlri>,
    /// Message encoding format based on negotiated capabilities
    pub(super) format: MessageFormat,
}

impl Message for UpdateMessage {
    fn kind(&self) -> MessageType {
        MessageType::Update
    }

    fn to_bytes(&self) -> Vec<u8> {
        // RFC 6793: Transform attributes based on peer capability
        let path_attributes = if self.format.use_4byte_asn {
            // NEW speaker: Strip AS4_PATH/AS4_AGGREGATOR
            self.path_attributes
                .iter()
                .filter(|attr| {
                    !matches!(
                        attr.value,
                        PathAttrValue::As4Path(_) | PathAttrValue::As4Aggregator(_)
                    )
                })
                .cloned()
                .collect()
        } else {
            // OLD speaker: Transform AS_PATH/AGGREGATOR for 2-byte ASN encoding
            let mut new_attrs = Vec::new();
            for attr in &self.path_attributes {
                match &attr.value {
                    PathAttrValue::AsPath(as_path) => {
                        new_attrs.extend(Self::transform_as_path_for_old_speaker(attr, as_path));
                    }
                    PathAttrValue::Aggregator(agg) => {
                        new_attrs.extend(Self::transform_aggregator_for_old_speaker(attr, agg));
                    }
                    _ => {
                        new_attrs.push(attr.clone());
                    }
                }
            }
            new_attrs
        };

        let mut bytes = Vec::new();

        // Withdrawn routes
        let withdrawn_routes_bytes = write_nlri_list(&self.withdrawn_routes);
        bytes.extend_from_slice(&(withdrawn_routes_bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&withdrawn_routes_bytes);

        // Path attributes
        let path_attributes_bytes =
            write_path_attributes(&path_attributes, self.format.use_4byte_asn);
        bytes.extend_from_slice(&(path_attributes_bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&path_attributes_bytes);

        // NLRI
        let nlri_bytes = write_nlri_list(&self.nlri_list);
        bytes.extend_from_slice(&nlri_bytes);

        bytes
    }
}

/// RFC 7606 Section 5.2: when treat-as-withdraw is triggered on an UPDATE
/// with path attributes beyond MP_UNREACH_NLRI but no reachable NLRI, we
/// can't be confident the NLRI were successfully parsed. Escalate to session
/// reset. Uses total_path_attributes_len (wire) because malformed attrs are
/// stripped during parsing.
fn should_escalate_to_session_reset(
    nlri_list: &[Nlri],
    has_mp_reach_nlri: bool,
    path_attributes: &[PathAttribute],
    total_path_attributes_len: usize,
) -> bool {
    if !nlri_list.is_empty() || has_mp_reach_nlri {
        return false; // has reachable NLRI, treat-as-withdraw is fine
    }
    if total_path_attributes_len == 0 {
        return false; // no path attributes on wire
    }
    // Wire had path attributes but no reachable NLRI. The only safe case
    // is a pure withdraw: exactly one MP_UNREACH_NLRI and nothing else.
    !(path_attributes.len() == 1
        && matches!(path_attributes[0].value, PathAttrValue::MpUnreachNlri(_)))
}

/// Whether MP_REACH_NLRI carries routes of a family that can have the Tunnel
/// Encapsulation attribute (RFC 9012 Section 6): IPv4 unicast, IPv6 unicast or
/// EVPN.
fn has_tunnel_encap_mp_reach(path_attributes: &[PathAttribute]) -> bool {
    path_attributes.iter().any(|attr| {
        matches!(&attr.value, PathAttrValue::MpReachNlri(mp)
            if (mp.safi == Safi::Unicast && !mp.nlri.is_empty()) || !mp.evpn_nlri.is_empty())
    })
}

/// RFC 9012 Section 13: false when the Tunnel Encapsulation attribute has no
/// valid tunnel.
fn validate_tunnel_encap(path_attributes: &[PathAttribute]) -> bool {
    let valid = path_attributes.iter().all(|attr| match &attr.value {
        PathAttrValue::TunnelEncap(tunnel_encap) => tunnel_encap.is_valid(),
        _ => true,
    });
    if !valid {
        warn!("Tunnel Encapsulation attribute without a valid tunnel, treat-as-withdraw per RFC 9012 Section 13");
    }
    valid
}

/// RFC 9012 Section 13: remove tunnels with a malformed egress endpoint from
/// the Tunnel Encapsulation attribute.
fn remove_invalid_tunnels(path_attributes: &mut [PathAttribute]) {
    for attr in path_attributes {
        if let PathAttrValue::TunnelEncap(tunnel_encap) = &mut attr.value {
            let removed = tunnel_encap.remove_invalid_tunnels();
            if removed > 0 {
                debug!(
                    removed,
                    "removed tunnels with a malformed egress endpoint per RFC 9012 Section 13"
                );
            }
        }
    }
}

/// RFC 4271 Section 6.3: remove link-local and multicast prefixes from
/// MP_REACH_NLRI. MP_UNREACH_NLRI keeps them, as an empty one is an End-of-RIB
/// marker (RFC 4724 Section 2).
fn remove_invalid_ipv6_prefixes(path_attributes: &mut [PathAttribute]) {
    for attr in path_attributes {
        if let PathAttrValue::MpReachNlri(mp_reach) = &mut attr.value {
            mp_reach.nlri.retain(|nlri| {
                let invalid = matches!(nlri.prefix, IpNetwork::V6(net)
                    if net.is_link_local() || net.is_multicast());
                if invalid {
                    warn!(prefix = %nlri.prefix, "ignoring link-local or multicast prefix per RFC 4271 Section 6.3");
                }
                !invalid
            });
        }
    }
}

/// Collect the IPv4 and IPv6 NLRI from MP_REACH_NLRI and MP_UNREACH_NLRI attributes.
fn collect_mp_nlri(path_attributes: &[PathAttribute]) -> Vec<Nlri> {
    let mut nlri = Vec::new();
    for attr in path_attributes {
        match &attr.value {
            PathAttrValue::MpReachNlri(mp_reach) => nlri.extend_from_slice(&mp_reach.nlri),
            PathAttrValue::MpUnreachNlri(mp_unreach) => {
                nlri.extend_from_slice(&mp_unreach.withdrawn_routes)
            }
            _ => {}
        }
    }
    nlri
}

/// Collect the EVPN NLRI from MP_REACH_NLRI and MP_UNREACH_NLRI attributes.
fn collect_evpn_nlri(path_attributes: &[PathAttribute]) -> Vec<EvpnNlri> {
    path_attributes
        .iter()
        .filter_map(|attr| match &attr.value {
            PathAttrValue::MpReachNlri(mp_reach) => Some(&mp_reach.evpn_nlri),
            PathAttrValue::MpUnreachNlri(mp_unreach) => Some(&mp_unreach.evpn_withdrawn),
            _ => None,
        })
        .flatten()
        .cloned()
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bgp::table::{Path, PathAttrs, RouteSource};
    use crate::bgp::wire::comm::NO_EXPORT;
    use crate::bgp::wire::evpn_nlri::EvpnRoute;
    use crate::bgp::wire::ls_attr::{build_ls_attr, LsAttrTlv, NodeAttrTlv};
    use crate::bgp::wire::ls_nlri::{
        build_ls_nlri, LsDescriptors, LsNlriType, LsProtocolId, NodeDescriptor,
    };
    use crate::bgp::wire::msg::AfiSafiMask;
    use crate::bgp::wire::msg_update_codec::{read_path_attribute, write_path_attribute};
    use crate::bgp::wire::msg_update_types::{AttrType, MpReachNlri, MpUnreachNlri, PathId};
    use crate::bgp::wire::rd::{RouteDistinguisher, RD_LEN};
    use crate::bgp::wire::{
        nlri_v4, ADDPATH_FORMAT, DEFAULT_FORMAT, PATH_ATTR_COMMUNITIES_TWO,
        PATH_ATTR_EXTENDED_COMMUNITIES_TWO,
    };
    use crate::net::{Ipv4Net, Ipv6Net};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use thin_vec::{thin_vec, ThinVec};

    /// Test helper to create a base Path with sensible defaults
    pub(crate) fn test_path() -> Path {
        Path::new(PathAttrs {
            origin: Origin::IGP,
            as_path: ThinVec::new(),
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            source: RouteSource::Local,
            local_pref: None,
            med: None,
            atomic_aggregate: false,
            aggregator: None,
            communities: ThinVec::new(),
            extended_communities: ThinVec::new(),
            large_communities: ThinVec::new(),
            unknown_attrs: ThinVec::new(),
            originator_id: None,
            cluster_list: ThinVec::new(),
            ls_attr: None,
            tunnel_encap: None,
            evpn_attrs: None,
            partial_attrs: ThinVec::new(),
            source_addr: None,
        })
    }

    // Sample MP_REACH_NLRI for tests (192.168.1.1, NLRI=10.0.0.0/8)
    fn sample_mp_reach() -> MpReachNlri {
        MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
            nlri: vec![nlri_v4(10, 0, 0, 0, 8, None)],
            ls_nlri: vec![],
            evpn_nlri: vec![],
        }
    }

    const PATH_ATTR_ORIGIN_EGP: &[u8] =
        &[PathAttrFlag::TRANSITIVE, AttrType::Origin as u8, 0x01, 1];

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

    const PATH_ATTR_NEXT_HOP_IPV4: &[u8] = &[
        PathAttrFlag::TRANSITIVE,
        AttrType::NextHop as u8,
        0x04,
        0xc8,
        0xc9,
        0xca,
        0xcb,
    ];

    const WITHDRAWN_ROUTES_BYTES: &[u8] = &[
        0x00, 0x0c, // Withdrawn routes length (12 bytes: 3 routes * 4 bytes each)
        0x18, 0x0a, 0x0b, 0x0c, // Withdrawn route #1: /24 prefix
        0x18, 0x0a, 0x0b, 0x0d, // Withdrawn route #2: /24 prefix
        0x18, 0x0a, 0x0b, 0x0e, // Withdrawn route #3: /24 prefix
    ];

    const PATH_ATTR_ORIGIN_IGP: &[u8] =
        &[PathAttrFlag::TRANSITIVE, AttrType::Origin as u8, 0x01, 0x00];

    const PATH_ATTR_AS_PATH_EMPTY: &[u8] =
        &[PathAttrFlag::TRANSITIVE, AttrType::AsPath as u8, 0x00];

    const PATH_ATTR_NEXT_HOP: &[u8] = &[
        PathAttrFlag::TRANSITIVE,
        AttrType::NextHop as u8,
        0x04,
        0x0a,
        0x00,
        0x00,
        0x01,
    ];

    const PATH_ATTR_LOCAL_PREF: &[u8] = &[
        PathAttrFlag::TRANSITIVE,
        AttrType::LocalPref as u8,
        0x04,
        0x00,
        0x00,
        0x00,
        0x64,
    ];

    const NLRI_SINGLE: &[u8] = &[0x18, 0x0a, 0x0b, 0x0c];

    fn build_update_body(attrs: &[&[u8]], nlri: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();

        // Withdrawn routes length
        body.extend_from_slice(&[0x00, 0x00]);

        // Total path attributes length
        let total_attr_len: usize = attrs.iter().map(|a| a.len()).sum();
        body.extend_from_slice(&(total_attr_len as u16).to_be_bytes());

        // Path attributes
        for attr in attrs {
            body.extend_from_slice(attr);
        }

        // NLRI
        body.extend_from_slice(nlri);

        body
    }

    macro_rules! test_message_from_bytes {
        ($name: ident, $input: expr, expected $expected:expr) => {
            #[test]
            fn $name() {
                let message = UpdateMessage::from_bytes($input, DEFAULT_FORMAT, &[]).unwrap();
                assert_eq!(message, $expected)
            }
        };
    }

    test_message_from_bytes!(
        message_from_bytes,
        [
            WITHDRAWN_ROUTES_BYTES,
            &[
                0x00, 0x18, // Total path attribute length (24 bytes)
            ],
            PATH_ATTR_ORIGIN_EGP,
            PATH_ATTR_AS_PATH,
            PATH_ATTR_NEXT_HOP_IPV4,
            &[
                0x18, 0x0a, 0x0b, 0x0f, // NLRI #1: /24 prefix
                0x18, 0x0a, 0x0b, 0x10, // NLRI #2: /24 prefix
            ]

        ].concat(),
        expected UpdateMessage{
            withdrawn_routes_len: 12,
            withdrawn_routes: vec![
                nlri_v4(10, 11, 12, 0, 24, None),
                nlri_v4(10, 11, 13, 0, 24, None),
                nlri_v4(10, 11, 14, 0, 24, None),
            ],
            total_path_attributes_len: 24,
            format: DEFAULT_FORMAT,
            path_attributes: vec![
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::Origin(Origin::try_from(1).unwrap()),
                },
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::AsPath(
                        AsPath {
                            segments: vec![
                                AsPathSegment {
                                    segment_type: AsPathSegmentType::AsSet,
                                    asn_list: vec![Asn::new(16).unwrap(), Asn::new(274).unwrap()],
                                }
                            ]
                        }
                    ),
                },
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::NextHop(NextHopAddr::Ipv4(Ipv4Addr::new(200, 201, 202, 203))),
                }
            ],
            nlri_list: vec![
                nlri_v4(10, 11, 15, 0, 24, None),
                nlri_v4(10, 11, 16, 0, 24, None),
            ],
        }
    );

    test_message_from_bytes!(
        message_from_bytes_no_withdrawn_routes,
        [
            &[
                0x00, 0x00, // Withdrawn routes length
                0x00, 0x18, // Total path attribute length (24 bytes)
            ],
            PATH_ATTR_ORIGIN_EGP,
            PATH_ATTR_AS_PATH,
            PATH_ATTR_NEXT_HOP_IPV4,
            &[
                0x18, 0x0a, 0x0b, 0x0f, // NLRI #1: /24 prefix
            ]

        ].concat(),
        expected UpdateMessage{
            withdrawn_routes_len: 0,
            withdrawn_routes: vec![],
            total_path_attributes_len: 24,
            format: DEFAULT_FORMAT,
            path_attributes: vec![
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::Origin(Origin::try_from(1).unwrap()),
                },
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::AsPath(
                        AsPath {
                            segments: vec![
                                AsPathSegment {
                                    segment_type: AsPathSegmentType::AsSet,
                                    asn_list: vec![Asn::new(16).unwrap(), Asn::new(274).unwrap()],
                                }
                            ]
                        }
                    ),
                },
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::NextHop(NextHopAddr::Ipv4(Ipv4Addr::new(200, 201, 202, 203))),
                }
            ],
            nlri_list: vec![
                nlri_v4(10, 11, 15, 0, 24, None),
            ],
        }
    );

    test_message_from_bytes!(
        message_from_bytes_no_path_attributes,
        [
            WITHDRAWN_ROUTES_BYTES,
            &[
                0x00, 0x00, // Total path attribute length
            ],
        ].concat(),
        expected UpdateMessage{
            withdrawn_routes_len: 12,
            withdrawn_routes: vec![
                nlri_v4(10, 11, 12, 0, 24, None),
                nlri_v4(10, 11, 13, 0, 24, None),
                nlri_v4(10, 11, 14, 0, 24, None),
            ],
            total_path_attributes_len: 0,
            format: DEFAULT_FORMAT,
            path_attributes: vec![],
            nlri_list: vec![],
        }
    );

    const INPUT_BODY: &[u8] = &[
        0x00,
        0x0c, // Withdrawn routes length (12 bytes)
        0x18,
        0x0a,
        0x0b,
        0x0c, // Withdrawn route #1: /24 prefix
        0x18,
        0x0a,
        0x0b,
        0x0d, // Withdrawn route #2: /24 prefix
        0x18,
        0x0a,
        0x0b,
        0x0e, // Withdrawn route #3: /24 prefix
        0x00,
        0x18,                     // Total path attribute length (24 bytes)
        PathAttrFlag::TRANSITIVE, // Attribute flags
        AttrType::Origin as u8,   // Attribute type
        0x01,                     // Attribute length
        1,                        // Origin value: EGP
        PathAttrFlag::TRANSITIVE, // Attribute flags
        AttrType::AsPath as u8,   // Attribute type
        0x0a,                     // Attribute length (10 bytes, 4-byte ASN)
        AsPathSegmentType::AsSet as u8,
        0x02, // Number of ASes
        0x00,
        0x00,
        0x00,
        0x10, // ASN: 16
        0x00,
        0x00,
        0x01,
        0x12,                     // ASN: 274
        PathAttrFlag::TRANSITIVE, // Attribute flags
        AttrType::NextHop as u8,  // Attribute type
        0x04,                     // Attribute length
        0xc8,
        0xc9,
        0xca,
        0xcb,
        0x18,
        0x0a,
        0x0b,
        0x0f, // NLRI #1: /24 prefix
        0x18,
        0x0a,
        0x0b,
        0x10, // NLRI #2: /24 prefix
    ];

    #[test]
    fn test_update_message_encode_decode() {
        // Decode the message
        let message = UpdateMessage::from_bytes(INPUT_BODY.to_vec(), DEFAULT_FORMAT, &[]).unwrap();

        // Encode it back
        let encoded = message.to_bytes();

        // Should match the original input
        assert_eq!(encoded, INPUT_BODY);
    }

    #[test]
    fn test_update_message_serialize() {
        // Decode the message
        let message = UpdateMessage::from_bytes(INPUT_BODY.to_vec(), DEFAULT_FORMAT, &[]).unwrap();

        // Serialize it (includes BGP header)
        let serialized = message.serialize();

        // Check BGP header
        assert_eq!(&serialized[0..16], &[0xff; 16]); // Marker
        let length = u16::from_be_bytes([serialized[16], serialized[17]]);
        assert_eq!(length, 19 + INPUT_BODY.len() as u16); // Header + body
        assert_eq!(serialized[18], 2); // Message type: UPDATE

        // Check body
        assert_eq!(&serialized[19..], INPUT_BODY);
    }

    #[test]
    fn test_get_local_pref() {
        let mut path = test_path();
        path.update_attrs(|attrs| attrs.local_pref = Some(200));
        let msg = UpdateMessage::new(&path, vec![], DEFAULT_FORMAT);
        assert_eq!(msg.local_pref(), Some(200));

        let path_no_pref = test_path();
        let msg_no_pref = UpdateMessage::new(&path_no_pref, vec![], DEFAULT_FORMAT);
        assert_eq!(msg_no_pref.local_pref(), None);
    }

    #[test]
    fn test_get_med() {
        let mut path = test_path();
        path.update_attrs(|attrs| attrs.med = Some(50));
        let msg = UpdateMessage::new(&path, vec![], DEFAULT_FORMAT);
        assert_eq!(msg.med(), Some(50));

        let path_no_med = test_path();
        let msg_no_med = UpdateMessage::new(&path_no_med, vec![], DEFAULT_FORMAT);
        assert_eq!(msg_no_med.med(), None);
    }

    #[test]
    fn test_update_message_new_encode_decode() {
        let test_cases = vec![
            (Origin::IGP, None, None, false),
            (Origin::IGP, Some(200), None, false),
            (Origin::INCOMPLETE, None, Some(50), false),
            (Origin::IGP, None, None, true),
            (Origin::EGP, Some(150), Some(100), true),
        ];

        for (origin, local_pref, med, atomic_aggregate) in test_cases {
            let mut path = test_path();
            path.update_attrs(|attrs| {
                attrs.origin = origin;
                attrs.local_pref = local_pref;
                attrs.med = med;
                attrs.atomic_aggregate = atomic_aggregate;
            });
            let msg = UpdateMessage::new(&path, vec![], DEFAULT_FORMAT);

            let bytes = msg.to_bytes();
            let parsed = UpdateMessage::from_bytes(bytes, DEFAULT_FORMAT, &[]).unwrap();

            assert_eq!(parsed.origin(), Some(origin));
            assert_eq!(parsed.as_path(), Some(vec![]));
            // No IPv4 NLRI -> no NEXT_HOP emitted (RFC 4760 Section 3)
            assert_eq!(parsed.nh(), None);
            assert_eq!(parsed.local_pref(), local_pref);
            assert_eq!(parsed.med(), med);
            assert_eq!(parsed.atomic_aggregate(), atomic_aggregate);
        }
    }

    #[test]
    fn test_update_message_rr_attrs_encode_decode() {
        let originator_id = Ipv4Addr::new(192, 168, 1, 1);
        let cluster_list = vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)];

        let mut path = test_path();
        path.update_attrs(|attrs| {
            attrs.local_pref = Some(100);
            attrs.originator_id = Some(originator_id);
            attrs.cluster_list = cluster_list.clone().into();
        });
        let msg = UpdateMessage::new(&path, vec![], DEFAULT_FORMAT);

        let bytes = msg.to_bytes();
        let parsed = UpdateMessage::from_bytes(bytes, DEFAULT_FORMAT, &[]).unwrap();

        assert_eq!(parsed.originator_id(), Some(originator_id));
        assert_eq!(parsed.cluster_list(), Some(cluster_list));
    }

    #[test]
    fn test_update_message_mp_encode_decode() {
        // Test coexistence of traditional NLRI/withdrawn with MP extensions,
        // both with and without ADD-PATH path identifiers.
        let cases = vec![
            ("without add-path", DEFAULT_FORMAT, None),
            ("with add-path", ADDPATH_FORMAT, Some(PathId::from(5))),
        ];

        for (desc, format, path_id) in cases {
            let mp_reach = MpReachNlri {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
                nlri: vec![nlri_v4(10, 0, 0, 0, 8, path_id)],
                ls_nlri: vec![],
                evpn_nlri: vec![],
            };

            let mp_unreach = MpUnreachNlri {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                withdrawn_routes: vec![nlri_v4(20, 0, 0, 0, 8, path_id)],
                ls_withdrawn: vec![],
                evpn_withdrawn: vec![],
                is_eor: false,
            };

            let path_attributes = vec![
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::Origin(Origin::IGP),
                },
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::AsPath(AsPath { segments: vec![] }),
                },
                // Required for the classic NLRI (RFC 4760 Section 3).
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::NextHop(NextHopAddr::Ipv4(Ipv4Addr::new(172, 16, 0, 1))),
                },
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                    value: PathAttrValue::MpReachNlri(mp_reach),
                },
                PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                    value: PathAttrValue::MpUnreachNlri(mp_unreach),
                },
            ];

            let path_attributes_bytes =
                write_path_attributes(&path_attributes, format.use_4byte_asn);

            let nlri_list = vec![nlri_v4(40, 0, 0, 0, 8, path_id)];

            let withdrawn_routes = vec![nlri_v4(30, 0, 0, 0, 8, path_id)];
            let withdrawn_routes_bytes = write_nlri_list(&withdrawn_routes);

            let msg = UpdateMessage {
                withdrawn_routes_len: withdrawn_routes_bytes.len() as u16,
                withdrawn_routes,
                total_path_attributes_len: path_attributes_bytes.len() as u16,
                path_attributes,
                nlri_list,
                format,
            };

            let bytes = msg.to_bytes();
            let parsed = UpdateMessage::from_bytes(bytes, format, &[]).unwrap();

            // Each NLRI field keeps its own next hop.
            assert_eq!(
                parsed.mp_reach_nh(),
                Some(NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1))),
                "{}",
                desc
            );
            assert_eq!(
                parsed.mp_reach_nlri(),
                vec![nlri_v4(10, 0, 0, 0, 8, path_id)]
            );
            assert_eq!(
                parsed.nh_attr(),
                Some(NextHopAddr::Ipv4(Ipv4Addr::new(172, 16, 0, 1))),
                "{}",
                desc
            );
            assert_eq!(parsed.classic_nlri(), &[nlri_v4(40, 0, 0, 0, 8, path_id)]);

            // Verify combined NLRI (traditional 40.0.0.0/8 + MP_REACH 10.0.0.0/8)
            let mut nlri = parsed.nlri_list();
            nlri.sort_by_key(|entry| match &entry.prefix {
                IpNetwork::V4(v4) => v4.addr,
                IpNetwork::V6(_) => Ipv4Addr::new(0, 0, 0, 0),
            });
            assert_eq!(
                nlri,
                vec![
                    nlri_v4(10, 0, 0, 0, 8, path_id),
                    nlri_v4(40, 0, 0, 0, 8, path_id),
                ],
                "{}",
                desc
            );

            // Verify combined withdrawn (traditional 30.0.0.0/8 + MP_UNREACH 20.0.0.0/8)
            let mut withdrawn = parsed.withdrawn_routes();
            withdrawn.sort_by_key(|entry| match &entry.prefix {
                IpNetwork::V4(v4) => v4.addr,
                IpNetwork::V6(_) => Ipv4Addr::new(0, 0, 0, 0),
            });
            assert_eq!(
                withdrawn,
                vec![
                    nlri_v4(20, 0, 0, 0, 8, path_id),
                    nlri_v4(30, 0, 0, 0, 8, path_id),
                ],
                "{}",
                desc
            );
        }
    }

    #[test]
    fn test_update_message_nh_with_mp_reach_ignored() {
        // RFC 4760 Section 3: when MP_REACH_NLRI is present, NEXT_HOP is ignored.
        // NEXT_HOP says 10.0.0.1, MP_REACH says 192.168.1.1 -- MP_REACH wins.
        let mp_reach = sample_mp_reach();

        let path_attributes = vec![
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Origin(Origin::IGP),
            },
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath { segments: vec![] }),
            },
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::NextHop(NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1))),
            },
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MpReachNlri(mp_reach),
            },
        ];

        let path_attributes_bytes = write_path_attributes(&path_attributes, false);

        let msg = UpdateMessage {
            withdrawn_routes_len: 0,
            withdrawn_routes: vec![],
            total_path_attributes_len: path_attributes_bytes.len() as u16,
            path_attributes,
            nlri_list: vec![],
            format: DEFAULT_FORMAT,
        };

        let bytes = msg.to_bytes();
        let decoded = UpdateMessage::from_bytes(bytes, DEFAULT_FORMAT, &[]).unwrap();
        // MP_REACH next-hop (192.168.1.1) is used, NEXT_HOP (10.0.0.1) ignored
        assert_eq!(
            decoded.nh(),
            Some(NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)))
        );
    }

    #[test]
    fn test_malformed_attribute_list_lengths() {
        // RFC 4271 Section 6.3: length fields that don't fit the body
        let test_cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty body", vec![]),
            ("1-byte body", vec![0x00]),
            ("withdrawn len only", vec![0x00, 0x00]),
            ("withdrawn len exceeds body", vec![0x00, 0x10]),
            ("no attr len after withdrawn", vec![0x00, 0x01, 0x08]),
            ("1-byte attr len", vec![0x00, 0x01, 0x08, 0x00]),
            (
                "attr len exceeds body",
                vec![0x00, 0x04, 0x18, 0x0a, 0x0b, 0x0c, 0x00, 0x64],
            ),
        ];

        for (name, input) in test_cases {
            match UpdateMessage::from_bytes(input, DEFAULT_FORMAT, &[]) {
                Err(ParserError::BgpError { error, data }) => {
                    assert_eq!(
                        error,
                        BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList),
                        "{}",
                        name
                    );
                    assert_eq!(data, Vec::<u8>::new(), "{}", name);
                }
                other => panic!("{}: expected MalformedAttributeList, got {:?}", name, other),
            }
        }
    }

    #[test]
    fn test_missing_well_known_attribute() {
        let test_cases = vec![
            (
                "origin",
                build_update_body(
                    &[
                        PATH_ATTR_AS_PATH_EMPTY,
                        PATH_ATTR_NEXT_HOP,
                        PATH_ATTR_LOCAL_PREF,
                    ],
                    NLRI_SINGLE,
                ),
                attr_type_code::ORIGIN,
            ),
            (
                "as_path",
                build_update_body(
                    &[
                        PATH_ATTR_ORIGIN_IGP,
                        PATH_ATTR_NEXT_HOP,
                        PATH_ATTR_LOCAL_PREF,
                    ],
                    NLRI_SINGLE,
                ),
                attr_type_code::AS_PATH,
            ),
            (
                "next_hop",
                build_update_body(
                    &[
                        PATH_ATTR_ORIGIN_IGP,
                        PATH_ATTR_AS_PATH_EMPTY,
                        PATH_ATTR_LOCAL_PREF,
                    ],
                    NLRI_SINGLE,
                ),
                attr_type_code::NEXT_HOP,
            ),
        ];

        for (name, input, _expected_missing_type) in test_cases {
            // RFC 7606: missing well-known mandatory -> treat-as-withdraw
            // Parser moves NLRI to withdrawn_routes and clears path_attributes
            let msg = UpdateMessage::from_bytes(input, DEFAULT_FORMAT, &[]).unwrap();
            assert!(
                !msg.withdrawn_routes.is_empty(),
                "Failed for {}: expected withdrawn routes",
                name
            );
            assert!(
                msg.nlri_list.is_empty(),
                "Failed for {}: NLRI should be empty after treat-as-withdraw",
                name
            );
            assert!(
                msg.path_attributes.is_empty(),
                "Failed for {}: path_attributes should be cleared",
                name
            );
        }
    }

    #[test]
    fn test_missing_well_known_attribute_mp_reach_nlri() {
        // RFC 4760 Section 3: MP_REACH_NLRI also requires ORIGIN and AS_PATH
        let mp_reach = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
            value: PathAttrValue::MpReachNlri(MpReachNlri {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
                nlri: vec![nlri_v4(10, 11, 12, 0, 24, None)],
                ls_nlri: vec![],
                evpn_nlri: vec![],
            }),
        };
        let mp_reach_bytes = write_path_attribute(&mp_reach, false);

        // Only MP_REACH_NLRI, missing ORIGIN and AS_PATH -> treat-as-withdraw
        let input = build_update_body(&[&mp_reach_bytes], &[]);
        let msg = UpdateMessage::from_bytes(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(
            !msg.withdrawn_routes.is_empty(),
            "MP_REACH_NLRI routes should be withdrawn"
        );
        assert!(
            msg.path_attributes.is_empty(),
            "path_attributes should be cleared"
        );
    }

    #[test]
    fn test_no_missing_well_known_attribute_without_nlri() {
        let input = build_update_body(&[], &[]);

        let result = UpdateMessage::from_bytes(input, DEFAULT_FORMAT, &[]);
        assert!(result.is_ok());
    }

    #[test]
    fn test_treat_as_withdraw_mixed_families() {
        // RFC 7606 Section 2: all routes in the UPDATE are withdrawn, whichever
        // field and family they are in.
        let evpn_route = |originator: u8| EvpnNlri {
            rd: RouteDistinguisher([0; RD_LEN]),
            route: EvpnRoute::InclusiveMulticast {
                ethernet_tag: 0,
                originator: Ipv4Addr::new(10, 0, 0, originator).into(),
            },
        };
        let evpn_reach = UpdateMessage::new_evpn(&test_path(), vec![evpn_route(1)], DEFAULT_FORMAT);
        let evpn_unreach =
            UpdateMessage::new_evpn_withdraws(vec![evpn_route(2)], DEFAULT_FORMAT).remove(0);
        let mp_attrs = [evpn_reach, evpn_unreach]
            .iter()
            .flat_map(|update| update.path_attributes.clone())
            .filter(|attr| {
                matches!(
                    attr.value,
                    PathAttrValue::MpReachNlri(_) | PathAttrValue::MpUnreachNlri(_)
                )
            })
            .collect::<Vec<_>>();
        let body = build_update_body(
            &[
                PATH_ATTR_ORIGIN_IGP,
                PATH_ATTR_AS_PATH_EMPTY,
                PATH_ATTR_NEXT_HOP,
                &[
                    PathAttrFlag::OPTIONAL,
                    AttrType::MultiExtiDisc as u8,
                    3,
                    0,
                    0,
                    1,
                ],
                &write_path_attributes(&mp_attrs, true),
            ],
            NLRI_SINGLE,
        );

        let msg = UpdateMessage::from_bytes(body, DEFAULT_FORMAT, &[]).unwrap();

        assert!(msg.nlri_list().is_empty());
        assert!(msg.evpn_nlri_list().is_empty());
        assert_eq!(
            msg.withdrawn_routes(),
            vec![nlri_v4(10, 11, 12, 0, 24, None)]
        );
        assert_eq!(
            msg.evpn_withdrawn_list(),
            vec![evpn_route(1), evpn_route(2)]
        );
    }

    #[test]
    fn test_tunnel_encap_attribute() {
        // RFC 9012 Sections 2 and 13 on a received UPDATE
        let ip_in_ip = |endpoint: [u8; 4]| {
            let mut tlv = vec![0, 7, 0, 12, 6, 10, 9, 9, 9, 9, 0, 1];
            tlv.extend_from_slice(&endpoint);
            tlv
        };
        let attr = |flags: u8, value: &[u8]| {
            let mut bytes = vec![
                flags,
                attr_type_code::TUNNEL_ENCAPSULATION,
                value.len() as u8,
            ];
            bytes.extend_from_slice(value);
            bytes
        };
        let opt_trans = PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE;
        let good = ip_in_ip([10, 0, 0, 1]);
        let martian = ip_in_ip([127, 0, 0, 1]);
        // (name, attribute, tunnels after validation; None = treat-as-withdraw)
        let cases = vec![
            ("valid", attr(opt_trans, &good), Some(good.clone())),
            (
                "Partial kept",
                attr(opt_trans | PathAttrFlag::PARTIAL, &good),
                Some(good.clone()),
            ),
            (
                "bad tunnel removed",
                attr(opt_trans, &[martian.clone(), good.clone()].concat()),
                Some(good.clone()),
            ),
            (
                "Transitive clear",
                attr(PathAttrFlag::OPTIONAL, &good),
                None,
            ),
            ("no valid tunnel", attr(opt_trans, &martian), None),
            ("no tunnel", attr(opt_trans, &[]), None),
            ("TLV overrun", attr(opt_trans, &good[..10]), None),
        ];
        for (name, tunnel_attr, want) in cases {
            let body = build_update_body(
                &[
                    PATH_ATTR_ORIGIN_IGP,
                    PATH_ATTR_AS_PATH_EMPTY,
                    PATH_ATTR_NEXT_HOP,
                    &tunnel_attr,
                ],
                NLRI_SINGLE,
            );
            let msg = UpdateMessage::from_bytes(body, DEFAULT_FORMAT, &[]).unwrap();
            let Some(want) = want else {
                assert!(msg.nlri_list().is_empty(), "{name}");
                assert_eq!(msg.withdrawn_routes().len(), 1, "{name}");
                continue;
            };
            let tunnel_encap = msg.tunnel_encap().unwrap();
            assert_eq!(tunnel_encap.to_bytes(), want, "{name}");
            assert!(msg.unknown_attrs().is_empty(), "{name}");

            // Sent on with the flags as received, removed tunnels left out
            let path =
                Path::from_update_msg(&msg, NlriField::Classic, RouteSource::Local, true).unwrap();
            let sent = UpdateMessage::new(&path, msg.nlri_prefixes(), DEFAULT_FORMAT);
            let sent = UpdateMessage::from_bytes(sent.to_bytes(), DEFAULT_FORMAT, &[]).unwrap();
            let sent_attr = sent
                .path_attributes()
                .iter()
                .find(|attr| attr.type_code() == attr_type_code::TUNNEL_ENCAPSULATION)
                .unwrap();
            assert_eq!(
                write_path_attribute(sent_attr, true),
                attr(tunnel_attr[0], &want),
                "{name}"
            );
        }

        // Over 255 bytes: extended length
        let big = [good.clone(), vec![0, 8, 0, 254], vec![0; 254]].concat();
        let encap = TunnelEncap::from_bytes(&big).unwrap();
        let attr = PathAttribute {
            flags: PathAttrFlag(opt_trans),
            value: PathAttrValue::TunnelEncap(encap),
        };
        let bytes = write_path_attribute(&attr, true);
        assert_eq!(bytes[0], opt_trans | PathAttrFlag::EXTENDED_LENGTH);
        let (result, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
        assert_eq!(result.unwrap().value, attr.value);
    }

    #[test]
    fn test_update_message_get_leftmost_as() {
        let mut path = test_path();
        path.update_attrs(|attrs| {
            attrs.as_path = thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65001).unwrap(), Asn::new(65002).unwrap()],
            }]
        });
        let msg = UpdateMessage::new(&path, vec![], DEFAULT_FORMAT);
        assert_eq!(msg.leftmost_as(), Asn::new(65001));

        let msg_empty_path = UpdateMessage::new(&test_path(), vec![], DEFAULT_FORMAT);
        assert_eq!(msg_empty_path.leftmost_as(), None);
    }

    #[test]
    fn test_duplicate_attribute_silently_discarded() {
        // RFC 7606: duplicate non-MP attributes are silently discarded (keep first)
        let input = build_update_body(&[PATH_ATTR_ORIGIN_IGP, PATH_ATTR_ORIGIN_IGP], &[]);

        let result = UpdateMessage::from_bytes(input, DEFAULT_FORMAT, &[]).unwrap();
        // Should parse successfully, keeping only the first ORIGIN
        assert_eq!(result.origin(), Some(Origin::IGP));
    }

    #[test]
    fn test_update_message_with_comms() {
        let body = build_update_body(
            &[
                PATH_ATTR_ORIGIN_IGP,
                PATH_ATTR_AS_PATH_EMPTY,
                PATH_ATTR_NEXT_HOP,
                PATH_ATTR_COMMUNITIES_TWO,
            ],
            NLRI_SINGLE,
        );

        let msg = UpdateMessage::from_bytes(body, DEFAULT_FORMAT, &[]).unwrap();

        assert_eq!(msg.origin(), Some(Origin::IGP));
        assert_eq!(msg.comms(), Some(vec![Community::new(1, 100), NO_EXPORT]));

        // Verify Communities attribute has OPTIONAL | TRANSITIVE flags
        let comm_attr = msg
            .path_attributes
            .iter()
            .find(|attr| matches!(attr.value, PathAttrValue::Communities(_)))
            .expect("Communities attribute should exist");

        assert_eq!(
            comm_attr.flags,
            PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE)
        );
    }

    #[test]
    fn test_update_message_without_comms() {
        let body = build_update_body(
            &[
                PATH_ATTR_ORIGIN_IGP,
                PATH_ATTR_AS_PATH_EMPTY,
                PATH_ATTR_NEXT_HOP,
            ],
            NLRI_SINGLE,
        );

        let msg = UpdateMessage::from_bytes(body, DEFAULT_FORMAT, &[]).unwrap();

        assert_eq!(msg.comms(), None);
    }

    #[test]
    fn test_update_message_with_ext_comms() {
        let body = build_update_body(
            &[
                PATH_ATTR_ORIGIN_IGP,
                PATH_ATTR_AS_PATH_EMPTY,
                PATH_ATTR_NEXT_HOP,
                PATH_ATTR_EXTENDED_COMMUNITIES_TWO,
            ],
            NLRI_SINGLE,
        );

        let msg = UpdateMessage::from_bytes(body, DEFAULT_FORMAT, &[]).unwrap();

        assert_eq!(msg.origin(), Some(Origin::IGP));
        assert_eq!(
            msg.ext_comms(),
            Some(vec![0x0002FDE800000064u64, 0x0102C0A801010064u64])
        );

        // Verify ExtendedCommunities attribute has OPTIONAL | TRANSITIVE flags
        let ext_comm_attr = msg
            .path_attributes
            .iter()
            .find(|attr| matches!(attr.value, PathAttrValue::ExtendedCommunities(_)))
            .expect("ExtendedCommunities attribute should exist");

        assert_eq!(
            ext_comm_attr.flags,
            PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE)
        );
    }

    #[test]
    fn test_update_message_ipv6_encode_decode() {
        // Create an UPDATE message with IPv6 routes
        let ipv6_prefix = IpNetwork::V6(Ipv6Net {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        });

        let nh = NextHopAddr::Ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

        let mut path = test_path();
        path.update_attrs(|attrs| {
            attrs.as_path = thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65002).unwrap()],
            }];
            attrs.next_hop = nh;
            attrs.local_pref = Some(100);
        });
        let msg = UpdateMessage::new(&path, vec![ipv6_prefix], DEFAULT_FORMAT);

        let bytes = msg.to_bytes();
        let decoded = UpdateMessage::from_bytes(bytes, DEFAULT_FORMAT, &[]).unwrap();

        assert_eq!(decoded.nlri_prefixes(), vec![ipv6_prefix]);
        assert_eq!(decoded.nh(), Some(nh));
        assert_eq!(decoded.origin(), Some(Origin::IGP));
        assert_eq!(decoded.local_pref(), Some(100));
    }

    #[test]
    fn test_update_message_ipv4_with_ipv6_nh() {
        let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let format = MessageFormat {
            extended_next_hop: AfiSafiMask::NONE.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast)),
            ..DEFAULT_FORMAT
        };

        for nh in [
            NextHopAddr::Ipv6(global),
            NextHopAddr::Ipv6WithLinkLocal(global, link_local),
        ] {
            let mut path = test_path();
            path.update_attrs(|attrs| attrs.next_hop = nh);
            let msg = UpdateMessage::new(&path, vec![prefix], format);

            // RFC 8950 Section 4: IPv4 NLRI in MP_REACH_NLRI, no NEXT_HOP attribute
            assert!(msg.nlri_list.is_empty());
            assert!(!msg
                .path_attributes
                .iter()
                .any(|attr| matches!(attr.value, PathAttrValue::NextHop(_))));

            let decoded = UpdateMessage::from_bytes(msg.to_bytes(), format, &[]).unwrap();
            assert_eq!(decoded.nlri_prefixes(), vec![prefix]);
            assert_eq!(decoded.nh(), Some(nh));
            let mp_reach = decoded
                .path_attributes
                .iter()
                .find_map(|attr| match &attr.value {
                    PathAttrValue::MpReachNlri(mp) => Some(mp),
                    _ => None,
                })
                .unwrap();
            assert_eq!((mp_reach.afi, mp_reach.safi), (Afi::Ipv4, Safi::Unicast));
        }
    }

    #[test]
    fn test_strip_as4_attributes_removes_as4_path_and_aggregator() {
        use crate::bgp::wire::msg_update_types::{Aggregator, AsPath};

        // Create an UPDATE with AS4_PATH and AS4_AGGREGATOR (protocol violation from NEW speaker)
        let mut path = test_path();
        path.update_attrs(|attrs| {
            attrs.as_path = thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65001).unwrap()],
            }];
            attrs.next_hop = NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1));
        });
        let mut msg = UpdateMessage::new(&path, vec![], DEFAULT_FORMAT);

        // Manually add AS4_PATH and AS4_AGGREGATOR to simulate receiving from NEW speaker
        msg.path_attributes.push(PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::As4Path(AsPath {
                segments: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(4200000001).unwrap()],
                }],
            }),
        });

        msg.path_attributes.push(PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::As4Aggregator(Aggregator {
                asn: Asn::new(4200000002).unwrap(),
                ip_addr: Ipv4Addr::new(10, 0, 0, 1),
            }),
        });

        // Verify attributes exist before stripping
        assert!(msg.as4_path().is_some());
        assert!(msg.as4_aggregator().is_some());

        // Strip AS4 attributes (RFC 6793 Section 4.1)
        msg.strip_as4_attributes();

        // Verify attributes were removed
        assert!(msg.as4_path().is_none());
        assert!(msg.as4_aggregator().is_none());

        // Verify other attributes remain
        assert_eq!(msg.origin(), Some(Origin::IGP));
        assert!(msg.as_path().is_some());
    }

    #[test]
    fn test_strip_as4_attributes_preserves_other_attributes() {
        // Create UPDATE with various attributes but no AS4 attributes
        let mut path = test_path();
        path.update_attrs(|attrs| {
            attrs.as_path = thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65001).unwrap(), Asn::new(65002).unwrap()],
            }];
            attrs.next_hop = NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1));
            attrs.local_pref = Some(100);
            attrs.med = Some(50);
            attrs.communities = thin_vec![Community(65001)];
        });
        let mut msg = UpdateMessage::new(&path, vec![], DEFAULT_FORMAT);

        let attr_count_before = msg.path_attributes.len();

        // Strip (should be no-op since no AS4 attributes present)
        msg.strip_as4_attributes();

        // Verify all attributes preserved
        assert_eq!(msg.path_attributes.len(), attr_count_before);
        assert_eq!(msg.origin(), Some(Origin::IGP));
        assert_eq!(msg.local_pref(), Some(100));
        assert_eq!(msg.med(), Some(50));
        assert_eq!(msg.comms(), Some(vec![Community(65001)]));
    }

    #[test]
    fn test_eor_afi_safi() {
        let format = DEFAULT_FORMAT;

        let cases = vec![
            (
                "empty UPDATE -> IPv4 Unicast EoR",
                UpdateMessage {
                    withdrawn_routes_len: 0,
                    withdrawn_routes: vec![],
                    total_path_attributes_len: 0,
                    path_attributes: vec![],
                    nlri_list: vec![],
                    format,
                },
                Some(AfiSafi::new(Afi::Ipv4, Safi::Unicast)),
            ),
            (
                "MP_UNREACH_NLRI with empty withdrawn -> IPv6 Unicast EoR",
                UpdateMessage {
                    withdrawn_routes_len: 0,
                    withdrawn_routes: vec![],
                    total_path_attributes_len: 0,
                    path_attributes: vec![PathAttribute {
                        flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                        value: PathAttrValue::MpUnreachNlri(MpUnreachNlri {
                            afi: Afi::Ipv6,
                            safi: Safi::Unicast,
                            withdrawn_routes: vec![],
                            ls_withdrawn: vec![],
                            evpn_withdrawn: vec![],
                            is_eor: true,
                        }),
                    }],
                    nlri_list: vec![],
                    format,
                },
                Some(AfiSafi::new(Afi::Ipv6, Safi::Unicast)),
            ),
            (
                "has NLRI -> not EoR",
                UpdateMessage {
                    withdrawn_routes_len: 0,
                    withdrawn_routes: vec![],
                    total_path_attributes_len: 0,
                    path_attributes: vec![],
                    nlri_list: vec![nlri_v4(10, 0, 0, 0, 8, None)],
                    format,
                },
                None,
            ),
            (
                "MP_UNREACH_NLRI with LS withdrawn -> not EoR",
                UpdateMessage {
                    withdrawn_routes_len: 0,
                    withdrawn_routes: vec![],
                    total_path_attributes_len: 0,
                    path_attributes: vec![PathAttribute {
                        flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                        value: PathAttrValue::MpUnreachNlri(MpUnreachNlri {
                            afi: Afi::LinkState,
                            safi: Safi::LinkState,
                            withdrawn_routes: vec![],
                            ls_withdrawn: vec![LsNlri {
                                nlri_type: 1,
                                raw: vec![1, 2, 3],
                                body: None,
                                route_distinguisher: None,
                            }],
                            evpn_withdrawn: vec![],
                            is_eor: false,
                        }),
                    }],
                    nlri_list: vec![],
                    format,
                },
                None,
            ),
            (
                "MP_UNREACH_NLRI LS empty -> LinkState EoR",
                UpdateMessage {
                    withdrawn_routes_len: 0,
                    withdrawn_routes: vec![],
                    total_path_attributes_len: 0,
                    path_attributes: vec![PathAttribute {
                        flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                        value: PathAttrValue::MpUnreachNlri(MpUnreachNlri {
                            afi: Afi::LinkState,
                            safi: Safi::LinkState,
                            withdrawn_routes: vec![],
                            ls_withdrawn: vec![],
                            evpn_withdrawn: vec![],
                            is_eor: true,
                        }),
                    }],
                    nlri_list: vec![],
                    format,
                },
                Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)),
            ),
        ];

        for (desc, msg, expected) in cases {
            assert_eq!(msg.eor_afi_safi(), expected, "{}", desc);
            assert_eq!(msg.is_eor(), expected.is_some(), "{}", desc);
        }

        // EoR for a family that wasn't negotiated: the MP_UNREACH_NLRI is
        // discarded, which must not leave an IPv4 Unicast EoR
        let ipv4_only = MessageFormat {
            afi_safis: AfiSafiMask::NONE.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast)),
            ..format
        };
        let body = vec![
            0x00,
            0x00, // Withdrawn routes length
            0x00,
            0x06, // Total path attribute length
            PathAttrFlag::OPTIONAL,
            attr_type_code::MP_UNREACH_NLRI,
            0x03,
            0x00,
            0x02,
            0x01, // IPv6 Unicast, no withdrawn routes
        ];
        let msg = UpdateMessage::from_bytes(body, ipv4_only, &[]).unwrap();
        assert!(msg.path_attributes.is_empty());
        assert_eq!(msg.eor_afi_safi(), None);

        // Withdrawing only a link-local prefix is not an EoR
        let body = vec![
            0x00,
            0x00, // Withdrawn routes length
            0x00,
            0x0f, // Total path attribute length
            PathAttrFlag::OPTIONAL,
            attr_type_code::MP_UNREACH_NLRI,
            0x0c,
            0x00,
            0x02,
            0x01, // IPv6 Unicast
            0x40,
            0xfe,
            0x80,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00, // fe80::/64
        ];
        let msg = UpdateMessage::from_bytes(body, format, &[]).unwrap();
        assert_eq!(msg.eor_afi_safi(), None);

        // Withdrawing only a malformed BGP-LS NLRI is not an EoR
        let body = vec![
            0x00,
            0x00, // Withdrawn routes length
            0x00,
            0x0a, // Total path attribute length
            PathAttrFlag::OPTIONAL,
            attr_type_code::MP_UNREACH_NLRI,
            0x07,
            0x40,
            0x04,
            0x47, // BGP-LS
            0x00,
            0x01,
            0x00,
            0x00, // Node NLRI with an empty body
        ];
        let msg = UpdateMessage::from_bytes(body, format, &[]).unwrap();
        assert_eq!(msg.eor_afi_safi(), None);
    }

    #[test]
    fn test_addpath_roundtrip() {
        let ipv4_prefixes = vec![
            IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix_length: 24,
            }),
            IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::new(192, 168, 1, 0),
                prefix_length: 24,
            }),
        ];
        let ipv6_prefixes = vec![IpNetwork::V6(Ipv6Net {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        })];

        let cases: Vec<(&str, Vec<IpNetwork>, NextHopAddr)> = vec![
            (
                "ipv4",
                ipv4_prefixes,
                NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            ),
            (
                "ipv6",
                ipv6_prefixes,
                NextHopAddr::Ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ),
        ];

        for (desc, prefixes, nh) in cases {
            let mut path = test_path();
            path.local_path_id = Some(PathId::from(42));
            path.update_attrs(|attrs| attrs.next_hop = nh);

            let msg = UpdateMessage::new(&path, prefixes.clone(), ADDPATH_FORMAT);
            let expected_nlri: Vec<Nlri> = prefixes
                .into_iter()
                .map(|net| Nlri {
                    prefix: net,
                    path_id: Some(PathId::from(42)),
                })
                .collect();
            assert_eq!(msg.nlri_list(), expected_nlri, "{}", desc);

            let bytes = msg.to_bytes();
            let decoded = UpdateMessage::from_bytes(bytes, ADDPATH_FORMAT, &[]).unwrap();

            assert_eq!(decoded.nlri_list(), expected_nlri, "{}", desc);
            assert_eq!(decoded.nh(), Some(nh), "{}", desc);
        }
    }

    #[test]
    fn test_addpath_withdraw_roundtrip() {
        let cases = vec![
            (
                "ipv4",
                vec![IpNetwork::V4(Ipv4Net {
                    addr: Ipv4Addr::new(10, 0, 0, 0),
                    prefix_length: 24,
                })],
            ),
            (
                "ipv6",
                vec![IpNetwork::V6(Ipv6Net {
                    addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                    prefix_length: 32,
                })],
            ),
        ];

        for (desc, prefixes) in cases {
            let withdrawn: Vec<Nlri> = prefixes
                .iter()
                .map(|prefix| Nlri {
                    prefix: *prefix,
                    path_id: Some(PathId::from(7)),
                })
                .collect();
            let expected_nlri = withdrawn.clone();
            let msg = UpdateMessage::new_withdraw(withdrawn, vec![], ADDPATH_FORMAT);
            let bytes = msg.to_bytes();
            let decoded = UpdateMessage::from_bytes(bytes, ADDPATH_FORMAT, &[]).unwrap();

            assert_eq!(decoded.withdrawn_routes(), expected_nlri, "{}", desc);
        }
    }

    #[test]
    fn test_nlri_prefixes() {
        let prefix_10 = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 8,
        });
        let prefix_20 = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(20, 0, 0, 0),
            prefix_length: 8,
        });

        let msg = UpdateMessage {
            withdrawn_routes_len: 0,
            withdrawn_routes: vec![],
            total_path_attributes_len: 0,
            path_attributes: vec![PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MpReachNlri(MpReachNlri {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
                    nlri: vec![Nlri {
                        prefix: prefix_10,
                        path_id: None,
                    }],
                    ls_nlri: vec![],
                    evpn_nlri: vec![],
                }),
            }],
            nlri_list: vec![Nlri {
                prefix: prefix_20,
                path_id: None,
            }],
            format: DEFAULT_FORMAT,
        };

        let prefixes = msg.nlri_prefixes();
        assert_eq!(prefixes, vec![prefix_20, prefix_10]);
    }

    #[test]
    fn test_nlri_list() {
        let nlri_mp = nlri_v4(10, 0, 0, 0, 8, None);
        let nlri_traditional = nlri_v4(20, 0, 0, 0, 8, None);

        let msg = UpdateMessage {
            withdrawn_routes_len: 0,
            withdrawn_routes: vec![],
            total_path_attributes_len: 0,
            path_attributes: vec![PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MpReachNlri(MpReachNlri {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
                    nlri: vec![nlri_mp],
                    ls_nlri: vec![],
                    evpn_nlri: vec![],
                }),
            }],
            nlri_list: vec![nlri_traditional],
            format: DEFAULT_FORMAT,
        };

        assert_eq!(msg.nlri_list(), vec![nlri_traditional, nlri_mp]);
    }

    #[test]
    fn test_withdrawn_routes() {
        let withdrawn_mp = nlri_v4(10, 0, 0, 0, 8, None);
        let withdrawn_traditional = nlri_v4(20, 0, 0, 0, 8, None);

        let msg = UpdateMessage {
            withdrawn_routes_len: 0,
            withdrawn_routes: vec![withdrawn_traditional],
            total_path_attributes_len: 0,
            path_attributes: vec![PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MpUnreachNlri(MpUnreachNlri {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    withdrawn_routes: vec![withdrawn_mp],
                    ls_withdrawn: vec![],
                    evpn_withdrawn: vec![],
                    is_eor: false,
                }),
            }],
            nlri_list: vec![],
            format: DEFAULT_FORMAT,
        };

        assert_eq!(
            msg.withdrawn_routes(),
            vec![withdrawn_traditional, withdrawn_mp]
        );
    }

    #[test]
    fn test_addpath_disabled_no_path_id() {
        let format = DEFAULT_FORMAT;
        let msg = UpdateMessage::new(&test_path(), vec![], format);
        assert!(msg.nlri_list().is_empty());

        let decoded = UpdateMessage::from_bytes(msg.to_bytes(), format, &[]).unwrap();
        assert!(decoded.nlri_list().is_empty());
    }

    #[test]
    fn test_ls_update_roundtrip() {
        struct Case {
            name: &'static str,
            has_ls_attr: bool,
        }

        let cases = vec![
            Case {
                name: "with type-29 attribute",
                has_ls_attr: true,
            },
            Case {
                name: "without type-29 attribute (valid per RFC 9552 Section 8.2.2)",
                has_ls_attr: false,
            },
        ];

        for tc in cases {
            let ls_nlri = build_ls_nlri(
                LsNlriType::Node,
                LsProtocolId::IsIsL1,
                42,
                LsDescriptors::Node {
                    local_node: NodeDescriptor {
                        igp_router_id: Some(vec![1, 2, 3, 4]),
                        ..NodeDescriptor::default()
                    },
                },
                None,
            );

            let mut path = test_path();
            if tc.has_ls_attr {
                path.update_attrs(|attrs| {
                    attrs.ls_attr = Some(Box::new(build_ls_attr(vec![LsAttrTlv::Node(
                        NodeAttrTlv::Name("test-node".to_string()),
                    )])))
                });
            }

            let ls_family = AfiSafi::new(Afi::LinkState, Safi::LinkState);
            let msg =
                UpdateMessage::new_ls(&path, vec![ls_nlri.clone()], ls_family, DEFAULT_FORMAT);

            assert_eq!(msg.ls_nlri_list().len(), 1, "case: {}", tc.name);
            assert_eq!(msg.ls_attr().is_some(), tc.has_ls_attr, "case: {}", tc.name);

            // RFC 9552 Section 5.3: optional, non-transitive
            let ls_flags = msg
                .path_attributes
                .iter()
                .find(|attr| matches!(attr.value, PathAttrValue::LsAttr(_)))
                .map(|attr| attr.flags.0);
            let expected_flags = tc.has_ls_attr.then_some(PathAttrFlag::OPTIONAL);
            assert_eq!(ls_flags, expected_flags, "case: {}", tc.name);

            let decoded = UpdateMessage::from_bytes(msg.to_bytes(), DEFAULT_FORMAT, &[]).unwrap();
            assert_eq!(decoded.ls_nlri_list().len(), 1, "case: {}", tc.name);
            assert_eq!(
                decoded.ls_nlri_list()[0].raw,
                ls_nlri.raw,
                "case: {}",
                tc.name
            );
            assert_eq!(
                decoded.ls_attr().is_some(),
                tc.has_ls_attr,
                "case: {}",
                tc.name
            );
        }
    }

    #[test]
    fn test_ls_withdraw_roundtrip() {
        use crate::bgp::wire::ls_nlri::{
            build_ls_nlri, LsDescriptors, LsNlriType, LsProtocolId, NodeDescriptor,
        };

        let ls_nlri = build_ls_nlri(
            LsNlriType::Node,
            LsProtocolId::IsIsL1,
            0,
            LsDescriptors::Node {
                local_node: NodeDescriptor {
                    igp_router_id: Some(vec![5]),
                    ..NodeDescriptor::default()
                },
            },
            None,
        );

        let ls_family = AfiSafi::new(Afi::LinkState, Safi::LinkState);
        let msg = UpdateMessage::new_ls_withdraw(vec![ls_nlri.clone()], ls_family, DEFAULT_FORMAT);

        let decoded = UpdateMessage::from_bytes(msg.to_bytes(), DEFAULT_FORMAT, &[]).unwrap();
        let decoded_ls = decoded.ls_withdrawn_list();
        assert_eq!(decoded_ls.len(), 1);
        assert_eq!(decoded_ls[0].raw, ls_nlri.raw);
    }
}
