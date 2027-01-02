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

use crate::bgp::policy::set::{
    AsPathSet, CommunitySet, DefinedSets, ExtCommunitySet, LargeCommunitySet, NeighborSet,
    PrefixSet,
};
use crate::bgp::policy::tunnel::{attach_tunnels, find_tunnels, Tunnel};
use crate::bgp::policy::PolicyResult;
use crate::bgp::rpki::vrp::rpki_validation_to_config;
use crate::bgp::rpki::vrp::RpkiValidation;
use crate::bgp::table::{Path, PathAttrs, RouteKey, RouteSource};
use crate::bgp::wire::comm::Community;
use crate::bgp::wire::comm_ext::is_encapsulation;
use crate::bgp::wire::comm_large::parse_large_comm;
use crate::bgp::wire::evpn_nlri::{EvpnRouteType, LabelField};
use crate::bgp::wire::ls_nlri::LsProtocolId;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg_update_types::attr_type_code;
use crate::bgp::wire::prepend_asn;
use crate::bgp::wire::rd::RouteDistinguisher;
use crate::bgp::wire::tunnel::{TunnelEncap, TunnelType};
use crate::bgp::wire::utils::is_valid_unicast_ipv4;
use crate::conf::bgp::{
    ActionsConfig, AsPathActionConfig, Asn, CommunityActionConfig, ConditionsConfig,
    ExtCommunityActionConfig, LargeCommunityActionConfig, MatchOptionConfig, MatchSetRefConfig,
    MedActionConfig, StatementConfig, TunnelConfig, TunnelEncapActionConfig,
};
use crate::net::IpNetwork;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use thin_vec::ThinVec;

// ============================================================================
// Public types (re-exported)
// ============================================================================

/// Route type for matching route source
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteType {
    Ebgp,
    Ibgp,
    Local,
}

/// Community modification operation
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommunityOp {
    Add(Vec<Community>),
    Remove(Vec<Community>),
    Replace(Vec<Community>),
}

/// Extended Community modification operation
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtCommunityOp {
    Add(Vec<u64>),
    Remove(Vec<u64>),
    Replace(Vec<u64>),
}

/// Large Community modification operation
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LargeCommunityOp {
    Add(Vec<crate::bgp::wire::msg_update_types::LargeCommunity>),
    Remove(Vec<crate::bgp::wire::msg_update_types::LargeCommunity>),
    Replace(Vec<crate::bgp::wire::msg_update_types::LargeCommunity>),
}

/// AFI/SAFI match for policy conditions
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfiSafiMatch {
    Ipv4Unicast,
    Ipv6Unicast,
    BgpLs,
    L2vpnEvpn,
}

/// BGP-LS NLRI type match for policy conditions
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LsNlriTypeMatch {
    Node,
    Link,
    PrefixV4,
    PrefixV6,
}

/// BGP-LS protocol ID match for policy conditions
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LsProtocolIdMatch {
    IsIsL1,
    IsIsL2,
    OspfV2,
    Direct,
    Static,
    OspfV3,
}

// ============================================================================
// Statement - the main type
// ============================================================================

/// A policy statement: if conditions match, apply actions, then accept,
/// reject, or continue to the next statement.
#[derive(Debug, Clone, PartialEq)]
pub struct Statement {
    conditions: Vec<Condition>,
    actions: Vec<Action>,
    result: PolicyResult,
}

impl Statement {
    pub fn new() -> Self {
        Self {
            conditions: Vec::new(),
            actions: Vec::new(),
            result: PolicyResult::Continue,
        }
    }

    /// Add a condition that must match for this statement to apply
    pub fn when(mut self, condition: Condition) -> Self {
        self.conditions.push(condition);
        self
    }

    /// Add an action to apply if all conditions match
    pub fn then(mut self, action: Action) -> Self {
        self.actions.push(action);
        self
    }

    /// Accept the route if all conditions match.
    pub fn accept(mut self) -> Self {
        self.result = PolicyResult::Accept;
        self
    }

    /// Reject the route if all conditions match.
    pub fn reject(mut self) -> Self {
        self.result = PolicyResult::Reject;
        self
    }

    /// Convert statement back to config format (for API responses)
    pub fn to_config(&self) -> StatementConfig {
        let mut conditions = ConditionsConfig::default();

        // Extract conditions
        for condition in &self.conditions {
            match condition {
                Condition::PrefixSet(arc_set, opt) => {
                    conditions.match_prefix_set = Some(MatchSetRefConfig {
                        set_name: arc_set.name.clone(),
                        match_option: *opt,
                    });
                }
                Condition::Prefix(ip) => {
                    conditions.prefix = Some(ip.to_string());
                }
                Condition::NeighborSet(arc_set, opt) => {
                    conditions.match_neighbor_set = Some(MatchSetRefConfig {
                        set_name: arc_set.name.clone(),
                        match_option: *opt,
                    });
                }
                Condition::Neighbor(ip) => {
                    conditions.neighbor = Some(ip.to_string());
                }
                Condition::AsPathSet(arc_set, opt) => {
                    conditions.match_as_path_set = Some(MatchSetRefConfig {
                        set_name: arc_set.name.clone(),
                        match_option: *opt,
                    });
                }
                Condition::AsPath(asn) => {
                    conditions.has_asn = Some(*asn);
                }
                Condition::CommunitySet(arc_set, opt) => {
                    conditions.match_community_set = Some(MatchSetRefConfig {
                        set_name: arc_set.name.clone(),
                        match_option: *opt,
                    });
                }
                Condition::ExtCommunitySet(arc_set, opt) => {
                    conditions.match_ext_community_set = Some(MatchSetRefConfig {
                        set_name: arc_set.name.clone(),
                        match_option: *opt,
                    });
                }
                Condition::LargeCommunitySet(arc_set, opt) => {
                    conditions.match_large_community_set = Some(MatchSetRefConfig {
                        set_name: arc_set.name.clone(),
                        match_option: *opt,
                    });
                }
                Condition::Community(comm) => {
                    conditions.community = Some(comm.to_string());
                }
                Condition::RouteType(rt) => {
                    conditions.route_type = Some(match rt {
                        RouteType::Ebgp => "ebgp".to_string(),
                        RouteType::Ibgp => "ibgp".to_string(),
                        RouteType::Local => "local".to_string(),
                    });
                }
                Condition::RpkiValidation(state) => {
                    conditions.rpki_validation = Some(rpki_validation_to_config(*state));
                }
                Condition::AfiSafi(afi_safi_match) => {
                    conditions.afi_safi = Some(
                        match afi_safi_match {
                            AfiSafiMatch::Ipv4Unicast => "ipv4-unicast",
                            AfiSafiMatch::Ipv6Unicast => "ipv6-unicast",
                            AfiSafiMatch::BgpLs => "bgp-ls",
                            AfiSafiMatch::L2vpnEvpn => "l2vpn-evpn",
                        }
                        .to_string(),
                    );
                }
                Condition::LsNlriType(nlri_type) => {
                    conditions.ls_nlri_type = Some(
                        match nlri_type {
                            LsNlriTypeMatch::Node => "node",
                            LsNlriTypeMatch::Link => "link",
                            LsNlriTypeMatch::PrefixV4 => "prefix-v4",
                            LsNlriTypeMatch::PrefixV6 => "prefix-v6",
                        }
                        .to_string(),
                    );
                }
                Condition::LsProtocolId(proto) => {
                    conditions.ls_protocol_id = Some(
                        match proto {
                            LsProtocolIdMatch::IsIsL1 => "isis-l1",
                            LsProtocolIdMatch::IsIsL2 => "isis-l2",
                            LsProtocolIdMatch::OspfV2 => "ospfv2",
                            LsProtocolIdMatch::Direct => "direct",
                            LsProtocolIdMatch::Static => "static",
                            LsProtocolIdMatch::OspfV3 => "ospfv3",
                        }
                        .to_string(),
                    );
                }
                Condition::LsInstanceId(id) => {
                    conditions.ls_instance_id = Some(*id);
                }
                Condition::LsNodeAs(asn) => {
                    conditions.ls_node_as = Some(*asn);
                }
                Condition::LsNodeRouterId(ip) => {
                    conditions.ls_node_router_id = Some(ip.to_string());
                }
                Condition::RouteDistinguisher(rd) => {
                    conditions.route_distinguisher = Some(rd.to_string());
                }
                Condition::EvpnRouteType(route_type) => {
                    conditions.evpn_route_type = Some(route_type.to_string());
                }
                Condition::EvpnVni(vni) => {
                    conditions.evpn_vni = Some(vni.0);
                }
                Condition::TunnelEncap => {
                    conditions.match_tunnel_encap = Some(true);
                }
                Condition::TunnelType(tunnel_type) => {
                    conditions.match_tunnel_type = Some(tunnel_type.to_string());
                }
                Condition::TunnelColor(color) => {
                    conditions.match_tunnel_color = Some(*color);
                }
            }
        }

        let mut actions = ActionsConfig::default();
        match self.result {
            PolicyResult::Accept => actions.accept = Some(true),
            PolicyResult::Reject => actions.reject = Some(true),
            PolicyResult::Continue => {}
        }

        // Extract actions
        for action in &self.actions {
            match action {
                Action::SetLocalPref(value) => {
                    actions.local_pref = Some(*value);
                }
                Action::SetMed(value) => {
                    actions.med = value
                        .map(MedActionConfig::Set)
                        .or(Some(MedActionConfig::Remove { remove: true }));
                }
                Action::SetNextHop(addr) => {
                    actions.next_hop = Some(*addr);
                }
                Action::AsPathPrepend { asn, count } => {
                    actions.as_path = Some(AsPathActionConfig::Prepend {
                        asn: *asn,
                        count: *count,
                    });
                }
                Action::SetCommunity(op) => match op {
                    CommunityOp::Add(comms) => {
                        actions.community.push(CommunityActionConfig {
                            operation: "add".to_string(),
                            communities: comms.iter().map(|comm| comm.to_string()).collect(),
                        });
                    }
                    CommunityOp::Remove(comms) => {
                        actions.community.push(CommunityActionConfig {
                            operation: "remove".to_string(),
                            communities: comms.iter().map(|comm| comm.to_string()).collect(),
                        });
                    }
                    CommunityOp::Replace(comms) => {
                        actions.community.push(CommunityActionConfig {
                            operation: "replace".to_string(),
                            communities: comms.iter().map(|comm| comm.to_string()).collect(),
                        });
                    }
                },
                Action::SetExtCommunity(op) => {
                    use crate::bgp::wire::comm_ext::format_ext_comm;
                    match op {
                        ExtCommunityOp::Add(ecs) => {
                            actions.ext_community.push(ExtCommunityActionConfig {
                                operation: "add".to_string(),
                                ext_communities: ecs
                                    .iter()
                                    .map(|ec| format_ext_comm(*ec))
                                    .collect(),
                            });
                        }
                        ExtCommunityOp::Remove(ecs) => {
                            actions.ext_community.push(ExtCommunityActionConfig {
                                operation: "remove".to_string(),
                                ext_communities: ecs
                                    .iter()
                                    .map(|ec| format_ext_comm(*ec))
                                    .collect(),
                            });
                        }
                        ExtCommunityOp::Replace(ecs) => {
                            actions.ext_community.push(ExtCommunityActionConfig {
                                operation: "replace".to_string(),
                                ext_communities: ecs
                                    .iter()
                                    .map(|ec| format_ext_comm(*ec))
                                    .collect(),
                            });
                        }
                    }
                }
                Action::SetLargeCommunity(op) => match op {
                    LargeCommunityOp::Add(lcs) => {
                        actions.large_community.push(LargeCommunityActionConfig {
                            operation: "add".to_string(),
                            large_communities: lcs.iter().map(|lc| lc.to_string()).collect(),
                        });
                    }
                    LargeCommunityOp::Remove(lcs) => {
                        actions.large_community.push(LargeCommunityActionConfig {
                            operation: "remove".to_string(),
                            large_communities: lcs.iter().map(|lc| lc.to_string()).collect(),
                        });
                    }
                    LargeCommunityOp::Replace(lcs) => {
                        actions.large_community.push(LargeCommunityActionConfig {
                            operation: "replace".to_string(),
                            large_communities: lcs.iter().map(|lc| lc.to_string()).collect(),
                        });
                    }
                },
                Action::SetRpkiState(state) => {
                    actions.set_rpki_state = Some(rpki_validation_to_config(*state));
                }
                Action::SetTunnelEncap(tunnels) => {
                    let names = tunnels.iter().map(|tunnel| tunnel.name.clone()).collect();
                    actions.tunnel_encap = Some(TunnelEncapActionConfig::Set(names));
                }
                Action::RemoveTunnelEncap => {
                    actions.tunnel_encap = Some(TunnelEncapActionConfig::Remove);
                }
                Action::RemoveTunnelType(tunnel_type) => {
                    actions.tunnel_encap =
                        Some(TunnelEncapActionConfig::RemoveType(tunnel_type.to_string()));
                }
            }
        }

        StatementConfig {
            name: None,
            conditions,
            actions,
        }
    }

    /// Whether the statement has `set next-hop`.
    pub(super) fn sets_next_hop(&self) -> bool {
        self.actions
            .iter()
            .any(|action| matches!(action, Action::SetNextHop(_)))
    }

    /// Check if all conditions match
    fn matches(&self, route_key: &RouteKey, path: &Path) -> bool {
        // Empty conditions means match everything
        self.conditions.is_empty() || self.conditions.iter().all(|c| c.matches(route_key, path))
    }

    /// Apply all actions if conditions match. Returns Continue if they don't.
    pub(super) fn apply(&self, route_key: &RouteKey, path: &mut Path) -> PolicyResult {
        if !self.matches(route_key, path) {
            return PolicyResult::Continue;
        }
        // Actions edit one copy of the attributes, shared once at the end.
        let mut attrs: Option<PathAttrs> = None;
        for action in &self.actions {
            match action {
                Action::SetRpkiState(state) => path.rpki_state = *state,
                _ => action.edit(attrs.get_or_insert_with(|| PathAttrs::clone(&path.attrs))),
            }
        }
        if let Some(attrs) = attrs {
            path.set_attrs(attrs);
        }
        self.result
    }
}

impl Default for Statement {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Action - what statements do
// ============================================================================

/// Action enum - all possible action types
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    SetLocalPref(u32),
    SetMed(Option<u32>),
    SetNextHop(IpAddr),
    /// Prepend `asn` `count` times.
    AsPathPrepend {
        asn: Asn,
        count: u8,
    },
    SetCommunity(CommunityOp),
    SetExtCommunity(ExtCommunityOp),
    SetLargeCommunity(LargeCommunityOp),
    SetRpkiState(RpkiValidation),
    /// Replace the tunnels (RFC 9012 Section 6).
    SetTunnelEncap(Vec<Tunnel>),
    /// Remove the attribute and Encapsulation extended communities.
    RemoveTunnelEncap,
    /// Remove tunnels and Encapsulation extended communities of a type.
    RemoveTunnelType(TunnelType),
}

impl Action {
    /// Apply the action to `attrs`. SetRpkiState doesn't change attributes.
    fn edit(&self, attrs: &mut PathAttrs) {
        match self {
            Action::SetRpkiState(_) => {}
            Action::SetLocalPref(value) => attrs.local_pref = Some(*value),
            Action::SetMed(value) => attrs.med = *value,
            Action::SetNextHop(addr) => attrs.next_hop = (*addr).into(),
            Action::AsPathPrepend { asn, count } => {
                attrs.as_path = prepend_asn(&attrs.as_path, *asn, usize::from(*count));
            }
            Action::SetCommunity(op) => match op {
                CommunityOp::Add(to_add) => {
                    for &comm in to_add {
                        if !attrs.communities.contains(&comm) {
                            attrs.communities.push(comm);
                        }
                    }
                }
                CommunityOp::Remove(to_remove) => {
                    attrs.communities.retain(|comm| !to_remove.contains(comm));
                }
                CommunityOp::Replace(new_comms) => {
                    attrs.communities = new_comms.clone().into();
                }
            },
            Action::SetExtCommunity(op) => match op {
                ExtCommunityOp::Add(to_add) => {
                    for &ec in to_add {
                        if !attrs.extended_communities.contains(&ec) {
                            attrs.extended_communities.push(ec);
                        }
                    }
                }
                ExtCommunityOp::Remove(to_remove) => {
                    attrs
                        .extended_communities
                        .retain(|ec| !to_remove.contains(ec));
                }
                ExtCommunityOp::Replace(new_ext_comms) => {
                    attrs.extended_communities = new_ext_comms.clone().into();
                }
            },
            Action::SetLargeCommunity(op) => match op {
                LargeCommunityOp::Add(to_add) => {
                    for &lc in to_add {
                        if !attrs.large_communities.contains(&lc) {
                            attrs.large_communities.push(lc);
                        }
                    }
                }
                LargeCommunityOp::Remove(to_remove) => {
                    attrs.large_communities.retain(|lc| !to_remove.contains(lc));
                }
                LargeCommunityOp::Replace(new_large_comms) => {
                    attrs.large_communities = new_large_comms.clone().into();
                }
            },
            Action::SetTunnelEncap(tunnels) => {
                let local = attrs.source == RouteSource::Local;
                attach_tunnels(attrs, tunnels);
                let partial = attrs.tunnel_encap.is_some() && !local;
                set_partial(&mut attrs.partial_attrs, partial);
            }
            Action::RemoveTunnelEncap => {
                if has_tunnel(attrs, None) {
                    attrs.tunnel_encap = None;
                    attrs
                        .extended_communities
                        .retain(|ec| !is_encapsulation(*ec));
                    set_partial(&mut attrs.partial_attrs, false);
                }
            }
            Action::RemoveTunnelType(tunnel_type) => {
                if has_tunnel(attrs, Some(tunnel_type.code())) {
                    if let Some(encap) = &attrs.tunnel_encap {
                        let tunnels: Vec<_> = encap
                            .tunnels
                            .iter()
                            .filter(|tunnel| tunnel.tunnel_type != tunnel_type.code())
                            .cloned()
                            .collect();
                        attrs.tunnel_encap =
                            (!tunnels.is_empty()).then(|| Arc::new(TunnelEncap { tunnels }));
                    }
                    if attrs.tunnel_encap.is_none() {
                        set_partial(&mut attrs.partial_attrs, false);
                    }
                    attrs
                        .extended_communities
                        .retain(|ec| encapsulation_type(*ec) != Some(tunnel_type.code()));
                }
            }
        }
    }
}

/// Set or clear Partial on the Tunnel Encapsulation attribute (RFC 4271
/// Section 5).
fn set_partial(partial_attrs: &mut ThinVec<u8>, partial: bool) {
    let code = attr_type_code::TUNNEL_ENCAPSULATION;
    partial_attrs.retain(|other| *other != code);
    if partial {
        partial_attrs.push(code);
    }
}

/// Tunnel type of an Encapsulation extended community (RFC 9012 Section 4.1).
fn encapsulation_type(ec: u64) -> Option<u16> {
    is_encapsulation(ec).then_some(ec as u16)
}

/// Whether the path has a tunnel, of `tunnel_type` if given, in the attribute
/// or an Encapsulation extended community.
fn has_tunnel(attrs: &PathAttrs, tunnel_type: Option<u16>) -> bool {
    let wanted = |code: u16| tunnel_type.is_none_or(|wanted| wanted == code);
    attrs.tunnel_encap.as_ref().is_some_and(|encap| {
        encap
            .tunnels
            .iter()
            .any(|tunnel| wanted(tunnel.tunnel_type))
    }) || attrs
        .extended_communities
        .iter()
        .any(|ec| encapsulation_type(*ec).is_some_and(wanted))
}

// ============================================================================
// Condition - what statements match
// ============================================================================

/// Condition enum - all possible condition types
#[derive(Debug, Clone, PartialEq)]
pub enum Condition {
    Prefix(IpNetwork),
    PrefixSet(Arc<PrefixSet>, MatchOptionConfig),
    Neighbor(IpAddr),
    NeighborSet(Arc<NeighborSet>, MatchOptionConfig),
    AsPath(Asn),
    AsPathSet(Arc<AsPathSet>, MatchOptionConfig),
    Community(Community),
    CommunitySet(Arc<CommunitySet>, MatchOptionConfig),
    ExtCommunitySet(Arc<ExtCommunitySet>, MatchOptionConfig),
    LargeCommunitySet(Arc<LargeCommunitySet>, MatchOptionConfig),
    RouteType(RouteType),
    RpkiValidation(RpkiValidation),
    AfiSafi(AfiSafiMatch),
    LsNlriType(LsNlriTypeMatch),
    LsProtocolId(LsProtocolIdMatch),
    LsInstanceId(u64),
    LsNodeAs(u32),
    LsNodeRouterId(IpAddr),
    RouteDistinguisher(RouteDistinguisher),
    EvpnRouteType(EvpnRouteType),
    /// Has this value in one of its label fields, whatever its encapsulation.
    EvpnVni(LabelField),
    /// Has a tunnel: the attribute or an Encapsulation extended community.
    TunnelEncap,
    /// Has a tunnel of this type, in the attribute or an Encapsulation
    /// extended community.
    TunnelType(TunnelType),
    /// Has an IP-in-IP tunnel with this color.
    TunnelColor(u32),
}

impl Condition {
    fn matches(&self, route_key: &RouteKey, path: &Path) -> bool {
        match self {
            Condition::Prefix(p) => match route_key {
                RouteKey::Prefix(prefix) => prefix == p,
                RouteKey::LinkState(_) | RouteKey::Evpn(_) => false,
            },
            Condition::PrefixSet(set, match_opt) => match route_key {
                RouteKey::Prefix(prefix) => match match_opt {
                    MatchOptionConfig::Any => set.matches_any(prefix),
                    MatchOptionConfig::All => set.matches_all(prefix),
                    MatchOptionConfig::Invert => !set.matches_any(prefix),
                },
                RouteKey::LinkState(_) | RouteKey::Evpn(_) => false,
            },
            Condition::Neighbor(neighbor) => path
                .source()
                .peer_ip()
                .map(|ip| ip == *neighbor)
                .unwrap_or(false),
            Condition::NeighborSet(set, match_opt) => {
                // A local route has no source peer, so it is in no set.
                let Some(peer_ip) = path.source().peer_ip() else {
                    return matches!(match_opt, MatchOptionConfig::Invert);
                };
                match match_opt {
                    MatchOptionConfig::Any => set.neighbors.contains(&peer_ip),
                    MatchOptionConfig::All => set.neighbors.iter().all(|n| *n == peer_ip),
                    MatchOptionConfig::Invert => !set.neighbors.contains(&peer_ip),
                }
            }
            Condition::AsPath(asn) => path
                .as_path()
                .iter()
                .flat_map(|segment| segment.asn_list.iter())
                .any(|&path_asn| path_asn == *asn),
            Condition::AsPathSet(set, match_opt) => {
                let as_path_str = path
                    .as_path()
                    .iter()
                    .flat_map(|segment| segment.asn_list.iter())
                    .map(|asn| asn.to_string())
                    .collect::<Vec<_>>()
                    .join("_");
                match match_opt {
                    MatchOptionConfig::Any => set.patterns.iter().any(|r| r.is_match(&as_path_str)),
                    MatchOptionConfig::All => set.patterns.iter().all(|r| r.is_match(&as_path_str)),
                    MatchOptionConfig::Invert => {
                        !set.patterns.iter().any(|r| r.is_match(&as_path_str))
                    }
                }
            }
            Condition::Community(comm) => path.comms().contains(comm),
            Condition::CommunitySet(set, match_opt) => match match_opt {
                MatchOptionConfig::Any => path.comms().iter().any(|c| set.communities.contains(c)),
                MatchOptionConfig::All => set.communities.iter().all(|c| path.comms().contains(c)),
                MatchOptionConfig::Invert => {
                    !path.comms().iter().any(|c| set.communities.contains(c))
                }
            },
            Condition::ExtCommunitySet(set, match_opt) => match match_opt {
                MatchOptionConfig::Any => path
                    .ext_comms()
                    .iter()
                    .any(|ec| set.ext_communities.contains(ec)),
                MatchOptionConfig::All => set
                    .ext_communities
                    .iter()
                    .all(|ec| path.ext_comms().contains(ec)),
                MatchOptionConfig::Invert => !path
                    .ext_comms()
                    .iter()
                    .any(|ec| set.ext_communities.contains(ec)),
            },
            Condition::LargeCommunitySet(set, match_opt) => match match_opt {
                MatchOptionConfig::Any => path
                    .large_comms()
                    .iter()
                    .any(|lc| set.large_communities.contains(lc)),
                MatchOptionConfig::All => set
                    .large_communities
                    .iter()
                    .all(|lc| path.large_comms().contains(lc)),
                MatchOptionConfig::Invert => !path
                    .large_comms()
                    .iter()
                    .any(|lc| set.large_communities.contains(lc)),
            },
            Condition::RouteType(route_type) => matches!(
                (route_type, path.source()),
                (RouteType::Ebgp, RouteSource::Ebgp { .. })
                    | (RouteType::Ibgp, RouteSource::Ibgp { .. })
                    | (RouteType::Local, RouteSource::Local)
            ),
            Condition::RpkiValidation(state) => path.rpki_state == *state,
            Condition::AfiSafi(afi_safi_match) => {
                let route_afi_safi = route_key.afi_safi();
                match afi_safi_match {
                    AfiSafiMatch::Ipv4Unicast => {
                        route_afi_safi == AfiSafi::new(Afi::Ipv4, Safi::Unicast)
                    }
                    AfiSafiMatch::Ipv6Unicast => {
                        route_afi_safi == AfiSafi::new(Afi::Ipv6, Safi::Unicast)
                    }
                    AfiSafiMatch::BgpLs => {
                        route_afi_safi == AfiSafi::new(Afi::LinkState, Safi::LinkState)
                            || route_afi_safi == AfiSafi::new(Afi::LinkState, Safi::LinkStateVpn)
                    }
                    AfiSafiMatch::L2vpnEvpn => {
                        route_afi_safi == AfiSafi::new(Afi::L2vpn, Safi::Evpn)
                    }
                }
            }
            Condition::LsNlriType(nlri_type_match) => match route_key {
                RouteKey::LinkState(ls) => matches!(
                    (nlri_type_match, ls.nlri_type),
                    (LsNlriTypeMatch::Node, 1)
                        | (LsNlriTypeMatch::Link, 2)
                        | (LsNlriTypeMatch::PrefixV4, 3)
                        | (LsNlriTypeMatch::PrefixV6, 4)
                ),
                _ => false,
            },
            Condition::LsProtocolId(proto_match) => match route_key {
                RouteKey::LinkState(ls) => ls.body.as_ref().is_some_and(|body| {
                    let expected = match proto_match {
                        LsProtocolIdMatch::IsIsL1 => LsProtocolId::IsIsL1,
                        LsProtocolIdMatch::IsIsL2 => LsProtocolId::IsIsL2,
                        LsProtocolIdMatch::OspfV2 => LsProtocolId::OspfV2,
                        LsProtocolIdMatch::Direct => LsProtocolId::Direct,
                        LsProtocolIdMatch::Static => LsProtocolId::Static,
                        LsProtocolIdMatch::OspfV3 => LsProtocolId::OspfV3,
                    };
                    body.protocol_id() == Some(expected)
                }),
                _ => false,
            },
            Condition::LsInstanceId(id) => match route_key {
                RouteKey::LinkState(ls) => {
                    ls.body.as_ref().is_some_and(|body| body.identifier == *id)
                }
                _ => false,
            },
            Condition::LsNodeAs(asn) => match route_key {
                RouteKey::LinkState(ls) => ls
                    .body
                    .as_ref()
                    .is_some_and(|body| body.descriptors.local_node().as_number == Some(*asn)),
                _ => false,
            },
            Condition::LsNodeRouterId(ip) => match route_key {
                RouteKey::LinkState(ls) => ls.body.as_ref().is_some_and(|body| {
                    body.descriptors
                        .local_node()
                        .igp_router_id
                        .as_ref()
                        .is_some_and(|rid| match ip {
                            IpAddr::V4(v4) => rid.as_slice() == v4.octets(),
                            IpAddr::V6(v6) => rid.as_slice() == v6.octets(),
                        })
                }),
                _ => false,
            },
            Condition::RouteDistinguisher(rd) => route_key.rd() == Some(*rd),
            Condition::EvpnRouteType(route_type) => match route_key {
                RouteKey::Evpn(nlri) => nlri.route.route_type() == *route_type,
                _ => false,
            },
            Condition::EvpnVni(vni) => path
                .attrs
                .evpn_attrs
                .as_ref()
                .is_some_and(|attrs| [attrs.label, attrs.label2].contains(&Some(*vni))),
            Condition::TunnelEncap => has_tunnel(&path.attrs, None),
            Condition::TunnelType(tunnel_type) => has_tunnel(&path.attrs, Some(tunnel_type.code())),
            Condition::TunnelColor(color) => {
                path.attrs.tunnel_encap.as_ref().is_some_and(|encap| {
                    encap.tunnels.iter().any(|tunnel| {
                        tunnel
                            .info()
                            .is_some_and(|info| info.colors.contains(color))
                    })
                })
            }
        }
    }
}

// ============================================================================
// Internal functions (config parsing)
// ============================================================================

/// Build a statement from config
pub(super) fn build_statement(
    def: &StatementConfig,
    defined_sets: &DefinedSets,
    tunnels: &[TunnelConfig],
) -> Result<Statement, String> {
    let mut stmt = Statement::new();

    // Add conditions
    stmt = add_conditions(stmt, &def.conditions, defined_sets)?;

    // Add actions
    stmt = add_actions(stmt, &def.actions, tunnels)?;

    Ok(stmt)
}

/// Add conditions to a statement
fn add_conditions(
    mut stmt: Statement,
    cond: &ConditionsConfig,
    defined_sets: &DefinedSets,
) -> Result<Statement, String> {
    // Set-based conditions - resolve sets at construction time
    if let Some(ref match_set) = cond.match_prefix_set {
        let prefix_set = defined_sets
            .prefix_sets
            .get(&match_set.set_name)
            .ok_or_else(|| format!("prefix-set '{}' not found", match_set.set_name))?;

        stmt = stmt.when(Condition::PrefixSet(
            prefix_set.clone(),
            match_set.match_option,
        ));
    }

    if let Some(ref match_set) = cond.match_neighbor_set {
        let neighbor_set = defined_sets
            .neighbor_sets
            .get(&match_set.set_name)
            .ok_or_else(|| format!("neighbor-set '{}' not found", match_set.set_name))?;

        stmt = stmt.when(Condition::NeighborSet(
            Arc::new(neighbor_set.clone()),
            match_set.match_option,
        ));
    }

    if let Some(ref match_set) = cond.match_as_path_set {
        let as_path_set = defined_sets
            .as_path_sets
            .get(&match_set.set_name)
            .ok_or_else(|| format!("as-path-set '{}' not found", match_set.set_name))?;

        stmt = stmt.when(Condition::AsPathSet(
            Arc::new(as_path_set.clone()),
            match_set.match_option,
        ));
    }

    if let Some(ref match_set) = cond.match_community_set {
        let community_set = defined_sets
            .community_sets
            .get(&match_set.set_name)
            .ok_or_else(|| format!("community-set '{}' not found", match_set.set_name))?;

        stmt = stmt.when(Condition::CommunitySet(
            Arc::new(community_set.clone()),
            match_set.match_option,
        ));
    }

    if let Some(ref match_set) = cond.match_ext_community_set {
        let ext_community_set = defined_sets
            .ext_community_sets
            .get(&match_set.set_name)
            .ok_or_else(|| format!("ext-community-set '{}' not found", match_set.set_name))?;

        stmt = stmt.when(Condition::ExtCommunitySet(
            Arc::new(ext_community_set.clone()),
            match_set.match_option,
        ));
    }

    if let Some(ref match_set) = cond.match_large_community_set {
        let large_community_set = defined_sets
            .large_community_sets
            .get(&match_set.set_name)
            .ok_or_else(|| format!("large-community-set '{}' not found", match_set.set_name))?;

        stmt = stmt.when(Condition::LargeCommunitySet(
            Arc::new(large_community_set.clone()),
            match_set.match_option,
        ));
    }

    // Direct conditions (backward compat)
    if let Some(ref prefix_str) = cond.prefix {
        let prefix = IpNetwork::from_str(prefix_str)
            .map_err(|e| format!("invalid prefix '{}': {}", prefix_str, e))?;
        stmt = stmt.when(Condition::Prefix(prefix));
    }

    if let Some(ref neighbor_str) = cond.neighbor {
        let neighbor = IpAddr::from_str(neighbor_str)
            .map_err(|e| format!("invalid neighbor '{}': {}", neighbor_str, e))?;
        stmt = stmt.when(Condition::Neighbor(neighbor));
    }

    if let Some(asn) = cond.has_asn {
        stmt = stmt.when(Condition::AsPath(asn));
    }

    if let Some(ref route_type_str) = cond.route_type {
        let route_type = match route_type_str.as_str() {
            "ebgp" => RouteType::Ebgp,
            "ibgp" => RouteType::Ibgp,
            "local" => RouteType::Local,
            _ => {
                return Err(format!(
                    "invalid route-type '{}' (must be 'ebgp', 'ibgp', or 'local')",
                    route_type_str
                ))
            }
        };
        stmt = stmt.when(Condition::RouteType(route_type));
    }

    if let Some(ref comm_str) = cond.community {
        let comm = comm_str.parse()?;
        stmt = stmt.when(Condition::Community(comm));
    }

    if let Some(rpki_config) = cond.rpki_validation {
        stmt = stmt.when(Condition::RpkiValidation(rpki_config.into()));
    }

    if let Some(ref afi_safi_str) = cond.afi_safi {
        let afi_safi = match afi_safi_str.as_str() {
            "ipv4-unicast" => AfiSafiMatch::Ipv4Unicast,
            "ipv6-unicast" => AfiSafiMatch::Ipv6Unicast,
            "bgp-ls" => AfiSafiMatch::BgpLs,
            "l2vpn-evpn" => AfiSafiMatch::L2vpnEvpn,
            _ => {
                return Err(format!(
                    "invalid afi-safi '{}' (must be 'ipv4-unicast', 'ipv6-unicast', 'bgp-ls', or 'l2vpn-evpn')",
                    afi_safi_str
                ))
            }
        };
        stmt = stmt.when(Condition::AfiSafi(afi_safi));
    }

    if let Some(ref nlri_type_str) = cond.ls_nlri_type {
        let nlri_type = match nlri_type_str.as_str() {
            "node" => LsNlriTypeMatch::Node,
            "link" => LsNlriTypeMatch::Link,
            "prefix-v4" => LsNlriTypeMatch::PrefixV4,
            "prefix-v6" => LsNlriTypeMatch::PrefixV6,
            _ => {
                return Err(format!(
                "invalid ls-nlri-type '{}' (must be 'node', 'link', 'prefix-v4', or 'prefix-v6')",
                nlri_type_str
            ))
            }
        };
        stmt = stmt.when(Condition::LsNlriType(nlri_type));
    }

    if let Some(ref proto_str) = cond.ls_protocol_id {
        let proto = match proto_str.as_str() {
            "isis-l1" => LsProtocolIdMatch::IsIsL1,
            "isis-l2" => LsProtocolIdMatch::IsIsL2,
            "ospfv2" => LsProtocolIdMatch::OspfV2,
            "direct" => LsProtocolIdMatch::Direct,
            "static" => LsProtocolIdMatch::Static,
            "ospfv3" => LsProtocolIdMatch::OspfV3,
            _ => {
                return Err(format!(
                    "invalid ls-protocol-id '{}' (must be 'isis-l1', 'isis-l2', 'ospfv2', 'ospfv3', 'direct', or 'static')",
                    proto_str
                ))
            }
        };
        stmt = stmt.when(Condition::LsProtocolId(proto));
    }

    if let Some(instance_id) = cond.ls_instance_id {
        stmt = stmt.when(Condition::LsInstanceId(instance_id));
    }

    if let Some(asn) = cond.ls_node_as {
        stmt = stmt.when(Condition::LsNodeAs(asn));
    }

    if let Some(ref router_id_str) = cond.ls_node_router_id {
        let router_id = IpAddr::from_str(router_id_str)
            .map_err(|e| format!("invalid ls-node-router-id '{}': {}", router_id_str, e))?;
        stmt = stmt.when(Condition::LsNodeRouterId(router_id));
    }

    if let Some(ref rd) = cond.route_distinguisher {
        stmt = stmt.when(Condition::RouteDistinguisher(rd.parse()?));
    }

    if let Some(ref route_type) = cond.evpn_route_type {
        stmt = stmt.when(Condition::EvpnRouteType(route_type.parse()?));
    }

    if let Some(vni) = cond.evpn_vni {
        let vni = LabelField::try_from(vni).map_err(|err| format!("invalid evpn-vni: {err}"))?;
        stmt = stmt.when(Condition::EvpnVni(vni));
    }

    if cond.match_tunnel_encap == Some(true) {
        stmt = stmt.when(Condition::TunnelEncap);
    }

    if let Some(ref tunnel_type) = cond.match_tunnel_type {
        stmt = stmt.when(Condition::TunnelType(tunnel_type.parse()?));
    }

    if let Some(color) = cond.match_tunnel_color {
        stmt = stmt.when(Condition::TunnelColor(color));
    }

    Ok(stmt)
}

/// Whether routers beyond our link can use `addr` as a next hop.
fn is_valid_nh(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(addr) => is_valid_unicast_ipv4(u32::from(addr)) && !addr.is_loopback(),
        IpAddr::V6(addr) => {
            !(addr.is_unspecified()
                || addr.is_loopback()
                || addr.is_multicast()
                || addr.is_unicast_link_local()
                || addr.to_ipv4_mapped().is_some())
        }
    }
}

/// Most times one `set as-path prepend` can prepend its ASN.
const MAX_AS_PATH_PREPEND_COUNT: u8 = 10;

/// Add actions to a statement
fn add_actions(
    mut stmt: Statement,
    actions: &ActionsConfig,
    tunnels: &[TunnelConfig],
) -> Result<Statement, String> {
    // Local preference
    if let Some(value) = actions.local_pref {
        stmt = stmt.then(Action::SetLocalPref(value));
    }

    // MED
    if let Some(ref med_action) = actions.med {
        match med_action {
            MedActionConfig::Set(val) => {
                stmt = stmt.then(Action::SetMed(Some(*val)));
            }
            MedActionConfig::Remove { .. } => {
                stmt = stmt.then(Action::SetMed(None));
            }
        }
    }

    // Next hop
    if let Some(addr) = actions.next_hop {
        if !is_valid_nh(addr) {
            return Err(format!("invalid next-hop '{}'", addr));
        }
        stmt = stmt.then(Action::SetNextHop(addr));
    }

    // AS_PATH
    if let Some(AsPathActionConfig::Prepend { asn, count }) = actions.as_path {
        if !(1..=MAX_AS_PATH_PREPEND_COUNT).contains(&count) {
            return Err(format!(
                "invalid as-path prepend count {count} (must be 1 to {MAX_AS_PATH_PREPEND_COUNT})"
            ));
        }
        stmt = stmt.then(Action::AsPathPrepend { asn, count });
    }

    // Community
    for comm_action in &actions.community {
        let comms = comm_action
            .communities
            .iter()
            .map(|text| text.parse())
            .collect::<Result<Vec<_>, _>>()?;

        let action = match comm_action.operation.as_str() {
            "add" => Action::SetCommunity(CommunityOp::Add(comms)),
            "remove" => Action::SetCommunity(CommunityOp::Remove(comms)),
            "replace" => Action::SetCommunity(CommunityOp::Replace(comms)),
            _ => {
                return Err(format!(
                    "invalid community operation '{}' (must be 'add', 'remove', or 'replace')",
                    comm_action.operation
                ))
            }
        };
        stmt = stmt.then(action);
    }

    // Extended Community
    for ec_action in &actions.ext_community {
        use crate::bgp::wire::comm_ext::parse_ext_comm;

        let ext_comms = ec_action
            .ext_communities
            .iter()
            .map(|s| parse_ext_comm(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid extended community: {}", e))?;

        let action = match ec_action.operation.as_str() {
            "add" => Action::SetExtCommunity(ExtCommunityOp::Add(ext_comms)),
            "remove" => Action::SetExtCommunity(ExtCommunityOp::Remove(ext_comms)),
            "replace" => Action::SetExtCommunity(ExtCommunityOp::Replace(ext_comms)),
            _ => {
                return Err(format!(
                "invalid extended community operation '{}' (must be 'add', 'remove', or 'replace')",
                ec_action.operation
            ))
            }
        };
        stmt = stmt.then(action);
    }

    // Large Community
    for lc_action in &actions.large_community {
        let large_comms = lc_action
            .large_communities
            .iter()
            .map(|s| parse_large_comm(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid large community: {}", e))?;

        let action = match lc_action.operation.as_str() {
            "add" => Action::SetLargeCommunity(LargeCommunityOp::Add(large_comms)),
            "remove" => Action::SetLargeCommunity(LargeCommunityOp::Remove(large_comms)),
            "replace" => Action::SetLargeCommunity(LargeCommunityOp::Replace(large_comms)),
            _ => {
                return Err(format!(
                "invalid large community operation '{}' (must be 'add', 'remove', or 'replace')",
                lc_action.operation
            ))
            }
        };
        stmt = stmt.then(action);
    }

    if let Some(rpki_config) = actions.set_rpki_state {
        stmt = stmt.then(Action::SetRpkiState(rpki_config.into()));
    }

    if let Some(ref tunnel_action) = actions.tunnel_encap {
        let action = match tunnel_action {
            TunnelEncapActionConfig::Set(names) => {
                Action::SetTunnelEncap(find_tunnels(tunnels, names)?)
            }
            TunnelEncapActionConfig::Remove => Action::RemoveTunnelEncap,
            TunnelEncapActionConfig::RemoveType(name) => Action::RemoveTunnelType(name.parse()?),
        };
        stmt = stmt.then(action);
    }

    if actions.reject == Some(true) {
        stmt = stmt.reject();
    } else if actions.accept == Some(true) {
        stmt = stmt.accept();
    }

    Ok(stmt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::policy::test_helpers::{create_path, test_prefix};
    use crate::bgp::policy::{Policy, PolicyContext};
    use crate::bgp::table::RouteSource;
    use crate::bgp::test_helpers::ebgp_source;
    use crate::bgp::wire::comm_ext::{from_encapsulation, from_two_octet_as, SUBTYPE_ROUTE_TARGET};
    use crate::bgp::wire::comm_large::LargeCommunity;
    use crate::bgp::wire::evpn_nlri::{Esi, EvpnNlri, EvpnRoute, MacAddr};
    use crate::bgp::wire::ls_nlri::{
        LsDescriptors, LsNlri, LsNlriBody, LsNlriType, NodeDescriptor,
    };
    use crate::bgp::wire::msg_update_types::AsPathSegment;
    use crate::bgp::wire::msg_update_types::AsPathSegmentType::{
        AsConfedSequence, AsSequence, AsSet,
    };
    use crate::bgp::wire::tunnel::{TunnelEndpoint, TunnelTlv, IP_IN_IP, MPLS_IN_UDP};
    use crate::conf::bgp::{BgpConfig, PolicyDefinitionConfig};
    use crate::conf::lang_bgp::TunnelTypeConfig;
    use crate::net::Ipv4Net;
    use std::net::{IpAddr, Ipv4Addr};
    use thin_vec::thin_vec;

    fn test_ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    fn prefix_key(prefix: IpNetwork) -> RouteKey {
        RouteKey::Prefix(prefix)
    }

    fn test_prefix_key() -> RouteKey {
        prefix_key(test_prefix())
    }

    /// Create an LS route key with configurable fields for testing.
    fn make_ls_route_key(
        nlri_type: LsNlriType,
        protocol_id: u8,
        identifier: u64,
        as_number: Option<u32>,
        igp_router_id: Option<Vec<u8>>,
    ) -> RouteKey {
        RouteKey::LinkState(Box::new(LsNlri {
            nlri_type: nlri_type as u16,
            raw: vec![],
            body: Some(LsNlriBody {
                protocol_id,
                identifier,
                descriptors: LsDescriptors::Node {
                    local_node: NodeDescriptor {
                        as_number,
                        igp_router_id,
                        ..Default::default()
                    },
                },
            }),
            route_distinguisher: None,
        }))
    }

    #[test]
    fn test_statement_no_conditions() {
        let statement = Statement::new().then(Action::SetLocalPref(100)).accept();
        let mut path = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
        // Overwrites a LOCAL_PREF the route already has
        path.update_attrs(|attrs| attrs.local_pref = Some(50));
        assert_eq!(
            statement.apply(&test_prefix_key(), &mut path),
            PolicyResult::Accept
        );
        assert_eq!(path.local_pref(), Some(100));
    }

    #[test]
    fn test_statement_condition() {
        let prefix = test_prefix();
        let other_prefix = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(192, 168, 1, 0),
            prefix_length: 24,
        });
        let statement = Statement::new()
            .when(Condition::Prefix(prefix))
            .then(Action::SetLocalPref(200))
            .accept();
        let mut path = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));

        assert_eq!(
            statement.apply(&prefix_key(prefix), &mut path),
            PolicyResult::Accept
        );
        assert_eq!(path.local_pref(), Some(200));

        path.update_attrs(|attrs| attrs.local_pref = None);
        assert_eq!(
            statement.apply(&prefix_key(other_prefix), &mut path),
            PolicyResult::Continue
        );
        assert_eq!(path.local_pref(), None);

        // Prefix conditions ignore LS routes
        let ls_key = make_ls_route_key(LsNlriType::Node, 4, 0, None, None);
        assert_eq!(statement.apply(&ls_key, &mut path), PolicyResult::Continue);
    }

    #[test]
    fn test_statement_multiple_conditions() {
        let prefix = test_prefix();
        let statement = Statement::new()
            .when(Condition::Prefix(prefix))
            .when(Condition::Neighbor(test_ip(1)))
            .then(Action::SetLocalPref(200))
            .accept();

        let mut path1 = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            statement.apply(&prefix_key(prefix), &mut path1),
            PolicyResult::Accept
        );
        assert_eq!(path1.local_pref(), Some(200));

        let mut path2 = create_path(ebgp_source(test_ip(2), Ipv4Addr::new(2, 2, 2, 2)));
        assert_eq!(
            statement.apply(&prefix_key(prefix), &mut path2),
            PolicyResult::Continue
        );
        assert_eq!(path2.local_pref(), None);
    }

    #[test]
    fn test_statement_multiple_actions() {
        let statement = Statement::new()
            .then(Action::SetLocalPref(200))
            .then(Action::SetMed(None));
        let mut path = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
        path.update_attrs(|attrs| attrs.med = Some(100));
        assert_eq!(
            statement.apply(&test_prefix_key(), &mut path),
            PolicyResult::Continue
        );
        assert_eq!(path.local_pref(), Some(200));
        assert_eq!(path.med(), None);
    }

    #[test]
    fn test_set_only_statement_continues_to_next_statement() {
        let policy = Policy::new("test".to_string())
            .with(Statement::new().then(Action::SetLocalPref(200)))
            .with(Statement::new().reject());
        let mut path = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!policy.accept(&test_prefix_key(), &mut path));
        assert_eq!(path.local_pref(), Some(200));

        let set_only =
            Policy::new("set".to_string()).with(Statement::new().then(Action::SetLocalPref(200)));
        assert_eq!(
            set_only.evaluate(&test_prefix_key(), &mut path),
            PolicyResult::Continue
        );
    }

    #[test]
    fn test_statement_reject() {
        let statement = Statement::new().reject();
        let mut path = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            statement.apply(&test_prefix_key(), &mut path),
            PolicyResult::Reject
        );
    }

    #[test]
    fn test_policy_accept_all() {
        let policy = Policy::new("test".to_string()).with(Statement::new().accept());
        let mut path = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
        assert!(policy.accept(&test_prefix_key(), &mut path));
    }

    #[test]
    fn test_policy_empty_rejects() {
        let policy = Policy::new("test".to_string());
        let mut path = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!policy.accept(&test_prefix_key(), &mut path));
    }

    #[test]
    fn test_policy_statement_ordering() {
        let prefix = test_prefix();
        let other_prefix = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(192, 168, 1, 0),
            prefix_length: 24,
        });
        let policy = Policy::new("test".to_string())
            .with(
                Statement::new()
                    .when(Condition::Prefix(prefix))
                    .then(Action::SetLocalPref(200))
                    .accept(),
            )
            .with(Statement::new().then(Action::SetLocalPref(100)).accept());

        let mut path1 = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
        assert!(policy.accept(&prefix_key(prefix), &mut path1));
        assert_eq!(path1.local_pref(), Some(200));

        let mut path2 = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
        assert!(policy.accept(&prefix_key(other_prefix), &mut path2));
        assert_eq!(path2.local_pref(), Some(100));
    }

    #[test]
    fn test_policy_default() {
        // (rules, result and local-pref for 10.0.0.0/24)
        let cases = [
            (
                "default accept\n match blocked reject",
                PolicyResult::Reject,
                None,
            ),
            (
                "default accept\n match other reject",
                PolicyResult::Accept,
                None,
            ),
            ("default reject", PolicyResult::Reject, None),
            ("match other reject", PolicyResult::Continue, None),
            (
                "default {\n set local-pref 50\n accept\n }\n match other reject",
                PolicyResult::Accept,
                Some(50),
            ),
            (
                "default {\n set local-pref 50\n accept\n }\n match blocked reject",
                PolicyResult::Reject,
                None,
            ),
            (
                "default {\n set local-pref 50\n }",
                PolicyResult::Continue,
                Some(50),
            ),
        ];
        for (rules, want, want_local_pref) in cases {
            let conf = format!(
                "service bgp {{
  asn 65001
  router-id 1.1.1.1
  prefix-list blocked {{
    10.0.0.0/24
  }}
  prefix-list other {{
    10.1.0.0/24
  }}
  policy filter {{
    {rules}
  }}
}}"
            );
            let config = BgpConfig::from_conf_str(&conf).unwrap();
            let policy_ctx = PolicyContext::from_config(&config).unwrap();
            let mut path = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
            let result = policy_ctx.policies["filter"].evaluate(&test_prefix_key(), &mut path);
            assert_eq!(result, want, "{rules}");
            assert_eq!(path.local_pref(), want_local_pref, "{rules}");
        }
    }

    #[test]
    fn test_policy_from_config() {
        use crate::conf::bgp::ConditionsConfig;

        let defined_sets = DefinedSets::default();

        let policy_def = PolicyDefinitionConfig {
            name: "test-policy".to_string(),
            default_action: None,
            statements: vec![
                StatementConfig {
                    name: Some("stmt1".to_string()),
                    conditions: ConditionsConfig {
                        prefix: Some("10.0.0.0/8".to_string()),
                        ..Default::default()
                    },
                    actions: ActionsConfig {
                        local_pref: Some(200),
                        accept: Some(true),
                        ..Default::default()
                    },
                },
                StatementConfig {
                    name: Some("stmt2".to_string()),
                    conditions: ConditionsConfig {
                        prefix: Some("192.168.0.0/16".to_string()),
                        ..Default::default()
                    },
                    actions: ActionsConfig {
                        reject: Some(true),
                        ..Default::default()
                    },
                },
            ],
        };

        // Parse from config
        let actual = Policy::from_config(&policy_def, &defined_sets, &[]).unwrap();

        // Build expected policy manually
        let expected = Policy::new("test-policy".to_string())
            .with(
                Statement::new()
                    .when(Condition::Prefix("10.0.0.0/8".parse().unwrap()))
                    .then(Action::SetLocalPref(200))
                    .accept(),
            )
            .with(
                Statement::new()
                    .when(Condition::Prefix("192.168.0.0/16".parse().unwrap()))
                    .reject(),
            );

        // Now we can directly compare policies!
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_as_path_prepend() {
        let segment = |segment_type, asns: &[u32]| AsPathSegment {
            segment_type,
            asn_list: asns.iter().map(|asn| Asn::new(*asn).unwrap()).collect(),
        };
        // (AS_PATH, count, AS_PATH with 65001 prepended)
        let cases = [
            (vec![], 1, vec![segment(AsSequence, &[65001])]),
            (vec![], 2, vec![segment(AsSequence, &[65001, 65001])]),
            (
                vec![segment(AsSequence, &[1, 2]), segment(AsSet, &[3])],
                2,
                vec![
                    segment(AsSequence, &[65001, 65001, 1, 2]),
                    segment(AsSet, &[3]),
                ],
            ),
            (
                vec![segment(AsSet, &[1, 2])],
                1,
                vec![segment(AsSequence, &[65001]), segment(AsSet, &[1, 2])],
            ),
            // Over 255 ASNs, split on encode
            (
                vec![segment(AsSequence, &[1; 255])],
                2,
                vec![segment(AsSequence, &[&[65001; 2][..], &[1; 255]].concat())],
            ),
            (
                vec![segment(AsConfedSequence, &[1]), segment(AsSequence, &[2])],
                1,
                vec![
                    segment(AsSequence, &[65001]),
                    segment(AsConfedSequence, &[1]),
                    segment(AsSequence, &[2]),
                ],
            ),
        ];
        for (as_path, count, expected) in cases {
            let action = Action::AsPathPrepend {
                asn: Asn::new(65001).unwrap(),
                count,
            };
            let mut path = create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)));
            path.update_attrs(|attrs| attrs.as_path = as_path.clone().into());
            path.update_attrs(|attrs| action.edit(attrs));
            assert_eq!(path.as_path(), expected, "{as_path:?}, {count} times");
        }
    }

    #[test]
    fn test_as_path_prepend_config() {
        // (count, accepted)
        for (count, accepted) in [(0, false), (1, true), (10, true), (11, false)] {
            let config = StatementConfig::from(ActionsConfig {
                as_path: Some(AsPathActionConfig::Prepend {
                    asn: Asn::new(65001).unwrap(),
                    count,
                }),
                ..Default::default()
            });
            let statement = build_statement(&config, &DefinedSets::default(), &[]);
            assert_eq!(statement.is_ok(), accepted, "{count}");
            if let Ok(statement) = statement {
                assert_eq!(statement.to_config(), config, "{count}");
            }
        }
    }

    #[test]
    fn test_set_next_hop_config() {
        // (address, accepted)
        let cases = [
            ("10.0.0.1", true),
            ("fd42::1", true),
            ("0.0.0.0", false),
            ("127.0.0.1", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("::", false),
            ("::1", false),
            ("ff02::1", false),
            ("fe80::1", false),
            ("::ffff:10.0.0.1", false),
        ];
        for (addr, accepted) in cases {
            let config = StatementConfig::from(ActionsConfig {
                next_hop: Some(addr.parse().unwrap()),
                ..Default::default()
            });
            let statement = build_statement(&config, &DefinedSets::default(), &[]);
            assert_eq!(statement.is_ok(), accepted, "{addr}");
            if let Ok(statement) = statement {
                assert_eq!(statement.to_config(), config, "{addr}");
            }
        }
    }

    #[test]
    fn test_afi_safi_condition() {
        let mut path = create_path(RouteSource::Local);
        let ipv4_key = test_prefix_key();
        let ls_key = make_ls_route_key(LsNlriType::Node, 4, 0, Some(65001), None);

        let cases = vec![
            // (condition, route_key, expected)
            (AfiSafiMatch::Ipv4Unicast, &ipv4_key, true),
            (AfiSafiMatch::BgpLs, &ipv4_key, false),
            (AfiSafiMatch::BgpLs, &ls_key, true),
            (AfiSafiMatch::Ipv4Unicast, &ls_key, false),
            (AfiSafiMatch::Ipv6Unicast, &ipv4_key, false),
            (AfiSafiMatch::Ipv6Unicast, &ls_key, false),
        ];
        for (afi_safi_match, route_key, expected) in cases {
            let cond = Condition::AfiSafi(afi_safi_match);
            assert_eq!(
                cond.matches(route_key, &path),
                expected,
                "AfiSafi({:?}) vs {:?}",
                afi_safi_match,
                route_key.afi_safi()
            );
        }

        // Verify it works in a statement (accept BGP-LS, reject everything else)
        let policy = Policy::new("test".to_string())
            .with(
                Statement::new()
                    .when(Condition::AfiSafi(AfiSafiMatch::BgpLs))
                    .accept(),
            )
            .with(Statement::new().reject());

        assert!(policy.accept(&ls_key, &mut path));
        assert!(!policy.accept(&ipv4_key, &mut path));
    }

    #[test]
    fn test_neighbor_set_local_route() {
        let set = Arc::new(NeighborSet {
            name: "s".to_string(),
            neighbors: vec![test_ip(1)],
        });
        let path = create_path(RouteSource::Local);
        let cases = [
            (MatchOptionConfig::Any, false),
            (MatchOptionConfig::All, false),
            (MatchOptionConfig::Invert, true),
        ];
        for (opt, expected) in cases {
            let cond = Condition::NeighborSet(set.clone(), opt);
            assert_eq!(cond.matches(&test_prefix_key(), &path), expected, "{opt:?}");
        }
    }

    #[test]
    fn test_ls_nlri_type_condition() {
        let path = create_path(RouteSource::Local);
        let cases = vec![
            (LsNlriTypeMatch::Node, LsNlriType::Node, true),
            (LsNlriTypeMatch::Node, LsNlriType::Link, false),
            (LsNlriTypeMatch::Link, LsNlriType::Link, true),
            (LsNlriTypeMatch::PrefixV4, LsNlriType::PrefixV4, true),
            (LsNlriTypeMatch::PrefixV6, LsNlriType::PrefixV6, true),
            (LsNlriTypeMatch::PrefixV4, LsNlriType::PrefixV6, false),
        ];
        for (match_type, nlri_type, expected) in cases {
            let key = make_ls_route_key(nlri_type, 4, 0, None, None);
            let cond = Condition::LsNlriType(match_type);
            assert_eq!(
                cond.matches(&key, &path),
                expected,
                "LsNlriType({:?}) vs {:?}",
                match_type,
                nlri_type
            );
        }

        // Prefix routes never match
        assert!(!Condition::LsNlriType(LsNlriTypeMatch::Node).matches(&test_prefix_key(), &path));

        // No body (opaque NLRI) — nlri_type is always available
        let opaque_key = RouteKey::LinkState(Box::new(LsNlri {
            nlri_type: 1,
            raw: vec![],
            body: None,
            route_distinguisher: None,
        }));
        assert!(Condition::LsNlriType(LsNlriTypeMatch::Node).matches(&opaque_key, &path));
    }

    #[test]
    fn test_ls_protocol_id_condition() {
        use crate::bgp::wire::ls_nlri::LsProtocolId as Proto;

        let path = create_path(RouteSource::Local);
        let cases = vec![
            (LsProtocolIdMatch::Direct, Proto::Direct as u8, true),
            (LsProtocolIdMatch::Static, Proto::Static as u8, true),
            (LsProtocolIdMatch::OspfV2, Proto::OspfV2 as u8, true),
            (LsProtocolIdMatch::OspfV3, Proto::OspfV3 as u8, true),
            (LsProtocolIdMatch::IsIsL1, Proto::IsIsL1 as u8, true),
            (LsProtocolIdMatch::IsIsL2, Proto::IsIsL2 as u8, true),
            (LsProtocolIdMatch::Direct, Proto::Static as u8, false),
            (LsProtocolIdMatch::OspfV2, Proto::OspfV3 as u8, false),
        ];
        for (match_proto, proto_id, expected) in cases {
            let key = make_ls_route_key(LsNlriType::Node, proto_id, 0, None, None);
            let cond = Condition::LsProtocolId(match_proto);
            assert_eq!(
                cond.matches(&key, &path),
                expected,
                "LsProtocolId({:?}) vs proto_id={}",
                match_proto,
                proto_id
            );
        }

        // No body -> false
        let opaque = RouteKey::LinkState(Box::new(LsNlri {
            nlri_type: 1,
            raw: vec![],
            body: None,
            route_distinguisher: None,
        }));
        assert!(!Condition::LsProtocolId(LsProtocolIdMatch::Direct).matches(&opaque, &path));
    }

    #[test]
    fn test_ls_instance_id_condition() {
        let path = create_path(RouteSource::Local);
        let key = make_ls_route_key(LsNlriType::Node, 4, 42, None, None);

        assert!(Condition::LsInstanceId(42).matches(&key, &path));
        assert!(!Condition::LsInstanceId(99).matches(&key, &path));
        assert!(!Condition::LsInstanceId(42).matches(&test_prefix_key(), &path));

        // No body -> false
        let opaque = RouteKey::LinkState(Box::new(LsNlri {
            nlri_type: 1,
            raw: vec![],
            body: None,
            route_distinguisher: None,
        }));
        assert!(!Condition::LsInstanceId(42).matches(&opaque, &path));
    }

    #[test]
    fn test_ls_node_as_condition() {
        let path = create_path(RouteSource::Local);
        let key = make_ls_route_key(LsNlriType::Node, 4, 0, Some(65001), None);

        assert!(Condition::LsNodeAs(65001).matches(&key, &path));
        assert!(!Condition::LsNodeAs(65002).matches(&key, &path));

        // No AS number set
        let key_no_as = make_ls_route_key(LsNlriType::Node, 4, 0, None, None);
        assert!(!Condition::LsNodeAs(65001).matches(&key_no_as, &path));

        // Prefix routes never match
        assert!(!Condition::LsNodeAs(65001).matches(&test_prefix_key(), &path));

        // No body -> false
        let opaque = RouteKey::LinkState(Box::new(LsNlri {
            nlri_type: 1,
            raw: vec![],
            body: None,
            route_distinguisher: None,
        }));
        assert!(!Condition::LsNodeAs(65001).matches(&opaque, &path));
    }

    #[test]
    fn test_ls_node_router_id_condition() {
        let path = create_path(RouteSource::Local);
        let router_id = Ipv4Addr::new(10, 0, 0, 1);
        let key = make_ls_route_key(
            LsNlriType::Node,
            4,
            0,
            None,
            Some(router_id.octets().to_vec()),
        );

        // Match
        assert!(Condition::LsNodeRouterId(IpAddr::V4(router_id)).matches(&key, &path));
        // Mismatch
        assert!(
            !Condition::LsNodeRouterId(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))).matches(&key, &path)
        );
        // No router ID set
        let key_no_rid = make_ls_route_key(LsNlriType::Node, 4, 0, None, None);
        assert!(!Condition::LsNodeRouterId(IpAddr::V4(router_id)).matches(&key_no_rid, &path));
        // Prefix routes never match
        assert!(
            !Condition::LsNodeRouterId(IpAddr::V4(router_id)).matches(&test_prefix_key(), &path)
        );

        // No body -> false
        let opaque = RouteKey::LinkState(Box::new(LsNlri {
            nlri_type: 1,
            raw: vec![],
            body: None,
            route_distinguisher: None,
        }));
        assert!(!Condition::LsNodeRouterId(IpAddr::V4(router_id)).matches(&opaque, &path));
    }

    #[test]
    fn test_combined_ls_conditions() {
        let mut path = create_path(RouteSource::Local);
        let key = make_ls_route_key(LsNlriType::Node, 4, 0, Some(65001), None);

        let policy = Policy::new("test".to_string()).with(
            Statement::new()
                .when(Condition::AfiSafi(AfiSafiMatch::BgpLs))
                .when(Condition::LsNlriType(LsNlriTypeMatch::Node))
                .when(Condition::LsNodeAs(65001))
                .accept(),
        );

        // All three conditions match
        assert!(policy.accept(&key, &mut path));

        // Wrong NLRI type -> no match -> reject
        let link_key = make_ls_route_key(LsNlriType::Link, 4, 0, Some(65001), None);
        assert!(!policy.accept(&link_key, &mut path));

        // Wrong AS -> no match -> reject
        let wrong_as_key = make_ls_route_key(LsNlriType::Node, 4, 0, Some(65002), None);
        assert!(!policy.accept(&wrong_as_key, &mut path));
    }

    #[test]
    fn test_ls_condition_config() {
        let defined_sets = DefinedSets::default();

        // Valid config roundtrips correctly
        let config = StatementConfig {
            name: None,
            conditions: ConditionsConfig {
                afi_safi: Some("bgp-ls".to_string()),
                ls_nlri_type: Some("node".to_string()),
                ls_protocol_id: Some("direct".to_string()),
                ls_instance_id: Some(42),
                ls_node_as: Some(65001),
                ls_node_router_id: Some("10.0.0.1".to_string()),
                ..Default::default()
            },
            actions: ActionsConfig {
                accept: Some(true),
                ..Default::default()
            },
        };
        let statement = build_statement(&config, &defined_sets, &[]).unwrap();
        let roundtripped = statement.to_config();
        assert_eq!(roundtripped.conditions.afi_safi, Some("bgp-ls".to_string()));
        assert_eq!(
            roundtripped.conditions.ls_nlri_type,
            Some("node".to_string())
        );
        assert_eq!(
            roundtripped.conditions.ls_protocol_id,
            Some("direct".to_string())
        );
        assert_eq!(roundtripped.conditions.ls_instance_id, Some(42));
        assert_eq!(roundtripped.conditions.ls_node_as, Some(65001));
        assert_eq!(
            roundtripped.conditions.ls_node_router_id,
            Some("10.0.0.1".to_string())
        );

        // Invalid values rejected
        let invalid_cases = vec![
            (
                "afi_safi",
                ConditionsConfig {
                    afi_safi: Some("invalid".to_string()),
                    ..Default::default()
                },
            ),
            (
                "ls_nlri_type",
                ConditionsConfig {
                    ls_nlri_type: Some("invalid".to_string()),
                    ..Default::default()
                },
            ),
            (
                "ls_protocol_id",
                ConditionsConfig {
                    ls_protocol_id: Some("invalid".to_string()),
                    ..Default::default()
                },
            ),
            (
                "ls_node_router_id",
                ConditionsConfig {
                    ls_node_router_id: Some("not-an-ip".to_string()),
                    ..Default::default()
                },
            ),
        ];
        for (field, conditions) in invalid_cases {
            let config = StatementConfig {
                name: None,
                conditions,
                actions: ActionsConfig {
                    accept: Some(true),
                    ..Default::default()
                },
            };
            assert!(
                build_statement(&config, &defined_sets, &[]).is_err(),
                "expected error for invalid {}",
                field
            );
        }
    }

    #[test]
    fn test_evpn_conditions() {
        let rd: RouteDistinguisher = "65000:100".parse().unwrap();
        let evpn = |route: EvpnRoute| {
            let (key, attrs) = EvpnNlri { rd, route }.split();
            let mut path = ebgp_path();
            path.update_attrs(|path_attrs| path_attrs.evpn_attrs = Some(Box::new(attrs)));
            (RouteKey::Evpn(Box::new(key)), path)
        };
        let mac_ip = evpn(EvpnRoute::MacIp {
            esi: Esi::default(),
            ethernet_tag: 0,
            mac: MacAddr([2, 0, 0, 0, 0, 1]),
            ip: None,
            label1: LabelField(100),
            label2: Some(LabelField(5000)),
        });
        let multicast = evpn(EvpnRoute::InclusiveMulticast {
            ethernet_tag: 0,
            originator: test_ip(1),
        });
        let mut ls_vpn_key = make_ls_route_key(LsNlriType::Node, 4, 0, None, None);
        if let RouteKey::LinkState(nlri) = &mut ls_vpn_key {
            nlri.route_distinguisher = Some(rd);
        }
        let ls_vpn = (ls_vpn_key, ebgp_path());
        let ipv4 = (test_prefix_key(), ebgp_path());

        // (condition, whether it matches mac_ip, multicast, ls_vpn, ipv4)
        let cases = [
            (
                Condition::AfiSafi(AfiSafiMatch::L2vpnEvpn),
                [true, true, false, false],
            ),
            (Condition::RouteDistinguisher(rd), [true, true, true, false]),
            (
                Condition::RouteDistinguisher("65000:101".parse().unwrap()),
                [false; 4],
            ),
            (
                Condition::EvpnRouteType(EvpnRouteType::MacIp),
                [true, false, false, false],
            ),
            (
                Condition::EvpnRouteType(EvpnRouteType::InclusiveMulticast),
                [false, true, false, false],
            ),
            (
                Condition::EvpnVni(LabelField(100)),
                [true, false, false, false],
            ),
            (
                Condition::EvpnVni(LabelField(5000)),
                [true, false, false, false],
            ),
            (Condition::EvpnVni(LabelField(0)), [false; 4]),
        ];
        for (condition, want) in cases {
            let got = [&mac_ip, &multicast, &ls_vpn, &ipv4]
                .map(|(key, path)| condition.matches(key, path));
            assert_eq!(got, want, "{condition:?}");
        }
    }

    #[test]
    fn test_evpn_condition_config() {
        let build = |conditions: ConditionsConfig| {
            let config = StatementConfig {
                name: None,
                conditions,
                actions: ActionsConfig::default(),
            };
            build_statement(&config, &DefinedSets::default(), &[])
        };
        let conditions = ConditionsConfig {
            afi_safi: Some("l2vpn-evpn".to_string()),
            route_distinguisher: Some("65000:100".to_string()),
            evpn_route_type: Some("mac-ip".to_string()),
            evpn_vni: Some(0xff_ffff),
            ..Default::default()
        };
        let statement = build(conditions.clone()).unwrap();
        assert_eq!(statement.to_config().conditions, conditions);

        let invalid = [
            ConditionsConfig {
                route_distinguisher: Some("65000".to_string()),
                ..Default::default()
            },
            ConditionsConfig {
                evpn_route_type: Some("macip".to_string()),
                ..Default::default()
            },
            ConditionsConfig {
                evpn_vni: Some(0x100_0000),
                ..Default::default()
            },
        ];
        for conditions in invalid {
            assert!(build(conditions.clone()).is_err(), "{conditions:?}");
        }
    }

    fn ebgp_path() -> Path {
        create_path(ebgp_source(test_ip(1), Ipv4Addr::new(1, 1, 1, 1)))
    }

    fn ip_in_ip(last: u8) -> TunnelTlv {
        TunnelTlv::new_ip_in_ip(TunnelEndpoint::Addr(test_ip(last)))
    }

    fn vxlan() -> TunnelTlv {
        TunnelTlv::new(TunnelType::Vxlan, TunnelEndpoint::Addr(test_ip(20)))
    }

    fn set_tunnels(path: &mut Path, tunnels: Vec<TunnelTlv>) {
        path.update_attrs(|attrs| attrs.tunnel_encap = Some(Arc::new(TunnelEncap { tunnels })));
    }

    fn tunnels(path: &Path) -> Option<Vec<TunnelTlv>> {
        path.attrs
            .tunnel_encap
            .as_ref()
            .map(|encap| encap.tunnels.clone())
    }

    fn tunnel_configs() -> Vec<TunnelConfig> {
        vec![
            TunnelConfig {
                endpoint: Some(test_ip(10)),
                colors: vec![10],
                ..TunnelConfig::new("edge".to_string(), TunnelTypeConfig::IpInIp)
            },
            TunnelConfig::new("plain".to_string(), TunnelTypeConfig::IpInIp),
        ]
    }

    #[test]
    fn test_tunnel_conditions() {
        let route_target = from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65001, 100);
        let colored = ip_in_ip(10).with_color(10);
        // (name, tunnels, ext communities, condition, matches)
        let cases = [
            ("none", None, vec![], Condition::TunnelEncap, false),
            (
                "route target only",
                None,
                vec![route_target],
                Condition::TunnelEncap,
                false,
            ),
            (
                "attribute",
                Some(vec![ip_in_ip(10)]),
                vec![],
                Condition::TunnelEncap,
                true,
            ),
            (
                "community",
                None,
                vec![from_encapsulation(8)],
                Condition::TunnelEncap,
                true,
            ),
            (
                "type in attribute",
                Some(vec![ip_in_ip(10)]),
                vec![],
                Condition::TunnelType(TunnelType::IpInIp),
                true,
            ),
            (
                "type in community",
                None,
                vec![from_encapsulation(IP_IN_IP)],
                Condition::TunnelType(TunnelType::IpInIp),
                true,
            ),
            (
                "other type",
                Some(vec![vxlan()]),
                vec![from_encapsulation(8)],
                Condition::TunnelType(TunnelType::IpInIp),
                false,
            ),
            (
                "color",
                Some(vec![ip_in_ip(11), colored.clone()]),
                vec![],
                Condition::TunnelColor(10),
                true,
            ),
            (
                "other color",
                Some(vec![colored]),
                vec![],
                Condition::TunnelColor(11),
                false,
            ),
            (
                "vxlan in attribute",
                Some(vec![ip_in_ip(10), vxlan()]),
                vec![],
                Condition::TunnelType(TunnelType::Vxlan),
                true,
            ),
            (
                "mpls-in-udp in community",
                None,
                vec![from_encapsulation(MPLS_IN_UDP)],
                Condition::TunnelType(TunnelType::MplsInUdp),
                true,
            ),
            (
                "color of a vxlan tunnel",
                Some(vec![vxlan().with_color(12)]),
                vec![],
                Condition::TunnelColor(12),
                true,
            ),
        ];
        for (name, tunnel_list, ext_comms, condition, want) in cases {
            let mut path = ebgp_path();
            if let Some(tunnel_list) = tunnel_list {
                set_tunnels(&mut path, tunnel_list);
            }
            path.update_attrs(|attrs| attrs.extended_communities = ext_comms.into());
            assert_eq!(condition.matches(&test_prefix_key(), &path), want, "{name}");
        }
    }

    #[test]
    fn test_set_tunnel_encap() {
        let route_target = from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65001, 100);
        let names = ["edge".to_string(), "plain".to_string()];
        let action = Action::SetTunnelEncap(find_tunnels(&tunnel_configs(), &names).unwrap());

        // A learned route: tunnels and Encapsulation communities replaced,
        // the barebones tunnel sent as a community, Partial set
        let mut path = ebgp_path();
        set_tunnels(&mut path, vec![vxlan()]);
        path.update_attrs(|attrs| {
            attrs.extended_communities = thin_vec![route_target, from_encapsulation(8)]
        });
        path.update_attrs(|attrs| action.edit(attrs));
        assert_eq!(tunnels(&path), Some(vec![ip_in_ip(10).with_color(10)]));
        assert_eq!(
            path.ext_comms(),
            &vec![route_target, from_encapsulation(IP_IN_IP)]
        );
        assert_eq!(
            path.attrs.partial_attrs,
            vec![attr_type_code::TUNNEL_ENCAPSULATION]
        );

        // A route we originate: Partial clear
        let mut path = create_path(RouteSource::Local);
        path.update_attrs(|attrs| action.edit(attrs));
        assert!(tunnels(&path).is_some());
        assert!(path.attrs.partial_attrs.is_empty());
    }

    #[test]
    fn test_remove_tunnel_encap() {
        let route_target = from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65001, 100);
        let mut path = ebgp_path();
        set_tunnels(&mut path, vec![ip_in_ip(10), vxlan()]);
        path.update_attrs(|attrs| {
            attrs.extended_communities = thin_vec![from_encapsulation(8), route_target]
        });
        path.update_attrs(|attrs| {
            attrs.partial_attrs = thin_vec![attr_type_code::TUNNEL_ENCAPSULATION]
        });
        path.update_attrs(|attrs| Action::RemoveTunnelEncap.edit(attrs));
        assert_eq!(tunnels(&path), None);
        assert_eq!(path.ext_comms(), &vec![route_target]);
        assert!(path.attrs.partial_attrs.is_empty());
    }

    #[test]
    fn test_remove_tunnel_type() {
        let route_target = from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65001, 100);
        let mut path = ebgp_path();
        set_tunnels(&mut path, vec![vxlan(), ip_in_ip(10), vxlan()]);
        path.update_attrs(|attrs| {
            attrs.extended_communities = thin_vec![
                from_encapsulation(8),
                route_target,
                from_encapsulation(IP_IN_IP),
            ]
        });
        path.update_attrs(|attrs| {
            attrs.partial_attrs = thin_vec![attr_type_code::TUNNEL_ENCAPSULATION]
        });

        let remove = Action::RemoveTunnelType(TunnelType::IpInIp);
        path.update_attrs(|attrs| remove.edit(attrs));
        assert_eq!(tunnels(&path), Some(vec![vxlan(), vxlan()]));
        assert_eq!(path.ext_comms(), &vec![from_encapsulation(8), route_target]);
        assert_eq!(
            path.attrs.partial_attrs,
            vec![attr_type_code::TUNNEL_ENCAPSULATION]
        );

        // The last tunnel goes: no attribute left
        set_tunnels(&mut path, vec![ip_in_ip(10)]);
        path.update_attrs(|attrs| remove.edit(attrs));
        assert_eq!(tunnels(&path), None);
        assert!(path.attrs.partial_attrs.is_empty());
    }

    #[test]
    fn test_tunnel_statement_config() {
        let defined_sets = DefinedSets::default();
        let tunnels = tunnel_configs();
        let cases = [
            (
                Some("ip-in-ip"),
                TunnelEncapActionConfig::Set(vec!["plain".to_string(), "edge".to_string()]),
            ),
            (None, TunnelEncapActionConfig::Remove),
            (
                None,
                TunnelEncapActionConfig::RemoveType("ip-in-ip".to_string()),
            ),
            (
                Some("vxlan"),
                TunnelEncapActionConfig::RemoveType("mpls-in-udp".to_string()),
            ),
        ];
        for (tunnel_type, action) in cases {
            let config = StatementConfig {
                name: None,
                conditions: ConditionsConfig {
                    match_tunnel_encap: Some(true),
                    match_tunnel_type: tunnel_type.map(str::to_string),
                    match_tunnel_color: Some(10),
                    ..Default::default()
                },
                actions: ActionsConfig {
                    tunnel_encap: Some(action),
                    accept: Some(true),
                    ..Default::default()
                },
            };
            let statement = build_statement(&config, &defined_sets, &tunnels).unwrap();
            assert_eq!(statement.to_config(), config);
        }

        let errors = [
            (
                ConditionsConfig {
                    match_tunnel_type: Some("geneve".to_string()),
                    ..Default::default()
                },
                None,
                "invalid tunnel type 'geneve'",
            ),
            (
                ConditionsConfig::default(),
                Some(TunnelEncapActionConfig::Set(vec![
                    "edge".to_string(),
                    "missing".to_string(),
                ])),
                "tunnel 'missing' not found",
            ),
            (
                ConditionsConfig::default(),
                Some(TunnelEncapActionConfig::RemoveType("7".to_string())),
                "invalid tunnel type '7'",
            ),
        ];
        for (conditions, tunnel_encap, want) in errors {
            let config = StatementConfig {
                name: None,
                conditions,
                actions: ActionsConfig {
                    tunnel_encap,
                    ..Default::default()
                },
            };
            let err = build_statement(&config, &defined_sets, &tunnels).unwrap_err();
            assert!(err.contains(want), "{err}");
        }
    }

    #[test]
    fn test_community_sets_match_all() {
        let lc1 = LargeCommunity::new(65000, 1, 1);
        let lc2 = LargeCommunity::new(65000, 1, 2);
        let lc3 = LargeCommunity::new(65000, 1, 3);
        let comm_set = Arc::new(CommunitySet {
            name: "c".to_string(),
            communities: vec![Community(1), Community(2)],
        });
        let ext_set = Arc::new(ExtCommunitySet {
            name: "e".to_string(),
            ext_communities: vec![1, 2],
        });
        let large_set = Arc::new(LargeCommunitySet {
            name: "l".to_string(),
            large_communities: vec![lc1, lc2],
        });

        // The route must carry every member of the set; extra ones don't matter.
        let cases: Vec<(&str, usize, PolicyResult)> = vec![
            ("none", 0, PolicyResult::Continue),
            ("some members", 1, PolicyResult::Continue),
            ("all members", 2, PolicyResult::Reject),
            ("all members plus other", 3, PolicyResult::Reject),
        ];
        for (name, count, expected) in cases {
            let conditions = [
                Condition::CommunitySet(comm_set.clone(), MatchOptionConfig::All),
                Condition::ExtCommunitySet(ext_set.clone(), MatchOptionConfig::All),
                Condition::LargeCommunitySet(large_set.clone(), MatchOptionConfig::All),
            ];
            for condition in conditions {
                let kind = format!("{condition:?}");
                let mut path = create_path(RouteSource::Local);
                path.update_attrs(|attrs| {
                    attrs.communities = [Community(1), Community(2), Community(3)][..count].into();
                    attrs.extended_communities = [1, 2, 3][..count].into();
                    attrs.large_communities = [lc1, lc2, lc3][..count].into();
                });
                let stmt = Statement::new().when(condition).reject();
                assert_eq!(
                    stmt.apply(&test_prefix_key(), &mut path),
                    expected,
                    "{name}: {kind}"
                );
            }
        }
    }
}
