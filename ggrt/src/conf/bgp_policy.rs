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

//! Policy and defined set config.

use crate::conf::bgp_asn::Asn;
use crate::conf::lang::{lines, stmts};
use crate::conf::lang_bgp::{
    AsPathOp, AsPathSetBlock, BgpStmt, CommunityOp, CommunityOpKind, CommunitySetBlock,
    ExtCommunitySetBlock, FilterAction, LabelRange, LargeCommunitySetBlock, MacAddr,
    MasklengthRange, MatchClause, MatchOptionKind, MatchSetRef, MedSet, NeighborSetBlock,
    PolicyBlock, PolicyRule, PolicyStatementStmt, PrefixListBlock, PrefixListEntry,
    RpkiValidationKind, SetClause, StatementBlock, TunnelBlock, TunnelEncapSet,
    TunnelLabelHandling, TunnelProtocol, TunnelStmt, TunnelTypeConfig,
};
use serde::{Deserialize, Serialize};
use std::iter;
use std::net::IpAddr;

/// Container for all defined sets used in policy matching (YAML representation)
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct DefinedSetsConfig {
    #[serde(default)]
    pub prefix_sets: Vec<PrefixSetConfig>,
    #[serde(default)]
    pub neighbor_sets: Vec<NeighborSetConfig>,
    #[serde(default)]
    pub as_path_sets: Vec<AsPathSetConfig>,
    #[serde(default)]
    pub community_sets: Vec<CommunitySetConfig>,
    #[serde(default)]
    pub ext_community_sets: Vec<ExtCommunitySetConfig>,
    #[serde(default)]
    pub large_community_sets: Vec<LargeCommunitySetConfig>,
}

/// Named prefix set with masklength range support (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct PrefixSetConfig {
    pub name: String,
    pub prefixes: Vec<PrefixMatchConfig>,
}

/// Prefix with optional masklength range (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct PrefixMatchConfig {
    /// CIDR prefix like "10.0.0.0/8"
    pub prefix: String,
    /// Optional masklength range: "exact", "21..24", or "10.." for "le 10"
    #[serde(default)]
    pub masklength_range: Option<String>,
}

/// Named neighbor (IP address) set (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct NeighborSetConfig {
    pub name: String,
    pub neighbors: Vec<String>,
}

/// Named AS path set with regex patterns (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct AsPathSetConfig {
    pub name: String,
    pub patterns: Vec<String>,
}

/// Named community set (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct CommunitySetConfig {
    pub name: String,
    pub communities: Vec<String>,
}

/// Named extended community set (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ExtCommunitySetConfig {
    pub name: String,
    pub ext_communities: Vec<String>,
}

/// Named large community set (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct LargeCommunitySetConfig {
    pub name: String,
    pub large_communities: Vec<String>,
}

/// Named tunnel (RFC 9012) for policy and origination.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct TunnelConfig {
    pub name: String,
    pub tunnel_type: TunnelTypeConfig,
    /// Tunnel egress endpoint. None is the route's next hop.
    #[serde(default)]
    pub endpoint: Option<IpAddr>,
    #[serde(default)]
    pub colors: Vec<u32>,
    #[serde(default)]
    pub protocols: Vec<TunnelProtocol>,
    #[serde(default)]
    pub ds: Option<u8>,
    /// VXLAN VNI or NVGRE VSID.
    #[serde(default)]
    pub vn_id: Option<u32>,
    #[serde(default)]
    pub mac: Option<MacAddr>,
    #[serde(default)]
    pub session_id: Option<u32>,
    #[serde(default)]
    pub cookie: Vec<u8>,
    #[serde(default)]
    pub key: Option<u32>,
    #[serde(default)]
    pub udp_port: Option<u16>,
    #[serde(default)]
    pub label_handling: Option<TunnelLabelHandling>,
    /// MPLS label stack, topmost first.
    #[serde(default)]
    pub labels: Vec<u32>,
    #[serde(default)]
    pub label_index: Option<u32>,
    #[serde(default)]
    pub srgb: Vec<LabelRange>,
}

impl TunnelConfig {
    /// A tunnel of `tunnel_type` with no parameters.
    pub fn new(name: String, tunnel_type: TunnelTypeConfig) -> Self {
        TunnelConfig {
            name,
            tunnel_type,
            endpoint: None,
            colors: Vec::new(),
            protocols: Vec::new(),
            ds: None,
            vn_id: None,
            mac: None,
            session_id: None,
            cookie: Vec::new(),
            key: None,
            udp_port: None,
            label_handling: None,
            labels: Vec::new(),
            label_index: None,
            srgb: Vec::new(),
        }
    }
}

/// Enum wrapper for any defined set config type (used in management API)
#[derive(Debug, Clone, PartialEq)]
pub enum DefinedSetConfig {
    PrefixSet(PrefixSetConfig),
    NeighborSet(NeighborSetConfig),
    AsPathSet(AsPathSetConfig),
    CommunitySet(CommunitySetConfig),
    ExtCommunitySet(ExtCommunitySetConfig),
    LargeCommunitySet(LargeCommunitySetConfig),
}

impl DefinedSetConfig {
    pub fn name(&self) -> &str {
        match self {
            DefinedSetConfig::PrefixSet(c) => &c.name,
            DefinedSetConfig::NeighborSet(c) => &c.name,
            DefinedSetConfig::AsPathSet(c) => &c.name,
            DefinedSetConfig::CommunitySet(c) => &c.name,
            DefinedSetConfig::ExtCommunitySet(c) => &c.name,
            DefinedSetConfig::LargeCommunitySet(c) => &c.name,
        }
    }

    /// The set's block in `service bgp`.
    pub fn block(&self) -> Result<BgpStmt, String> {
        Ok(match self {
            DefinedSetConfig::PrefixSet(set) => BgpStmt::PrefixList(prefix_set_to_block(set)?),
            DefinedSetConfig::NeighborSet(set) => BgpStmt::NeighborSet(NeighborSetBlock {
                name: set.name.clone(),
                items: lines(set.neighbors.iter().cloned()),
            }),
            DefinedSetConfig::AsPathSet(set) => BgpStmt::AsPathSet(AsPathSetBlock {
                name: set.name.clone(),
                items: lines(set.patterns.iter().cloned()),
            }),
            DefinedSetConfig::CommunitySet(set) => BgpStmt::CommunitySet(CommunitySetBlock {
                name: set.name.clone(),
                items: lines(set.communities.iter().cloned()),
            }),
            DefinedSetConfig::ExtCommunitySet(set) => {
                BgpStmt::ExtCommunitySet(ExtCommunitySetBlock {
                    name: set.name.clone(),
                    items: lines(set.ext_communities.iter().cloned()),
                })
            }
            DefinedSetConfig::LargeCommunitySet(set) => {
                BgpStmt::LargeCommunitySet(LargeCommunitySetBlock {
                    name: set.name.clone(),
                    items: lines(set.large_communities.iter().cloned()),
                })
            }
        })
    }
}

/// Named policy definition from YAML config
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct PolicyDefinitionConfig {
    pub name: String,
    pub statements: Vec<StatementConfig>,
    /// Applies to the routes that no statement accepted or rejected.
    #[serde(default)]
    pub default_action: Option<ActionsConfig>,
}

/// Statement definition from YAML
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct StatementConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub conditions: ConditionsConfig,
    pub actions: ActionsConfig,
}

/// A statement that applies `actions` to every route.
impl From<ActionsConfig> for StatementConfig {
    fn from(actions: ActionsConfig) -> Self {
        Self {
            name: None,
            conditions: ConditionsConfig::default(),
            actions,
        }
    }
}

/// Conditions that must match for a statement to apply
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ConditionsConfig {
    #[serde(default)]
    pub match_prefix_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_neighbor_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_as_path_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_community_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_ext_community_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_large_community_set: Option<MatchSetRefConfig>,

    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub neighbor: Option<String>,
    #[serde(default)]
    pub has_asn: Option<Asn>,
    #[serde(default)]
    pub route_type: Option<String>,
    #[serde(default)]
    pub community: Option<String>,
    #[serde(default)]
    pub rpki_validation: Option<RpkiValidationConfig>,

    #[serde(default)]
    pub afi_safi: Option<String>,

    #[serde(default)]
    pub ls_nlri_type: Option<String>,
    #[serde(default)]
    pub ls_protocol_id: Option<String>,
    #[serde(default)]
    pub ls_instance_id: Option<u64>,
    #[serde(default)]
    pub ls_node_as: Option<u32>,
    #[serde(default)]
    pub ls_node_router_id: Option<String>,

    /// Of an EVPN or BGP-LS-VPN route, e.g. `65000:100`.
    #[serde(default)]
    pub route_distinguisher: Option<String>,
    /// EVPN route type name, e.g. `mac-ip`.
    #[serde(default)]
    pub evpn_route_type: Option<String>,
    #[serde(default)]
    pub evpn_vni: Option<u32>,

    /// Has a tunnel: the attribute or an Encapsulation extended community.
    #[serde(default)]
    pub match_tunnel_encap: Option<bool>,
    /// Tunnel type name, e.g. `ip-in-ip`.
    #[serde(default)]
    pub match_tunnel_type: Option<String>,
    #[serde(default)]
    pub match_tunnel_color: Option<u32>,
}

/// Reference to a defined set with match option
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct MatchSetRefConfig {
    pub set_name: String,
    #[serde(default = "default_match_option")]
    pub match_option: MatchOptionConfig,
}

fn default_match_option() -> MatchOptionConfig {
    MatchOptionConfig::Any
}

/// Match option for set-based conditions
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchOptionConfig {
    /// At least one element in the set must match
    Any,
    /// All elements in the set must match
    All,
    /// No elements in the set must match (invert)
    Invert,
}

/// RFC 6811: RPKI validation state for policy config
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RpkiValidationConfig {
    Valid,
    Invalid,
    NotFound,
}

/// Actions to apply when conditions match
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ActionsConfig {
    #[serde(default)]
    pub accept: Option<bool>,
    #[serde(default)]
    pub reject: Option<bool>,
    #[serde(default)]
    pub local_pref: Option<u32>,
    #[serde(default)]
    pub med: Option<MedActionConfig>,
    /// Only for export policies.
    #[serde(default)]
    pub next_hop: Option<IpAddr>,
    #[serde(default)]
    pub as_path: Option<AsPathActionConfig>,
    #[serde(default)]
    pub community: Vec<CommunityActionConfig>,
    #[serde(default)]
    pub ext_community: Vec<ExtCommunityActionConfig>,
    #[serde(default)]
    pub large_community: Vec<LargeCommunityActionConfig>,
    #[serde(default)]
    pub set_rpki_state: Option<RpkiValidationConfig>,
    #[serde(default)]
    pub tunnel_encap: Option<TunnelEncapActionConfig>,
}

/// AS_PATH action
#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AsPathActionConfig {
    /// Prepend `asn` `count` times, 1 to 10.
    Prepend { asn: Asn, count: u8 },
}

/// Tunnel Encapsulation action (RFC 9012).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelEncapActionConfig {
    /// Replace the tunnels with the named ones.
    Set(Vec<String>),
    /// Remove every tunnel.
    Remove,
    /// Remove tunnels of a type, e.g. `ip-in-ip`.
    RemoveType(String),
}

/// MED action
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum MedActionConfig {
    /// Simple set: med: 100
    Set(u32),
    /// Remove: med: { remove: true }
    Remove { remove: bool },
}

/// Community action
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct CommunityActionConfig {
    /// Operation: "add", "remove", "replace"
    pub operation: String,
    /// Community values to add/remove/replace
    pub communities: Vec<String>,
}

/// Extended Community action
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ExtCommunityActionConfig {
    /// Operation: "add", "remove", "replace"
    pub operation: String,
    /// Extended community values to add/remove/replace
    pub ext_communities: Vec<String>,
}

/// Large Community action
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct LargeCommunityActionConfig {
    /// Operation: "add", "remove", "replace"
    pub operation: String,
    /// Large community values to add/remove/replace (format: "GA:LD1:LD2")
    pub large_communities: Vec<String>,
}

/// Convert a `PolicyBlock` into a runtime `PolicyDefinitionConfig`.
/// `match <set> -> ACTION` becomes a statement with a `match_prefix_set`
/// condition.
/// Action strings outside `{accept, reject}` are a parse error.
pub(super) fn policy_block_to_definition(
    block: &PolicyBlock,
) -> Result<PolicyDefinitionConfig, String> {
    let mut statements = Vec::new();
    let mut default_action = None;
    for rule in block.rules() {
        match rule {
            PolicyRule::Match { set_name, action } => {
                statements.push(StatementConfig {
                    name: None,
                    conditions: ConditionsConfig {
                        match_prefix_set: Some(MatchSetRefConfig {
                            set_name: set_name.clone(),
                            match_option: MatchOptionConfig::Any,
                        }),
                        ..Default::default()
                    },
                    actions: filter_action_to_config(action.parse()?),
                });
            }
            PolicyRule::Default(blk) => default_action = Some(actions_from_blk(blk)),
            PolicyRule::Statement(stmt) => {
                statements.push(statement_block_to_config(stmt)?);
            }
        }
    }
    Ok(PolicyDefinitionConfig {
        name: block.name.clone(),
        statements,
        default_action,
    })
}

fn statement_block_to_config(blk: &StatementBlock) -> Result<StatementConfig, String> {
    let mut conditions = ConditionsConfig::default();
    for clause in blk.matches() {
        apply_match_clause(&mut conditions, clause)?;
    }
    Ok(StatementConfig {
        name: blk.name.clone(),
        conditions,
        actions: actions_from_blk(blk),
    })
}

fn actions_from_blk(blk: &StatementBlock) -> ActionsConfig {
    let filter_action = blk
        .filter_action()
        .map(filter_action_to_config)
        .unwrap_or_default();
    blk.sets().fold(filter_action, apply_set_clause)
}

fn apply_match_clause(
    conditions: &mut ConditionsConfig,
    clause: &MatchClause,
) -> Result<(), String> {
    match clause {
        MatchClause::PrefixSet(r) => conditions.match_prefix_set = Some(match_set_ref_to_config(r)),
        MatchClause::NeighborSet(r) => {
            conditions.match_neighbor_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::AsPathSet(r) => {
            conditions.match_as_path_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::CommunitySet(r) => {
            conditions.match_community_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::ExtCommunitySet(r) => {
            conditions.match_ext_community_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::LargeCommunitySet(r) => {
            conditions.match_large_community_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::Prefix(s) => conditions.prefix = Some(s.clone()),
        MatchClause::Neighbor(s) => conditions.neighbor = Some(s.clone()),
        MatchClause::HasAsn(v) => conditions.has_asn = Some(*v),
        MatchClause::RouteType(s) => conditions.route_type = Some(s.clone()),
        MatchClause::Community(s) => conditions.community = Some(s.clone()),
        MatchClause::Rpki(v) => conditions.rpki_validation = Some(rpki_kind_to_config(*v)),
        MatchClause::AfiSafi(s) => conditions.afi_safi = Some(s.clone()),
        MatchClause::LsNlriType(s) => conditions.ls_nlri_type = Some(s.clone()),
        MatchClause::LsProtocolId(s) => conditions.ls_protocol_id = Some(s.clone()),
        MatchClause::LsInstanceId(v) => conditions.ls_instance_id = Some(*v),
        MatchClause::LsNodeAs(v) => conditions.ls_node_as = Some(*v),
        MatchClause::LsNodeRouterId(s) => conditions.ls_node_router_id = Some(s.clone()),
        MatchClause::RouteDistinguisher(rd) => conditions.route_distinguisher = Some(rd.clone()),
        MatchClause::EvpnRouteType(name) => conditions.evpn_route_type = Some(name.clone()),
        MatchClause::EvpnVni(vni) => conditions.evpn_vni = Some(*vni),
        MatchClause::TunnelEncap => conditions.match_tunnel_encap = Some(true),
        MatchClause::TunnelType(s) => conditions.match_tunnel_type = Some(s.clone()),
        MatchClause::TunnelColor(v) => conditions.match_tunnel_color = Some(*v),
    }
    Ok(())
}

fn apply_set_clause(actions: ActionsConfig, clause: &SetClause) -> ActionsConfig {
    match clause {
        SetClause::LocalPref(value) => ActionsConfig {
            local_pref: Some(*value),
            ..actions
        },
        SetClause::Med(MedSet::Set(value)) => ActionsConfig {
            med: Some(MedActionConfig::Set(*value)),
            ..actions
        },
        SetClause::Med(MedSet::Remove) => ActionsConfig {
            med: Some(MedActionConfig::Remove { remove: true }),
            ..actions
        },
        SetClause::NextHop(addr) => ActionsConfig {
            next_hop: Some(*addr),
            ..actions
        },
        SetClause::AsPath(AsPathOp::Prepend { asn, count }) => ActionsConfig {
            as_path: Some(AsPathActionConfig::Prepend {
                asn: *asn,
                count: *count,
            }),
            ..actions
        },
        SetClause::Community(op) => {
            let action = CommunityActionConfig {
                operation: comm_op_to_str(op.op).to_string(),
                communities: op.values.clone(),
            };
            ActionsConfig {
                community: actions.community.into_iter().chain([action]).collect(),
                ..actions
            }
        }
        SetClause::ExtCommunity(op) => {
            let action = ExtCommunityActionConfig {
                operation: comm_op_to_str(op.op).to_string(),
                ext_communities: op.values.clone(),
            };
            ActionsConfig {
                ext_community: actions.ext_community.into_iter().chain([action]).collect(),
                ..actions
            }
        }
        SetClause::LargeCommunity(op) => {
            let action = LargeCommunityActionConfig {
                operation: comm_op_to_str(op.op).to_string(),
                large_communities: op.values.clone(),
            };
            ActionsConfig {
                large_community: actions
                    .large_community
                    .into_iter()
                    .chain([action])
                    .collect(),
                ..actions
            }
        }
        SetClause::SetRpkiState(value) => ActionsConfig {
            set_rpki_state: Some(rpki_kind_to_config(*value)),
            ..actions
        },
        SetClause::TunnelEncap(op) => ActionsConfig {
            tunnel_encap: Some(match op {
                TunnelEncapSet::Set(names) => TunnelEncapActionConfig::Set(names.clone()),
                TunnelEncapSet::Remove => TunnelEncapActionConfig::Remove,
                TunnelEncapSet::RemoveType(tunnel_type) => {
                    TunnelEncapActionConfig::RemoveType(tunnel_type.clone())
                }
            }),
            ..actions
        },
    }
}

fn match_set_ref_to_config(r: &MatchSetRef) -> MatchSetRefConfig {
    MatchSetRefConfig {
        set_name: r.set_name.clone(),
        match_option: match r.option {
            MatchOptionKind::Any => MatchOptionConfig::Any,
            MatchOptionKind::All => MatchOptionConfig::All,
            MatchOptionKind::Invert => MatchOptionConfig::Invert,
        },
    }
}

fn match_set_ref_from_config(c: &MatchSetRefConfig) -> MatchSetRef {
    MatchSetRef {
        set_name: c.set_name.clone(),
        option: match c.match_option {
            MatchOptionConfig::Any => MatchOptionKind::Any,
            MatchOptionConfig::All => MatchOptionKind::All,
            MatchOptionConfig::Invert => MatchOptionKind::Invert,
        },
    }
}

fn rpki_kind_to_config(v: RpkiValidationKind) -> RpkiValidationConfig {
    match v {
        RpkiValidationKind::Valid => RpkiValidationConfig::Valid,
        RpkiValidationKind::Invalid => RpkiValidationConfig::Invalid,
        RpkiValidationKind::NotFound => RpkiValidationConfig::NotFound,
    }
}

fn rpki_config_to_kind(v: RpkiValidationConfig) -> RpkiValidationKind {
    match v {
        RpkiValidationConfig::Valid => RpkiValidationKind::Valid,
        RpkiValidationConfig::Invalid => RpkiValidationKind::Invalid,
        RpkiValidationConfig::NotFound => RpkiValidationKind::NotFound,
    }
}

fn comm_op_to_str(op: CommunityOpKind) -> &'static str {
    match op {
        CommunityOpKind::Add => "add",
        CommunityOpKind::Remove => "remove",
        CommunityOpKind::Replace => "replace",
    }
}

fn comm_op_from_str(s: &str) -> Result<CommunityOpKind, String> {
    match s {
        "add" => Ok(CommunityOpKind::Add),
        "remove" => Ok(CommunityOpKind::Remove),
        "replace" => Ok(CommunityOpKind::Replace),
        other => Err(format!("unknown community operation '{}'", other)),
    }
}

/// Convert a runtime `PolicyDefinitionConfig` back into a `PolicyBlock`.
/// Statements that fit the simple shorthand (single `match_prefix_set`
/// with `Any`, action exactly `accept` xor `reject`, no transformations,
/// no statement name) emit as `match`. Anything else emits as a full
/// `statement { ... }` block. The default emits the same way, as
/// `default ACTION` or `default { ... }`.
pub fn policy_definition_to_block(def: &PolicyDefinitionConfig) -> Result<PolicyBlock, String> {
    let mut rules = Vec::with_capacity(def.statements.len() + 1);
    let to_blk = |stmt: &StatementConfig| {
        statement_config_to_block(stmt).map_err(|err| format!("policy '{}': {}", def.name, err))
    };
    for stmt in &def.statements {
        rules.push(match shorthand_for(stmt) {
            Some(rule) => rule,
            None => PolicyRule::Statement(to_blk(stmt)?),
        });
    }
    if let Some(actions) = &def.default_action {
        rules.push(PolicyRule::Default(
            match config_to_filter_action(actions) {
                Some(filter_action) => StatementBlock::from(filter_action),
                None => to_blk(&StatementConfig::from(actions.clone()))?,
            },
        ));
    }
    Ok(PolicyBlock {
        name: def.name.clone(),
        items: lines(rules),
    })
}

/// Try to express `stmt` as a `match SET ACTION` shorthand. Returns `None`
/// if any statement field falls outside the shorthand subset.
fn shorthand_for(stmt: &StatementConfig) -> Option<PolicyRule> {
    if stmt.name.is_some() {
        return None;
    }
    let conds = &stmt.conditions;
    let has_other_conditions = conds.match_neighbor_set.is_some()
        || conds.match_as_path_set.is_some()
        || conds.match_community_set.is_some()
        || conds.match_ext_community_set.is_some()
        || conds.match_large_community_set.is_some()
        || conds.prefix.is_some()
        || conds.neighbor.is_some()
        || conds.has_asn.is_some()
        || conds.route_type.is_some()
        || conds.community.is_some()
        || conds.rpki_validation.is_some()
        || conds.afi_safi.is_some()
        || conds.ls_nlri_type.is_some()
        || conds.ls_protocol_id.is_some()
        || conds.ls_instance_id.is_some()
        || conds.ls_node_as.is_some()
        || conds.ls_node_router_id.is_some()
        || conds.route_distinguisher.is_some()
        || conds.evpn_route_type.is_some()
        || conds.evpn_vni.is_some()
        || conds.match_tunnel_encap.is_some()
        || conds.match_tunnel_type.is_some()
        || conds.match_tunnel_color.is_some();
    if has_other_conditions {
        return None;
    }
    let action = config_to_filter_action(&stmt.actions)?.to_string();
    match &conds.match_prefix_set {
        Some(set_ref) if set_ref.match_option == MatchOptionConfig::Any => {
            Some(PolicyRule::Match {
                set_name: set_ref.set_name.clone(),
                action,
            })
        }
        _ => None,
    }
}

/// Convert a `StatementConfig` to a `StatementBlock`. Action fields that
/// have no grammar (e.g. empty community op string) are dropped via `?`.
fn statement_config_to_block(stmt: &StatementConfig) -> Result<StatementBlock, String> {
    let mut matches = Vec::new();
    let conds = &stmt.conditions;
    if let Some(r) = &conds.match_prefix_set {
        matches.push(MatchClause::PrefixSet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_neighbor_set {
        matches.push(MatchClause::NeighborSet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_as_path_set {
        matches.push(MatchClause::AsPathSet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_community_set {
        matches.push(MatchClause::CommunitySet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_ext_community_set {
        matches.push(MatchClause::ExtCommunitySet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_large_community_set {
        matches.push(MatchClause::LargeCommunitySet(match_set_ref_from_config(r)));
    }
    if let Some(s) = &conds.prefix {
        matches.push(MatchClause::Prefix(s.clone()));
    }
    if let Some(s) = &conds.neighbor {
        matches.push(MatchClause::Neighbor(s.clone()));
    }
    if let Some(v) = conds.has_asn {
        matches.push(MatchClause::HasAsn(v));
    }
    if let Some(s) = &conds.route_type {
        matches.push(MatchClause::RouteType(s.clone()));
    }
    if let Some(s) = &conds.community {
        matches.push(MatchClause::Community(s.clone()));
    }
    if let Some(v) = conds.rpki_validation {
        matches.push(MatchClause::Rpki(rpki_config_to_kind(v)));
    }
    if let Some(s) = &conds.afi_safi {
        matches.push(MatchClause::AfiSafi(s.clone()));
    }
    if let Some(s) = &conds.ls_nlri_type {
        matches.push(MatchClause::LsNlriType(s.clone()));
    }
    if let Some(s) = &conds.ls_protocol_id {
        matches.push(MatchClause::LsProtocolId(s.clone()));
    }
    if let Some(v) = conds.ls_instance_id {
        matches.push(MatchClause::LsInstanceId(v));
    }
    if let Some(v) = conds.ls_node_as {
        matches.push(MatchClause::LsNodeAs(v));
    }
    if let Some(s) = &conds.ls_node_router_id {
        matches.push(MatchClause::LsNodeRouterId(s.clone()));
    }
    if let Some(rd) = &conds.route_distinguisher {
        matches.push(MatchClause::RouteDistinguisher(rd.clone()));
    }
    if let Some(name) = &conds.evpn_route_type {
        matches.push(MatchClause::EvpnRouteType(name.clone()));
    }
    if let Some(vni) = conds.evpn_vni {
        matches.push(MatchClause::EvpnVni(vni));
    }
    if conds.match_tunnel_encap == Some(true) {
        matches.push(MatchClause::TunnelEncap);
    }
    if let Some(tunnel_type) = &conds.match_tunnel_type {
        matches.push(MatchClause::TunnelType(tunnel_type.clone()));
    }
    if let Some(color) = conds.match_tunnel_color {
        matches.push(MatchClause::TunnelColor(color));
    }

    let mut sets = Vec::new();
    let acts = &stmt.actions;
    if let Some(value) = acts.local_pref {
        sets.push(SetClause::LocalPref(value));
    }
    if let Some(med) = &acts.med {
        sets.push(SetClause::Med(match med {
            MedActionConfig::Set(v) => MedSet::Set(*v),
            MedActionConfig::Remove { .. } => MedSet::Remove,
        }));
    }
    if let Some(addr) = acts.next_hop {
        sets.push(SetClause::NextHop(addr));
    }
    if let Some(AsPathActionConfig::Prepend { asn, count }) = acts.as_path {
        sets.push(SetClause::AsPath(AsPathOp::Prepend { asn, count }));
    }
    for c in &acts.community {
        sets.push(SetClause::Community(CommunityOp {
            op: comm_op_from_str(&c.operation)?,
            values: c.communities.clone(),
        }));
    }
    for c in &acts.ext_community {
        sets.push(SetClause::ExtCommunity(CommunityOp {
            op: comm_op_from_str(&c.operation)?,
            values: c.ext_communities.clone(),
        }));
    }
    for c in &acts.large_community {
        sets.push(SetClause::LargeCommunity(CommunityOp {
            op: comm_op_from_str(&c.operation)?,
            values: c.large_communities.clone(),
        }));
    }
    if let Some(v) = acts.set_rpki_state {
        sets.push(SetClause::SetRpkiState(rpki_config_to_kind(v)));
    }
    if let Some(op) = &acts.tunnel_encap {
        sets.push(SetClause::TunnelEncap(match op {
            TunnelEncapActionConfig::Set(names) => TunnelEncapSet::Set(names.clone()),
            TunnelEncapActionConfig::Remove => TunnelEncapSet::Remove,
            TunnelEncapActionConfig::RemoveType(tunnel_type) => {
                TunnelEncapSet::RemoveType(tunnel_type.clone())
            }
        }));
    }

    let filter_action = match (acts.accept.unwrap_or(false), acts.reject.unwrap_or(false)) {
        (true, false) => Some(FilterAction::Accept),
        (false, true) => Some(FilterAction::Reject),
        (false, false) => None,
        (true, true) => return Err("a statement cannot both accept and reject".to_string()),
    };

    let stmts = matches
        .into_iter()
        .map(PolicyStatementStmt::Match)
        .chain(sets.into_iter().map(PolicyStatementStmt::Set))
        .chain(filter_action.map(PolicyStatementStmt::FilterAction));
    Ok(StatementBlock {
        name: stmt.name.clone(),
        items: lines(stmts),
    })
}

fn filter_action_to_config(filter_action: FilterAction) -> ActionsConfig {
    match filter_action {
        FilterAction::Accept => ActionsConfig {
            accept: Some(true),
            ..Default::default()
        },
        FilterAction::Reject => ActionsConfig {
            reject: Some(true),
            ..Default::default()
        },
    }
}

fn config_to_filter_action(actions: &ActionsConfig) -> Option<FilterAction> {
    let accept = actions.accept.unwrap_or(false);
    let reject = actions.reject.unwrap_or(false);
    let has_transform = actions.local_pref.is_some()
        || actions.med.is_some()
        || actions.next_hop.is_some()
        || actions.as_path.is_some()
        || !actions.community.is_empty()
        || !actions.ext_community.is_empty()
        || !actions.large_community.is_empty()
        || actions.set_rpki_state.is_some()
        || actions.tunnel_encap.is_some();
    if has_transform {
        return None;
    }
    match (accept, reject) {
        (true, false) => Some(FilterAction::Accept),
        (false, true) => Some(FilterAction::Reject),
        _ => None,
    }
}

/// Convert a `PrefixListBlock` into a runtime `PrefixSetConfig`. The
/// optional `range` on each entry maps to the runtime
/// `masklength_range` string format (`"exact"`, `"X..Y"`, `"..Y"`, `"X.."`).
pub(super) fn prefix_list_block_to_set(block: &PrefixListBlock) -> PrefixSetConfig {
    PrefixSetConfig {
        name: block.name.clone(),
        prefixes: block
            .prefixes()
            .map(|e| PrefixMatchConfig {
                prefix: e.prefix.clone(),
                masklength_range: e.range.as_ref().map(masklength_range_to_runtime),
            })
            .collect(),
    }
}

fn masklength_range_to_runtime(range: &MasklengthRange) -> String {
    match range {
        MasklengthRange::Exact => "exact".to_string(),
        MasklengthRange::Range { ge, le } => {
            let lhs = ge.map(|v| v.to_string()).unwrap_or_default();
            let rhs = le.map(|v| v.to_string()).unwrap_or_default();
            format!("{}..{}", lhs, rhs)
        }
    }
}

fn runtime_to_masklength_range(s: &str) -> Option<MasklengthRange> {
    if s == "exact" {
        return Some(MasklengthRange::Exact);
    }
    let (min_str, max_str) = s.split_once("..")?;
    let ge = if min_str.is_empty() {
        None
    } else {
        Some(min_str.parse::<u8>().ok()?)
    };
    let le = if max_str.is_empty() {
        None
    } else {
        Some(max_str.parse::<u8>().ok()?)
    };
    if ge.is_none() && le.is_none() {
        None
    } else {
        Some(MasklengthRange::Range { ge, le })
    }
}

pub(super) fn neighbor_set_block_to_config(block: &NeighborSetBlock) -> NeighborSetConfig {
    NeighborSetConfig {
        name: block.name.clone(),
        neighbors: stmts(&block.items).cloned().collect(),
    }
}

pub(super) fn as_path_set_block_to_config(block: &AsPathSetBlock) -> AsPathSetConfig {
    AsPathSetConfig {
        name: block.name.clone(),
        patterns: stmts(&block.items).cloned().collect(),
    }
}

pub(super) fn community_set_block_to_config(block: &CommunitySetBlock) -> CommunitySetConfig {
    CommunitySetConfig {
        name: block.name.clone(),
        communities: stmts(&block.items).cloned().collect(),
    }
}

pub(super) fn ext_community_set_block_to_config(
    block: &ExtCommunitySetBlock,
) -> ExtCommunitySetConfig {
    ExtCommunitySetConfig {
        name: block.name.clone(),
        ext_communities: stmts(&block.items).cloned().collect(),
    }
}

pub(super) fn large_community_set_block_to_config(
    block: &LargeCommunitySetBlock,
) -> LargeCommunitySetConfig {
    LargeCommunitySetConfig {
        name: block.name.clone(),
        large_communities: stmts(&block.items).cloned().collect(),
    }
}

pub(super) fn tunnel_block_to_config(block: &TunnelBlock) -> Result<TunnelConfig, String> {
    let tunnel_type = stmts(&block.items)
        .find_map(|stmt| match stmt {
            TunnelStmt::Type(tunnel_type) => Some(*tunnel_type),
            _ => None,
        })
        .ok_or_else(|| format!("tunnel '{}' requires a type", block.name))?;
    let mut tunnel = TunnelConfig::new(block.name.clone(), tunnel_type);
    for stmt in stmts(&block.items) {
        match stmt {
            TunnelStmt::Type(_) => {}
            TunnelStmt::Endpoint(endpoint) => tunnel.endpoint = Some(*endpoint),
            TunnelStmt::Color(color) => tunnel.colors.push(*color),
            TunnelStmt::Protocol(protocol) => tunnel.protocols.push(*protocol),
            TunnelStmt::Ds(ds) => tunnel.ds = Some(*ds),
            TunnelStmt::VnId(vn_id) => tunnel.vn_id = Some(*vn_id),
            TunnelStmt::Mac(mac) => tunnel.mac = Some(*mac),
            TunnelStmt::SessionId(session_id) => tunnel.session_id = Some(*session_id),
            TunnelStmt::Cookie(cookie) => tunnel.cookie = cookie.clone(),
            TunnelStmt::Key(key) => tunnel.key = Some(*key),
            TunnelStmt::UdpPort(port) => tunnel.udp_port = Some(*port),
            TunnelStmt::LabelHandling(handling) => tunnel.label_handling = Some(*handling),
            TunnelStmt::Label(label) => tunnel.labels.push(*label),
            TunnelStmt::LabelIndex(index) => tunnel.label_index = Some(*index),
            TunnelStmt::Srgb(range) => tunnel.srgb.push(*range),
        }
    }
    Ok(tunnel)
}

pub(super) fn tunnel_to_block(tunnel: &TunnelConfig) -> TunnelBlock {
    let tunnel_stmts = iter::once(TunnelStmt::Type(tunnel.tunnel_type))
        .chain(tunnel.endpoint.map(TunnelStmt::Endpoint))
        .chain(tunnel.vn_id.map(TunnelStmt::VnId))
        .chain(tunnel.mac.map(TunnelStmt::Mac))
        .chain(tunnel.session_id.map(TunnelStmt::SessionId))
        .chain((!tunnel.cookie.is_empty()).then(|| TunnelStmt::Cookie(tunnel.cookie.clone())))
        .chain(tunnel.key.map(TunnelStmt::Key))
        .chain(tunnel.colors.iter().copied().map(TunnelStmt::Color))
        .chain(tunnel.protocols.iter().copied().map(TunnelStmt::Protocol))
        .chain(tunnel.ds.map(TunnelStmt::Ds))
        .chain(tunnel.udp_port.map(TunnelStmt::UdpPort))
        .chain(tunnel.label_handling.map(TunnelStmt::LabelHandling))
        .chain(tunnel.labels.iter().copied().map(TunnelStmt::Label))
        .chain(tunnel.label_index.map(TunnelStmt::LabelIndex))
        .chain(tunnel.srgb.iter().copied().map(TunnelStmt::Srgb));
    TunnelBlock {
        name: tunnel.name.clone(),
        items: lines(tunnel_stmts),
    }
}

/// The `prefix-list` block for `set`. An entry whose `masklength_range`
/// doesn't parse gets no range.
fn prefix_set_to_block(set: &PrefixSetConfig) -> Result<PrefixListBlock, String> {
    let mut prefixes = Vec::new();
    for entry in &set.prefixes {
        let range = match entry.masklength_range.as_deref() {
            Some(range) => Some(runtime_to_masklength_range(range).ok_or_else(|| {
                format!(
                    "prefix set '{}': invalid masklength range '{}'",
                    set.name, range
                )
            })?),
            None => None,
        };
        prefixes.push(PrefixListEntry {
            prefix: entry.prefix.clone(),
            range,
        });
    }
    Ok(PrefixListBlock {
        name: set.name.clone(),
        items: lines(prefixes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::bgp::{BgpConfig, HoldTime};
    use crate::conf::bgp_afi::{Afi, Safi};
    use std::net::Ipv4Addr;

    #[test]
    fn test_policy_round_trip() {
        // Policies with `match <set> -> ACTION` and `default -> ACTION` rules
        // round-trip through the full conf-text path.
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  policy mine-only {
    match my-prefixes accept
    default reject
  }

  prefix-list my-prefixes {
    172.23.211.0/27
    fd0d:fbde:bca5::/48
  }
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.policy_definitions.len(), 1);
        let policy = &config.policy_definitions[0];
        assert_eq!(policy.name, "mine-only");
        assert_eq!(policy.statements.len(), 1);
        assert_eq!(
            policy.statements[0]
                .conditions
                .match_prefix_set
                .as_ref()
                .map(|m| m.set_name.as_str()),
            Some("my-prefixes")
        );
        assert_eq!(policy.statements[0].actions.accept, Some(true));
        assert_eq!(
            policy.default_action,
            Some(filter_action_to_config(FilterAction::Reject))
        );

        assert_eq!(config.defined_sets.prefix_sets.len(), 1);
        let set = &config.defined_sets.prefix_sets[0];
        assert_eq!(set.name, "my-prefixes");
        assert_eq!(set.prefixes.len(), 2);
        assert_eq!(set.prefixes[0].prefix, "172.23.211.0/27");
        assert!(set.prefixes[0].masklength_range.is_none());

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.policy_definitions.len(), 1);
        assert_eq!(reparsed.policy_definitions[0].name, policy.name);
        assert_eq!(
            reparsed.policy_definitions[0].statements.len(),
            policy.statements.len()
        );
        assert_eq!(reparsed.defined_sets.prefix_sets.len(), 1);
        assert_eq!(reparsed.defined_sets.prefix_sets[0].name, set.name);
        assert_eq!(
            reparsed.defined_sets.prefix_sets[0].prefixes.len(),
            set.prefixes.len()
        );
    }

    #[test]
    fn test_policy_default_round_trip() {
        let accept_all = StatementConfig::from(filter_action_to_config(FilterAction::Accept));
        let reject = filter_action_to_config(FilterAction::Reject);
        let set_and_accept = ActionsConfig {
            local_pref: Some(50),
            accept: Some(true),
            ..Default::default()
        };
        let set_only = ActionsConfig {
            local_pref: Some(50),
            ..Default::default()
        };
        let cases = [
            (vec![], Some(reject.clone()), "{\n  default reject\n}"),
            (
                vec![],
                Some(set_and_accept),
                "{\n  default {\n    set local-pref 50\n    accept\n  }\n}",
            ),
            (
                vec![],
                Some(set_only),
                "{\n  default {\n    set local-pref 50\n  }\n}",
            ),
            // A statement without conditions isn't the default.
            (
                vec![accept_all.clone()],
                None,
                "{\n  statement {\n    accept\n  }\n}",
            ),
            (
                vec![accept_all],
                Some(reject),
                "{\n  statement {\n    accept\n  }\n  default reject\n}",
            ),
        ];
        for (statements, default_action, want) in cases {
            let policy = PolicyDefinitionConfig {
                name: "filter".to_string(),
                statements,
                default_action,
            };
            let text = policy_definition_to_block(&policy).unwrap().to_string();
            assert_eq!(text, format!("policy filter {want}"));
            let conf = format!("service bgp {{\nasn 1\nrouter-id 1.1.1.1\n{text}\n}}");
            let config = BgpConfig::from_conf_str(&conf).unwrap();
            assert_eq!(config.policy_definitions, [policy]);
        }
    }

    #[test]
    fn test_peer_family_policy_round_trip() {
        // `peer X { family afi safi { import policy A; export policy B } }`
        // populates `peer.afi_safis[(afi,safi)].{import,export}_policy` and
        // round-trips through to_conf_str.
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    addr 10.0.0.1
    remote-as 65002

    family ipv4 unicast {
      import policy in-v4
      export policy out-v4
    }

    family ipv6 unicast {
      export policy out-v6
    }
  }
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.peers.len(), 1);
        let peer = config.peers.first().unwrap();
        assert_eq!(
            peer.import_policy_for(Afi::Ipv4, Safi::Unicast),
            ["in-v4".to_string()]
        );
        assert_eq!(
            peer.export_policy_for(Afi::Ipv4, Safi::Unicast),
            ["out-v4".to_string()]
        );
        assert!(peer.import_policy_for(Afi::Ipv6, Safi::Unicast).is_empty());
        assert_eq!(
            peer.export_policy_for(Afi::Ipv6, Safi::Unicast),
            ["out-v6".to_string()]
        );

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        let parsed_peer = reparsed.peers.first().unwrap();
        assert_eq!(
            parsed_peer.import_policy_for(Afi::Ipv4, Safi::Unicast),
            peer.import_policy_for(Afi::Ipv4, Safi::Unicast)
        );
        assert_eq!(
            parsed_peer.export_policy_for(Afi::Ipv4, Safi::Unicast),
            peer.export_policy_for(Afi::Ipv4, Safi::Unicast)
        );
        assert_eq!(
            parsed_peer.export_policy_for(Afi::Ipv6, Safi::Unicast),
            peer.export_policy_for(Afi::Ipv6, Safi::Unicast)
        );
    }

    #[test]
    fn test_defined_set_round_trip() {
        // All five non-prefix defined-set types round-trip end-to-end, names
        // with spaces included.
        let mut config = BgpConfig::new(Asn::new(65001).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(HoldTime::new(90).unwrap());
        config.defined_sets.neighbor_sets.push(NeighborSetConfig {
            name: "my peers".to_string(),
            neighbors: vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()],
        });
        config.defined_sets.as_path_sets.push(AsPathSetConfig {
            name: "my ribbons".to_string(),
            patterns: vec!["^65001 65002$".to_string(), "^65003".to_string()],
        });
        config.defined_sets.community_sets.push(CommunitySetConfig {
            name: "my comm".to_string(),
            communities: vec!["65000:100".to_string(), "65000:200".to_string()],
        });
        config
            .defined_sets
            .ext_community_sets
            .push(ExtCommunitySetConfig {
                name: "my ext".to_string(),
                ext_communities: vec!["rt:65000:100".to_string()],
            });
        config
            .defined_sets
            .large_community_sets
            .push(LargeCommunitySetConfig {
                name: "my lc".to_string(),
                large_communities: vec!["65000:1:1".to_string()],
            });
        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.defined_sets, config.defined_sets);
        assert_eq!(
            reparsed.defined_sets.neighbor_sets[0].neighbors,
            vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()]
        );
        assert_eq!(
            reparsed.defined_sets.as_path_sets[0].patterns,
            vec!["^65001 65002$".to_string(), "^65003".to_string()]
        );
        assert_eq!(
            reparsed.defined_sets.community_sets[0].communities,
            vec!["65000:100".to_string(), "65000:200".to_string()]
        );
        assert_eq!(
            reparsed.defined_sets.ext_community_sets[0].ext_communities,
            vec!["rt:65000:100".to_string()]
        );
        assert_eq!(
            reparsed.defined_sets.large_community_sets[0].large_communities,
            vec!["65000:1:1".to_string()]
        );
    }

    #[test]
    fn test_tunnel_encap_round_trip() {
        let text = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  tunnel \"edge 1\" {
    type ip-in-ip
    endpoint 10.0.0.10
    color 10
    color 20
    protocol ipv4
    protocol ipv6
    ds 46
  }
  tunnel plain {
    type ip-in-ip
  }
  tunnel overlay {
    type vxlan
    endpoint 10.0.0.20
    vn-id 100
    mac aa:bb:cc:00:00:01
    udp-port 4790
    label-handling vn-id
  }
  tunnel l2 {
    type l2tpv3
    session-id 9
    cookie 0xdead
  }
  tunnel labeled {
    type mpls-in-gre
    key 42
    protocol mpls
    label 16
    label 17
    label-index 5
    srgb 16000-23999
  }
  policy p {
    statement {
      match tunnel-encap
      set tunnel-encap remove
      accept
    }
    statement {
      match tunnel-type ip-in-ip
      set tunnel-encap remove-type ip-in-ip
      accept
    }
    statement {
      match tunnel-color 10
      set tunnel-encap \"edge 1,plain\"
      accept
    }
  }
}
";
        let config = BgpConfig::from_conf_str(text).unwrap();
        let tunnel = |name: &str, tunnel_type| TunnelConfig::new(name.to_string(), tunnel_type);
        assert_eq!(
            config.tunnels,
            vec![
                TunnelConfig {
                    endpoint: Some("10.0.0.10".parse().unwrap()),
                    colors: vec![10, 20],
                    protocols: vec![TunnelProtocol::Ipv4, TunnelProtocol::Ipv6],
                    ds: Some(46),
                    ..tunnel("edge 1", TunnelTypeConfig::IpInIp)
                },
                tunnel("plain", TunnelTypeConfig::IpInIp),
                TunnelConfig {
                    endpoint: Some("10.0.0.20".parse().unwrap()),
                    vn_id: Some(100),
                    mac: Some(MacAddr([0xaa, 0xbb, 0xcc, 0, 0, 1])),
                    udp_port: Some(4790),
                    label_handling: Some(TunnelLabelHandling::VnId),
                    ..tunnel("overlay", TunnelTypeConfig::Vxlan)
                },
                TunnelConfig {
                    session_id: Some(9),
                    cookie: vec![0xde, 0xad],
                    ..tunnel("l2", TunnelTypeConfig::L2tpv3)
                },
                TunnelConfig {
                    key: Some(42),
                    protocols: vec![TunnelProtocol::Mpls],
                    labels: vec![16, 17],
                    label_index: Some(5),
                    srgb: vec![LabelRange {
                        first: 16000,
                        last: 23999,
                    }],
                    ..tunnel("labeled", TunnelTypeConfig::MplsInGre)
                },
            ]
        );
        let statements = &config.policy_definitions[0].statements;
        assert_eq!(statements[0].conditions.match_tunnel_encap, Some(true));
        assert_eq!(
            statements[0].actions.tunnel_encap,
            Some(TunnelEncapActionConfig::Remove)
        );
        assert_eq!(
            statements[1].conditions.match_tunnel_type,
            Some("ip-in-ip".to_string())
        );
        assert_eq!(
            statements[1].actions.tunnel_encap,
            Some(TunnelEncapActionConfig::RemoveType("ip-in-ip".to_string()))
        );
        assert_eq!(statements[2].conditions.match_tunnel_color, Some(10));
        assert_eq!(
            statements[2].actions.tunnel_encap,
            Some(TunnelEncapActionConfig::Set(vec![
                "edge 1".to_string(),
                "plain".to_string()
            ]))
        );

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.tunnels, config.tunnels);
        assert_eq!(reparsed.policy_definitions, config.policy_definitions);
    }

    #[test]
    fn test_tunnel_without_type() {
        let text = "service bgp { asn 1\n router-id 1.1.1.1\n tunnel t { color 10 } }";
        let err = BgpConfig::from_conf_str(text).unwrap_err();
        assert_eq!(err.to_string(), "tunnel 't' requires a type");
    }

    #[test]
    fn test_full_statement_round_trip() {
        // Every ConditionsConfig + ActionsConfig field in one statement.
        let mut config = BgpConfig::new(Asn::new(65001).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(HoldTime::new(90).unwrap());
        config.policy_definitions.push(PolicyDefinitionConfig {
            name: "kitchen-sink".to_string(),
            default_action: None,
            statements: vec![StatementConfig {
                name: Some("st1".to_string()),
                conditions: ConditionsConfig {
                    match_prefix_set: Some(MatchSetRefConfig {
                        set_name: "ps".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    match_neighbor_set: Some(MatchSetRefConfig {
                        set_name: "ns".to_string(),
                        match_option: MatchOptionConfig::All,
                    }),
                    match_as_path_set: Some(MatchSetRefConfig {
                        set_name: "as".to_string(),
                        match_option: MatchOptionConfig::Invert,
                    }),
                    match_community_set: Some(MatchSetRefConfig {
                        set_name: "cs".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    match_ext_community_set: Some(MatchSetRefConfig {
                        set_name: "es".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    match_large_community_set: Some(MatchSetRefConfig {
                        set_name: "ls".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    prefix: Some("10.0.0.0/8".to_string()),
                    neighbor: Some("10.0.0.1".to_string()),
                    has_asn: Asn::new(65000),
                    route_type: Some("internal".to_string()),
                    community: Some("65000:100".to_string()),
                    rpki_validation: Some(RpkiValidationConfig::Valid),
                    afi_safi: Some("ipv4-unicast".to_string()),
                    ls_nlri_type: Some("node".to_string()),
                    ls_protocol_id: Some("ospf-v2".to_string()),
                    ls_instance_id: Some(7),
                    ls_node_as: Some(65001),
                    ls_node_router_id: Some("1.1.1.1".to_string()),
                    route_distinguisher: Some("65000:100".to_string()),
                    evpn_route_type: Some("mac-ip".to_string()),
                    evpn_vni: Some(5000),
                    match_tunnel_encap: Some(true),
                    match_tunnel_type: Some("ip-in-ip".to_string()),
                    match_tunnel_color: Some(10),
                },
                actions: ActionsConfig {
                    accept: Some(true),
                    reject: None,
                    local_pref: Some(200),
                    med: Some(MedActionConfig::Set(100)),
                    next_hop: Some("fd42::1".parse().unwrap()),
                    as_path: Some(AsPathActionConfig::Prepend {
                        asn: Asn::new(4200000001).unwrap(),
                        count: 3,
                    }),
                    community: vec![
                        CommunityActionConfig {
                            operation: "remove".to_string(),
                            communities: vec!["65000:300".to_string()],
                        },
                        CommunityActionConfig {
                            operation: "add".to_string(),
                            communities: vec!["65000:100".to_string(), "65000:200".to_string()],
                        },
                    ],
                    ext_community: vec![ExtCommunityActionConfig {
                        operation: "remove".to_string(),
                        ext_communities: vec!["rt:65000:100".to_string()],
                    }],
                    large_community: vec![LargeCommunityActionConfig {
                        operation: "replace".to_string(),
                        large_communities: vec!["65000:1:1".to_string()],
                    }],
                    set_rpki_state: Some(RpkiValidationConfig::Invalid),
                    tunnel_encap: Some(TunnelEncapActionConfig::RemoveType("ip-in-ip".to_string())),
                },
            }],
        });

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.policy_definitions.len(), 1);
        let stmt = &reparsed.policy_definitions[0].statements[0];
        // Conditions
        let conds = &stmt.conditions;
        assert_eq!(stmt.name.as_deref(), Some("st1"));
        assert_eq!(
            conds.match_prefix_set.as_ref().map(|c| c.match_option),
            Some(MatchOptionConfig::Any)
        );
        assert_eq!(
            conds.match_neighbor_set.as_ref().map(|c| c.match_option),
            Some(MatchOptionConfig::All)
        );
        assert_eq!(
            conds.match_as_path_set.as_ref().map(|c| c.match_option),
            Some(MatchOptionConfig::Invert)
        );
        assert_eq!(conds.prefix.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(conds.neighbor.as_deref(), Some("10.0.0.1"));
        assert_eq!(conds.has_asn, Asn::new(65000));
        assert_eq!(conds.route_type.as_deref(), Some("internal"));
        assert_eq!(conds.community.as_deref(), Some("65000:100"));
        assert_eq!(conds.rpki_validation, Some(RpkiValidationConfig::Valid));
        assert_eq!(conds.afi_safi.as_deref(), Some("ipv4-unicast"));
        assert_eq!(conds.ls_nlri_type.as_deref(), Some("node"));
        assert_eq!(conds.ls_protocol_id.as_deref(), Some("ospf-v2"));
        assert_eq!(conds.ls_instance_id, Some(7));
        assert_eq!(conds.ls_node_as, Some(65001));
        assert_eq!(conds.ls_node_router_id.as_deref(), Some("1.1.1.1"));
        assert_eq!(conds.route_distinguisher.as_deref(), Some("65000:100"));
        assert_eq!(conds.evpn_route_type.as_deref(), Some("mac-ip"));
        assert_eq!(conds.evpn_vni, Some(5000));
        assert_eq!(conds.match_tunnel_encap, Some(true));
        assert_eq!(conds.match_tunnel_type.as_deref(), Some("ip-in-ip"));
        assert_eq!(conds.match_tunnel_color, Some(10));
        // Actions
        let acts = &stmt.actions;
        assert_eq!(acts.accept, Some(true));
        assert_eq!(acts.local_pref, Some(200));
        assert!(matches!(acts.med, Some(MedActionConfig::Set(100))));
        assert_eq!(acts.next_hop, Some("fd42::1".parse().unwrap()));
        assert_eq!(
            acts.as_path,
            Some(AsPathActionConfig::Prepend {
                asn: Asn::new(4200000001).unwrap(),
                count: 3,
            })
        );
        let ops: Vec<_> = acts
            .community
            .iter()
            .map(|c| c.operation.as_str())
            .collect();
        assert_eq!(ops, ["remove", "add"]);
        assert_eq!(acts.community[1].communities.len(), 2);
        assert_eq!(acts.ext_community[0].operation, "remove");
        assert_eq!(acts.large_community[0].operation, "replace");
        assert_eq!(acts.set_rpki_state, Some(RpkiValidationConfig::Invalid));
        assert_eq!(
            acts.tunnel_encap,
            Some(TunnelEncapActionConfig::RemoveType("ip-in-ip".to_string()))
        );
    }

    #[test]
    fn test_med_remove_round_trip() {
        let mut config = BgpConfig::new(Asn::new(65001).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(HoldTime::new(90).unwrap());
        config.policy_definitions.push(PolicyDefinitionConfig {
            name: "p".to_string(),
            default_action: None,
            statements: vec![StatementConfig {
                name: None,
                conditions: ConditionsConfig::default(),
                actions: ActionsConfig {
                    med: Some(MedActionConfig::Remove { remove: true }),
                    accept: Some(true),
                    ..Default::default()
                },
            }],
        });
        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        let stmt = &reparsed.policy_definitions[0].statements[0];
        assert!(matches!(
            stmt.actions.med,
            Some(MedActionConfig::Remove { remove: true })
        ));
    }

    #[test]
    fn test_rich_policy_emits_statement_block() {
        // A policy whose statement uses a community-set match -- now
        // expressible -- emits as a `statement { ... }` block and
        // round-trips with the full match preserved.
        let mut config = BgpConfig::new(Asn::new(65001).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(HoldTime::new(90).unwrap());
        config.policy_definitions.push(PolicyDefinitionConfig {
            name: "rich".to_string(),
            default_action: None,
            statements: vec![StatementConfig {
                name: None,
                conditions: ConditionsConfig {
                    match_community_set: Some(MatchSetRefConfig {
                        set_name: "my-comms".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    ..Default::default()
                },
                actions: ActionsConfig {
                    accept: Some(true),
                    ..Default::default()
                },
            }],
        });
        let rendered = config.to_conf_str().unwrap();
        assert!(
            rendered.contains("policy rich"),
            "rich policy not emitted: {}",
            rendered
        );
        assert!(
            rendered.contains("match community-set my-comms"),
            "community-set match not emitted: {}",
            rendered
        );
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.policy_definitions.len(), 1);
        let stmt = &reparsed.policy_definitions[0].statements[0];
        assert_eq!(
            stmt.conditions
                .match_community_set
                .as_ref()
                .map(|c| c.set_name.as_str()),
            Some("my-comms")
        );
        assert_eq!(stmt.actions.accept, Some(true));
    }

    #[test]
    fn test_prefix_masklength_range_round_trip() {
        // Each masklength_range shape (exact / "X..Y" / "X.." / "..Y")
        // round-trips through to_conf_str -> from_conf_str.
        let mut config = BgpConfig::new(Asn::new(65001).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(HoldTime::new(90).unwrap());
        config.defined_sets.prefix_sets.push(PrefixSetConfig {
            name: "v4".to_string(),
            prefixes: vec![
                PrefixMatchConfig {
                    prefix: "10.0.0.0/8".to_string(),
                    masklength_range: Some("16..24".to_string()),
                },
                PrefixMatchConfig {
                    prefix: "172.16.0.0/12".to_string(),
                    masklength_range: Some("exact".to_string()),
                },
                PrefixMatchConfig {
                    prefix: "192.168.0.0/16".to_string(),
                    masklength_range: Some("..32".to_string()),
                },
                PrefixMatchConfig {
                    prefix: "203.0.113.0/24".to_string(),
                    masklength_range: Some("28..".to_string()),
                },
                PrefixMatchConfig {
                    prefix: "198.51.100.0/24".to_string(),
                    masklength_range: None,
                },
            ],
        });
        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        let set = &reparsed.defined_sets.prefix_sets[0];
        let original = &config.defined_sets.prefix_sets[0];
        assert_eq!(set.prefixes.len(), original.prefixes.len());
        for (got, want) in set.prefixes.iter().zip(original.prefixes.iter()) {
            assert_eq!(got.prefix, want.prefix);
            assert_eq!(got.masklength_range, want.masklength_range);
        }
    }
}
