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

//! Policy proto conversions
//!
//! This module handles conversion between bgpgg's internal policy configuration
//! types and the protobuf Policy/DefinedSet message formats.

use super::proto::{
    defined_set_info::SetData, ActionsConfig as ProtoActionsConfig, AsPathSetData,
    CommunitySetData, ConditionsConfig as ProtoConditionsConfig,
    DefinedSetConfig as ProtoDefinedSetConfig, DefinedSetInfo, ExtendedCommunitySetData,
    LargeCommunitySetData, MatchSetRef, NeighborSetData, PolicyInfo, PrefixMatch, PrefixSetData,
    RpkiValidation as ProtoRpkiValidation, StatementInfo,
};
use crate::bgp::server::ops_mgmt::PolicyInfoResponse;
use crate::conf::bgp::{
    ActionsConfig, AsPathSetConfig, CommunityActionConfig, CommunitySetConfig, ConditionsConfig,
    DefinedSetConfig, MatchOptionConfig, MatchSetRefConfig, MedActionConfig, NeighborSetConfig,
    PrefixMatchConfig, PrefixSetConfig, RpkiValidationConfig, StatementConfig,
};

pub(super) fn proto_to_defined_set_config(
    proto: &ProtoDefinedSetConfig,
) -> Result<DefinedSetConfig, String> {
    let name = proto.name.clone();

    let config = match proto.config.as_ref() {
        Some(super::proto::defined_set_config::Config::PrefixSet(ps)) => {
            let prefixes = ps
                .prefixes
                .iter()
                .map(|p| PrefixMatchConfig {
                    prefix: p.prefix.clone(),
                    masklength_range: p.masklength_range.clone(),
                })
                .collect();
            DefinedSetConfig::PrefixSet(PrefixSetConfig { name, prefixes })
        }
        Some(super::proto::defined_set_config::Config::AsPathSet(aps)) => {
            DefinedSetConfig::AsPathSet(AsPathSetConfig {
                name,
                patterns: aps.patterns.clone(),
            })
        }
        Some(super::proto::defined_set_config::Config::CommunitySet(cs)) => {
            DefinedSetConfig::CommunitySet(CommunitySetConfig {
                name,
                communities: cs.communities.clone(),
            })
        }
        Some(super::proto::defined_set_config::Config::NeighborSet(ns)) => {
            DefinedSetConfig::NeighborSet(NeighborSetConfig {
                name,
                neighbors: ns.addrs.clone(),
            })
        }
        Some(super::proto::defined_set_config::Config::ExtCommunitySet(ecs)) => {
            DefinedSetConfig::ExtCommunitySet(crate::conf::bgp::ExtCommunitySetConfig {
                name,
                ext_communities: ecs.ext_communities.clone(),
            })
        }
        Some(super::proto::defined_set_config::Config::LargeCommunitySet(lcs)) => {
            DefinedSetConfig::LargeCommunitySet(crate::conf::bgp::LargeCommunitySetConfig {
                name,
                large_communities: lcs.large_communities.clone(),
            })
        }
        None => return Err("missing set config data".to_string()),
    };

    Ok(config)
}

pub(super) fn proto_to_statement_config(
    proto: super::proto::StatementConfig,
) -> Result<StatementConfig, String> {
    let conditions = proto.conditions.map(|c| {
        let parse_match_option = |opt: String| match opt.as_str() {
            "all" => MatchOptionConfig::All,
            "invert" => MatchOptionConfig::Invert,
            _ => MatchOptionConfig::Any,
        };

        ConditionsConfig {
            match_prefix_set: c.match_prefix_set.map(|m| MatchSetRefConfig {
                set_name: m.set_name,
                match_option: parse_match_option(m.match_option),
            }),
            match_neighbor_set: c.match_neighbor_set.map(|m| MatchSetRefConfig {
                set_name: m.set_name,
                match_option: parse_match_option(m.match_option),
            }),
            match_as_path_set: c.match_as_path_set.map(|m| MatchSetRefConfig {
                set_name: m.set_name,
                match_option: parse_match_option(m.match_option),
            }),
            match_community_set: c.match_community_set.map(|m| MatchSetRefConfig {
                set_name: m.set_name,
                match_option: parse_match_option(m.match_option),
            }),
            match_ext_community_set: c.match_ext_community_set.map(|m| MatchSetRefConfig {
                set_name: m.set_name,
                match_option: parse_match_option(m.match_option),
            }),
            match_large_community_set: c.match_large_community_set.map(|m| MatchSetRefConfig {
                set_name: m.set_name,
                match_option: parse_match_option(m.match_option),
            }),
            prefix: c.prefix,
            neighbor: c.neighbor,
            has_asn: None,
            route_type: None,
            community: None,
            rpki_validation: c.rpki_validation.and_then(|v| {
                match ProtoRpkiValidation::try_from(v) {
                    Ok(ProtoRpkiValidation::RpkiValid) => Some(RpkiValidationConfig::Valid),
                    Ok(ProtoRpkiValidation::RpkiInvalid) => Some(RpkiValidationConfig::Invalid),
                    Ok(ProtoRpkiValidation::RpkiNotFound) => Some(RpkiValidationConfig::NotFound),
                    Err(_) => None,
                }
            }),
            afi_safi: c.afi_safi,
            ls_nlri_type: c.ls_nlri_type,
            ls_protocol_id: c.ls_protocol_id,
            ls_instance_id: c.ls_instance_id,
            ls_node_as: c.ls_node_as,
            ls_node_router_id: c.ls_node_router_id,
            match_tunnel_encap: None,
            match_tunnel_type: None,
            match_tunnel_color: None,
        }
    });

    let actions = proto.actions.map(|a| ActionsConfig {
        local_pref: a.local_pref,
        med: a.med.map(MedActionConfig::Set),
        community: [("remove", a.remove_communities), ("add", a.add_communities)]
            .into_iter()
            .filter(|(_, communities)| !communities.is_empty())
            .map(|(operation, communities)| CommunityActionConfig {
                operation: operation.to_string(),
                communities,
            })
            .collect(),
        ext_community: Vec::new(),
        large_community: Vec::new(),
        tunnel_encap: None,
        set_rpki_state: a
            .set_rpki_state
            .and_then(|v| match ProtoRpkiValidation::try_from(v) {
                Ok(ProtoRpkiValidation::RpkiValid) => Some(RpkiValidationConfig::Valid),
                Ok(ProtoRpkiValidation::RpkiInvalid) => Some(RpkiValidationConfig::Invalid),
                Ok(ProtoRpkiValidation::RpkiNotFound) => Some(RpkiValidationConfig::NotFound),
                Err(_) => None,
            }),
        accept: a.accept,
        reject: a.reject,
    });

    Ok(StatementConfig {
        name: None,
        conditions: conditions.unwrap_or_default(),
        actions: actions.unwrap_or_default(),
    })
}

pub(super) fn defined_set_config_to_proto(config: DefinedSetConfig) -> DefinedSetInfo {
    let (set_type, name, set_data) = match config {
        DefinedSetConfig::PrefixSet(ps) => (
            "prefix-set".to_string(),
            ps.name,
            Some(super::proto::defined_set_info::SetData::PrefixSet(
                PrefixSetData {
                    prefixes: ps
                        .prefixes
                        .into_iter()
                        .map(|p| PrefixMatch {
                            prefix: p.prefix,
                            masklength_range: p.masklength_range,
                        })
                        .collect(),
                },
            )),
        ),
        DefinedSetConfig::AsPathSet(aps) => (
            "as-path-set".to_string(),
            aps.name,
            Some(super::proto::defined_set_info::SetData::AsPathSet(
                AsPathSetData {
                    patterns: aps.patterns,
                },
            )),
        ),
        DefinedSetConfig::CommunitySet(cs) => (
            "community-set".to_string(),
            cs.name,
            Some(super::proto::defined_set_info::SetData::CommunitySet(
                CommunitySetData {
                    communities: cs.communities,
                },
            )),
        ),
        DefinedSetConfig::NeighborSet(ns) => (
            "neighbor-set".to_string(),
            ns.name,
            Some(super::proto::defined_set_info::SetData::NeighborSet(
                NeighborSetData {
                    addrs: ns.neighbors,
                },
            )),
        ),
        DefinedSetConfig::ExtCommunitySet(ecs) => (
            "ext-community-set".to_string(),
            ecs.name,
            Some(super::proto::defined_set_info::SetData::ExtCommunitySet(
                super::proto::ExtendedCommunitySetData {
                    ext_communities: ecs.ext_communities,
                },
            )),
        ),
        DefinedSetConfig::LargeCommunitySet(lcs) => (
            "large-community-set".to_string(),
            lcs.name,
            Some(super::proto::defined_set_info::SetData::LargeCommunitySet(
                super::proto::LargeCommunitySetData {
                    large_communities: lcs.large_communities,
                },
            )),
        ),
    };

    DefinedSetInfo {
        set_type,
        name,
        set_data,
    }
}

/// Split `entries` into sets of at most `max` entries. No entries is one
/// empty set.
fn chunk_entries<T>(
    entries: Vec<T>,
    max: usize,
    to_set: impl Fn(Vec<T>) -> SetData,
) -> Vec<SetData> {
    let mut entries = entries.into_iter();
    let mut chunks = vec![to_set(entries.by_ref().take(max).collect())];
    while entries.len() > 0 {
        chunks.push(to_set(entries.by_ref().take(max).collect()));
    }
    chunks
}

/// Split a set into messages of at most `max` entries.
pub(super) fn defined_set_chunks(info: DefinedSetInfo, max: usize) -> Vec<DefinedSetInfo> {
    let DefinedSetInfo {
        set_type,
        name,
        set_data,
    } = info;
    let chunks = match set_data {
        Some(SetData::PrefixSet(set)) => chunk_entries(set.prefixes, max, |prefixes| {
            SetData::PrefixSet(PrefixSetData { prefixes })
        }),
        Some(SetData::AsPathSet(set)) => chunk_entries(set.patterns, max, |patterns| {
            SetData::AsPathSet(AsPathSetData { patterns })
        }),
        Some(SetData::CommunitySet(set)) => chunk_entries(set.communities, max, |communities| {
            SetData::CommunitySet(CommunitySetData { communities })
        }),
        Some(SetData::NeighborSet(set)) => chunk_entries(set.addrs, max, |addrs| {
            SetData::NeighborSet(NeighborSetData { addrs })
        }),
        Some(SetData::LargeCommunitySet(set)) => {
            chunk_entries(set.large_communities, max, |large_communities| {
                SetData::LargeCommunitySet(LargeCommunitySetData { large_communities })
            })
        }
        Some(SetData::ExtCommunitySet(set)) => {
            chunk_entries(set.ext_communities, max, |ext_communities| {
                SetData::ExtCommunitySet(ExtendedCommunitySetData { ext_communities })
            })
        }
        None => Vec::new(),
    };
    chunks
        .into_iter()
        .map(|chunk| DefinedSetInfo {
            set_type: set_type.clone(),
            name: name.clone(),
            set_data: Some(chunk),
        })
        .collect()
}

/// Add the next message of a ListDefinedSetsStream reply to `sets`.
pub(super) fn push_defined_set_chunk(sets: &mut Vec<DefinedSetInfo>, chunk: DefinedSetInfo) {
    let last = sets
        .last_mut()
        .filter(|last| last.set_type == chunk.set_type && last.name == chunk.name);
    let Some(last) = last else {
        sets.push(chunk);
        return;
    };
    match (&mut last.set_data, chunk.set_data) {
        (Some(SetData::PrefixSet(set)), Some(SetData::PrefixSet(more))) => {
            set.prefixes.extend(more.prefixes)
        }
        (Some(SetData::AsPathSet(set)), Some(SetData::AsPathSet(more))) => {
            set.patterns.extend(more.patterns)
        }
        (Some(SetData::CommunitySet(set)), Some(SetData::CommunitySet(more))) => {
            set.communities.extend(more.communities)
        }
        (Some(SetData::NeighborSet(set)), Some(SetData::NeighborSet(more))) => {
            set.addrs.extend(more.addrs)
        }
        (Some(SetData::LargeCommunitySet(set)), Some(SetData::LargeCommunitySet(more))) => {
            set.large_communities.extend(more.large_communities)
        }
        (Some(SetData::ExtCommunitySet(set)), Some(SetData::ExtCommunitySet(more))) => {
            set.ext_communities.extend(more.ext_communities)
        }
        // A set's type is the same in all its messages.
        _ => {}
    }
}

pub(super) fn policy_info_to_proto(info: PolicyInfoResponse) -> PolicyInfo {
    let statements = info
        .statements
        .into_iter()
        .map(|s| {
            let conditions = Some(ProtoConditionsConfig {
                match_prefix_set: s.conditions.match_prefix_set.map(|m| MatchSetRef {
                    set_name: m.set_name,
                    match_option: match m.match_option {
                        MatchOptionConfig::Any => "any".to_string(),
                        MatchOptionConfig::All => "all".to_string(),
                        MatchOptionConfig::Invert => "invert".to_string(),
                    },
                }),
                match_neighbor_set: s.conditions.match_neighbor_set.map(|m| MatchSetRef {
                    set_name: m.set_name,
                    match_option: match m.match_option {
                        MatchOptionConfig::Any => "any".to_string(),
                        MatchOptionConfig::All => "all".to_string(),
                        MatchOptionConfig::Invert => "invert".to_string(),
                    },
                }),
                match_as_path_set: s.conditions.match_as_path_set.map(|m| MatchSetRef {
                    set_name: m.set_name,
                    match_option: match m.match_option {
                        MatchOptionConfig::Any => "any".to_string(),
                        MatchOptionConfig::All => "all".to_string(),
                        MatchOptionConfig::Invert => "invert".to_string(),
                    },
                }),
                match_community_set: s.conditions.match_community_set.map(|m| MatchSetRef {
                    set_name: m.set_name,
                    match_option: match m.match_option {
                        MatchOptionConfig::Any => "any".to_string(),
                        MatchOptionConfig::All => "all".to_string(),
                        MatchOptionConfig::Invert => "invert".to_string(),
                    },
                }),
                match_ext_community_set: s.conditions.match_ext_community_set.map(|m| {
                    MatchSetRef {
                        set_name: m.set_name,
                        match_option: match m.match_option {
                            MatchOptionConfig::Any => "any".to_string(),
                            MatchOptionConfig::All => "all".to_string(),
                            MatchOptionConfig::Invert => "invert".to_string(),
                        },
                    }
                }),
                match_large_community_set: s.conditions.match_large_community_set.map(|m| {
                    MatchSetRef {
                        set_name: m.set_name,
                        match_option: match m.match_option {
                            MatchOptionConfig::Any => "any".to_string(),
                            MatchOptionConfig::All => "all".to_string(),
                            MatchOptionConfig::Invert => "invert".to_string(),
                        },
                    }
                }),
                prefix: s.conditions.prefix.clone(),
                neighbor: s.conditions.neighbor.clone(),
                rpki_validation: s.conditions.rpki_validation.map(|v| {
                    match v {
                        RpkiValidationConfig::Valid => ProtoRpkiValidation::RpkiValid,
                        RpkiValidationConfig::Invalid => ProtoRpkiValidation::RpkiInvalid,
                        RpkiValidationConfig::NotFound => ProtoRpkiValidation::RpkiNotFound,
                    }
                    .into()
                }),
                afi_safi: s.conditions.afi_safi,
                ls_nlri_type: s.conditions.ls_nlri_type,
                ls_protocol_id: s.conditions.ls_protocol_id,
                ls_instance_id: s.conditions.ls_instance_id,
                ls_node_as: s.conditions.ls_node_as,
                ls_node_router_id: s.conditions.ls_node_router_id,
            });

            let mut add_communities = Vec::new();
            let mut remove_communities = Vec::new();
            for comm in s.actions.community {
                match comm.operation.as_str() {
                    "add" => add_communities.extend(comm.communities),
                    _ => remove_communities.extend(comm.communities),
                }
            }

            let actions = Some(ProtoActionsConfig {
                accept: s.actions.accept,
                reject: s.actions.reject,
                local_pref: s.actions.local_pref,
                med: s.actions.med.and_then(|m| match m {
                    MedActionConfig::Set(v) => Some(v),
                    MedActionConfig::Remove { .. } => None,
                }),
                add_communities,
                remove_communities,
                set_rpki_state: s.actions.set_rpki_state.map(|r| {
                    match r {
                        RpkiValidationConfig::Valid => ProtoRpkiValidation::RpkiValid,
                        RpkiValidationConfig::Invalid => ProtoRpkiValidation::RpkiInvalid,
                        RpkiValidationConfig::NotFound => ProtoRpkiValidation::RpkiNotFound,
                    }
                    .into()
                }),
            });

            StatementInfo {
                conditions,
                actions,
            }
        })
        .collect();

    PolicyInfo {
        name: info.name,
        statements,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_of(set_type: &str, entries: &[String]) -> DefinedSetInfo {
        let entries = entries.to_vec();
        let set_data = match set_type {
            "prefix-set" => SetData::PrefixSet(PrefixSetData {
                prefixes: entries
                    .into_iter()
                    .map(|prefix| PrefixMatch {
                        prefix,
                        masklength_range: None,
                    })
                    .collect(),
            }),
            "as-path-set" => SetData::AsPathSet(AsPathSetData { patterns: entries }),
            "community-set" => SetData::CommunitySet(CommunitySetData {
                communities: entries,
            }),
            "neighbor-set" => SetData::NeighborSet(NeighborSetData { addrs: entries }),
            "large-community-set" => SetData::LargeCommunitySet(LargeCommunitySetData {
                large_communities: entries,
            }),
            "ext-community-set" => SetData::ExtCommunitySet(ExtendedCommunitySetData {
                ext_communities: entries,
            }),
            other => panic!("unknown set type {}", other),
        };
        DefinedSetInfo {
            set_type: set_type.to_string(),
            name: "set".to_string(),
            set_data: Some(set_data),
        }
    }

    #[test]
    fn test_defined_set_chunks() {
        // (entries, chunk sizes with at most 2 entries each)
        let cases: [(usize, &[usize]); 5] = [
            (0, &[0]),
            (1, &[1]),
            (2, &[2]),
            (4, &[2, 2]),
            (5, &[2, 2, 1]),
        ];
        let mut all_sets = Vec::new();
        let mut merged = Vec::new();
        for set_type in [
            "prefix-set",
            "as-path-set",
            "community-set",
            "neighbor-set",
            "large-community-set",
            "ext-community-set",
        ] {
            for (count, sizes) in cases {
                let entries: Vec<String> = (0..count).map(|i| i.to_string()).collect();
                let mut rest = entries.as_slice();
                let mut expected = Vec::new();
                for size in sizes {
                    let (chunk, tail) = rest.split_at(*size);
                    expected.push(set_of(set_type, chunk));
                    rest = tail;
                }

                let set = set_of(set_type, &entries);
                let mut chunks = defined_set_chunks(set.clone(), 2);
                assert_eq!(chunks, expected, "{} with {} entries", set_type, count);

                // Sets next to each other stay apart.
                let name = format!("set{}", count);
                chunks
                    .iter_mut()
                    .for_each(|chunk| chunk.name = name.clone());
                for chunk in chunks {
                    push_defined_set_chunk(&mut merged, chunk);
                }
                all_sets.push(DefinedSetInfo { name, ..set });
            }
        }
        assert_eq!(merged, all_sets);
    }
}
