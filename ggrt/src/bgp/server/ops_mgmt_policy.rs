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

//! Management requests for policies and defined sets.

use super::config::change_config;
use super::ops_mgmt::PolicyInfoResponse;
use super::Error;
use super::{BgpServer, PolicyDirection};
use crate::bgp::policy::{DefinedSetType, Policy};
use crate::bgp::wire::comm_ext::format_ext_comm;
use crate::bgp::wire::mp::AfiSafi;
use crate::conf::bgp::{
    policy_definition_to_block, AsPathSetConfig, CommunitySetConfig, DefinedSetConfig,
    ExtCommunitySetConfig, LargeCommunitySetConfig, NeighborSetConfig, PolicyDefinitionConfig,
    PrefixMatchConfig, PrefixSetConfig, StatementConfig,
};
use crate::conf::lang::{push_block, push_stmt, remove_stmts, set_stmt};
use crate::conf::lang_bgp::{BgpServiceBody, BgpStmt, FamilyDirective, FamilyDirectiveKey};
use std::net::IpAddr;
use tokio::sync::oneshot;

/// Map a DefinedSetConfig to its DefinedSetType.
fn defined_set_type(set: &DefinedSetConfig) -> DefinedSetType {
    match set {
        DefinedSetConfig::PrefixSet(_) => DefinedSetType::PrefixSet,
        DefinedSetConfig::NeighborSet(_) => DefinedSetType::NeighborSet,
        DefinedSetConfig::AsPathSet(_) => DefinedSetType::AsPathSet,
        DefinedSetConfig::CommunitySet(_) => DefinedSetType::CommunitySet,
        DefinedSetConfig::ExtCommunitySet(_) => DefinedSetType::ExtCommunitySet,
        DefinedSetConfig::LargeCommunitySet(_) => DefinedSetType::LargeCommunitySet,
    }
}

impl BgpServer {
    pub(super) async fn handle_add_defined_set(
        &mut self,
        set: DefinedSetConfig,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        if self
            .policy_ctx
            .defined_sets
            .contains(defined_set_type(&set), set.name())
        {
            let _ = response.send(Err(Error::AlreadyExists(format!(
                "defined set '{}' already exists",
                set.name()
            ))));
            return;
        }
        let block = match set.block() {
            Ok(block) => block,
            Err(err) => {
                let _ = response.send(Err(Error::InvalidArgument(err)));
                return;
            }
        };
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, block);
        let _ = response.send(change_config(self, edit).await);
    }

    pub(super) async fn handle_remove_defined_set(
        &mut self,
        set_type: DefinedSetType,
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        for (policy_name, policy) in &self.policy_ctx.policies {
            if self.policy_references_set(policy, set_type, &name) {
                let _ = response.send(Err(Error::FailedPrecondition(format!(
                    "cannot remove {}: referenced by policy '{}'",
                    set_type.as_str(),
                    policy_name
                ))));
                return;
            }
        }
        // Idempotent: succeeds even if the set doesn't exist.
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(&mut body.items, |stmt| {
                let set_name = match (set_type, stmt) {
                    (DefinedSetType::PrefixSet, BgpStmt::PrefixList(set)) => &set.name,
                    (DefinedSetType::AsPathSet, BgpStmt::AsPathSet(set)) => &set.name,
                    (DefinedSetType::CommunitySet, BgpStmt::CommunitySet(set)) => &set.name,
                    (DefinedSetType::ExtCommunitySet, BgpStmt::ExtCommunitySet(set)) => &set.name,
                    (DefinedSetType::NeighborSet, BgpStmt::NeighborSet(set)) => &set.name,
                    (DefinedSetType::LargeCommunitySet, BgpStmt::LargeCommunitySet(set)) => {
                        &set.name
                    }
                    _ => return false,
                };
                *set_name == name
            });
        };
        let _ = response.send(change_config(self, edit).await);
    }

    pub(super) fn handle_list_defined_sets(
        &self,
        set_type: Option<DefinedSetType>,
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<DefinedSetConfig>, Error>>,
    ) {
        let mut results = Vec::new();

        // Collect prefix sets
        if set_type.is_none() || set_type == Some(DefinedSetType::PrefixSet) {
            for (set_name, prefix_set) in &self.policy_ctx.defined_sets.prefix_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let prefixes = prefix_set
                    .prefixes
                    .iter()
                    .map(|pm| PrefixMatchConfig {
                        prefix: pm.network.to_string(),
                        masklength_range: if pm.min_len == pm.max_len
                            && pm.min_len == pm.network.prefix_len()
                        {
                            None
                        } else {
                            Some(format!("{}..{}", pm.min_len, pm.max_len))
                        },
                    })
                    .collect();

                results.push(DefinedSetConfig::PrefixSet(PrefixSetConfig {
                    name: set_name.clone(),
                    prefixes,
                }));
            }
        }

        // Collect neighbor sets
        if set_type.is_none() || set_type == Some(DefinedSetType::NeighborSet) {
            for (set_name, neighbor_set) in &self.policy_ctx.defined_sets.neighbor_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let neighbors = neighbor_set
                    .neighbors
                    .iter()
                    .map(|addr| addr.to_string())
                    .collect();

                results.push(DefinedSetConfig::NeighborSet(NeighborSetConfig {
                    name: set_name.clone(),
                    neighbors,
                }));
            }
        }

        // Collect AS path sets
        if set_type.is_none() || set_type == Some(DefinedSetType::AsPathSet) {
            for (set_name, as_path_set) in &self.policy_ctx.defined_sets.as_path_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let patterns = as_path_set
                    .patterns
                    .iter()
                    .map(|r| r.as_str().to_string())
                    .collect();

                results.push(DefinedSetConfig::AsPathSet(AsPathSetConfig {
                    name: set_name.clone(),
                    patterns,
                }));
            }
        }

        // Collect community sets
        if set_type.is_none() || set_type == Some(DefinedSetType::CommunitySet) {
            for (set_name, community_set) in &self.policy_ctx.defined_sets.community_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let comms = community_set
                    .communities
                    .iter()
                    .map(|comm| comm.to_string())
                    .collect();

                results.push(DefinedSetConfig::CommunitySet(CommunitySetConfig {
                    name: set_name.clone(),
                    communities: comms,
                }));
            }
        }

        // Collect extended community sets
        if set_type.is_none() || set_type == Some(DefinedSetType::ExtCommunitySet) {
            for (set_name, ext_community_set) in &self.policy_ctx.defined_sets.ext_community_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let ext_communities = ext_community_set
                    .ext_communities
                    .iter()
                    .map(|extcomm| format_ext_comm(*extcomm))
                    .collect();

                results.push(DefinedSetConfig::ExtCommunitySet(ExtCommunitySetConfig {
                    name: set_name.clone(),
                    ext_communities,
                }));
            }
        }

        // Collect large community sets
        if set_type.is_none() || set_type == Some(DefinedSetType::LargeCommunitySet) {
            for (set_name, large_community_set) in
                &self.policy_ctx.defined_sets.large_community_sets
            {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let large_communities = large_community_set
                    .large_communities
                    .iter()
                    .map(|lc| lc.to_string())
                    .collect();

                results.push(DefinedSetConfig::LargeCommunitySet(
                    LargeCommunitySetConfig {
                        name: set_name.clone(),
                        large_communities,
                    },
                ));
            }
        }

        let _ = response.send(Ok(results));
    }

    pub(super) async fn handle_add_policy(
        &mut self,
        name: String,
        statements: Vec<StatementConfig>,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        if name.starts_with('_') {
            let _ = response.send(Err(Error::InvalidArgument(
                "policy names cannot start with underscore (reserved for built-in policies)"
                    .to_string(),
            )));
            return;
        }
        let policy_def = PolicyDefinitionConfig {
            name: name.clone(),
            statements,
            default_action: None,
        };
        let block = match policy_definition_to_block(&policy_def) {
            Ok(block) => block,
            Err(err) => {
                let _ = response.send(Err(Error::InvalidArgument(err)));
                return;
            }
        };
        let is_policy =
            |stmt: &BgpStmt| matches!(stmt, BgpStmt::Policy(policy) if policy.name == name);
        let edit = |body: &mut BgpServiceBody| {
            if body.policies().any(|policy| policy.name == name) {
                set_stmt(&mut body.items, BgpStmt::Policy(block), is_policy)
            } else {
                push_block(&mut body.items, BgpStmt::Policy(block))
            }
        };
        let _ = response.send(change_config(self, edit).await);
    }

    pub(super) async fn handle_remove_policy(
        &mut self,
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        let assigned_to = self.config.peers.iter().find(|peer| {
            peer.afi_safis.iter().any(|family| {
                family.import_policy.contains(&name) || family.export_policy.contains(&name)
            })
        });
        if let Some(peer) = assigned_to {
            let _ = response.send(Err(Error::FailedPrecondition(format!(
                "cannot remove policy: assigned to peer {}",
                peer.name
            ))));
            return;
        }
        // Idempotent: succeeds even if the policy doesn't exist.
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(
                &mut body.items,
                |stmt| matches!(stmt, BgpStmt::Policy(policy) if policy.name == name),
            );
        };
        let _ = response.send(change_config(self, edit).await);
    }

    pub(super) fn handle_list_policies(
        &self,
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<PolicyInfoResponse>, Error>>,
    ) {
        let mut results = Vec::new();

        for (policy_name, policy) in &self.policy_ctx.policies {
            if name.is_some() && name.as_ref() != Some(policy_name) {
                continue;
            }

            // Convert compiled statements back to config format
            let statements = policy
                .statements()
                .iter()
                .map(|stmt| stmt.to_config())
                .collect();

            results.push(PolicyInfoResponse {
                name: policy_name.clone(),
                statements,
                default_action: policy
                    .default_statement()
                    .map(|stmt| stmt.to_config().actions),
            });
        }

        let _ = response.send(Ok(results));
    }

    pub(super) async fn handle_set_policy_assignment(
        &mut self,
        peer_addr: IpAddr,
        family: AfiSafi,
        direction: PolicyDirection,
        policy_names: Vec<String>,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        for name in &policy_names {
            if !self.policy_ctx.policies.contains_key(name) {
                let _ = response.send(Err(Error::NotFound(format!("policy '{}' not found", name))));
                return;
            }
        }
        // A family is a capability in OPEN, so a policy call doesn't add one.
        if let Some(peer) = self.config.find_peer(peer_addr) {
            if !peer.advertised_afi_safis().contains(&family) {
                let _ = response.send(Err(Error::FailedPrecondition(format!(
                    "family {} {} not configured for peer {}",
                    family.afi, family.safi, peer_addr
                ))));
                return;
            }
        }
        let directives: Vec<FamilyDirective> = policy_names
            .iter()
            .cloned()
            .map(match direction {
                PolicyDirection::Import => FamilyDirective::ImportPolicy,
                PolicyDirection::Export => FamilyDirective::ExportPolicy,
            })
            .collect();
        let key = match direction {
            PolicyDirection::Import => FamilyDirectiveKey::ImportPolicy,
            PolicyDirection::Export => FamilyDirectiveKey::ExportPolicy,
        };
        let result = self
            .change_peer_config(peer_addr, |block| {
                if let Some(block) = block.family_mut(family.afi, family.safi) {
                    remove_stmts(&mut block.items, |directive| key.matches(directive));
                    for directive in directives {
                        push_stmt(&mut block.items, directive);
                    }
                }
            })
            .await;
        let _ = response.send(result);
    }

    /// Check if a policy references a specific defined set
    fn policy_references_set(
        &self,
        policy: &Policy,
        set_type: DefinedSetType,
        set_name: &str,
    ) -> bool {
        for stmt in policy.statements() {
            let config = stmt.to_config();

            match set_type {
                DefinedSetType::PrefixSet => {
                    if let Some(ref match_set) = config.conditions.match_prefix_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::NeighborSet => {
                    if let Some(ref match_set) = config.conditions.match_neighbor_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::AsPathSet => {
                    if let Some(ref match_set) = config.conditions.match_as_path_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::CommunitySet => {
                    if let Some(ref match_set) = config.conditions.match_community_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::ExtCommunitySet => {
                    if let Some(ref match_set) = config.conditions.match_ext_community_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::LargeCommunitySet => {
                    if let Some(ref match_set) = config.conditions.match_large_community_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::server::test_helpers::make_server;
    use crate::conf::bgp::{ActionsConfig, ConditionsConfig, MatchOptionConfig, MatchSetRefConfig};

    #[tokio::test]
    async fn test_remove_defined_set_in_use() {
        let (mut server, _dir) = make_server();
        let set = DefinedSetConfig::PrefixSet(PrefixSetConfig {
            name: "used".to_string(),
            prefixes: vec![PrefixMatchConfig {
                prefix: "10.0.0.0/8".to_string(),
                masklength_range: None,
            }],
        });
        let (tx, rx) = oneshot::channel();
        server.handle_add_defined_set(set, tx).await;
        assert_eq!(rx.await.unwrap(), Ok(()));

        let stmt = StatementConfig {
            name: None,
            conditions: ConditionsConfig {
                match_prefix_set: Some(MatchSetRefConfig {
                    set_name: "used".to_string(),
                    match_option: MatchOptionConfig::Any,
                }),
                ..Default::default()
            },
            actions: ActionsConfig {
                accept: Some(true),
                ..Default::default()
            },
        };
        let (tx, rx) = oneshot::channel();
        server
            .handle_add_policy("p".to_string(), vec![stmt], tx)
            .await;
        assert_eq!(rx.await.unwrap(), Ok(()));

        // (set type, set name, whether it can be removed)
        let cases = [
            (DefinedSetType::PrefixSet, "used", false),
            (DefinedSetType::PrefixSet, "other", true),
            (DefinedSetType::CommunitySet, "used", true),
        ];
        for (set_type, name, removable) in cases {
            let (tx, rx) = oneshot::channel();
            server
                .handle_remove_defined_set(set_type, name.to_string(), tx)
                .await;
            let result = rx.await.unwrap();
            assert_eq!(result.is_ok(), removable, "{} {name}", set_type.as_str());
        }

        let (tx, rx) = oneshot::channel();
        server.handle_remove_policy("p".to_string(), tx).await;
        assert_eq!(rx.await.unwrap(), Ok(()));
        let (tx, rx) = oneshot::channel();
        server
            .handle_remove_defined_set(DefinedSetType::PrefixSet, "used".to_string(), tx)
            .await;
        assert_eq!(rx.await.unwrap(), Ok(()));
    }
}
