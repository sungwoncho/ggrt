// Copyright 2027 ggrt Authors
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

//! The task that owns the `service bgp` block of `ggrt.conf`: checks changes,
//! saves them and has the server apply them. Separate from the server, so that
//! a slow disk doesn't hold up routes.

use super::config::{
    block_text, canonical_ls_nlri, check_body, emit_reload_metric, with_originates,
    without_originate, ValidatedConfig,
};
use super::ops::ServerOp;
use super::{
    check_originated_nh, ConfigChange, ConfigSnapshot, Error, PolicyDirection, SERVICE_KIND,
};
use crate::bgp::log::{error, info};
use crate::bgp::policy::{DefinedSetType, Policy};
use crate::bgp::table::{PathAttrs, RouteKey};
use crate::bgp::wire::ls_nlri::LsNlri;
use crate::bgp::wire::mp::AfiSafi;
use crate::channel::request;
use crate::conf::bgp::{
    bmp_block_from_config, peer_block_from_config, policy_definition_to_block,
    rpki_block_from_config, ActionsConfig, BmpConfig, DefinedSetConfig, PeerConfig,
    PolicyDefinitionConfig, RpkiCacheConfig, StatementConfig,
};
use crate::conf::fs::{write_service_block, WRITE_LOCK_TIMEOUT};
use crate::conf::lang::{parse, push_block, push_stmt, remove_stmts, set_stmt};
use crate::conf::lang_bgp::{
    BgpServiceBody, BgpStmt, FamilyDirective, FamilyDirectiveKey, OriginateLsRoute, OriginateRoute,
    PeerBlock, PeerKey, PeerSetting,
};
use crate::net::IpNetwork;
use crate::telemetry::Telemetry;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};
use tokio::task::spawn_blocking;

/// Requests from gRPC and library users to read or change the config, handled one
/// at a time.
pub enum ConfigOp {
    AddPeer {
        addr: IpAddr,
        config: PeerConfig,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemovePeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    DisablePeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    EnablePeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    /// Originate routes, saved as `originate` and `originate-ls` entries in
    /// one config change.
    AddRoutes {
        routes: Vec<(RouteKey, PathAttrs)>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveRoute {
        key: Box<RouteKey>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    AddBmpServer {
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveBmpServer {
        addr: SocketAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    AddDefinedSet {
        set: DefinedSetConfig,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveDefinedSet {
        set_type: DefinedSetType,
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
    },
    AddPolicy {
        name: String,
        statements: Vec<StatementConfig>,
        default_action: Option<ActionsConfig>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemovePolicy {
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
    },
    SetPolicyAssignment {
        peer_addr: IpAddr,
        family: AfiSafi,
        direction: PolicyDirection,
        policy_names: Vec<String>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    SetPeerGracefulShutdown {
        addr: IpAddr,
        enabled: bool,
        response: oneshot::Sender<Result<(), Error>>,
    },
    AddRpkiCache {
        config: RpkiCacheConfig,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveRpkiCache {
        addr: SocketAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    /// The running config text and its hash.
    GetConfig {
        response: oneshot::Sender<Result<ConfigSnapshot, Error>>,
    },
    /// Replace the whole config, or only check the new one. Rejected with
    /// `Error::Conflict` if the running config doesn't have the expected hash.
    /// Replies with the running config's hash.
    ApplyConfig {
        change: ConfigChange,
        response: oneshot::Sender<Result<String, Error>>,
    },
}

/// `originate` and `originate-ls` entries with the routes they stand for.
type OriginateEntries = (
    Vec<(IpNetwork, OriginateRoute)>,
    Vec<(LsNlri, OriginateLsRoute)>,
);

pub(crate) struct ConfigTask {
    /// `None` keeps changes in memory.
    pub(super) path: Option<PathBuf>,
    pub(super) running: ValidatedConfig,
    pub(super) server_op_tx: mpsc::UnboundedSender<ServerOp>,
    pub(super) telemetry: Telemetry,
}

impl ConfigTask {
    /// Handle ops until the server stops.
    pub(super) async fn run(mut self, mut config_op_rx: mpsc::Receiver<ConfigOp>) {
        loop {
            let op = tokio::select! {
                _ = self.server_op_tx.closed() => return,
                op = config_op_rx.recv() => op,
            };
            let Some(op) = op else {
                return;
            };
            self.handle_config_op(op).await;
        }
    }

    async fn handle_config_op(&mut self, op: ConfigOp) {
        match op {
            ConfigOp::AddPeer {
                addr,
                config,
                response,
            } => {
                let result = self.add_peer(addr, config).await;
                let _ = response.send(result);
            }
            ConfigOp::RemovePeer { addr, response } => {
                let result = self.remove_peer(addr).await;
                let _ = response.send(result);
            }
            ConfigOp::DisablePeer { addr, response } => {
                let result = self.disable_peer(addr).await;
                let _ = response.send(result);
            }
            ConfigOp::EnablePeer { addr, response } => {
                let result = self.enable_peer(addr).await;
                let _ = response.send(result);
            }
            ConfigOp::AddRoutes { routes, response } => {
                let result = self.add_routes(routes).await;
                let _ = response.send(result);
            }
            ConfigOp::RemoveRoute { key, response } => {
                let result = self.remove_route(*key).await;
                let _ = response.send(result);
            }
            ConfigOp::AddBmpServer {
                addr,
                statistics_timeout,
                response,
            } => {
                let result = self.add_bmp_server(addr, statistics_timeout).await;
                let _ = response.send(result);
            }
            ConfigOp::RemoveBmpServer { addr, response } => {
                let result = self.remove_bmp_server(addr).await;
                let _ = response.send(result);
            }
            ConfigOp::AddDefinedSet { set, response } => {
                let result = self.add_defined_set(set).await;
                let _ = response.send(result);
            }
            ConfigOp::RemoveDefinedSet {
                set_type,
                name,
                response,
            } => {
                let result = self.remove_defined_set(set_type, name).await;
                let _ = response.send(result);
            }
            ConfigOp::AddPolicy {
                name,
                statements,
                default_action,
                response,
            } => {
                let result = self.add_policy(name, statements, default_action).await;
                let _ = response.send(result);
            }
            ConfigOp::RemovePolicy { name, response } => {
                let result = self.remove_policy(name).await;
                let _ = response.send(result);
            }
            ConfigOp::SetPolicyAssignment {
                peer_addr,
                family,
                direction,
                policy_names,
                response,
            } => {
                let result = self
                    .set_policy_assignment(peer_addr, family, direction, policy_names)
                    .await;
                let _ = response.send(result);
            }
            ConfigOp::SetPeerGracefulShutdown {
                addr,
                enabled,
                response,
            } => {
                let result = self.set_peer_graceful_shutdown(addr, enabled).await;
                let _ = response.send(result);
            }
            ConfigOp::AddRpkiCache { config, response } => {
                let result = self.add_rpki_cache(config).await;
                let _ = response.send(result);
            }
            ConfigOp::RemoveRpkiCache { addr, response } => {
                let result = self.remove_rpki_cache(addr).await;
                let _ = response.send(result);
            }
            ConfigOp::GetConfig { response } => {
                let _ = response.send(Ok(self.snapshot()));
            }
            ConfigOp::ApplyConfig { change, response } => {
                let result = self.apply_config(change).await;
                let _ = response.send(result);
            }
        }
    }

    async fn add_peer(&mut self, peer_ip: IpAddr, mut config: PeerConfig) -> Result<(), Error> {
        info!(peer_addr = %peer_ip, "adding peer via request");
        if self.running.config.find_peer(peer_ip).is_some() {
            return Err(Error::PeerExists(peer_ip));
        }
        config.fill_name();
        let block = peer_block_from_config(&config);
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, BgpStmt::Peer(block));
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn remove_peer(&mut self, peer_ip: IpAddr) -> Result<(), Error> {
        info!(peer_ip = %peer_ip, "removing peer via request");
        let Some(name) = self
            .running
            .config
            .find_peer(peer_ip)
            .map(|peer| peer.name.clone())
        else {
            return Err(Error::PeerNotFound(peer_ip));
        };
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(
                &mut body.items,
                |stmt| matches!(stmt, BgpStmt::Peer(peer) if peer.name == name),
            );
        };
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn disable_peer(&mut self, peer_ip: IpAddr) -> Result<(), Error> {
        let edit =
            |block: &mut PeerBlock| block.set(PeerKey::AdminDown, PeerSetting::AdminDown(true));
        self.apply_change(self.edit_peer_block(peer_ip, edit)?)
            .await
    }

    async fn set_peer_graceful_shutdown(
        &mut self,
        peer_ip: IpAddr,
        enabled: bool,
    ) -> Result<(), Error> {
        let edit = |block: &mut PeerBlock| match enabled {
            true => block.set(
                PeerKey::GracefulShutdown,
                PeerSetting::GracefulShutdown(true),
            ),
            false => {
                block.unset(PeerKey::GracefulShutdown);
            }
        };
        self.apply_change(self.edit_peer_block(peer_ip, edit)?)
            .await
    }

    /// Clear admin-down, which starts the peer. Without admin-down, start it if
    /// it's stopped, e.g. by the max-prefix limit.
    async fn enable_peer(&mut self, peer_ip: IpAddr) -> Result<(), Error> {
        let edit = |block: &mut PeerBlock| {
            block.unset(PeerKey::AdminDown);
        };
        if let Some(body) = self.edit_peer_block(peer_ip, edit)? {
            return self.apply_change(Some(body)).await;
        }
        self.request(|response| ServerOp::StartPeer {
            addr: peer_ip,
            response,
        })
        .await
    }

    /// The `service bgp` block with a configured peer's `peer` block changed by
    /// `edit`. `None` if nothing changes.
    fn edit_peer_block(
        &self,
        peer_ip: IpAddr,
        edit: impl FnOnce(&mut PeerBlock),
    ) -> Result<Option<BgpServiceBody>, Error> {
        let name = self
            .running
            .config
            .find_peer(peer_ip)
            .map(|peer| peer.name.clone())
            .ok_or(Error::PeerNotFound(peer_ip))?;
        Ok(self.running.edit_body(|body| {
            if let Some(block) = body.peers_mut().find(|block| block.name == name) {
                edit(block);
            }
        }))
    }

    async fn add_routes(&mut self, routes: Vec<(RouteKey, PathAttrs)>) -> Result<(), Error> {
        let (ip_entries, ls_entries) = self.originate_entries(routes)?;
        self.apply_change(with_originates(&self.running, ip_entries, ls_entries))
            .await
    }

    /// Remove a route from the config, or from the table if it isn't in the
    /// config.
    async fn remove_route(&mut self, key: RouteKey) -> Result<(), Error> {
        info!(?key, "removing route via request");
        let key = self.canonical_key(key);
        if let Some(body) = without_originate(&self.running, &key) {
            return self.apply_change(Some(body)).await;
        }
        self.request(|response| ServerOp::RemoveLocalRoute {
            key: Box::new(key),
            response,
        })
        .await
    }

    /// The config entries that originate `routes`.
    fn originate_entries(
        &self,
        routes: Vec<(RouteKey, PathAttrs)>,
    ) -> Result<OriginateEntries, Error> {
        let identifier = self.running.config.bgp_ls.instance_id;
        let mut ip_entries = Vec::new();
        let mut ls_entries = Vec::new();
        for (key, attrs) in routes {
            match key {
                RouteKey::Prefix(prefix) => {
                    check_originated_nh(&prefix, &attrs.next_hop)
                        .map_err(Error::InvalidArgument)?;
                    let entry = OriginateRoute::from_route(&prefix, &attrs)
                        .map_err(Error::InvalidArgument)?;
                    ip_entries.push((prefix, entry));
                }
                RouteKey::LinkState(nlri) => {
                    let entry = OriginateLsRoute::from_route(&nlri, &attrs)
                        .map_err(Error::InvalidArgument)?;
                    let (nlri, _) = entry.to_route(identifier).map_err(Error::InvalidArgument)?;
                    ls_entries.push((nlri, entry));
                }
                RouteKey::Evpn(_) => {
                    return Err(Error::InvalidArgument(
                        "EVPN routes can't be originated".to_string(),
                    ));
                }
            }
        }
        Ok((ip_entries, ls_entries))
    }

    /// The key as `originate-ls` entries have it. Other keys stay the same.
    fn canonical_key(&self, key: RouteKey) -> RouteKey {
        match key {
            RouteKey::LinkState(nlri) => {
                match canonical_ls_nlri(&nlri, self.running.config.bgp_ls.instance_id) {
                    Ok(canonical) => RouteKey::LinkState(Box::new(canonical)),
                    Err(_) => RouteKey::LinkState(nlri),
                }
            }
            key => key,
        }
    }

    fn has_bmp_server(&self, addr: SocketAddr) -> bool {
        self.running
            .config
            .bmp_servers
            .iter()
            .any(|bmp| bmp.addr.parse::<SocketAddr>().ok() == Some(addr))
    }

    async fn add_bmp_server(
        &mut self,
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
    ) -> Result<(), Error> {
        if self.has_bmp_server(addr) {
            return Err(Error::AlreadyExists(format!(
                "BMP server {} already exists",
                addr
            )));
        }
        let bmp = BmpConfig {
            addr: addr.to_string(),
            statistics_timeout,
        };
        let block = BgpStmt::BmpServer(bmp_block_from_config(&bmp));
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, block);
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn remove_bmp_server(&mut self, addr: SocketAddr) -> Result<(), Error> {
        if !self.has_bmp_server(addr) {
            return Err(Error::NotFound(format!("BMP server not found: {}", addr)));
        }
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(&mut body.items, |stmt| {
                matches!(stmt, BgpStmt::BmpServer(bmp)
                    if bmp.addr.parse::<SocketAddr>().ok() == Some(addr))
            });
        };
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn add_rpki_cache(&mut self, config: RpkiCacheConfig) -> Result<(), Error> {
        let addr: SocketAddr = match config.addr.parse() {
            Ok(a) => a,
            Err(e) => {
                return Err(Error::InvalidArgument(format!(
                    "invalid RPKI cache address '{}': {}",
                    config.addr, e
                )));
            }
        };
        if self
            .running
            .config
            .rpki_caches
            .iter()
            .any(|c| c.addr.parse::<SocketAddr>().ok() == Some(addr))
        {
            return Err(Error::AlreadyExists(format!(
                "RPKI cache {} already exists",
                addr
            )));
        }
        let block = BgpStmt::RpkiCache(rpki_block_from_config(&config));
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, block);
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn remove_rpki_cache(&mut self, addr: SocketAddr) -> Result<(), Error> {
        let exists = self
            .running
            .config
            .rpki_caches
            .iter()
            .any(|cache| cache.addr.parse::<SocketAddr>().ok() == Some(addr));
        if !exists {
            return Err(Error::NotFound(format!("RPKI cache {} not found", addr)));
        }
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(&mut body.items, |stmt| {
                matches!(stmt, BgpStmt::RpkiCache(rpki)
                    if rpki.addr.parse::<SocketAddr>().ok() == Some(addr))
            });
        };
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn add_defined_set(&mut self, set: DefinedSetConfig) -> Result<(), Error> {
        if self
            .running
            .policy_ctx
            .defined_sets
            .contains(defined_set_type(&set), set.name())
        {
            return Err(Error::AlreadyExists(format!(
                "defined set '{}' already exists",
                set.name()
            )));
        }
        let block = match set.block() {
            Ok(block) => block,
            Err(err) => {
                return Err(Error::InvalidArgument(err));
            }
        };
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, block);
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn remove_defined_set(
        &mut self,
        set_type: DefinedSetType,
        name: String,
    ) -> Result<(), Error> {
        for (policy_name, policy) in &self.running.policy_ctx.policies {
            if policy_references_set(policy, set_type, &name) {
                return Err(Error::FailedPrecondition(format!(
                    "cannot remove {}: referenced by policy '{}'",
                    set_type.as_str(),
                    policy_name
                )));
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
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn add_policy(
        &mut self,
        name: String,
        statements: Vec<StatementConfig>,
        default_action: Option<ActionsConfig>,
    ) -> Result<(), Error> {
        if name.starts_with('_') {
            return Err(Error::InvalidArgument(
                "policy names cannot start with underscore (reserved for built-in policies)"
                    .to_string(),
            ));
        }
        let policy_def = PolicyDefinitionConfig {
            name: name.clone(),
            statements,
            default_action,
        };
        let block = match policy_definition_to_block(&policy_def) {
            Ok(block) => block,
            Err(err) => {
                return Err(Error::InvalidArgument(err));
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
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn remove_policy(&mut self, name: String) -> Result<(), Error> {
        let assigned_to = self.running.config.peers.iter().find(|peer| {
            peer.afi_safis.iter().any(|family| {
                family.import_policy.contains(&name) || family.export_policy.contains(&name)
            })
        });
        if let Some(peer) = assigned_to {
            return Err(Error::FailedPrecondition(format!(
                "cannot remove policy: assigned to peer {}",
                peer.name
            )));
        }
        // Idempotent: succeeds even if the policy doesn't exist.
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(
                &mut body.items,
                |stmt| matches!(stmt, BgpStmt::Policy(policy) if policy.name == name),
            );
        };
        self.apply_change(self.running.edit_body(edit)).await
    }

    async fn set_policy_assignment(
        &mut self,
        peer_addr: IpAddr,
        family: AfiSafi,
        direction: PolicyDirection,
        policy_names: Vec<String>,
    ) -> Result<(), Error> {
        for name in &policy_names {
            if !self.running.policy_ctx.policies.contains_key(name) {
                return Err(Error::NotFound(format!("policy '{}' not found", name)));
            }
        }
        // A family is a capability in OPEN, so a policy call doesn't add one.
        if let Some(peer) = self.running.config.find_peer(peer_addr) {
            if !peer.advertised_afi_safis().contains(&family) {
                return Err(Error::FailedPrecondition(format!(
                    "family {} {} not configured for peer {}",
                    family.afi, family.safi, peer_addr
                )));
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
        let edit = |block: &mut PeerBlock| {
            if let Some(block) = block.family_mut(family.afi, family.safi) {
                remove_stmts(&mut block.items, |directive| key.matches(directive));
                for directive in directives {
                    push_stmt(&mut block.items, directive);
                }
            }
        };
        self.apply_change(self.edit_peer_block(peer_addr, edit)?)
            .await
    }

    /// Replace the whole config, or only check the new one. Returns the running
    /// config's hash.
    async fn apply_config(&mut self, change: ConfigChange) -> Result<String, Error> {
        let body = self.parse_new_config(&change)?;
        if change.check_only {
            check_body(&self.running.config, body)?;
            return Ok(self.snapshot().hash);
        }
        let start = Instant::now();
        let result = self.apply_change(Some(body)).await;
        emit_reload_metric(&self.telemetry, start, result.is_ok());
        result?;
        Ok(self.snapshot().hash)
    }

    /// The `service bgp` block in `change`, if the running config still has
    /// the expected hash.
    fn parse_new_config(&self, change: &ConfigChange) -> Result<BgpServiceBody, Error> {
        let current = self.snapshot().hash;
        if let Some(expected) = &change.expected_hash {
            if *expected != current {
                return Err(Error::Conflict(format!(
                    "expected hash {}, running config has {}",
                    expected, current
                )));
            }
        }
        let invalid = |e: String| Error::InvalidArgument(format!("failed to parse config: {}", e));
        let root = parse(&change.text).map_err(|e| invalid(e.to_string()))?;
        root.bgp()
            .cloned()
            .ok_or_else(|| invalid("missing 'service bgp' block".to_string()))
    }

    fn snapshot(&self) -> ConfigSnapshot {
        ConfigSnapshot::new(block_text(&self.running.body))
    }

    /// Check a changed block, write it to `ggrt.conf`, then have the server apply
    /// it. `None` changes nothing, and neither does a failed write.
    async fn apply_change(&mut self, body: Option<BgpServiceBody>) -> Result<(), Error> {
        let Some(body) = body else {
            return Ok(());
        };
        let new = check_body(&self.running.config, body)?;
        // A stopped server can't apply it, so don't save it either.
        if self.server_op_tx.is_closed() {
            return Err(Error::Stopped);
        }
        self.write(block_text(&new.body)).await?;
        self.request(|response| ServerOp::ApplyConfig {
            config: Box::new(new.config.clone()),
            policy_ctx: new.policy_ctx.clone(),
            response,
        })
        .await?;
        self.running = new;
        Ok(())
    }

    async fn write(&self, text: String) -> Result<(), Error> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        let write = spawn_blocking(move || {
            write_service_block(&path, SERVICE_KIND, &text, WRITE_LOCK_TIMEOUT)
        });
        let result = write.await.unwrap_or_else(|e| Err(e.into()));
        result.map_err(|e| {
            error!(error = %e, "failed to write ggrt.conf");
            Error::Internal(format!("failed to write ggrt.conf: {}", e))
        })
    }

    /// Send the server a request and wait for its reply.
    async fn request<T>(
        &self,
        op: impl FnOnce(oneshot::Sender<Result<T, Error>>) -> ServerOp,
    ) -> Result<T, Error> {
        request(&self.server_op_tx, op)
            .await
            .ok_or(Error::Stopped)?
    }
}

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

/// Check if a policy references a specific defined set
fn policy_references_set(policy: &Policy, set_type: DefinedSetType, set_name: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::server::test_helpers::{change_config, make_server, peer_ip};
    use crate::conf::bgp::{
        Asn, ConditionsConfig, MatchOptionConfig, MatchSetRefConfig, PrefixMatchConfig,
        PrefixSetConfig,
    };

    #[tokio::test]
    async fn test_add_remove_peer() {
        let (mut server, _dir) = make_server();
        let config = PeerConfig {
            addr: Some("10.0.0.1".parse().unwrap()),
            asn: Asn::new(65001),
            passive_mode: true,
            ..Default::default()
        };
        for expected in [Ok(()), Err(Error::PeerExists(peer_ip()))] {
            let op = |response| ConfigOp::AddPeer {
                addr: peer_ip(),
                config: config.clone(),
                response,
            };
            assert_eq!(change_config(&mut server, op).await, expected);
            assert_eq!(server.peers.len(), 1);
        }
        for expected in [Ok(()), Err(Error::PeerNotFound(peer_ip()))] {
            let op = |response| ConfigOp::RemovePeer {
                addr: peer_ip(),
                response,
            };
            assert_eq!(change_config(&mut server, op).await, expected);
            assert_eq!(server.peers.len(), 0);
        }
    }

    #[tokio::test]
    async fn test_add_remove_rpki_cache() {
        let (mut server, _dir) = make_server();
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let config = RpkiCacheConfig {
            addr: addr.to_string(),
            ..Default::default()
        };
        for expected in [
            Ok(()),
            Err(Error::AlreadyExists(format!(
                "RPKI cache {addr} already exists"
            ))),
        ] {
            let op = |response| ConfigOp::AddRpkiCache {
                config: config.clone(),
                response,
            };
            assert_eq!(change_config(&mut server, op).await, expected);
            assert_eq!(server.config.rpki_caches.len(), 1);
        }
        for expected in [
            Ok(()),
            Err(Error::NotFound(format!("RPKI cache {addr} not found"))),
        ] {
            let op = |response| ConfigOp::RemoveRpkiCache { addr, response };
            assert_eq!(change_config(&mut server, op).await, expected);
            assert_eq!(server.config.rpki_caches.len(), 0);
        }
    }

    #[tokio::test]
    async fn test_add_remove_bmp_server() {
        let (mut server, _dir) = make_server();
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();

        for expected in [
            Ok(()),
            Err(Error::AlreadyExists(format!(
                "BMP server {addr} already exists"
            ))),
        ] {
            let op = |response| ConfigOp::AddBmpServer {
                addr,
                statistics_timeout: None,
                response,
            };
            assert_eq!(change_config(&mut server, op).await, expected);
            assert_eq!(server.bmp_tasks.len(), 1);
        }
        for expected in [
            Ok(()),
            Err(Error::NotFound(format!("BMP server not found: {addr}"))),
        ] {
            let op = |response| ConfigOp::RemoveBmpServer { addr, response };
            assert_eq!(change_config(&mut server, op).await, expected);
            assert_eq!(server.bmp_tasks.len(), 0);
        }
    }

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
        let op = |response| ConfigOp::AddDefinedSet { set, response };
        assert_eq!(change_config(&mut server, op).await, Ok(()));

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
        let op = |response| ConfigOp::AddPolicy {
            name: "p".to_string(),
            statements: vec![stmt],
            default_action: None,
            response,
        };
        assert_eq!(change_config(&mut server, op).await, Ok(()));

        // (set type, set name, whether it can be removed)
        let cases = [
            (DefinedSetType::PrefixSet, "used", false),
            (DefinedSetType::PrefixSet, "other", true),
            (DefinedSetType::CommunitySet, "used", true),
        ];
        for (set_type, name, removable) in cases {
            let op = |response| ConfigOp::RemoveDefinedSet {
                set_type,
                name: name.to_string(),
                response,
            };
            let result = change_config(&mut server, op).await;
            assert_eq!(result.is_ok(), removable, "{} {name}", set_type.as_str());
        }

        let op = |response| ConfigOp::RemovePolicy {
            name: "p".to_string(),
            response,
        };
        assert_eq!(change_config(&mut server, op).await, Ok(()));
        let op = |response| ConfigOp::RemoveDefinedSet {
            set_type: DefinedSetType::PrefixSet,
            name: "used".to_string(),
            response,
        };
        assert_eq!(change_config(&mut server, op).await, Ok(()));
    }
}
