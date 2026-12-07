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

use super::config::{
    block_text, canonical_ls_nlri, change_config, check_body, commit_config, remove_originate,
    save_originates,
};
use super::{
    bmp_route_format, BgpServer, BmpOp, BmpPeerStats, ConfigChange, ConfigSnapshot, Error,
    GetPeerResponse, GetPeersResponse, PeerInfo, PolicyDirection, ResetType, Table,
};
use crate::bgp::log::info;
use crate::bgp::peer::outgoing::batch_announcements;
use crate::bgp::policy::DefinedSetType;
use crate::bgp::rpki::manager::{RpkiCacheState, RpkiOp};
use crate::bgp::rpki::vrp::{RpkiValidation, Vrp};
use crate::bgp::table::{PathAttrs, Rib, Route, RouteKey, RoutePath};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg_update::UpdateMessage;
use crate::conf::bgp::{
    bmp_block_from_config, rpki_block_from_config, ActionsConfig, BmpConfig, DefinedSetConfig,
    PeerConfig, RpkiCacheConfig, StatementConfig,
};
use crate::conf::fs::config_hash;
use crate::conf::lang::{parse, push_block, remove_stmts};
use crate::conf::lang_bgp::{BgpServiceBody, BgpStmt, OriginateLsRoute, OriginateRoute};
use crate::net::IpNetwork;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

/// Ops from gRPC and library users.
pub enum MgmtOp {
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
    ResetPeer {
        addr: IpAddr,
        reset_type: ResetType,
        afi: Option<Afi>,
        safi: Option<Safi>,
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
    GetPeers {
        response: oneshot::Sender<Result<Vec<GetPeersResponse>, Error>>,
    },
    GetPeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<GetPeerResponse, Error>>,
    },
    GetRoutes {
        table: Table,
        afi_safi: Option<AfiSafi>,
        response: oneshot::Sender<Result<Vec<Route>, Error>>,
    },
    GetRoutesStream {
        table: Table,
        afi_safi: Option<AfiSafi>,
        tx: mpsc::UnboundedSender<Route>,
    },
    GetPeersStream {
        tx: mpsc::UnboundedSender<GetPeersResponse>,
    },
    GetServerInfo {
        response: oneshot::Sender<Result<(IpAddr, u16, u64, u64), Error>>,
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
    GetBmpServers {
        response: oneshot::Sender<Result<Vec<String>, Error>>,
    },
    // Policy Management
    AddDefinedSet {
        set: DefinedSetConfig,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveDefinedSet {
        set_type: DefinedSetType,
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
    },
    ListDefinedSets {
        set_type: Option<DefinedSetType>,
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<DefinedSetConfig>, Error>>,
    },
    AddPolicy {
        name: String,
        statements: Vec<StatementConfig>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemovePolicy {
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
    },
    ListPolicies {
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<PolicyInfoResponse>, Error>>,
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
    // RPKI Cache Management
    AddRpkiCache {
        config: RpkiCacheConfig,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveRpkiCache {
        addr: SocketAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    GetRpkiCaches {
        response: oneshot::Sender<Result<(Vec<RpkiCacheState>, usize), Error>>,
    },
    GetRpkiValidation {
        prefix: IpNetwork,
        origin_as: u32,
        response: oneshot::Sender<Result<(RpkiValidation, Vec<Vrp>), Error>>,
    },
    /// The running config text and its hash.
    GetConfig {
        response: oneshot::Sender<Result<ConfigSnapshot, Error>>,
    },
    /// Replace the whole config. Rejected with `Error::Conflict` if the running
    /// config doesn't have the expected hash. Replies with the running config's
    /// hash.
    ApplyConfig {
        change: ConfigChange,
        response: oneshot::Sender<Result<String, Error>>,
    },
    /// Stop the server. Replies once peers got Cease and tasks stopped.
    Shutdown {
        response: oneshot::Sender<Result<(), Error>>,
    },
}

#[derive(Debug, Clone)]
pub struct PolicyInfoResponse {
    pub name: String,
    pub statements: Vec<StatementConfig>,
    pub default_action: Option<ActionsConfig>,
}

/// Send initial BMP messages for existing peers after BMP server connects.
pub(super) fn send_initial_bmp_state(
    bmp_op_tx: &mpsc::UnboundedSender<Arc<BmpOp>>,
    established_peers: Vec<(IpAddr, &PeerInfo)>,
    rib: &Rib,
) {
    // Send all PeerUp messages first
    for (peer_ip, peer_info) in &established_peers {
        let Some(conn) = peer_info.established_conn() else {
            continue;
        };
        if let (Some(asn), Some(bgp_id), Some(conn_info)) = (conn.asn, conn.bgp_id, &conn.conn_info)
        {
            let use_4byte_asn = peer_info.supports_4byte_asn();
            let _ = bmp_op_tx.send(Arc::new(BmpOp::PeerUp {
                peer_ip: *peer_ip,
                peer_as: asn,
                peer_bgp_id: bgp_id,
                local_addr: conn_info.local_addr,
                local_port: conn_info.local_port,
                remote_port: conn_info.remote_port,
                sent_open: conn_info.sent_open.clone(),
                received_open: conn_info.received_open.clone(),
                use_4byte_asn,
            }));
        }
    }

    // Then send all RouteMonitoring messages from each peer's adj-rib-in
    for (peer_ip, peer_info) in established_peers {
        let Some(conn) = peer_info.established_conn() else {
            continue;
        };
        if let (Some(asn), Some(bgp_id)) = (conn.asn, conn.bgp_id) {
            let routes = rib.adj_in(peer_ip).get_routes(None);
            let format = bmp_route_format(Some(peer_info));

            // Build BMP Route Monitoring messages for this peer's routes.
            let announcements: Vec<RoutePath> = routes
                .iter()
                .flat_map(|route| {
                    route.paths.iter().map(|path| RoutePath {
                        key: route.key.clone(),
                        path: Arc::clone(path),
                    })
                })
                .collect();
            let batches = batch_announcements(&announcements, &format.add_path);
            for update in batches.iter().flat_map(|batch| batch.to_updates(format)) {
                let _ = bmp_op_tx.send(Arc::new(BmpOp::RouteMonitoring {
                    peer_ip,
                    peer_as: asn,
                    peer_bgp_id: bgp_id,
                    update,
                }));
            }

            // RFC 7854 Section 5: End-of-RIB marks the end of the dump for
            // each of the peer's address families.
            let afi_safis = conn
                .capabilities
                .as_ref()
                .map(|caps| caps.afi_safis())
                .unwrap_or_else(|| vec![AfiSafi::new(Afi::Ipv4, Safi::Unicast)]);
            for afi_safi in afi_safis {
                let _ = task_tx.send(Arc::new(BmpOp::RouteMonitoring {
                    peer_ip,
                    peer_as: asn,
                    peer_bgp_id: bgp_id,
                    update: UpdateMessage::new_eor(afi_safi.afi, afi_safi.safi, format),
                }));
            }
        }
    }
}

impl BgpServer {
    pub(crate) async fn handle_mgmt_op(&mut self, req: MgmtOp) {
        match req {
            MgmtOp::AddPeer {
                addr,
                config,
                response,
            } => {
                self.handle_add_peer(addr, config, response).await;
            }
            MgmtOp::RemovePeer { addr, response } => {
                self.handle_remove_peer(addr, response).await;
            }
            MgmtOp::DisablePeer { addr, response } => {
                self.handle_disable_peer(addr, response).await;
            }
            MgmtOp::EnablePeer { addr, response } => {
                self.handle_enable_peer(addr, response).await;
            }
            MgmtOp::ResetPeer {
                addr,
                reset_type,
                afi,
                safi,
                response,
            } => {
                self.handle_reset_peer(addr, reset_type, afi, safi, response)
                    .await;
            }
            MgmtOp::AddRoutes { routes, response } => {
                let _ = response.send(self.handle_add_routes(routes).await);
            }
            MgmtOp::RemoveRoute { key, response } => {
                let _ = response.send(self.handle_remove_route(*key).await);
            }
            MgmtOp::GetPeers { response } => {
                self.handle_get_peers(response);
            }
            MgmtOp::GetPeer { addr, response } => {
                self.handle_get_peer(addr, response);
            }
            MgmtOp::GetRoutes {
                table,
                afi_safi,
                response,
            } => {
                let _ = response.send(self.get_routes(table, afi_safi));
            }
            MgmtOp::GetRoutesStream {
                table,
                afi_safi,
                tx,
            } => {
                if let Ok(routes) = self.get_routes(table, afi_safi) {
                    for route in routes {
                        if tx.send(route).is_err() {
                            break;
                        }
                    }
                }
            }
            MgmtOp::GetPeersStream { tx } => {
                self.handle_get_peers_stream(tx);
            }
            MgmtOp::GetServerInfo { response } => {
                let num_routes = self.rib.loc().len() as u64;
                let num_paths = self.rib.loc().paths_len() as u64;
                let _ = response.send(Ok((
                    self.local_addr,
                    self.local_port,
                    num_routes,
                    num_paths,
                )));
            }
            MgmtOp::AddBmpServer {
                addr,
                statistics_timeout,
                response,
            } => {
                self.handle_add_bmp_server(addr, statistics_timeout, response)
                    .await;
            }
            MgmtOp::RemoveBmpServer { addr, response } => {
                self.handle_remove_bmp_server(addr, response).await;
            }
            MgmtOp::GetBmpServers { response } => {
                self.handle_get_bmp_servers(response);
            }
            MgmtOp::AddDefinedSet { set, response } => {
                self.handle_add_defined_set(set, response).await;
            }
            MgmtOp::RemoveDefinedSet {
                set_type,
                name,
                response,
            } => {
                self.handle_remove_defined_set(set_type, name, response)
                    .await;
            }
            MgmtOp::ListDefinedSets {
                set_type,
                name,
                response,
            } => {
                self.handle_list_defined_sets(set_type, name, response);
            }
            MgmtOp::AddPolicy {
                name,
                statements,
                response,
            } => {
                self.handle_add_policy(name, statements, response).await;
            }
            MgmtOp::RemovePolicy { name, response } => {
                self.handle_remove_policy(name, response).await;
            }
            MgmtOp::ListPolicies { name, response } => {
                self.handle_list_policies(name, response);
            }
            MgmtOp::SetPolicyAssignment {
                peer_addr,
                family,
                direction,
                policy_names,
                response,
            } => {
                self.handle_set_policy_assignment(
                    peer_addr,
                    family,
                    direction,
                    policy_names,
                    response,
                )
                .await;
            }
            MgmtOp::SetPeerGracefulShutdown {
                addr,
                enabled,
                response,
            } => {
                self.handle_set_peer_graceful_shutdown(addr, enabled, response)
                    .await;
            }
            MgmtOp::AddRpkiCache { config, response } => {
                self.handle_add_rpki_cache(config, response).await;
            }
            MgmtOp::RemoveRpkiCache { addr, response } => {
                self.handle_remove_rpki_cache(addr, response).await;
            }
            MgmtOp::GetRpkiCaches { response } => {
                self.handle_get_rpki_caches(response).await;
            }
            MgmtOp::GetRpkiValidation {
                prefix,
                origin_as,
                response,
            } => {
                self.handle_get_rpki_validation(prefix, origin_as, response);
            }
            MgmtOp::GetConfig { response } => {
                let _ = response.send(Ok(ConfigSnapshot::new(block_text(&self.config_body))));
            }
            MgmtOp::ApplyConfig { change, response } => {
                let result = self.handle_apply_config(change).await;
                let _ = response.send(result);
            }
            // Handled by the server loop, which exits after it.
            MgmtOp::Shutdown { response } => {
                let _ = response.send(Ok(()));
            }
        }
    }

    /// Replace the whole config if the running config still has the expected
    /// hash. Returns the running config's hash.
    async fn handle_apply_config(&mut self, change: ConfigChange) -> Result<String, Error> {
        let current = config_hash(&block_text(&self.config_body));
        if let Some(expected) = change.expected_hash {
            if expected != current {
                return Err(Error::Conflict(format!(
                    "expected hash {}, running config has {}",
                    expected, current
                )));
            }
        }
        let invalid = |e: String| Error::InvalidArgument(format!("failed to parse config: {}", e));
        let root = parse(&change.text).map_err(|e| invalid(e.to_string()))?;
        let body = root
            .bgp()
            .cloned()
            .ok_or_else(|| invalid("missing 'service bgp' block".to_string()))?;
        if change.check_only {
            check_body(self, &body)?;
            return Ok(current);
        }
        commit_config(self, body).await?;
        Ok(config_hash(&block_text(&self.config_body)))
    }

    async fn handle_add_routes(&mut self, routes: Vec<(RouteKey, PathAttrs)>) -> Result<(), Error> {
        let identifier = self.config.bgp_ls.instance_id;
        let mut ip_entries = Vec::new();
        let mut ls_entries = Vec::new();
        for (key, attrs) in routes {
            match key {
                RouteKey::Prefix(prefix) => {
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
            }
        }
        save_originates(self, ip_entries, ls_entries).await
    }

    async fn handle_remove_route(&mut self, key: RouteKey) -> Result<(), Error> {
        info!(?key, "removing route via request");
        let key = match key {
            RouteKey::LinkState(nlri) => {
                match canonical_ls_nlri(&nlri, self.config.bgp_ls.instance_id) {
                    Ok(canonical) => RouteKey::LinkState(Box::new(canonical)),
                    Err(_) => RouteKey::LinkState(nlri),
                }
            }
            key => key,
        };
        if remove_originate(self, &key).await? {
            return Ok(());
        }
        let delta = self.rib.remove_local_route(&key);
        self.apply_delta(delta).await;
        Ok(())
    }

    fn get_routes(&self, table: Table, afi_safi: Option<AfiSafi>) -> Result<Vec<Route>, Error> {
        match table {
            Table::Loc => Ok(self.rib.loc().get_routes(afi_safi)),
            Table::AdjIn(peer_ip) => self.get_adj_rib_in(peer_ip, afi_safi),
            Table::AdjOut(peer_ip) => self.get_adj_rib_out(peer_ip, afi_safi),
        }
    }

    pub(super) fn adj_rib_in_count(&self, peer_ip: IpAddr) -> u64 {
        self.rib.adj_in(peer_ip).len() as u64
    }

    fn get_adj_rib_in(
        &self,
        peer_addr: IpAddr,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Vec<Route>, Error> {
        let peer_info = self
            .peers
            .get(&peer_addr)
            .ok_or(Error::PeerNotFound(peer_addr))?;

        if peer_info.established_conn().is_none() {
            return Err(Error::PeerNotEstablished(peer_addr));
        }

        Ok(self.rib.adj_in(peer_addr).get_routes(afi_safi))
    }

    fn get_adj_rib_out(
        &self,
        peer_addr: IpAddr,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Vec<Route>, Error> {
        if !self.peers.contains_key(&peer_addr) {
            return Err(Error::PeerNotFound(peer_addr));
        }
        Ok(self
            .rib
            .adj_out(peer_addr)
            .map(|adj_rib_out| adj_rib_out.get_routes(afi_safi))
            .unwrap_or_default())
    }

    async fn handle_add_bmp_server(
        &mut self,
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        if self.bmp_tasks.contains_key(&addr) {
            let _ = response.send(Err(Error::AlreadyExists(format!(
                "BMP server {} already exists",
                addr
            ))));
            return;
        }
        let bmp = BmpConfig {
            addr: addr.to_string(),
            statistics_timeout,
        };
        let block = BgpStmt::BmpServer(bmp_block_from_config(&bmp));
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, block);
        let _ = response.send(change_config(self, edit).await);
    }

    async fn handle_remove_bmp_server(
        &mut self,
        addr: SocketAddr,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        if !self.bmp_tasks.contains_key(&addr) {
            let _ = response.send(Err(Error::NotFound(format!(
                "BMP server not found: {}",
                addr
            ))));
            return;
        }
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(&mut body.items, |stmt| {
                matches!(stmt, BgpStmt::BmpServer(bmp)
                    if bmp.addr.parse::<SocketAddr>().ok() == Some(addr))
            });
        };
        let _ = response.send(change_config(self, edit).await);
    }

    fn handle_get_bmp_servers(&self, response: oneshot::Sender<Result<Vec<String>, Error>>) {
        let addrs: Vec<String> = self.bmp_tasks.keys().map(|a| a.to_string()).collect();
        let _ = response.send(Ok(addrs));
    }

    pub(super) fn handle_get_bmp_statistics(&self, response: oneshot::Sender<Vec<BmpPeerStats>>) {
        let mut stats = Vec::new();

        for (peer_ip, peer_info) in self.get_established_peers() {
            let Some(conn) = peer_info.established_conn() else {
                continue;
            };
            let Some(asn) = conn.asn else {
                continue;
            };
            let Some(bgp_id) = conn.bgp_id else {
                continue;
            };

            stats.push(BmpPeerStats {
                peer_ip,
                peer_as: asn,
                peer_bgp_id: bgp_id,
                adj_rib_in_count: self.adj_rib_in_count(peer_ip),
            });
        }

        let _ = response.send(stats);
    }

    async fn handle_add_rpki_cache(
        &mut self,
        config: RpkiCacheConfig,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        let addr: SocketAddr = match config.addr.parse() {
            Ok(a) => a,
            Err(e) => {
                let _ = response.send(Err(Error::InvalidArgument(format!(
                    "invalid RPKI cache address '{}': {}",
                    config.addr, e
                ))));
                return;
            }
        };
        if self
            .config
            .rpki_caches
            .iter()
            .any(|c| c.addr.parse::<SocketAddr>().ok() == Some(addr))
        {
            let _ = response.send(Err(Error::AlreadyExists(format!(
                "RPKI cache {} already exists",
                addr
            ))));
            return;
        }
        let block = BgpStmt::RpkiCache(rpki_block_from_config(&config));
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, block);
        let _ = response.send(change_config(self, edit).await);
    }

    async fn handle_remove_rpki_cache(
        &mut self,
        addr: SocketAddr,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        let exists = self
            .config
            .rpki_caches
            .iter()
            .any(|cache| cache.addr.parse::<SocketAddr>().ok() == Some(addr));
        if !exists {
            let _ = response.send(Err(Error::NotFound(format!(
                "RPKI cache {} not found",
                addr
            ))));
            return;
        }
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(&mut body.items, |stmt| {
                matches!(stmt, BgpStmt::RpkiCache(rpki)
                    if rpki.addr.parse::<SocketAddr>().ok() == Some(addr))
            });
        };
        let _ = response.send(change_config(self, edit).await);
    }

    async fn handle_get_rpki_caches(
        &self,
        response: oneshot::Sender<Result<(Vec<RpkiCacheState>, usize), Error>>,
    ) {
        let vrp_table_len = self.vrp_table.len();

        let Some(rpki_op_tx) = &self.rpki_op_tx else {
            let _ = response.send(Ok((vec![], vrp_table_len)));
            return;
        };

        let (state_tx, state_rx) = oneshot::channel();
        if rpki_op_tx
            .send(RpkiOp::GetState { response: state_tx })
            .is_err()
        {
            let _ = response.send(Ok((vec![], vrp_table_len)));
            return;
        }

        match state_rx.await {
            Ok(state) => {
                let _ = response.send(Ok((state.caches, vrp_table_len)));
            }
            Err(_) => {
                let _ = response.send(Ok((vec![], vrp_table_len)));
            }
        }
    }

    fn handle_get_rpki_validation(
        &self,
        prefix: IpNetwork,
        origin_as: u32,
        response: oneshot::Sender<Result<(RpkiValidation, Vec<Vrp>), Error>>,
    ) {
        let validation = self.vrp_table.validate(prefix, origin_as);
        let covering = self.vrp_table.covering_vrps(prefix);
        let _ = response.send(Ok((validation, covering)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::BgpState;
    use crate::bgp::server::test_helpers::{announce, make_established, make_server, peer_ip};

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
            let (tx, rx) = oneshot::channel();
            server.handle_add_rpki_cache(config.clone(), tx).await;
            assert_eq!(rx.await.unwrap(), expected);
            assert_eq!(server.config.rpki_caches.len(), 1);
        }
        for expected in [
            Ok(()),
            Err(Error::NotFound(format!("RPKI cache {addr} not found"))),
        ] {
            let (tx, rx) = oneshot::channel();
            server.handle_remove_rpki_cache(addr, tx).await;
            assert_eq!(rx.await.unwrap(), expected);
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
            let (tx, rx) = oneshot::channel();
            server.handle_add_bmp_server(addr, None, tx).await;
            assert_eq!(rx.await.unwrap(), expected);
            assert_eq!(server.bmp_tasks.len(), 1);
        }
        for expected in [
            Ok(()),
            Err(Error::NotFound(format!("BMP server not found: {addr}"))),
        ] {
            let (tx, rx) = oneshot::channel();
            server.handle_remove_bmp_server(addr, tx).await;
            assert_eq!(rx.await.unwrap(), expected);
            assert_eq!(server.bmp_tasks.len(), 0);
        }
    }

    #[tokio::test]
    async fn test_get_routes() {
        let (mut server, _dir, _peer_op_rx) = make_established();
        server
            .handle_peer_update(peer_ip(), vec![announce("10.1.0.0/24")])
            .await;
        let unknown: IpAddr = "10.0.0.9".parse().unwrap();

        // (session state, table, number of routes)
        let cases = [
            (BgpState::Established, Table::AdjIn(peer_ip()), Ok(1)),
            (BgpState::Established, Table::AdjOut(peer_ip()), Ok(0)),
            (
                BgpState::Established,
                Table::AdjIn(unknown),
                Err(Error::PeerNotFound(unknown)),
            ),
            (
                BgpState::Established,
                Table::AdjOut(unknown),
                Err(Error::PeerNotFound(unknown)),
            ),
            (
                BgpState::Idle,
                Table::AdjIn(peer_ip()),
                Err(Error::PeerNotEstablished(peer_ip())),
            ),
            (BgpState::Idle, Table::AdjOut(peer_ip()), Ok(0)),
        ];
        for (state, table, expected) in cases {
            server.peers.get_mut(&peer_ip()).unwrap().conn.state = state;
            let count = server.get_routes(table, None).map(|routes| routes.len());
            assert_eq!(count, expected, "{state:?} {table:?}");
        }
    }
}
