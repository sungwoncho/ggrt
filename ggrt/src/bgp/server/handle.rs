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

//! `Server`: the in-process handle to a running BGP server. The gRPC
//! service is a thin layer over it.

use super::config_task::ConfigOp;
use super::ops_mgmt::{MgmtOp, PolicyInfoResponse};
use super::read::{ReadOp, RouteReader};
use super::{BgpServer, GetPeerResponse, GetPeersResponse, PolicyDirection, ResetType, Table};
use crate::bgp::policy::DefinedSetType;
use crate::bgp::rpki::manager::RpkiCacheState;
use crate::bgp::rpki::vrp::{RpkiValidation, Vrp};
use crate::bgp::table::{PathAttrs, Route, RouteKey};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{
    ActionsConfig, BgpConfig, DefinedSetConfig, PeerConfig, RpkiCacheConfig, StatementConfig,
};
use crate::conf::fs::{ConfigChange, ConfigSnapshot};
use crate::net::IpNetwork;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, UnboundedReceiverStream};

/// Routes read ahead of a stream's caller.
const STREAM_BUFFER: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    PeerNotFound(IpAddr),
    PeerExists(IpAddr),
    PeerNotEstablished(IpAddr),
    /// A named object (policy, defined set, BMP server, RPKI cache, ...)
    /// does not exist.
    NotFound(String),
    AlreadyExists(String),
    /// The request is malformed or fails validation.
    InvalidArgument(String),
    /// The request is valid but the server's state doesn't allow it.
    FailedPrecondition(String),
    /// The running config doesn't have the hash the caller expected.
    Conflict(String),
    /// The config passed to `start` (or read from ggrt.conf) is invalid.
    InvalidConfig(String),
    /// The BGP listener could not bind to the listen address.
    Bind(String, io::ErrorKind),
    Internal(String),
    /// The server is not running.
    Stopped,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::PeerNotFound(addr) => write!(f, "peer {} not found", addr),
            Error::PeerExists(addr) => write!(f, "peer {} already exists", addr),
            Error::PeerNotEstablished(addr) => write!(f, "peer {} not in Established state", addr),
            Error::NotFound(msg)
            | Error::AlreadyExists(msg)
            | Error::InvalidArgument(msg)
            | Error::FailedPrecondition(msg)
            | Error::Internal(msg) => write!(f, "{}", msg),
            Error::InvalidConfig(msg) => write!(f, "invalid config: {}", msg),
            Error::Bind(addr, kind) => write!(f, "failed to bind {}: {}", addr, kind),
            Error::Conflict(msg) => write!(f, "config changed: {}", msg),
            Error::Stopped => write!(f, "BGP server is not running"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub listen_addr: IpAddr,
    pub listen_port: u16,
    pub num_routes: u64,
    pub num_paths: u64,
}

/// Handle to a running BGP server. Cheap to clone. Calls fail with
/// `Error::Stopped` once the server is gone.
#[derive(Clone)]
pub struct Server {
    mgmt_op_tx: mpsc::Sender<MgmtOp>,
    config_op_tx: mpsc::Sender<ConfigOp>,
    read_op_tx: mpsc::Sender<ReadOp>,
}

/// Send the reader's routes until the end, an error, or until the receiver is
/// gone.
async fn stream_routes(mut reader: RouteReader, tx: mpsc::Sender<Result<Route, Error>>) {
    loop {
        let step = match reader.next_step().await {
            Ok(Some(step)) => step,
            Ok(None) => return,
            Err(err) => {
                let _ = tx.send(Err(err)).await;
                return;
            }
        };
        for route in step {
            if tx.send(Ok(route)).await.is_err() {
                return;
            }
        }
    }
}

impl Server {
    /// Start a BGP server from `config` on the current tokio runtime and a
    /// thread of its own. Nothing is read from or written to disk. Returns once
    /// the listener is bound.
    pub async fn start(config: BgpConfig) -> Result<Server, Error> {
        BgpServer::from_config(config)?.start().await
    }

    pub(crate) fn new(
        mgmt_op_tx: mpsc::Sender<MgmtOp>,
        config_op_tx: mpsc::Sender<ConfigOp>,
        read_op_tx: mpsc::Sender<ReadOp>,
    ) -> Self {
        Self {
            mgmt_op_tx,
            config_op_tx,
            read_op_tx,
        }
    }

    /// Send Cease to all peers and stop the server. Returns once peer tasks
    /// have exited and a config write has finished (or a timeout passed). The
    /// call that made the change fails with `Error::Stopped`, but the change may
    /// be saved. Calls on any handle fail with `Error::Stopped` afterwards.
    pub async fn shutdown(&self) -> Result<(), Error> {
        self.request(&self.mgmt_op_tx, |response| MgmtOp::Shutdown { response })
            .await
    }

    /// Wait until the server is gone, also if it panicked.
    pub async fn stopped(&self) {
        self.mgmt_op_tx.closed().await;
    }

    /// Send an op and wait for the server's reply.
    async fn request<Op, T>(
        &self,
        op_tx: &mpsc::Sender<Op>,
        op: impl FnOnce(oneshot::Sender<Result<T, Error>>) -> Op,
    ) -> Result<T, Error> {
        let (tx, rx) = oneshot::channel();
        op_tx.send(op(tx)).await.map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)?
    }

    async fn send(&self, op: MgmtOp) -> Result<(), Error> {
        self.mgmt_op_tx.send(op).await.map_err(|_| Error::Stopped)
    }

    /// Add a peer and start its session.
    pub async fn add_peer(&self, config: PeerConfig) -> Result<(), Error> {
        let addr = config
            .ip()
            .ok_or_else(|| Error::InvalidArgument("peer has no address".to_string()))?;
        self.request(&self.config_op_tx, |response| ConfigOp::AddPeer {
            addr,
            config,
            response,
        })
        .await
    }

    pub async fn remove_peer(&self, addr: IpAddr) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::RemovePeer {
            addr,
            response,
        })
        .await
    }

    pub async fn disable_peer(&self, addr: IpAddr) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::DisablePeer {
            addr,
            response,
        })
        .await
    }

    pub async fn enable_peer(&self, addr: IpAddr) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::EnablePeer {
            addr,
            response,
        })
        .await
    }

    /// Reset a peer. `afi` / `safi` narrow a soft reset to some families.
    pub async fn reset_peer(
        &self,
        addr: IpAddr,
        reset_type: ResetType,
        afi: Option<Afi>,
        safi: Option<Safi>,
    ) -> Result<(), Error> {
        self.request(&self.mgmt_op_tx, |response| MgmtOp::ResetPeer {
            addr,
            reset_type,
            afi,
            safi,
            response,
        })
        .await
    }

    pub async fn set_peer_graceful_shutdown(
        &self,
        addr: IpAddr,
        enabled: bool,
    ) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| {
            ConfigOp::SetPeerGracefulShutdown {
                addr,
                enabled,
                response,
            }
        })
        .await
    }

    pub async fn peers(&self) -> Result<Vec<GetPeersResponse>, Error> {
        self.request(&self.mgmt_op_tx, |response| MgmtOp::GetPeers { response })
            .await
    }

    pub async fn peers_stream(&self) -> Result<UnboundedReceiverStream<GetPeersResponse>, Error> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.send(MgmtOp::GetPeersStream { tx }).await?;
        Ok(UnboundedReceiverStream::new(rx))
    }

    pub async fn peer(&self, addr: IpAddr) -> Result<GetPeerResponse, Error> {
        self.request(&self.mgmt_op_tx, |response| MgmtOp::GetPeer {
            addr,
            response,
        })
        .await
    }

    /// Originate a route, replacing any we originate for the same key. It is
    /// saved to the config as an `originate` or `originate-ls` entry. A
    /// BGP-LS NLRI gets the configured instance-id as its Identifier. An IPv6
    /// prefix needs an IPv6 next hop, or 0.0.0.0 for our own address.
    pub async fn add_route(&self, key: RouteKey, attrs: PathAttrs) -> Result<(), Error> {
        self.add_routes(vec![(key, attrs)]).await
    }

    /// Originate several routes. They are saved to the config in one change:
    /// if it fails, none of them is added.
    pub async fn add_routes(&self, routes: Vec<(RouteKey, PathAttrs)>) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::AddRoutes {
            routes,
            response,
        })
        .await
    }

    /// Stop originating a route and remove its `originate` or
    /// `originate-ls` entry from the config.
    pub async fn remove_route(&self, key: RouteKey) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::RemoveRoute {
            key: Box::new(key),
            response,
        })
        .await
    }

    /// Routes in `table`, optionally only one address family. Not a snapshot:
    /// a route that changes during the call may be listed as it was before or
    /// after, or be missing if it is withdrawn. Fails if the session of a peer's
    /// table ends during the call.
    pub async fn routes(
        &self,
        table: Table,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Vec<Route>, Error> {
        let mut reader = RouteReader::open(self.read_op_tx.clone(), table, afi_safi).await?;
        let mut routes = Vec::new();
        while let Some(step) = reader.next_step().await? {
            routes.extend(step);
        }
        Ok(routes)
    }

    /// Like `routes`, one route at a time, read as the caller takes them. The
    /// stream is empty if the query fails at the start (e.g. unknown peer), and
    /// ends with an error if it fails later.
    pub async fn routes_stream(
        &self,
        table: Table,
        afi_safi: Option<AfiSafi>,
    ) -> Result<ReceiverStream<Result<Route, Error>>, Error> {
        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        match RouteReader::open(self.read_op_tx.clone(), table, afi_safi).await {
            Ok(reader) => {
                tokio::spawn(stream_routes(reader, tx));
            }
            Err(Error::Stopped) => return Err(Error::Stopped),
            Err(_) => {}
        }
        Ok(ReceiverStream::new(rx))
    }

    pub async fn server_info(&self) -> Result<ServerInfo, Error> {
        let (listen_addr, listen_port, num_routes, num_paths) = self
            .request(&self.mgmt_op_tx, |response| MgmtOp::GetServerInfo {
                response,
            })
            .await?;
        Ok(ServerInfo {
            listen_addr,
            listen_port,
            num_routes,
            num_paths,
        })
    }

    pub async fn add_bmp_server(
        &self,
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
    ) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::AddBmpServer {
            addr,
            statistics_timeout,
            response,
        })
        .await
    }

    pub async fn remove_bmp_server(&self, addr: SocketAddr) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::RemoveBmpServer {
            addr,
            response,
        })
        .await
    }

    pub async fn bmp_servers(&self) -> Result<Vec<String>, Error> {
        self.request(&self.mgmt_op_tx, |response| MgmtOp::GetBmpServers {
            response,
        })
        .await
    }

    pub async fn add_defined_set(&self, set: DefinedSetConfig) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::AddDefinedSet {
            set,
            response,
        })
        .await
    }

    pub async fn remove_defined_set(
        &self,
        set_type: DefinedSetType,
        name: String,
    ) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::RemoveDefinedSet {
            set_type,
            name,
            response,
        })
        .await
    }

    /// Defined sets, optionally filtered by type and name.
    pub async fn defined_sets(
        &self,
        set_type: Option<DefinedSetType>,
        name: Option<String>,
    ) -> Result<Vec<DefinedSetConfig>, Error> {
        self.request(&self.mgmt_op_tx, |response| MgmtOp::ListDefinedSets {
            set_type,
            name,
            response,
        })
        .await
    }

    /// Add a policy, or replace the one named `name`. `default_action` applies
    /// to the routes that no statement accepted or rejected.
    pub async fn add_policy(
        &self,
        name: String,
        statements: Vec<StatementConfig>,
        default_action: Option<ActionsConfig>,
    ) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::AddPolicy {
            name,
            statements,
            default_action,
            response,
        })
        .await
    }

    pub async fn remove_policy(&self, name: String) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::RemovePolicy {
            name,
            response,
        })
        .await
    }

    /// Policies, optionally only the one named `name`.
    pub async fn policies(&self, name: Option<String>) -> Result<Vec<PolicyInfoResponse>, Error> {
        self.request(&self.mgmt_op_tx, |response| MgmtOp::ListPolicies {
            name,
            response,
        })
        .await
    }

    pub async fn set_policy_assignment(
        &self,
        peer_addr: IpAddr,
        family: AfiSafi,
        direction: PolicyDirection,
        policy_names: Vec<String>,
    ) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| {
            ConfigOp::SetPolicyAssignment {
                peer_addr,
                family,
                direction,
                policy_names,
                response,
            }
        })
        .await
    }

    pub async fn add_rpki_cache(&self, config: RpkiCacheConfig) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::AddRpkiCache {
            config,
            response,
        })
        .await
    }

    pub async fn remove_rpki_cache(&self, addr: SocketAddr) -> Result<(), Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::RemoveRpkiCache {
            addr,
            response,
        })
        .await
    }

    /// RPKI caches and the total VRP count across them.
    pub async fn rpki_caches(&self) -> Result<(Vec<RpkiCacheState>, usize), Error> {
        self.request(&self.mgmt_op_tx, |response| MgmtOp::GetRpkiCaches {
            response,
        })
        .await
    }

    /// Origin validation for `prefix` from `origin_as`, with the covering VRPs.
    pub async fn rpki_validation(
        &self,
        prefix: IpNetwork,
        origin_as: u32,
    ) -> Result<(RpkiValidation, Vec<Vrp>), Error> {
        self.request(&self.mgmt_op_tx, |response| MgmtOp::GetRpkiValidation {
            prefix,
            origin_as,
            response,
        })
        .await
    }

    /// The running config as `service bgp { ... }` text, with its hash.
    pub async fn config(&self) -> Result<ConfigSnapshot, Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::GetConfig {
            response,
        })
        .await
    }

    /// Replace the whole config, or only check the new one. Fails with
    /// `Error::Conflict` if the running config doesn't have the expected hash.
    /// Returns the running config's hash.
    pub async fn apply_config(&self, change: ConfigChange) -> Result<String, Error> {
        self.request(&self.config_op_tx, |response| ConfigOp::ApplyConfig {
            change,
            response,
        })
        .await
    }
}
