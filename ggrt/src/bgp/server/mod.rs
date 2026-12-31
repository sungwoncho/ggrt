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

mod bmp;
pub(crate) mod config;
mod config_task;
mod handle;
mod krib;
pub(crate) mod metrics;
mod peer;
mod peer_info;
mod restart;
mod rpki;
mod timers;
pub use crate::conf::fs::{ConfigChange, ConfigSnapshot};
pub(crate) use bmp::bmp_route_format;
pub use bmp::{BmpOp, BmpPeerIdentity, BmpPeerStats, BmpTaskInfo};
pub use config::build_telemetry_sink;
use config::{originated_routes, ValidatedConfig};
use config_task::{ConfigOp, ConfigTask};
pub use handle::{Error, Server, ServerInfo};
pub use peer_info::{
    AdminState, ConnectionInfo, ConnectionState, LastSession, LocalNextHops, PeerInfo,
};
pub use timers::PeerEventTimers;
pub(crate) mod ops;
pub(crate) mod ops_mgmt;
mod ops_mgmt_peer;
mod ops_mgmt_policy;
pub(crate) mod ops_peer;
mod ops_stale;
mod ops_update;
pub(crate) mod prometheus;
pub(crate) mod propagate;

use crate::bgp::log::{error, info, warn};
use crate::bgp::peer::{BgpState, PeerStatistics};
use crate::bgp::policy::{Policy, PolicyContext};
use crate::bgp::rpki::manager::{RpkiEvent, RpkiOp};
use crate::bgp::rpki::vrp::VrpTable;
use crate::bgp::table::rib_loc::LocRibConfig;
use crate::bgp::table::{PathAttrs, Rib, RouteKey};
use crate::bgp::wire::msg_notification::CeaseSubcode;
use crate::bgp::wire::msg_update::NextHopAddr;
use crate::channel::{BoundedChannel, UnboundedChannel};
use crate::conf::bgp::{Asn, BgpConfig, PeerConfig, PrometheusConfig};
use crate::conf::fs::read_service_block;
use crate::conf::lang::parse;
use crate::consts::CONN_ACCEPT_RETRY_DELAY_MS;
use crate::krib::{
    start as start_krib, KernelError, KribClient, RouteInstall, RouteProtocol, SystemKernel,
};
use crate::net::{bind_listener_socket, IpNetwork, LISTEN_BACKLOG};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::net::{set_outgoing_ttl, TTL_MAX};
use crate::telemetry::Telemetry;
use crate::thread::TaskThread;
use krib::{wait_until, Krib};
use ops::ServerOp;
use ops_mgmt::MgmtOp;
use ops_peer::PeerEvent;
use ops_update::validate_origin;
use peer::{PeerStop, PeerStopKind};
use restart::RestartManager;
use std::collections::{HashMap, HashSet};
use std::io;
use std::mem;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::os::fd::AsFd;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, Instant};

/// Parse a CIDR prefix and forwarding next-hop address into runtime types.
pub(crate) fn parse_prefix_and_nexthop(
    prefix_str: &str,
    nh_str: &str,
) -> Result<(IpNetwork, NextHopAddr), String> {
    let prefix = IpNetwork::from_str(prefix_str)
        .map_err(|err| format!("invalid prefix '{}': {}", prefix_str, err))?;
    let nh_addr: IpAddr = nh_str
        .parse()
        .map_err(|_| format!("invalid nexthop '{}'", nh_str))?;
    let nh = match nh_addr {
        IpAddr::V4(v4) => NextHopAddr::Ipv4(v4),
        IpAddr::V6(v6) => NextHopAddr::Ipv6(v6),
    };
    check_originated_nh(&prefix, &nh)?;
    Ok((prefix, nh))
}

/// Check that a route we originate can have this next hop. IPv6 routes need an
/// IPv6 one (RFC 2545 Section 3). 0.0.0.0 is our own address in either family.
fn check_originated_nh(prefix: &IpNetwork, nh: &NextHopAddr) -> Result<(), String> {
    match (prefix, nh) {
        (IpNetwork::V6(_), NextHopAddr::Ipv4(addr)) if !addr.is_unspecified() => Err(format!(
            "IPv6 prefix '{}' needs an IPv6 nexthop, not '{}'",
            prefix, nh
        )),
        _ => Ok(()),
    }
}

/// Reset type for peer reset operations
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ResetType {
    SoftIn,  // Send ROUTE_REFRESH to peer
    SoftOut, // Resend our routes
    Soft,    // Both
    Hard,    // Send CEASE/ADMINISTRATIVE_RESET and reconnect
}

/// Which RIB to read routes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    Loc,
    AdjIn(IpAddr),
    AdjOut(IpAddr),
}

#[derive(Debug, Clone)]
pub struct GetPeersResponse {
    pub name: String,
    pub addr: String,
    pub asn: Option<Asn>,
    pub state: BgpState,
    pub admin_state: AdminState,
    pub import_policies: Vec<String>,
    pub export_policies: Vec<String>,
    /// When the session reached Established.
    pub established_at: Option<SystemTime>,
}

#[derive(Debug, Clone)]
pub struct GetPeerResponse {
    pub name: String,
    pub addr: String,
    pub asn: Option<Asn>,
    pub state: BgpState,
    pub admin_state: AdminState,
    pub import_policies: Vec<String>,
    pub export_policies: Vec<String>,
    /// When the session reached Established.
    pub established_at: Option<SystemTime>,
    pub statistics: PeerStatistics,
    pub config: PeerConfig,
}

/// Policy direction (import or export)
#[derive(Debug, Clone, Copy)]
pub enum PolicyDirection {
    Import,
    Export,
}

pub struct BgpServer {
    pub(crate) peers: HashMap<IpAddr, PeerInfo>,
    /// BGP's RIB: every Adj-RIB-In, the Loc-RIB and every Adj-RIB-Out.
    pub(crate) rib: Rib,
    pub config: BgpConfig,
    pub(crate) policy_ctx: PolicyContext,
    local_bgp_id: u32,
    pub(crate) local_addr: IpAddr,
    pub(crate) local_port: u16,
    mgmt_ops: BoundedChannel<MgmtOp>,
    /// To the config task, which runs as long as the server exists.
    config_op_tx: mpsc::Sender<ConfigOp>,
    server_ops: UnboundedChannel<ServerOp>,
    peer_events: UnboundedChannel<PeerEvent>,
    rpki_events: UnboundedChannel<RpkiEvent>,
    /// Number of the last peer task spawned.
    last_peer_task_num: u64,
    pub(crate) bmp_tasks: HashMap<SocketAddr, BmpTaskInfo>,
    /// Channel to send operations to the RtrManager (RPKI).
    pub(crate) rpki_op_tx: Option<mpsc::UnboundedSender<RpkiOp>>,
    /// RPKI VRP table for origin validation (RFC 6811).
    pub(crate) vrp_table: VrpTable,
    /// Raw fd of the listener socket, stored for TCP MD5 setup on new peers
    pub(crate) listener_fd: Option<i32>,
    /// The listener, to empty its accept queue without waiting
    listener: Option<StdTcpListener>,
    /// Peers with a TCP MD5 key on the listener
    listener_md5_peers: HashSet<IpAddr>,
    /// This server's telemetry. Hot reload swaps the sink through it.
    pub telemetry: Telemetry,
    /// Prometheus scrape listener: its config and task.
    pub(crate) prometheus_listener: Option<(PrometheusConfig, JoinHandle<()>)>,
    /// The krib client, and what krib sent us.
    krib: Krib,
    restart_mgr: RestartManager,
}

/// The `service` block this daemon owns in ggrt.conf.
pub(crate) const SERVICE_KIND: &str = "bgp";

/// How many management ops can wait before the sender waits.
const MGMT_OP_QUEUE_SIZE: usize = 100;

/// How many config ops can wait before the sender waits.
const CONFIG_OP_QUEUE_SIZE: usize = 100;

/// How often the server emits periodic metrics.
const METRICS_INTERVAL: Duration = Duration::from_secs(60);

/// How long shutdown waits for peer tasks to send Cease and exit.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

impl BgpServer {
    /// Read the `service bgp` block of `ggrt.conf` at `config_path`, then
    /// construct the server. Other blocks are not parsed. Every config
    /// change is saved to `config_path`. Fails outside a tokio runtime.
    pub fn new(config_path: PathBuf) -> Result<Self, Error> {
        let invalid = |e: String| Error::InvalidConfig(format!("{}: {}", config_path.display(), e));
        let text = read_service_block(&config_path, SERVICE_KIND)
            .map_err(|e| invalid(e.to_string()))?
            .ok_or_else(|| invalid("missing 'service bgp' block".to_string()))?;
        let root = parse(&text).map_err(|e| invalid(e.to_string()))?;
        let body = root
            .bgp()
            .cloned()
            .ok_or_else(|| invalid("missing 'service bgp' block".to_string()))?;
        let running = ValidatedConfig::new(body).map_err(invalid)?;
        Self::build(running, Some(config_path))
    }

    /// Construct the server from a config value. Nothing is read from or
    /// written to disk: config changes apply in memory. Fails outside a tokio
    /// runtime.
    pub fn from_config(mut config: BgpConfig) -> Result<Self, Error> {
        for peer in &mut config.peers {
            peer.fill_name();
        }
        let body = config.to_bgp_service_body().map_err(Error::InvalidConfig)?;
        let running = ValidatedConfig::new(body).map_err(Error::InvalidConfig)?;
        Self::build(running, None)
    }

    /// Without a path, config changes stay in memory.
    fn build(running: ValidatedConfig, config_path: Option<PathBuf>) -> Result<Self, Error> {
        let runtime = Handle::try_current().map_err(|e| Error::Internal(e.to_string()))?;
        let config = running.config.clone();
        let policy_ctx = running.policy_ctx.clone();
        let local_bgp_id = u32::from(config.router_id);
        let sock_addr: SocketAddr = config.listen_addr.parse().map_err(|_| {
            Error::InvalidConfig(format!("invalid listen address {}", config.listen_addr))
        })?;
        let local_addr = sock_addr.ip();

        let telemetry = Telemetry::new(config.router_id.to_string());
        telemetry.set_sink(build_telemetry_sink(&config));

        let server_ops = UnboundedChannel::new();
        let (config_op_tx, config_op_rx) = mpsc::channel(CONFIG_OP_QUEUE_SIZE);
        let config_task = ConfigTask {
            path: config_path,
            running,
            server_op_tx: server_ops.tx.clone(),
            telemetry: telemetry.clone(),
        };
        runtime.spawn(config_task.run(config_op_rx));

        Ok(BgpServer {
            peers: HashMap::new(),
            rib: Rib::new(LocRibConfig {
                max_ls_entries: config.bgp_ls.max_ls_entries,
                prefer_current_path: config.prefer_current_path,
            }),
            config,
            policy_ctx,
            local_bgp_id,
            local_addr,
            local_port: sock_addr.port(),
            mgmt_ops: BoundedChannel::new(MGMT_OP_QUEUE_SIZE),
            config_op_tx,
            server_ops,
            peer_events: UnboundedChannel::new(),
            rpki_events: UnboundedChannel::new(),
            last_peer_task_num: 0,
            bmp_tasks: HashMap::new(),
            rpki_op_tx: None,
            vrp_table: VrpTable::new(),
            listener_fd: None,
            listener: None,
            listener_md5_peers: HashSet::new(),
            telemetry,
            prometheus_listener: None,
            krib: Krib::disconnected(),
            restart_mgr: RestartManager::new(),
        })
    }

    /// A handle for managing this server once it runs.
    pub fn handle(&self) -> Server {
        Server::new(self.mgmt_ops.tx.clone(), self.config_op_tx.clone())
    }

    /// Uses this krib. Without one, the server starts its own, which
    /// installs no routes.
    pub fn set_krib(&mut self, krib: KribClient) {
        self.krib.client = krib;
    }

    /// Resolve policies for a peer: user-configured first, then session-type fallback.
    /// RFC 8212: eBGP peers get reject-all fallback, iBGP peers get accept-all.
    pub(crate) fn resolve_policies(
        &self,
        policy_names: &[String],
        is_ebgp: bool,
    ) -> Vec<Arc<Policy>> {
        let mut policies = Vec::new();

        for name in policy_names {
            if let Some(policy) = self.policy_ctx.policies.get(name).cloned() {
                policies.push(policy);
            } else {
                error!(policy = name, "policy not found");
            }
        }

        let fallback = if is_ebgp {
            Policy::deny_all()
        } else {
            Policy::permit_all()
        };
        policies.push(Arc::new(fallback));

        policies
    }

    /// Run the server until the future is dropped. `ggbgpd` and tests use
    /// this; library code should use `start`.
    pub async fn run(mut self) -> Result<(), Error> {
        let listener = self.bind()?;
        self.init().await?;
        TaskThread::spawn(self.serve(listener)).wait().await;
        Ok(())
    }

    /// Bind the listener, start the configured peers and services, and spawn
    /// the server on its own thread. Its I/O, timers and peer tasks use the
    /// current tokio runtime. Returns once the listener is bound. The server
    /// stops on `Server::shutdown`, or when the last handle or the runtime is
    /// dropped.
    pub async fn start(mut self) -> Result<Server, Error> {
        let bgp = self.handle();
        let listener = self.bind()?;
        self.init().await?;
        // Swap out the server's own sender so only handles keep the
        // management channel open.
        let (unused_tx, _) = mpsc::channel(1);
        drop(mem::replace(&mut self.mgmt_ops.tx, unused_tx));
        tokio::spawn(TaskThread::spawn(self.serve(listener)).wait());
        Ok(bgp)
    }

    fn bind(&mut self) -> Result<TcpListener, Error> {
        info!(listen_addr = %self.config.listen_addr, "BGP server starting");

        let listen_addr = self.config.listen_addr.clone();
        let bind_error = |e: io::Error| Error::Bind(listen_addr.clone(), e.kind());
        let socket = bind_listener_socket(SocketAddr::new(self.local_addr, self.local_port))
            .map_err(bind_error)?;

        // Set outgoing TTL=255 on the listener so SYN-ACKs are sent with TTL=255.
        // Remote peers that enforce GTSM by setting IP_MINTTL before connect() will
        // otherwise drop our SYN-ACK (which arrives with the OS default TTL of 64).
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        if let Err(e) = set_outgoing_ttl(socket.as_raw_fd(), TTL_MAX) {
            warn!(error = %e, "failed to set TTL=255 on listener");
        }

        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        self.setup_listener_tcp_md5(socket.as_raw_fd());

        // The kernel checks signatures only against keys set before a
        // connection's handshake, so listen last.
        let listener = socket.listen(LISTEN_BACKLOG).map_err(bind_error)?;
        self.local_port = listener
            .local_addr()
            .map_err(|e| Error::Internal(format!("listener address: {}", e)))?
            .port();
        let listener_fd = listener.as_fd().try_clone_to_owned().map_err(bind_error)?;
        self.listener = Some(StdTcpListener::from(listener_fd));
        Ok(listener)
    }

    /// Starts krib if we have none, and the configured peers and services.
    async fn init(&mut self) -> Result<(), Error> {
        if !self.krib.is_connected() {
            let krib_error = |e: KernelError| Error::Internal(format!("krib: {}", e));
            let kernel = SystemKernel::new().await.map_err(krib_error)?;
            self.krib.client = start_krib(kernel, RouteInstall::Off, self.telemetry.clone())
                .await
                .map_err(krib_error)?;
        }
        self.start_nh_tracking();
        self.start_deferral().await;
        self.init_configured_peers();
        self.init_configured_bmp_servers();
        self.init_configured_rpki_caches();
        self.init_configured_originate_routes();
        self.init_configured_prometheus();
        Ok(())
    }

    async fn serve(mut self, listener: TcpListener) {
        let mut listener = BgpListener::new(listener);

        // Periodic metrics (peer counts, uptime, RIB sizes, memory)
        let mut metrics_interval = tokio::time::interval(METRICS_INTERVAL);
        metrics_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            self.check_deferral();
            let pending_nh_deadline = self.krib.pending_nh_deadline();
            let deferral_deadline = self.deferral_deadline();
            tokio::select! {
                // Handle incoming BGP connections
                stream = listener.accept() => {
                    self.accept_peer(stream).await;
                }

                // Handle management requests. All handles gone means shut down.
                op = self.mgmt_ops.rx.recv() => match op {
                    Some(MgmtOp::Shutdown { response }) => {
                        self.shutdown().await;
                        let _ = response.send(Ok(()));
                        return;
                    }
                    Some(op) => self.handle_mgmt_op(op).await,
                    None => {
                        self.shutdown().await;
                        return;
                    }
                },

                Some(event) = self.peer_events.rx.recv() => {
                    self.handle_peer_event(event).await;
                }

                Some(event) = self.rpki_events.rx.recv() => {
                    self.handle_rpki_event(event).await;
                }

                Some(op) = self.server_ops.rx.recv() => {
                    self.handle_server_op(op).await;
                }

                Some(event) = self.krib.krib_event_rx.recv() => {
                    self.handle_krib_event(event).await;
                }

                now = wait_until(pending_nh_deadline) => self.expire_pending_nhs(now).await,

                // Checked at the top of the loop.
                _ = wait_until(deferral_deadline) => {}

                _ = metrics_interval.tick() => {
                    let snapshot = self.collect_metrics_snapshot();
                    self.emit_periodic_metrics(&snapshot);
                    tokio::spawn(metrics::emit_krib_metrics(
                        self.telemetry.clone(),
                        snapshot.krib,
                    ));
                    tokio::spawn(metrics::emit_message_counter_metrics(
                        self.telemetry.clone(),
                        snapshot.peers,
                    ));
                }
            }
        }
    }

    /// Close every session and wait until the Ceases are written, then remove
    /// our routes from krib unless it retains them, wait until a config write
    /// finishes, and stop all tasks.
    async fn shutdown(&mut self) {
        info!("BGP server shutting down");
        // Ends the config task, after a write that is running.
        self.server_ops.rx.close();
        while self.server_ops.rx.try_recv().is_ok() {}
        let stops: Vec<PeerStop> = self
            .peers
            .keys()
            .map(|peer_ip| PeerStop {
                peer_ip: *peer_ip,
                kind: PeerStopKind::Remove(CeaseSubcode::AdministrativeShutdown),
            })
            .collect();
        self.stop_peers(&stops, SHUTDOWN_TIMEOUT).await;

        // After the Ceases: a session may run over one of these routes.
        let retains_fib = tokio::time::timeout(SHUTDOWN_TIMEOUT, self.krib.retains_fib()).await;
        if retains_fib != Ok(Some(true)) {
            self.krib.remove_protocol(RouteProtocol::Bgp);
        }

        let peer_op_txs: Vec<_> = self
            .peers
            .drain()
            .map(|(_, peer)| peer.peer_op_tx)
            .collect();
        let peers_done = async {
            for peer_op_tx in &peer_op_txs {
                peer_op_tx.closed().await;
            }
        };
        let (peers_done, write_done) = tokio::join!(
            tokio::time::timeout(SHUTDOWN_TIMEOUT, peers_done),
            tokio::time::timeout(SHUTDOWN_TIMEOUT, self.config_op_tx.closed()),
        );
        if peers_done.is_err() {
            warn!("peer tasks did not stop within the shutdown timeout");
        }
        if write_done.is_err() {
            warn!("ggrt.conf was not written within the shutdown timeout");
        }

        self.bmp_tasks.clear();
        self.rpki_op_tx = None;
        if let Some((_, task)) = self.prometheus_listener.take() {
            task.abort();
        }
    }

    fn init_configured_originate_routes(&mut self) {
        let local_asn = self.config.asn;
        for (key, attrs) in originated_routes(&self.config) {
            let vrp_table = &self.vrp_table;
            match self.rib.add_local_route(key.clone(), attrs, |key, path| {
                validate_origin(vrp_table, local_asn, key, path)
            }) {
                Ok(_) => info!(?key, "originated static route"),
                Err(err) => warn!(?key, ?err, "loc-rib rejected static originate entry"),
            }
        }
    }

    /// Apply the change in originated routes from `old` to `new` to the
    /// Loc-RIB and propagate it. A changed entry replaces the route; an
    /// unchanged one is left alone.
    pub(crate) async fn reconfigure_originate_routes(&mut self, old: &BgpConfig, new: &BgpConfig) {
        let old_routes: HashMap<RouteKey, PathAttrs> = originated_routes(old).into_iter().collect();
        let new_routes = originated_routes(new);
        let new_keys: HashSet<&RouteKey> = new_routes.iter().map(|(key, _)| key).collect();

        for key in old_routes.keys() {
            if new_keys.contains(key) {
                continue;
            }
            let delta = self.rib.remove_local_route(key);
            self.apply_delta(delta).await;
            info!(?key, "withdrew configured originate");
        }

        let local_asn = self.config.asn;
        for (key, attrs) in new_routes {
            if old_routes.get(&key) == Some(&attrs) {
                continue;
            }
            let vrp_table = &self.vrp_table;
            match self.rib.add_local_route(key.clone(), attrs, |key, path| {
                validate_origin(vrp_table, local_asn, key, path)
            }) {
                Ok(delta) => {
                    self.apply_delta(delta).await;
                    info!(?key, "originated configured route");
                }
                Err(err) => warn!(?key, ?err, "loc-rib rejected configured originate"),
            }
        }
    }
}

/// The BGP port's listener. Failed accepts are logged and retried.
struct BgpListener {
    listener: TcpListener,
    /// When to accept again. Set from a failed accept until one succeeds.
    retry_at: Option<Instant>,
}

impl BgpListener {
    fn new(listener: TcpListener) -> Self {
        Self {
            listener,
            retry_at: None,
        }
    }

    /// The next connection. Cancel safe: a pending retry keeps its deadline.
    async fn accept(&mut self) -> TcpStream {
        loop {
            if let Some(retry_at) = self.retry_at {
                sleep_until(retry_at).await;
            }
            match self.listener.accept().await {
                Ok((stream, _)) => {
                    if self.retry_at.take().is_some() {
                        info!("accepting BGP connections again");
                    }
                    return stream;
                }
                Err(e) => {
                    if self.retry_at.is_none() {
                        warn!(error = %e, "failed to accept BGP connection; retrying");
                    }
                    self.retry_at = Some(Instant::now() + CONN_ACCEPT_RETRY_DELAY_MS);
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::config_task::ConfigOp;
    use super::ops_peer::PeerTaskId;
    use super::*;
    use crate::bgp::peer::{PeerCapabilities, PeerOp};
    use crate::bgp::table::{PendingRoute, RoutePath};
    use crate::bgp::test_helpers::create_test_path;
    use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
    use crate::conf::testutil::TempDir;
    use std::fs;
    use std::net::Ipv4Addr;
    use tokio::sync::oneshot;

    pub(crate) fn peer_info() -> PeerInfo {
        let (peer_op_tx, _peer_op_rx) = mpsc::unbounded_channel();
        PeerInfo::new(peer_task_id(), false, peer_op_tx)
    }

    /// The task of `peer_info()`.
    pub(crate) fn peer_task_id() -> PeerTaskId {
        PeerTaskId {
            peer_ip: peer_ip(),
            num: 1,
        }
    }

    /// Returns the server plus the TempDir guard. The caller must keep the
    /// guard alive for the test's lifetime; dropping it removes ggrt.conf.
    pub(crate) fn make_server() -> (BgpServer, TempDir) {
        let config = BgpConfig::new(Asn::new(65000).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ggrt.conf");
        fs::write(&path, config.to_conf_str().unwrap()).unwrap();
        let server = BgpServer::new(path).expect("valid config");
        (server, dir)
    }

    /// Send the config task an op, with the server handling what the task
    /// asks for.
    pub(crate) async fn change_config(
        server: &mut BgpServer,
        op: impl FnOnce(oneshot::Sender<Result<(), Error>>) -> ConfigOp,
    ) -> Result<(), Error> {
        let (tx, mut rx) = oneshot::channel();
        server.config_op_tx.send(op(tx)).await.unwrap();
        loop {
            tokio::select! {
                result = &mut rx => return result.unwrap(),
                Some(op) = server.server_ops.rx.recv() => server.handle_server_op(op).await,
            }
        }
    }

    pub(crate) fn peer_ip() -> IpAddr {
        "10.0.0.1".parse().unwrap()
    }

    /// `make_server` with an Established iBGP session to `peer_ip()`. Also
    /// returns what the server sends to the peer task.
    pub(crate) fn make_established() -> (BgpServer, TempDir, mpsc::UnboundedReceiver<PeerOp>) {
        let (mut server, dir) = make_server();
        let (peer_op_tx, peer_op_rx) = mpsc::unbounded_channel();
        let mut peer = PeerInfo::new(peer_task_id(), false, peer_op_tx);
        peer.conn.state = BgpState::Established;
        peer.conn.asn = Asn::new(65000);
        peer.conn.capabilities = Some(PeerCapabilities {
            multiprotocol: HashSet::from([ipv4_unicast()]),
            enhanced_route_refresh: true,
            ..Default::default()
        });
        peer.last_session = Some(LastSession {
            asn: Asn::new(65000).unwrap(),
            local_addr: None,
        });
        server.peers.insert(peer_ip(), peer);
        (server, dir, peer_op_rx)
    }

    pub(crate) fn ipv4_unicast() -> AfiSafi {
        AfiSafi::new(Afi::Ipv4, Safi::Unicast)
    }

    /// An announcement of `prefix` from `peer_ip()`.
    pub(crate) fn announce(prefix: &str) -> PendingRoute {
        let path = create_test_path(peer_ip(), Ipv4Addr::new(10, 0, 0, 1));
        PendingRoute::Announce(RoutePath {
            key: RouteKey::Prefix(prefix.parse().unwrap()),
            path,
        })
    }

    /// Prefixes in the Adj-RIB-In of `peer_ip()`, sorted.
    pub(crate) fn received_prefixes(server: &BgpServer) -> Vec<String> {
        let routes = server.rib.adj_in(peer_ip()).get_routes(None);
        let mut prefixes: Vec<String> = routes
            .iter()
            .map(|route| match &route.key {
                RouteKey::Prefix(prefix) => prefix.to_string(),
                RouteKey::LinkState(nlri) => format!("{nlri:?}"),
                RouteKey::Evpn(nlri) => nlri.to_string(),
            })
            .collect();
        prefixes.sort();
        prefixes
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::{make_established, make_server};
    use super::*;
    use crate::bgp::peer::PeerOp;
    use crate::bgp::policy::{Policy, DEFAULT_DENY_ALL, DEFAULT_PERMIT_ALL};
    use crate::krib::{IfaceIndex, IfaceInfo, KribChange, MemoryKernel, Nh, ProtocolRoute, Weight};
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use tokio::time::timeout;

    #[tokio::test]
    async fn test_from_config() {
        let valid = BgpConfig::new(Asn::new(65000).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());

        let mut bad_listen = valid.clone();
        bad_listen.listen_addr = "not-an-addr".to_string();

        let mut bad_peer = valid.clone();
        bad_peer.peers.push(PeerConfig {
            addr: Some(Ipv4Addr::new(10, 0, 0, 1).into()),
            rr_client: true,
            rs_client: true,
            ..Default::default()
        });

        let cases = [
            ("valid", valid, None),
            (
                "bad listen addr",
                bad_listen,
                Some("invalid listen address"),
            ),
            ("invalid peer", bad_peer, Some("peer 10.0.0.1")),
        ];
        for (name, config, want_err) in cases {
            match (BgpServer::from_config(config), want_err) {
                (Ok(_), None) => {}
                (Err(err), Some(want)) => {
                    assert!(err.to_string().contains(want), "{name}: {err}")
                }
                (Ok(_), Some(want)) => panic!("{name}: expected error containing {want:?}"),
                (Err(err), None) => panic!("{name}: unexpected error {err}"),
            }
        }
    }

    #[tokio::test]
    async fn test_resolve_policies() {
        struct TestCase {
            desc: &'static str,
            user_policies: Vec<&'static str>,
            is_ebgp: bool,
            expected_names: Vec<&'static str>,
        }

        let cases = vec![
            TestCase {
                desc: "eBGP with user policy -> user first, reject-all fallback",
                user_policies: vec!["my-export"],
                is_ebgp: true,
                expected_names: vec!["my-export", DEFAULT_DENY_ALL],
            },
            TestCase {
                desc: "eBGP no user policy -> reject-all only (RFC 8212)",
                user_policies: vec![],
                is_ebgp: true,
                expected_names: vec![DEFAULT_DENY_ALL],
            },
            TestCase {
                desc: "iBGP with user policy -> user first, accept-all fallback",
                user_policies: vec!["my-import"],
                is_ebgp: false,
                expected_names: vec!["my-import", DEFAULT_PERMIT_ALL],
            },
            TestCase {
                desc: "iBGP no user policy -> accept-all only",
                user_policies: vec![],
                is_ebgp: false,
                expected_names: vec![DEFAULT_PERMIT_ALL],
            },
        ];

        for tc in cases {
            let (mut server, _dir) = make_server();

            for name in &tc.user_policies {
                server
                    .policy_ctx
                    .policies
                    .insert(name.to_string(), Arc::new(Policy::new(name.to_string())));
            }

            let policy_names: Vec<String> =
                tc.user_policies.iter().map(|n| n.to_string()).collect();
            let resolved = server.resolve_policies(&policy_names, tc.is_ebgp);
            let names: Vec<&str> = resolved.iter().map(|p| p.name.as_str()).collect();
            assert_eq!(names, tc.expected_names, "failed: {}", tc.desc);
        }
    }

    #[tokio::test]
    async fn test_shutdown_keeps_kernel_routes_until_peers_stop() {
        let kernel = MemoryKernel::new();
        let iface_idx = IfaceIndex::new(2).unwrap();
        kernel.set_ifaces(vec![IfaceInfo {
            index: iface_idx,
            name: "eth0".to_string(),
            addrs: vec!["fe80::1".parse().unwrap()],
            up: true,
        }]);
        let install = RouteInstall::On {
            metric: 20,
            retain_fib: false,
            fib_sync_interval: None,
        };
        let krib = start_krib(kernel.clone(), install, Telemetry::default())
            .await
            .unwrap();
        let nh = Nh::LinkLocal("fe80::2".parse().unwrap(), iface_idx);
        krib.update(vec![KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: "2001:db8:1::/48".parse().unwrap(),
            nhs: BTreeMap::from([(nh, Weight::ONE)]),
        })]);

        let (mut server, _dir, mut peer_op_rx) = make_established();
        server.set_krib(krib.clone());

        let peer_stops = async {
            let Some(PeerOp::Shutdown(CeaseSubcode::AdministrativeShutdown, peer_stopped_tx)) =
                peer_op_rx.recv().await
            else {
                panic!("expected a shutdown");
            };
            // krib answers the second call after writing what came before
            // the first.
            krib.stats().await;
            krib.stats().await;
            assert_eq!(kernel.routes().len(), 1);
            peer_stopped_tx.send(()).unwrap();
            drop(peer_op_rx);
        };
        tokio::join!(server.shutdown(), peer_stops);

        krib.stats().await;
        krib.stats().await;
        assert!(kernel.routes().is_empty());
    }

    #[tokio::test]
    async fn test_stopped_after_server_panic() {
        let (mgmt_op_tx, mgmt_op_rx) = mpsc::channel(1);
        let (config_op_tx, _) = mpsc::channel(1);
        let bgp = Server::new(mgmt_op_tx, config_op_tx);
        let thread = TaskThread::spawn(async move {
            let _mgmt_op_rx = mgmt_op_rx;
            panic!("server panic");
        });
        timeout(Duration::from_secs(10), bgp.stopped())
            .await
            .unwrap();
        thread.wait().await;
    }
}
