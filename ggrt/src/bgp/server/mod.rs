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

pub(crate) mod config;
mod handle;
mod krib;
pub(crate) mod metrics;
pub use config::build_telemetry_sink;
use config::{originated_routes, session_effect, validate_values, SessionEffect};
pub use handle::{ConfigSnapshot, Error, Server, ServerInfo};
pub(crate) mod ops;
pub(crate) mod ops_mgmt;
pub(crate) mod prometheus;
pub(crate) mod propagate;

use crate::bgp::bmp::destination::{BmpDestination, BmpTcpClient};
use crate::bgp::bmp::task::BmpTask;
use crate::bgp::log::{error, info, warn};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::bgp::peer::outgoing_ttl;
use crate::bgp::peer::BgpState;
use crate::bgp::peer::{LocalConfig, Peer, PeerCapabilities, PeerOp, PeerStatistics};
use crate::bgp::policy::{AfiSafiPolicies, Policy, PolicyContext};
use crate::bgp::rpki::manager::{RpkiOp, RtrCacheConfig, RtrManager, RtrTransport, SshTransport};
use crate::bgp::rpki::vrp::VrpTable;
use crate::bgp::table::rib_loc::LocRibConfig;
use crate::bgp::table::{PathAttrs, Rib, RouteKey};
use crate::bgp::types::PeerDownReason;
use crate::bgp::wire::msg::{Message, MessageFormat, PRE_OPEN_FORMAT};
use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};
use crate::bgp::wire::msg_open::OpenMessage;
use crate::bgp::wire::msg_update::{NextHopAddr, UpdateMessage};
use crate::bgp::wire::multiprotocol::AfiSafi;
use crate::conf::bgp::{
    get_peer_llgr, BgpConfig, BmpConfig, PeerConfig, PrometheusConfig, RpkiCacheConfig,
    TransportType,
};
use crate::conf::fs::read_service_block;
use crate::conf::language::parse;
use crate::conf::language_bgp::BgpServiceBody;
use crate::krib::{
    start as start_krib, InterfaceIndex, KernelError, KribClient, RouteInstall, RouteProtocol,
    SystemKernel,
};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::net::apply_gtsm;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::net::apply_tcp_md5;
#[cfg(target_os = "freebsd")]
use crate::net::remove_tcp_md5;
use crate::net::{create_tcp_listener, IpNetwork};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::net::{set_outgoing_ttl, TTL_MAX};
use crate::telemetry::Telemetry;
use krib::{wait_until, Krib};
use ops::ServerOp;
use ops_mgmt::MgmtOp;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::Hash;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::{self, JoinHandle};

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
    let next_hop = match nh_addr {
        IpAddr::V4(v4) => NextHopAddr::Ipv4(v4),
        IpAddr::V6(v6) => NextHopAddr::Ipv6(v6),
    };
    Ok((prefix, next_hop))
}

/// Convert RPKI cache transport config to runtime RtrTransport.
fn rpki_cache_to_transport(config: &RpkiCacheConfig) -> Result<RtrTransport, String> {
    match config.transport {
        TransportType::Tcp => Ok(RtrTransport::Tcp),
        TransportType::Ssh => {
            let username = config
                .ssh_username
                .as_ref()
                .ok_or("SSH transport requires ssh-username")?;
            let private_key_file = config
                .ssh_private_key_file
                .as_ref()
                .ok_or("SSH transport requires ssh-private-key-file")?;
            Ok(RtrTransport::Ssh(SshTransport {
                username: username.clone(),
                private_key_file: private_key_file.clone(),
                known_hosts_file: config.ssh_known_hosts_file.clone(),
            }))
        }
    }
}

/// Administrative state of a peer, controls auto-reconnect behavior.
/// Only reconnect when Up.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum AdminState {
    /// Normal operation, auto-reconnect enabled
    #[default]
    Up,
    /// Manually disabled by admin
    Down,
    /// Disabled due to prefix limit exceeded
    PrefixLimitReached,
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
    pub asn: Option<u32>,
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
    pub asn: Option<u32>,
    pub state: BgpState,
    pub admin_state: AdminState,
    pub import_policies: Vec<String>,
    pub export_policies: Vec<String>,
    /// When the session reached Established.
    pub established_at: Option<SystemTime>,
    pub statistics: PeerStatistics,
    pub config: PeerConfig,
}

#[derive(Debug, Clone)]
pub struct BmpPeerStats {
    pub peer_ip: IpAddr,
    pub peer_as: u32,
    pub peer_bgp_id: u32,
    pub adj_rib_in_count: u64,
}

/// Policy direction (import or export)
#[derive(Debug, Clone, Copy)]
pub enum PolicyDirection {
    Import,
    Export,
}

// Re-exported from ops_mgmt where the handler lives

// BMP operations sent from server to BMP sender task
pub enum BmpOp {
    PeerUp {
        peer_ip: IpAddr,
        peer_as: u32,
        peer_bgp_id: u32,
        local_addr: IpAddr,
        local_port: u16,
        remote_port: u16,
        sent_open: OpenMessage,
        received_open: OpenMessage,
        use_4byte_asn: bool,
    },
    PeerDown {
        peer_ip: IpAddr,
        peer_as: u32,
        peer_bgp_id: u32,
        reason: PeerDownReason,
        use_4byte_asn: bool,
    },
    RouteMonitoring {
        peer_ip: IpAddr,
        peer_as: u32,
        peer_bgp_id: u32,
        update: UpdateMessage,
    },
}

/// BMP task tracking info (one per BMP destination)
pub struct BmpTaskInfo {
    pub addr: SocketAddr,
    pub statistics_timeout: Option<u64>,
    pub task_tx: mpsc::UnboundedSender<Arc<BmpOp>>,
}

impl BmpTaskInfo {
    pub fn new(
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
        task_tx: mpsc::UnboundedSender<Arc<BmpOp>>,
    ) -> Self {
        Self {
            addr,
            statistics_timeout,
            task_tx,
        }
    }
}

/// Connection info (stored only while peer is Established)
#[derive(Clone)]
pub struct ConnectionInfo {
    pub sent_open: OpenMessage,
    pub received_open: OpenMessage,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
    pub next_hops: LocalNextHops,
}

/// Our addresses for NEXT_HOP on a session. The family the session isn't
/// in comes from the session's interface.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LocalNextHops {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// Link-local address of the session's interface, for the 32-byte
    /// IPv6 next hop. Only for a peer on a named interface.
    pub link_local: Option<Ipv6Addr>,
}

/// Session state reported by the peer task.
#[derive(Default)]
pub struct ConnectionState {
    pub state: BgpState,
    pub asn: Option<u32>,
    pub bgp_id: Option<u32>,
    pub conn_info: Option<ConnectionInfo>,
    pub capabilities: Option<PeerCapabilities>,
    /// When this connection entered its current state. None until the first
    /// state change.
    pub state_changed_at: Option<Instant>,
    /// Wall-clock time the session reached Established. None when it isn't.
    pub established_at: Option<SystemTime>,
    /// The peer task's session number.
    pub session: u64,
}

impl ConnectionState {
    /// Reset session fields when the connection drops. The entry survives;
    /// the peer task reconnects and repopulates it.
    pub fn reset(&mut self) {
        self.state = BgpState::Idle;
        self.asn = None;
        self.bgp_id = None;
        self.conn_info = None;
        self.capabilities = None;
        self.state_changed_at = Some(Instant::now());
        self.established_at = None;
    }

    pub fn supports_four_octet_asn(&self) -> bool {
        self.capabilities
            .as_ref()
            .is_some_and(|caps| caps.supports_four_octet_asn())
    }

    pub fn has_enhanced_route_refresh(&self) -> bool {
        self.capabilities
            .as_ref()
            .is_some_and(|caps| caps.enhanced_route_refresh)
    }

    pub fn add_path_send_negotiated(&self, afi_safi: &AfiSafi) -> bool {
        self.capabilities
            .as_ref()
            .is_some_and(|caps| caps.add_path_send_negotiated(afi_safi))
    }

    pub fn add_path_receive_negotiated(&self, afi_safi: &AfiSafi) -> bool {
        self.capabilities
            .as_ref()
            .is_some_and(|caps| caps.add_path_receive_negotiated(afi_safi))
    }

    pub fn add_path_receive(&self) -> bool {
        self.capabilities
            .as_ref()
            .is_some_and(|caps| caps.add_path_receive())
    }

    /// Returns the negotiated multiprotocol AFI/SAFIs, or empty set if none negotiated.
    /// An empty set signals IPv4/Unicast-only fallback (RFC 4760).
    pub fn negotiated_afi_safis(&self) -> HashSet<AfiSafi> {
        self.capabilities
            .as_ref()
            .map(|caps| caps.multiprotocol.clone())
            .unwrap_or_default()
    }

    /// MessageFormat for encoding outgoing messages to this peer
    pub fn send_format(&self) -> MessageFormat {
        self.capabilities
            .as_ref()
            .map(|caps| caps.send_format(None))
            .unwrap_or(PRE_OPEN_FORMAT)
    }

    /// MessageFormat for parsing incoming messages from this peer
    pub fn receive_format(&self) -> MessageFormat {
        self.capabilities
            .as_ref()
            .map(|caps| caps.receive_format(None))
            .unwrap_or(PRE_OPEN_FORMAT)
    }
}

/// Peer identity captured when a BMP PeerUp is emitted. Reused for the matching
/// PeerDown so the two agree even after the connection has been reset.
#[derive(Clone, Copy)]
pub struct BmpPeerIdentity {
    pub peer_as: u32,
    pub peer_bgp_id: u32,
    pub use_4byte_asn: bool,
}

/// Peer configuration and state stored in server's HashMap.
/// The peer IP is the HashMap key.
///
/// One task per peer owns all connections; the server only tracks the
/// session state the task reports.
pub struct PeerInfo {
    pub admin_state: AdminState,
    /// Resolved import policies.
    pub import_policies: AfiSafiPolicies,
    /// Resolved export policies.
    pub export_policies: AfiSafiPolicies,
    /// Channel to this peer's task.
    pub peer_tx: mpsc::UnboundedSender<PeerOp>,
    /// Session state reported by the peer task.
    pub conn: ConnectionState,
    /// RFC 9494: Running LLGR stale timers per AFI/SAFI
    pub llgr_timers: ServerOpTimers<AfiSafi>,
    /// RFC 7313: Running enhanced route refresh stale timers per AFI/SAFI
    pub rr_stale_timers: ServerOpTimers<AfiSafi>,
    /// Start of the last route refresh resend per AFI/SAFI.
    pub last_resend: HashMap<AfiSafi, Instant>,
    /// AFI/SAFIs with routes still stale from the last GR restart.
    pub gr_stale_afi_safis: HashSet<AfiSafi>,
    /// Identity of the BMP session if a PeerUp has been emitted for it.
    /// Reused for the matching PeerDown for exactly-once PeerUp/PeerDown.
    pub bmp_session: Option<BmpPeerIdentity>,
    /// The last established session. Kept when it drops, for the routes it
    /// left in adj-rib-in.
    pub last_session: Option<LastSession>,
    /// The interface of the last session. Kept when it drops, for its stale
    /// routes.
    pub last_iface: Option<InterfaceIndex>,
}

/// Peer ASN and local address of a peer's last established session.
#[derive(Clone, Copy)]
pub struct LastSession {
    pub asn: u32,
    pub local_addr: Option<IpAddr>,
}

/// Keyed timer map. Each key has at most one running timer that sends a
/// ServerOp on expiry. Used for LLGR (RFC 9494) and enhanced RR (RFC 7313).
pub struct ServerOpTimers<K: Eq + Hash + Copy> {
    timers: HashMap<K, JoinHandle<()>>,
}

impl<K: Eq + Hash + Copy> Default for ServerOpTimers<K> {
    fn default() -> Self {
        Self {
            timers: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Copy> ServerOpTimers<K> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a timer that sends `op` after `duration_secs`.
    /// Cancels any existing timer for the same key first.
    pub fn run(
        &mut self,
        key: K,
        duration_secs: u64,
        op: ServerOp,
        server_tx: mpsc::UnboundedSender<ServerOp>,
    ) {
        self.cancel(&key);
        self.timers.insert(
            key,
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(duration_secs)).await;
                let _ = server_tx.send(op);
            }),
        );
    }

    /// Cancel a running timer. No-op if not running.
    pub fn cancel(&mut self, key: &K) {
        if let Some(handle) = self.timers.remove(key) {
            handle.abort();
        }
    }

    /// Cancel all running timers.
    pub fn cancel_all(&mut self) {
        for (_, handle) in self.timers.drain() {
            handle.abort();
        }
    }

    /// True if a timer exists for the key.
    pub fn contains(&self, key: &K) -> bool {
        self.timers.contains_key(key)
    }

    /// Keys with running timers.
    pub fn keys(&self) -> Vec<K> {
        self.timers.keys().copied().collect()
    }
}

impl PeerInfo {
    pub fn new(admin_down: bool, peer_tx: mpsc::UnboundedSender<PeerOp>) -> Self {
        let admin_state = if admin_down {
            AdminState::Down
        } else {
            AdminState::Up
        };
        Self {
            admin_state,
            import_policies: HashMap::new(),
            export_policies: HashMap::new(),
            peer_tx,
            conn: ConnectionState::default(),
            llgr_timers: ServerOpTimers::new(),
            rr_stale_timers: ServerOpTimers::new(),
            last_resend: HashMap::new(),
            gr_stale_afi_safis: HashSet::new(),
            bmp_session: None,
            last_session: None,
            last_iface: None,
        }
    }

    /// Peer ASN of the live session, else of the last established one.
    pub fn last_known_asn(&self) -> Option<u32> {
        self.conn
            .asn
            .or(self.last_session.map(|session| session.asn))
    }

    /// Get the connection state if the session is Established
    pub fn established_conn(&self) -> Option<&ConnectionState> {
        (self.conn.state == BgpState::Established).then_some(&self.conn)
    }

    /// Get mutable connection state if the session is Established
    pub fn established_conn_mut(&mut self) -> Option<&mut ConnectionState> {
        if self.conn.state == BgpState::Established {
            Some(&mut self.conn)
        } else {
            None
        }
    }

    /// Channel to the peer task if the session is Established
    pub fn established_peer_tx(&self) -> Option<&mpsc::UnboundedSender<PeerOp>> {
        (self.conn.state == BgpState::Established).then_some(&self.peer_tx)
    }

    /// Ask the peer task for its statistics if the session is Established.
    pub fn request_statistics(&self) -> Option<oneshot::Receiver<PeerStatistics>> {
        let peer_tx = self.established_peer_tx()?;
        let (tx, rx) = oneshot::channel();
        peer_tx.send(PeerOp::GetStatistics(tx)).ok()?;
        Some(rx)
    }

    /// Import policies attached to the given family. Empty if no entry.
    pub fn policy_in_for(&self, family: AfiSafi) -> &[Arc<Policy>] {
        self.import_policies
            .get(&family)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Export policies attached to the given family. Empty if no entry.
    pub fn policy_out_for(&self, family: AfiSafi) -> &[Arc<Policy>] {
        self.export_policies
            .get(&family)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn supports_4byte_asn(&self) -> bool {
        self.established_conn()
            .and_then(|c| c.capabilities.as_ref())
            .map(|caps| caps.supports_four_octet_asn())
            .unwrap_or(true)
    }
}

/// Format for re-encoding a peer's received routes for BMP, as on the
/// session. Without a session: 4-byte ASN and no other capabilities.
pub(crate) fn bmp_route_format(peer_info: Option<&PeerInfo>) -> MessageFormat {
    peer_info
        .and_then(|peer| peer.established_conn())
        .and_then(|conn| conn.capabilities.as_ref())
        .map(|caps| caps.receive_format(None))
        .unwrap_or(MessageFormat {
            use_4byte_asn: true,
            ..PRE_OPEN_FORMAT
        })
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
    mgmt_tx: mpsc::Sender<MgmtOp>,
    mgmt_rx: mpsc::Receiver<MgmtOp>,
    pub(crate) op_tx: mpsc::UnboundedSender<ServerOp>,
    op_rx: mpsc::UnboundedReceiver<ServerOp>,
    pub(crate) bmp_tasks: HashMap<SocketAddr, BmpTaskInfo>,
    /// Channel to send operations to the RtrManager (RPKI).
    pub(crate) rpki_tx: Option<mpsc::UnboundedSender<RpkiOp>>,
    /// RPKI VRP table for origin validation (RFC 6811).
    pub(crate) vrp_table: VrpTable,
    /// Raw fd of the listener socket, stored for TCP MD5 setup on new peers
    pub(crate) listener_fd: Option<i32>,
    /// Path to ggrt.conf. Config changes write the `service bgp` block
    /// here. `None` when started from a `BgpConfig` value: changes stay in
    /// memory.
    pub(crate) config_path: Option<PathBuf>,
    /// The running `service bgp` block.
    pub(crate) config_body: BgpServiceBody,
    /// This server's telemetry. Hot reload swaps the sink through it.
    pub telemetry: Telemetry,
    /// Prometheus scrape listener: its config and task.
    pub(crate) prometheus_listener: Option<(PrometheusConfig, JoinHandle<()>)>,
    /// The krib client, and what krib sent us.
    krib: Krib,
}

/// The `service` block this daemon owns in ggrt.conf.
pub(crate) const SERVICE_KIND: &str = "bgp";

/// How often the server emits periodic metrics.
const METRICS_INTERVAL: Duration = Duration::from_secs(60);

/// How long shutdown waits for peer tasks to send Cease and exit.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a commit waits for the Ceases of the peers it stops.
const CEASE_TIMEOUT: Duration = Duration::from_secs(1);

impl BgpServer {
    /// Read the `service bgp` block of `ggrt.conf` at `config_path`, then
    /// construct the server. Other blocks are not parsed. Every config
    /// change is saved to `config_path`.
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
        let config = BgpConfig::from_body(&body).map_err(invalid)?;
        let mut server = Self::from_config(config)?;
        server.config_path = Some(config_path);
        server.config_body = body;
        Ok(server)
    }

    /// Construct the server from a config value. Nothing is read from or
    /// written to disk: config changes apply in memory.
    pub fn from_config(mut config: BgpConfig) -> Result<Self, Error> {
        for peer in &mut config.peers {
            peer.fill_name();
        }
        let config_body = config.to_bgp_service_body().map_err(Error::InvalidConfig)?;
        let config = BgpConfig::from_body(&config_body).map_err(Error::InvalidConfig)?;
        let policy_ctx = validate_values(&config).map_err(Error::InvalidConfig)?;
        let local_bgp_id = u32::from(config.router_id);
        let sock_addr: SocketAddr = config.listen_addr.parse().map_err(|_| {
            Error::InvalidConfig(format!("invalid listen address {}", config.listen_addr))
        })?;
        let local_addr = sock_addr.ip();

        let (mgmt_tx, mgmt_rx) = mpsc::channel(100);
        let (op_tx, op_rx) = mpsc::unbounded_channel();

        let telemetry = Telemetry::new(config.router_id.to_string());
        telemetry.set_sink(build_telemetry_sink(&config));

        Ok(BgpServer {
            config_body,
            peers: HashMap::new(),
            rib: Rib::new(LocRibConfig {
                max_ls_entries: config.bgp_ls.max_ls_entries,
            }),
            config,
            policy_ctx,
            local_bgp_id,
            local_addr,
            local_port: sock_addr.port(),
            mgmt_tx,
            mgmt_rx,
            op_tx,
            op_rx,
            bmp_tasks: HashMap::new(),
            rpki_tx: None,
            vrp_table: VrpTable::new(),
            listener_fd: None,
            config_path: None,
            telemetry,
            prometheus_listener: None,
            krib: Krib::disconnected(),
        })
    }

    /// A handle for managing this server once it runs.
    pub fn handle(&self) -> Server {
        Server::new(self.mgmt_tx.clone())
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

    /// Check if a peer should be accepted (must be pre-configured). A
    /// link-local address names a peer only on the peer's interface.
    async fn should_accept_peer(&self, remote: SocketAddr) -> bool {
        if !self.peers.contains_key(&remote.ip()) {
            return false;
        }
        let SocketAddr::V6(remote_v6) = remote else {
            return true;
        };
        if !remote_v6.ip().is_unicast_link_local() {
            return true;
        }
        let Some(name) = self
            .config
            .find_peer(remote.ip())
            .and_then(|cfg| cfg.interface())
        else {
            return true;
        };
        match self.krib.iface(name).await {
            Some(iface) => iface.index.get() == remote_v6.scope_id(),
            None => {
                warn!(peer = %remote, interface = %name, "peer interface not found");
                false
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    fn setup_listener_tcp_md5(&mut self, listener: &TcpListener) {
        let fd = listener.as_raw_fd();
        self.listener_fd = Some(fd);
        for peer_cfg in &self.config.peers {
            let Some(addr) = peer_cfg.socket_addr() else {
                continue;
            };
            if let Some(key) = peer_cfg.read_md5_key() {
                if let Err(e) = apply_tcp_md5(fd, addr.ip(), &key) {
                    error!(peer = %addr, error = %e, "failed to set TCP MD5 on listener");
                }
            }
        }
    }

    /// Run the server until the future is dropped. `ggbgpd` and tests use
    /// this; library code should use `start`.
    pub async fn run(mut self) -> Result<(), Error> {
        let listener = self.bind()?;
        self.init().await?;
        ServerThread::spawn(self.serve(listener)).wait().await;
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
        drop(mem::replace(&mut self.mgmt_tx, unused_tx));
        tokio::spawn(ServerThread::spawn(self.serve(listener)).wait());
        Ok(bgp)
    }

    fn bind(&mut self) -> Result<TcpListener, Error> {
        info!(listen_addr = %self.config.listen_addr, "BGP server starting");

        let listener = create_tcp_listener(SocketAddr::new(self.local_addr, self.local_port))
            .map_err(|e| Error::Bind(self.config.listen_addr.clone(), e.kind()))?;
        self.local_port = listener
            .local_addr()
            .map_err(|e| Error::Internal(format!("listener address: {}", e)))?
            .port();

        // Set outgoing TTL=255 on the listener so SYN-ACKs are sent with TTL=255.
        // Remote peers that enforce GTSM by setting IP_MINTTL before connect() will
        // otherwise drop our SYN-ACK (which arrives with the OS default TTL of 64).
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        if let Err(e) = set_outgoing_ttl(listener.as_raw_fd(), TTL_MAX) {
            warn!(error = %e, "failed to set TTL=255 on listener");
        }

        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        self.setup_listener_tcp_md5(&listener);
        Ok(listener)
    }

    /// Starts krib if we have none, and the configured peers and services.
    async fn init(&mut self) -> Result<(), Error> {
        if !self.krib.is_connected() {
            let krib_error = |e: KernelError| Error::Internal(format!("krib: {}", e));
            let kernel = SystemKernel::new().map_err(krib_error)?;
            self.krib.client = start_krib(kernel, RouteInstall::Off)
                .await
                .map_err(krib_error)?;
        }
        self.start_nh_tracking();
        self.init_configured_peers();
        self.init_configured_bmp_servers();
        self.init_configured_rpki_caches();
        self.init_configured_originate_routes();
        self.init_configured_prometheus();
        Ok(())
    }

    async fn serve(mut self, listener: TcpListener) {
        // Periodic metrics (peer counts, uptime, RIB sizes, memory)
        let mut metrics_interval = tokio::time::interval(METRICS_INTERVAL);
        metrics_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let pending_nh_deadline = self.krib.pending_nh_deadline();
            tokio::select! {
                // Handle incoming BGP connections
                Ok((stream, _)) = listener.accept() => {
                    self.accept_peer(stream).await;
                }

                // Handle management requests. All handles gone means shut down.
                req = self.mgmt_rx.recv() => match req {
                    Some(MgmtOp::Shutdown { response }) => {
                        self.shutdown().await;
                        let _ = response.send(Ok(()));
                        return;
                    }
                    Some(req) => self.handle_mgmt_op(req).await,
                    None => {
                        self.shutdown().await;
                        return;
                    }
                },

                // Handle server operations from peers
                Some(op) = self.op_rx.recv() => {
                    self.handle_server_op(op).await;
                }

                Some(event) = self.krib.events_rx.recv() => {
                    self.handle_krib_event(event).await;
                }

                now = wait_until(pending_nh_deadline) => self.expire_pending_nhs(now).await,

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

    /// Send Cease to every peer and wait for the peer tasks to exit, then
    /// stop BMP, RTR and Prometheus tasks.
    async fn shutdown(&mut self) {
        info!("BGP server shutting down");
        self.krib.remove_protocol(RouteProtocol::Bgp);
        let peer_txs: Vec<_> = self.peers.drain().map(|(_, peer)| peer.peer_tx).collect();
        for peer_tx in &peer_txs {
            let _ = peer_tx.send(PeerOp::Shutdown(CeaseSubcode::AdministrativeShutdown, None));
        }
        let peers_done = async {
            for peer_tx in &peer_txs {
                peer_tx.closed().await;
            }
        };
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, peers_done)
            .await
            .is_err()
        {
            warn!("peer tasks did not stop within the shutdown timeout");
        }

        self.bmp_tasks.clear();
        self.rpki_tx = None;
        if let Some((_, task)) = self.prometheus_listener.take() {
            task.abort();
        }
    }

    /// Initialize configured peers from `self.config.peers` and spawn their
    /// tasks. Per-peer config stays in `self.config.peers` for the lifetime
    /// of the server; `PeerInfo` only carries runtime state.
    fn init_configured_peers(&mut self) {
        let peer_specs: Vec<PeerConfig> = self.config.peers.clone();
        for peer_cfg in peer_specs {
            let Some(peer_addr) = peer_cfg.socket_addr() else {
                error!(peer = %peer_cfg.name, "peer has no address in config");
                continue;
            };
            let peer_ip = peer_addr.ip();
            let passive = peer_cfg.passive_mode;
            let admin_down = peer_cfg.admin_down;
            let allow_auto_start = peer_cfg.allow_automatic_start();

            let peer_tx = self.spawn_peer(peer_addr, peer_cfg);
            self.peers
                .insert(peer_ip, PeerInfo::new(admin_down, peer_tx.clone()));

            // RFC 4271: AutomaticStart for configured peers (if allowed and not admin-down)
            if allow_auto_start && !admin_down {
                if passive {
                    let _ = peer_tx.send(PeerOp::AutomaticStartPassive);
                } else {
                    let _ = peer_tx.send(PeerOp::AutomaticStart);
                }
            }
            info!(%peer_ip, passive, admin_down, "configured peer");
        }
    }

    /// Diff `self.config.peers` vs `new.peers` and apply: spawn added, drop
    /// removed, restart changed. Changes that don't need a session reset keep
    /// the session. Returns the peers whose import and export must run again.
    pub(crate) async fn reconfigure_peers(&mut self, new: &BgpConfig) -> Vec<IpAddr> {
        let old_ips: Vec<IpAddr> = self
            .config
            .peers
            .iter()
            .filter_map(|cfg| cfg.ip())
            .collect();
        let new_ips: HashSet<IpAddr> = new.peers.iter().filter_map(|cfg| cfg.ip()).collect();

        let restarted = self.stop_changed_peers(new).await;

        for ip in &old_ips {
            if !new_ips.contains(ip) {
                self.remove_peer(*ip).await;
            }
        }

        let mut refresh_peers = Vec::new();
        for new_cfg in &new.peers {
            let Some(ip) = new_cfg.ip() else {
                continue;
            };
            let Some(old_cfg) = self.config.find_peer(ip).cloned() else {
                self.spawn_and_start_peer(ip, new_cfg.clone());
                continue;
            };
            if old_cfg == *new_cfg {
                continue;
            }
            let (rerun_routes, route_refresh) = match session_effect(&old_cfg, new_cfg) {
                SessionEffect::Live {
                    rerun_routes,
                    route_refresh,
                } if !restarted.contains(&ip) => (rerun_routes, route_refresh),
                _ => {
                    info!(%ip, "peer config changed -- restarting session");
                    self.remove_peer(ip).await;
                    self.spawn_and_start_peer(ip, new_cfg.clone());
                    continue;
                }
            };
            if let Some(peer) = self.peers.get(&ip) {
                let _ = peer
                    .peer_tx
                    .send(PeerOp::SetConfig(Box::new(new_cfg.clone())));
            }
            if old_cfg.admin_down != new_cfg.admin_down {
                if new_cfg.admin_down {
                    self.set_peer_admin_down(ip).await;
                } else {
                    self.admin_start_peer(ip, new_cfg.passive_mode);
                }
            }
            if route_refresh {
                self.refresh_received_routes(ip);
            }
            if rerun_routes {
                refresh_peers.push(ip);
            }
        }
        refresh_peers
    }

    /// Send a Cease to every peer that `new` removes, restarts or shuts down,
    /// and wait until they are written: a session may run over routes learned
    /// from another of these peers. Returns the peers to restart.
    async fn stop_changed_peers(&self, new: &BgpConfig) -> HashSet<IpAddr> {
        let mut restarted = HashSet::new();
        let (guard, mut ceases) = mpsc::channel(1);
        for old_cfg in &self.config.peers {
            let Some(ip) = old_cfg.ip() else {
                continue;
            };
            let deconfigured =
                || PeerOp::Shutdown(CeaseSubcode::PeerDeconfigured, Some(guard.clone()));
            let stop = match new.find_peer(ip) {
                None => deconfigured(),
                Some(new_cfg) if self.needs_restart(ip, old_cfg, new_cfg) => {
                    restarted.insert(ip);
                    deconfigured()
                }
                Some(new_cfg) if new_cfg.admin_down && !old_cfg.admin_down => {
                    PeerOp::ManualStop(guard.clone())
                }
                Some(_) => continue,
            };
            if let Some(peer) = self.peers.get(&ip) {
                let _ = peer.peer_tx.send(stop);
            }
        }
        drop(guard);
        if tokio::time::timeout(CEASE_TIMEOUT, ceases.recv())
            .await
            .is_err()
        {
            warn!("not every Cease was written before the commit went on");
        }
        restarted
    }

    /// True if changing the peer's config from `old` to `new` resets its
    /// session.
    fn needs_restart(&self, peer_ip: IpAddr, old: &PeerConfig, new: &PeerConfig) -> bool {
        match session_effect(old, new) {
            SessionEffect::Reset => true,
            SessionEffect::Live { route_refresh, .. } => {
                route_refresh && self.lacks_route_refresh(peer_ip)
            }
        }
    }

    /// True if the peer is Established and can't resend its routes (RFC 2918).
    fn lacks_route_refresh(&self, peer_ip: IpAddr) -> bool {
        self.peers
            .get(&peer_ip)
            .and_then(|peer| peer.established_conn())
            .and_then(|conn| conn.capabilities.as_ref())
            .is_some_and(|caps| !caps.route_refresh)
    }

    /// Ask the peer for its routes again. A peer that is down sends them in
    /// its next session.
    fn refresh_received_routes(&mut self, peer_ip: IpAddr) {
        let families = self
            .peers
            .get(&peer_ip)
            .and_then(|peer| peer.established_conn())
            .and_then(|conn| conn.capabilities.as_ref())
            .map(PeerCapabilities::afi_safis)
            .unwrap_or_default();
        self.handle_reset_soft_in(peer_ip, &families, None);
    }

    /// Mark a stopped peer admin-down and remove its routes.
    async fn set_peer_admin_down(&mut self, peer_ip: IpAddr) {
        let Some(entry) = self.peers.get_mut(&peer_ip) else {
            return;
        };
        entry.admin_state = AdminState::Down;
        self.remove_peer_routes(peer_ip).await;
    }

    /// Start an admin-down peer. Returns false if unknown.
    pub(crate) fn admin_start_peer(&mut self, peer_ip: IpAddr, passive: bool) -> bool {
        let Some(entry) = self.peers.get_mut(&peer_ip) else {
            return false;
        };
        entry.admin_state = AdminState::Up;
        // RFC 4271 Section 8.1.2: ManualStart for admin-enabled peers.
        let _ = entry.peer_tx.send(if passive {
            PeerOp::ManualStartPassive
        } else {
            PeerOp::ManualStart
        });
        true
    }

    fn init_configured_bmp_servers(&mut self) {
        for bmp_cfg in &self.config.bmp_servers.clone() {
            let Ok(addr) = bmp_cfg.addr.parse::<SocketAddr>() else {
                error!(addr = %bmp_cfg.addr, "invalid BMP server address in config");
                continue;
            };

            let task_tx = self.spawn_bmp_task(addr, bmp_cfg.statistics_timeout);
            let task_info = BmpTaskInfo::new(addr, bmp_cfg.statistics_timeout, task_tx);
            self.bmp_tasks.insert(addr, task_info);

            info!(%addr, "configured BMP server");
        }
    }

    /// Diff `old.bmp_servers` vs `new.bmp_servers` by address; spawn added,
    /// drop removed, restart on statistics-timeout change.
    pub(crate) fn reconfigure_bmp_servers(&mut self, old: &BgpConfig, new: &BgpConfig) {
        let new_by_addr: HashMap<SocketAddr, &BmpConfig> = new
            .bmp_servers
            .iter()
            .filter_map(|bmp| bmp.addr.parse::<SocketAddr>().ok().map(|addr| (addr, bmp)))
            .collect();
        let old_by_addr: HashMap<SocketAddr, &BmpConfig> = old
            .bmp_servers
            .iter()
            .filter_map(|bmp| bmp.addr.parse::<SocketAddr>().ok().map(|addr| (addr, bmp)))
            .collect();

        for addr in old_by_addr.keys() {
            if !new_by_addr.contains_key(addr) {
                self.stop_single_bmp_task(*addr);
            }
        }

        for (addr, cfg) in &new_by_addr {
            let stats = cfg.statistics_timeout;
            let needs_spawn = match old_by_addr.get(addr) {
                None => true,
                Some(old_cfg) => old_cfg.statistics_timeout != stats,
            };
            if !needs_spawn {
                continue;
            }
            self.spawn_single_bmp_task(*addr, stats);
        }
    }

    /// Spawn (or restart) a BMP task for `addr` with the given statistics
    /// timeout. Sends the established-peer initial state once spawned so the
    /// remote sees existing peers immediately. Used by both
    /// `reconfigure_bmp_servers` and `handle_add_bmp_server`.
    pub(crate) fn spawn_single_bmp_task(
        &mut self,
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
    ) {
        if let Some(task_info) = self.bmp_tasks.remove(&addr) {
            drop(task_info.task_tx);
        }
        let task_tx = self.spawn_bmp_task(addr, statistics_timeout);
        self.bmp_tasks
            .insert(addr, BmpTaskInfo::new(addr, statistics_timeout, task_tx));
        info!(%addr, "BMP task spawned");
        let established = self.get_established_peers();
        if let Some(info_ref) = self.bmp_tasks.get(&addr) {
            ops_mgmt::send_initial_bmp_state(&info_ref.task_tx, established, &self.rib);
        }
    }

    /// Drop the BMP task for `addr` if running. Idempotent.
    pub(crate) fn stop_single_bmp_task(&mut self, addr: SocketAddr) {
        if let Some(task_info) = self.bmp_tasks.remove(&addr) {
            drop(task_info.task_tx);
            info!(%addr, "BMP task stopped");
        }
    }

    /// Diff `old.rpki_caches` vs `new.rpki_caches` by address. Spawns the RTR
    /// manager on first addition; sends `AddCache`/`RemoveCache` for deltas.
    pub(crate) fn reconfigure_rpki_caches(&mut self, old: &BgpConfig, new: &BgpConfig) {
        let new_by_addr: HashMap<SocketAddr, &RpkiCacheConfig> = new
            .rpki_caches
            .iter()
            .filter_map(|cache| {
                cache
                    .addr
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|addr| (addr, cache))
            })
            .collect();
        let old_by_addr: HashMap<SocketAddr, &RpkiCacheConfig> = old
            .rpki_caches
            .iter()
            .filter_map(|cache| {
                cache
                    .addr
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|addr| (addr, cache))
            })
            .collect();

        for addr in old_by_addr.keys() {
            if !new_by_addr.contains_key(addr) {
                if let Err(e) = self.stop_single_rpki_cache(*addr) {
                    error!(%addr, error = %e, "failed to remove RPKI cache");
                }
            }
        }

        for (addr, cfg) in &new_by_addr {
            if old_by_addr.contains_key(addr) {
                continue;
            }
            if let Err(e) = self.spawn_single_rpki_cache(cfg) {
                error!(%addr, error = %e, "failed to add RPKI cache");
            }
        }
    }

    /// Send `AddCache` to the RTR manager for `cfg`, spawning the manager if
    /// it isn't running yet. Used by both `reconfigure_rpki_caches` and
    /// `handle_add_rpki_cache`.
    pub(crate) fn spawn_single_rpki_cache(&mut self, cfg: &RpkiCacheConfig) -> Result<(), String> {
        let addr: SocketAddr = cfg
            .addr
            .parse()
            .map_err(|e| format!("invalid RPKI cache address '{}': {}", cfg.addr, e))?;
        let transport = rpki_cache_to_transport(cfg)?;
        let rpki_tx = match &self.rpki_tx {
            Some(tx) => tx.clone(),
            None => self.spawn_rtr_manager(),
        };
        let cache_config = RtrCacheConfig {
            addr,
            preference: cfg.preference,
            transport,
            retry_interval: cfg.retry_interval,
            refresh_interval: cfg.refresh_interval,
            expire_interval: cfg.expire_interval,
        };
        if rpki_tx.send(RpkiOp::AddCache(cache_config)).is_err() {
            return Err("RPKI manager not running".to_string());
        }
        info!(%addr, "RPKI cache added");
        Ok(())
    }

    /// Send `RemoveCache` to the RTR manager. Returns Err if the manager isn't
    /// running.
    pub(crate) fn stop_single_rpki_cache(&mut self, addr: SocketAddr) -> Result<(), String> {
        let Some(rpki_tx) = &self.rpki_tx else {
            return Err("RPKI manager not running".to_string());
        };
        if rpki_tx.send(RpkiOp::RemoveCache(addr)).is_err() {
            return Err("RPKI manager not running".to_string());
        }
        info!(%addr, "RPKI cache removed");
        Ok(())
    }

    fn init_configured_rpki_caches(&mut self) {
        if self.config.rpki_caches.is_empty() {
            return;
        }

        let rpki_tx = self.spawn_rtr_manager();

        for rpki_cfg in &self.config.rpki_caches.clone() {
            let Ok(addr) = rpki_cfg.addr.parse::<SocketAddr>() else {
                error!(addr = %rpki_cfg.addr, "invalid RPKI cache address in config");
                continue;
            };

            let transport = match rpki_cache_to_transport(rpki_cfg) {
                Ok(transport) => transport,
                Err(err) => {
                    error!(%addr, %err, "invalid RPKI cache transport config");
                    continue;
                }
            };

            let cache_config = RtrCacheConfig {
                addr,
                preference: rpki_cfg.preference,
                transport,
                retry_interval: rpki_cfg.retry_interval,
                refresh_interval: rpki_cfg.refresh_interval,
                expire_interval: rpki_cfg.expire_interval,
            };
            let _ = rpki_tx.send(RpkiOp::AddCache(cache_config));
            info!(%addr, "configured RPKI cache");
        }
    }

    fn init_configured_originate_routes(&mut self) {
        for (key, attrs) in originated_routes(&self.config) {
            match self.rib.add_local_route(key.clone(), attrs) {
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

        for (key, attrs) in new_routes {
            if old_routes.get(&key) == Some(&attrs) {
                continue;
            }
            match self.rib.add_local_route(key.clone(), attrs) {
                Ok(delta) => {
                    self.apply_delta(delta).await;
                    info!(?key, "originated configured route");
                }
                Err(err) => warn!(?key, ?err, "loc-rib rejected configured originate"),
            }
        }
    }

    fn spawn_rtr_manager(&mut self) -> mpsc::UnboundedSender<RpkiOp> {
        let (rpki_tx, rpki_rx) = mpsc::unbounded_channel();
        let manager = RtrManager::new(rpki_rx, self.op_tx.clone());

        tokio::spawn(async move {
            manager.run().await;
        });

        self.rpki_tx = Some(rpki_tx.clone());
        rpki_tx
    }

    /// Spawn a new Peer task in Idle state
    pub(crate) fn spawn_peer(
        &self,
        addr: SocketAddr,
        config: PeerConfig,
    ) -> mpsc::UnboundedSender<PeerOp> {
        let (peer_tx, peer_rx) = mpsc::unbounded_channel();

        let llgr = get_peer_llgr(&self.config.llgr, &config.llgr);
        let local_config = LocalConfig {
            asn: self.config.asn,
            bgp_id: Ipv4Addr::from(self.local_bgp_id.to_be_bytes()),
            hold_time: self.config.hold_time_secs,
            cluster_id: self.config.cluster_id(),
            llgr,
            connect_retry_secs: self.config.connect_retry_secs,
        };
        let peer = Peer::new(
            addr.ip(),
            addr.port(),
            peer_rx,
            self.op_tx.clone(),
            local_config,
            config,
            self.krib.client.clone(),
        );

        tokio::spawn(async move {
            peer.run().await;
        });

        peer_tx
    }

    /// Spawn a peer task and start it. Honors `config.admin_down`: the task is
    /// spawned but no Start op is sent.
    pub(crate) fn spawn_and_start_peer(&mut self, peer_ip: IpAddr, config: PeerConfig) {
        let peer_addr = SocketAddr::new(peer_ip, config.port);

        let peer_tx = self.spawn_peer(peer_addr, config.clone());

        self.peers
            .insert(peer_ip, PeerInfo::new(config.admin_down, peer_tx.clone()));

        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        if let (Some(fd), Some(key)) = (self.listener_fd, config.read_md5_key()) {
            if let Err(e) = apply_tcp_md5(fd, peer_ip, &key) {
                error!(peer = %peer_ip, error = %e, "failed to set TCP MD5 on listener for new peer");
            }
        }

        if !config.admin_down {
            if config.passive_mode {
                let _ = peer_tx.send(PeerOp::ManualStartPassive);
            } else {
                let _ = peer_tx.send(PeerOp::ManualStart);
            }
        }

        info!(%peer_ip, passive = config.passive_mode, admin_down = config.admin_down, total_peers = self.peers.len(), "peer added");
    }

    /// Drop a stopped peer and its routes.
    async fn remove_peer(&mut self, peer_ip: IpAddr) {
        let Some(entry) = self.peers.get(&peer_ip) else {
            return;
        };

        // BMP PeerDown only if a PeerUp was emitted for this peer.
        if let Some(identity) = entry.bmp_session {
            self.broadcast_bmp(BmpOp::PeerDown {
                peer_ip,
                peer_as: identity.peer_as,
                peer_bgp_id: identity.peer_bgp_id,
                reason: PeerDownReason::PeerDeConfigured,
                use_4byte_asn: identity.use_4byte_asn,
            });
        }

        #[cfg(target_os = "freebsd")]
        if let (Some(fd), Some(cfg)) = (self.listener_fd, self.config.find_peer(peer_ip)) {
            if cfg.md5_key_file.is_some() {
                if let Err(e) = remove_tcp_md5(fd, peer_ip) {
                    error!(peer = %peer_ip, error = %e, "failed to remove TCP MD5 from listener");
                }
            }
        }

        let Some(mut peer_info) = self.peers.remove(&peer_ip) else {
            return;
        };
        peer_info.llgr_timers.cancel_all();
        peer_info.rr_stale_timers.cancel_all();
        self.rib.clear_adj_out(peer_ip);
        let delta = self.rib.remove_peer(peer_ip);
        self.apply_delta(delta).await;

        info!(%peer_ip, "peer removed");
    }

    async fn accept_peer(&mut self, stream: TcpStream) {
        let Ok(remote) = stream.peer_addr() else {
            error!("failed to get peer address");
            return;
        };
        // A [::] listener reports IPv4 peers as v4-mapped. Keep other IPv6
        // addresses whole: link-local peers need the scope ID.
        let remote = match remote {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
                None => remote,
            },
            SocketAddr::V4(_) => remote,
        };
        let peer_ip = remote.ip();

        info!(peer = %remote, "new peer connection");

        if !self.should_accept_peer(remote).await {
            info!(peer = %remote, "rejecting unconfigured peer");
            Self::send_rejection(stream);
            return;
        }

        self.accept_incoming_connection(stream, peer_ip);
    }

    /// Accept an incoming TCP connection for a configured peer: apply socket
    /// options and forward the stream to the peer's task. The task owns all
    /// connection decisions (collision, GR reconnect, refusal in Idle).
    /// Caller must ensure peer is pre-configured (via should_accept_peer check).
    pub(crate) fn accept_incoming_connection(&mut self, stream: TcpStream, peer_ip: IpAddr) {
        let Some(peer) = self.peers.get(&peer_ip) else {
            error!(%peer_ip, "accept_incoming_connection: PeerInfo missing");
            return;
        };

        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        if let Some(cfg) = self.config.find_peer(peer_ip) {
            // The listener's TTL is 255.
            let ttl = outgoing_ttl(cfg, self.config.asn);
            if let Err(e) = set_outgoing_ttl(stream.as_raw_fd(), ttl) {
                warn!(%peer_ip, ttl, error = %e, "failed to set TTL on incoming connection");
            }
            if let Some(min_ttl) = cfg.ttl_min {
                if let Err(e) = apply_gtsm(stream.as_raw_fd(), peer_ip, min_ttl) {
                    warn!(%peer_ip, error = %e, "failed to apply GTSM on incoming connection");
                }
            }
        }

        let (tcp_rx, tcp_tx) = stream.into_split();
        let _ = peer
            .peer_tx
            .send(PeerOp::TcpConnectionAccepted { tcp_tx, tcp_rx });
        info!(%peer_ip, "forwarded incoming connection to peer task");
    }

    /// Send rejection notification in background task.
    /// Non-blocking to avoid stalling the server's event loop on socket writes.
    fn send_rejection(mut stream: TcpStream) {
        tokio::spawn(async move {
            let notif =
                NotificationMessage::new(BgpError::Cease(CeaseSubcode::ConnectionRejected), vec![]);
            let _ = stream.write_all(&notif.serialize()).await;
        });
    }

    /// Spawn a BMP task for a destination
    pub(crate) fn spawn_bmp_task(
        &self,
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
    ) -> mpsc::UnboundedSender<Arc<BmpOp>> {
        let (task_tx, task_rx) = mpsc::unbounded_channel();

        let destination = BmpDestination::TcpClient(BmpTcpClient::new(addr));

        let task = BmpTask::new(
            addr,
            destination,
            task_rx,
            self.op_tx.clone(),
            statistics_timeout,
        );

        let sys_name = self.config.sys_name();
        let sys_descr = self.config.sys_descr();

        tokio::spawn(async move {
            task.run(sys_name, sys_descr).await;
        });

        task_tx
    }
}

/// The server loop on a thread of its own, so a slow op doesn't stall the
/// peers on the runtime workers. Its sockets, timers and spawned tasks stay on
/// the current runtime.
struct ServerThread {
    stop: Arc<Notify>,
    thread: JoinHandle<()>,
}

impl ServerThread {
    fn spawn(server: impl Future<Output = ()> + Send + 'static) -> Self {
        let runtime = Handle::current();
        let stop = Arc::new(Notify::new());
        let stopped = stop.clone();
        let thread = task::spawn_blocking(move || {
            runtime.block_on(async {
                tokio::select! {
                    _ = stopped.notified() => {}
                    _ = server => {}
                }
            });
        });
        Self { stop, thread }
    }

    /// Wait for the server to stop.
    async fn wait(mut self) {
        let _ = (&mut self.thread).await;
    }
}

/// A runtime waits for this thread when it shuts down, and the server never
/// stops on its own: stop it here.
impl Drop for ServerThread {
    fn drop(&mut self) {
        self.stop.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::CeaseGuard;
    use crate::bgp::policy::{Policy, DEFAULT_DENY_ALL, DEFAULT_PERMIT_ALL};
    use crate::bgp::wire::multiprotocol::{Afi, Safi};
    use crate::conf::bgp::{Hops, PeerAddr};
    use crate::conf::testutil::TempDir;
    use crate::krib::{InterfaceInfo, MemoryKernel};
    use std::fs;
    use std::future::pending;
    use std::net::{Ipv4Addr, SocketAddrV6};
    use tokio::runtime::Builder as RuntimeBuilder;
    use tokio::time::sleep;

    async fn add_local_route(server: &mut BgpServer, prefix: &str) {
        let prefix = IpNetwork::from_str(prefix).unwrap();
        let next_hop = NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1));
        let delta = server
            .rib
            .add_local_route(RouteKey::Prefix(prefix), PathAttrs::local(next_hop))
            .unwrap();
        server.apply_delta(delta).await;
    }

    fn peer_info() -> PeerInfo {
        let (peer_tx, _peer_rx) = mpsc::unbounded_channel();
        PeerInfo::new(false, peer_tx)
    }

    /// Returns the server plus the TempDir guard. The caller must keep the
    /// guard alive for the test's lifetime; dropping it removes ggrt.conf.
    fn make_server() -> (BgpServer, TempDir) {
        let config = BgpConfig::new(65000, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ggrt.conf");
        fs::write(&path, config.to_conf_str().unwrap()).unwrap();
        let server = BgpServer::new(path).expect("valid config");
        (server, dir)
    }

    #[test]
    fn test_from_config() {
        let valid = BgpConfig::new(65000, Ipv4Addr::new(1, 1, 1, 1))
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
                (Ok(server), None) => assert!(server.config_path.is_none(), "{name}"),
                (Err(err), Some(want)) => {
                    assert!(err.to_string().contains(want), "{name}: {err}")
                }
                (Ok(_), Some(want)) => panic!("{name}: expected error containing {want:?}"),
                (Err(err), None) => panic!("{name}: unexpected error {err}"),
            }
        }
    }

    #[tokio::test]
    async fn test_session_next_hops_come_from_peer_iface() {
        // eth0.10 and eth0.20 share eth0's MAC, so their link-local address.
        let vlan = |index, name: &str, v4: &str| InterfaceInfo {
            index: InterfaceIndex::new(index).unwrap(),
            name: name.to_string(),
            addrs: vec!["fe80::1".parse().unwrap(), v4.parse().unwrap()],
            up: true,
        };
        let kernel = MemoryKernel::new();
        kernel.set_ifaces(vec![
            vlan(3, "eth0.10", "10.0.10.1"),
            vlan(4, "eth0.20", "10.0.20.1"),
        ]);
        let krib = start_krib(kernel, RouteInstall::Off).await.unwrap();

        let cases = [
            ("fe80::2%eth0.10", "10.0.10.1"),
            ("fe80::2%eth0.20", "10.0.20.1"),
        ];
        for (peer, expected) in cases {
            let (mut server, _dir) = make_server();
            server.set_krib(krib.clone());
            let addr: PeerAddr = peer.parse().unwrap();
            let peer_ip = addr.ip();
            server
                .config
                .insert_peer(PeerConfig::new(addr, 65001))
                .unwrap();
            let local_addr = "fe80::1".parse().unwrap();
            let iface = server.find_session_iface(peer_ip, local_addr).await;
            let next_hops = server.session_next_hops(peer_ip, local_addr, iface.as_ref());
            assert_eq!(
                next_hops,
                LocalNextHops {
                    ipv4: Some(expected.parse().unwrap()),
                    ipv6: Some("fe80::1".parse().unwrap()),
                    link_local: Some("fe80::1".parse().unwrap()),
                },
                "{}",
                peer
            );
        }
    }

    #[tokio::test]
    async fn test_reconfigure_stops_every_peer_before_going_on() {
        let addrs: [Ipv4Addr; 2] = ["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
        let peer = |addr: Ipv4Addr| PeerConfig::new(addr.into(), 65001);
        let removed = |_| None;
        let admin_down = |addr| {
            let mut config = peer(addr);
            config.admin_down = true;
            Some(config)
        };
        let restarted = |addr| {
            let mut config = peer(addr);
            config.hops = Some(Hops::Multiple);
            Some(config)
        };
        type Change<'a> = &'a dyn Fn(Ipv4Addr) -> Option<PeerConfig>;
        let cases: [(&str, [Change; 2]); 4] = [
            ("removed", [&removed, &removed]),
            ("admin-down", [&admin_down, &admin_down]),
            ("restarted", [&restarted, &restarted]),
            ("restarted and removed", [&restarted, &removed]),
        ];
        for (name, changes) in cases {
            let (mut server, _dir) = make_server();
            let mut peer_rxs = Vec::new();
            for addr in addrs {
                server.config.insert_peer(peer(addr)).unwrap();
                let (peer_tx, peer_rx) = mpsc::unbounded_channel();
                server
                    .peers
                    .insert(addr.into(), PeerInfo::new(false, peer_tx));
                peer_rxs.push(peer_rx);
            }
            let mut new = server.config.clone();
            new.peers = addrs
                .iter()
                .zip(changes)
                .filter_map(|(addr, change)| change(*addr))
                .collect();

            let commit = server.reconfigure_peers(&new);
            tokio::pin!(commit);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut commit)
                    .await
                    .is_err(),
                "{name}: did not wait for the Ceases"
            );
            let guards: Vec<CeaseGuard> = peer_rxs
                .iter_mut()
                .map(|peer_rx| match peer_rx.try_recv() {
                    Ok(PeerOp::Shutdown(CeaseSubcode::PeerDeconfigured, Some(guard))) => guard,
                    Ok(PeerOp::ManualStop(guard)) => guard,
                    _ => panic!("{name}: a peer was not told to stop"),
                })
                .collect();
            drop(guards);
            commit.await;
        }
    }

    #[tokio::test]
    async fn test_should_accept_peer() {
        let kernel = MemoryKernel::new();
        kernel.set_ifaces(vec![InterfaceInfo {
            index: InterfaceIndex::new(2).unwrap(),
            name: "eth0".to_string(),
            addrs: vec![],
            up: true,
        }]);
        let krib = start_krib(kernel, RouteInstall::Off).await.unwrap();
        let eth0_index = 2;
        let ll_v6: Ipv6Addr = "fe80::1".parse().unwrap();
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let ll_from = |scope_id| SocketAddr::V6(SocketAddrV6::new(ll_v6, 179, 0, scope_id));

        struct TestCase {
            desc: &'static str,
            configured: Option<&'static str>,
            remote: SocketAddr,
            expected: bool,
        }
        let cases = [
            TestCase {
                desc: "unconfigured peer",
                configured: None,
                remote: SocketAddr::new(v4, 179),
                expected: false,
            },
            TestCase {
                desc: "configured peer",
                configured: Some("10.0.0.1"),
                remote: SocketAddr::new(v4, 179),
                expected: true,
            },
            TestCase {
                desc: "link-local peer on its interface",
                configured: Some("fe80::1%eth0"),
                remote: ll_from(eth0_index),
                expected: true,
            },
            TestCase {
                desc: "link-local peer address on another interface",
                configured: Some("fe80::1%eth0"),
                remote: ll_from(eth0_index + 1),
                expected: false,
            },
            TestCase {
                desc: "link-local peer whose interface is gone",
                configured: Some("fe80::1%eth1"),
                remote: ll_from(eth0_index),
                expected: false,
            },
        ];

        for tc in cases {
            let (mut server, _dir) = make_server();
            server.set_krib(krib.clone());
            if let Some(addr) = tc.configured {
                let addr: PeerAddr = addr.parse().unwrap();
                server.peers.insert(addr.ip(), peer_info());
                server
                    .config
                    .insert_peer(PeerConfig::new(addr, 65001))
                    .unwrap();
            }
            assert_eq!(
                server.should_accept_peer(tc.remote).await,
                tc.expected,
                "{}",
                tc.desc
            );
        }
    }

    #[test]
    fn test_resolve_policies() {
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
    async fn test_peer_ops_tagged_with_session() {
        let peer_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let mut config = BgpConfig::new(65000, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        config.peers.push(PeerConfig {
            addr: Some("10.0.0.1".parse().unwrap()),
            ..Default::default()
        });
        let mut server = BgpServer::from_config(config).unwrap();
        let (peer_tx, mut peer_rx) = mpsc::unbounded_channel();
        let mut peer = PeerInfo::new(false, peer_tx);
        peer.conn.asn = Some(65000);
        peer.conn.capabilities = Some(PeerCapabilities::default());
        server.peers.insert(peer_ip, peer);
        server.refresh_peer_policies(peer_ip);
        let afi_safi = AfiSafi::new(Afi::Ipv4, Safi::Unicast);

        // Idle: nothing sent
        add_local_route(&mut server, "10.1.0.0/24").await;
        // Resends 10.1.0.0/24, then LocalRibSent
        server
            .handle_server_op(ServerOp::PeerStateChanged {
                peer_ip,
                state: BgpState::Established,
                session: 7,
            })
            .await;
        add_local_route(&mut server, "10.2.0.0/24").await;
        server
            .handle_server_op(ServerOp::LocalRibSent { peer_ip, afi_safi })
            .await;

        let mut ops = Vec::new();
        while let Ok(op) = peer_rx.try_recv() {
            match op {
                PeerOp::SendUpdate { session, .. } => ops.push(("update", session)),
                PeerOp::LocalRibSent { session, .. } => ops.push(("loc-rib sent", session)),
                _ => {}
            }
        }
        assert_eq!(
            ops,
            [
                ("update", 7),
                ("loc-rib sent", 7),
                ("update", 7),
                ("loc-rib sent", 7)
            ]
        );
    }

    #[test]
    fn test_has_enhanced_route_refresh() {
        // No capabilities -> false
        let conn = ConnectionState::default();
        assert!(!conn.has_enhanced_route_refresh());

        // Capabilities without enhanced RR -> false
        let conn = ConnectionState {
            capabilities: Some(PeerCapabilities::default()),
            ..Default::default()
        };
        assert!(!conn.has_enhanced_route_refresh());

        // Capabilities with enhanced RR -> true
        let conn = ConnectionState {
            capabilities: Some(PeerCapabilities {
                enhanced_route_refresh: true,
                ..PeerCapabilities::default()
            }),
            ..Default::default()
        };
        assert!(conn.has_enhanced_route_refresh());
    }

    #[tokio::test]
    async fn test_server_op_timers_contains() {
        let (op_tx, _op_rx) = mpsc::unbounded_channel();
        let ipv4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv6 = AfiSafi::new(Afi::Ipv6, Safi::Unicast);
        let op = ServerOp::LlgrTimerExpired {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            afi_safi: ipv4,
        };
        let mut timers = ServerOpTimers::new();

        assert!(!timers.contains(&ipv4));
        timers.run(ipv4, 3600, op, op_tx);
        assert!(timers.contains(&ipv4));
        assert!(!timers.contains(&ipv6));
        timers.cancel(&ipv4);
        assert!(!timers.contains(&ipv4));
    }

    #[test]
    fn test_server_thread_stops() {
        // (name, worker threads, whether the future finishes by itself)
        let tests = [
            ("finishes, current thread", 0, true),
            ("finishes, multi thread", 2, true),
            ("runtime dropped, current thread", 0, false),
            ("runtime dropped, multi thread", 2, false),
        ];
        for (name, workers, finishes) in tests {
            let runtime = match workers {
                0 => RuntimeBuilder::new_current_thread().enable_all().build(),
                _ => RuntimeBuilder::new_multi_thread()
                    .worker_threads(workers)
                    .enable_all()
                    .build(),
            }
            .unwrap();
            let alive = Arc::new(());
            let held = alive.clone();
            let future = async move {
                let _held = held;
                sleep(Duration::from_millis(10)).await;
                if !finishes {
                    pending::<()>().await;
                }
            };
            runtime.block_on(async {
                let task = tokio::spawn(ServerThread::spawn(future).wait());
                if finishes {
                    task.await.unwrap();
                }
            });
            drop(runtime);
            assert_eq!(Arc::strong_count(&alive), 1, "{name}: still running");
        }
    }
}
