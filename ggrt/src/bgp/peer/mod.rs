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

use crate::bgp::log::{debug, error};
use crate::bgp::server::ops_peer::{PeerEventBody, PeerEventSender};
use crate::bgp::table::{PathKey, PendingRoute, RoutePath, SessionType};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg::{AfiSafiMask, BgpMessage, MessageFormat, PRE_OPEN_FORMAT};
use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};
use crate::bgp::wire::msg_open::OpenMessage;
use crate::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use crate::bgp::wire::msg_update_types::attr_type_code;
use crate::bgp::wire::utils::ParserError;
use crate::conf::bgp::{Asn, HoldTime, LlgrConfig, PeerConfig};
use crate::krib::KribClient;
use crate::net::{TTL_MAX, TTL_ONE_HOP};
use std::collections::HashSet;
use std::fmt;
use std::io::Error;
use std::net::IpAddr;
use std::sync::Arc;

use std::time::{Duration, Instant};

use crate::bgp::metrics;
use crate::telemetry::{MetricRecord, Unit, Value};
use collision::PendingConn;
use out_queue::QueuedRoutes;
use state_connect::Dial;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, oneshot, Semaphore};

/// Whether a peer may be several hops away: its `multihop`, else false for
/// eBGP (RFC 4271 Section 6.3) and true for iBGP.
pub(crate) fn is_multihop(config: &PeerConfig, session_type: SessionType) -> bool {
    config.multihop.unwrap_or(session_type == SessionType::Ibgp)
}

/// TTL of what we send to a peer: 255 with GTSM (RFC 5082 Section 3), else
/// 1, or 255 to a multihop peer. Without `multihop` and a configured AS, the
/// session type isn't known yet: 255.
pub(crate) fn outgoing_ttl(config: &PeerConfig, local_asn: Asn) -> u8 {
    let multihop = match (config.multihop, config.asn) {
        (Some(multihop), _) => multihop,
        (None, Some(asn)) => is_multihop(config, SessionType::new(local_asn, asn)),
        (None, None) => true,
    };
    if config.ttl_min.is_none() && !multihop {
        TTL_ONE_HOP
    } else {
        TTL_MAX
    }
}

/// Parameters from received BGP OPEN message
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpOpenParams {
    pub peer_asn: Asn,
    pub peer_hold_time: HoldTime,
    pub peer_bgp_id: u32,
    pub local_asn: Asn,
    pub local_hold_time: HoldTime,
    pub peer_capabilities: PeerCapabilities,
}

/// Local router configuration passed to each peer
#[derive(Debug, Clone)]
pub struct LocalConfig {
    pub asn: Asn,
    pub bgp_id: std::net::Ipv4Addr,
    pub hold_time: HoldTime,
    pub cluster_id: std::net::Ipv4Addr,
    /// Resolved LLGR config (server + peer merged). None = disabled.
    pub llgr: Option<LlgrConfig>,
    /// ConnectRetryTime (RFC 4271 Section 8.1.2)
    pub connect_retry_secs: u64,
}

/// Route updates a peer can have at the server, not yet processed, before it
/// stops reading.
const ROUTE_UPDATE_PERMITS: usize = 4;

/// Routes at which `pending_routes` is flushed without waiting for the flush
/// timer.
const ROUTE_FLUSH_WATERMARK: usize = 1000;

/// A message in the outbound queue.
#[derive(Debug)]
enum QueuedMessage {
    Routes(QueuedRoutes),
    /// End-of-RIB advertises no destination, so it starts no MRAI window
    /// (RFC 4271 Section 9.2.1.1).
    EndOfRib(Vec<u8>),
    RouteRefresh(Vec<u8>),
}

/// (announced routes, withdrawn routes)
pub(super) type RouteChanges = (Vec<RoutePath>, Vec<PathKey>);

mod caps;
mod collision;
mod conn;
mod restart;
pub use caps::PeerCapabilities;
use conn::{PeerConn, WriteEvent};
pub use restart::GracefulRestartState;
mod fsm;
mod incoming;
mod msg;
mod out_queue;
mod state_active;
mod state_connect;
mod state_established;
mod state_idle;
mod state_openconfirm;
mod state_opensent;
mod states;

pub mod outgoing;
mod outgoing_attrs;

// Re-export FSM types so they can be used from outside the peer module
pub use fsm::{BgpState, Fsm, FsmEvent, FsmTimers};

// TODO: Add support for RFC 9069 reason 6 (Local system closed, TLV data follows)
// for Loc-RIB monitoring support
/// Why a peer went down, as BMP reports it (RFC 7854 Section 4.9).
#[derive(Clone, Debug)]
pub enum PeerDownReason {
    LocalNotification(NotificationMessage), // reason 1: local sent NOTIFICATION (data = BGP NOTIFICATION PDU)
    LocalNoNotification(Option<FsmEvent>), // reason 2: local closed, no NOTIFICATION (data = 2-byte FSM event code, 0 if none)
    RemoteNotification(NotificationMessage), // reason 3: remote sent NOTIFICATION (data = BGP NOTIFICATION PDU)
    RemoteNoNotification,                    // reason 4: remote closed, no NOTIFICATION (no data)
    PeerDeConfigured,                        // reason 5: peer de-configured (no data)
}

impl fmt::Display for PeerDownReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            PeerDownReason::LocalNotification(_) => "local-notification",
            PeerDownReason::LocalNoNotification(_) => "local-no-notification",
            PeerDownReason::RemoteNotification(_) => "remote-notification",
            PeerDownReason::RemoteNoNotification => "remote-no-notification",
            PeerDownReason::PeerDeConfigured => "peer-deconfigured",
        };
        write!(formatter, "{}", reason)
    }
}

/// Errors that can occur during peer FSM event processing
#[derive(Debug)]
pub enum PeerError {
    /// FSM protocol error - unexpected event in current state
    FsmError,
    /// Automatic stop requested with cease subcode
    AutomaticStop(CeaseSubcode),
    /// BGP UPDATE message validation error
    UpdateError,
    /// I/O error during message send/receive
    IoError(Error),
}

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerError::FsmError => write!(f, "FSM protocol error"),
            PeerError::AutomaticStop(subcode) => write!(f, "automatic stop: {:?}", subcode),
            PeerError::UpdateError => write!(f, "UPDATE message error"),
            PeerError::IoError(e) => write!(f, "I/O error: {}", e),
        }
    }
}

impl From<Error> for PeerError {
    fn from(e: Error) -> Self {
        PeerError::IoError(e)
    }
}

impl From<PeerError> for Error {
    fn from(e: PeerError) -> Self {
        match e {
            PeerError::IoError(io_err) => io_err,
            _ => Error::other(e.to_string()),
        }
    }
}

/// RFC 4271 8.1.1: Maximum IdleHoldTime for DampPeerOscillations backoff.
const MAX_IDLE_HOLD_TIME: Duration = Duration::from_secs(120);

/// Counts a peer's sessions since we started, to tell messages for an earlier
/// session apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionNum(pub(crate) u64);

impl SessionNum {
    /// Before the first session.
    pub const NONE: SessionNum = SessionNum(0);

    /// The session after this one.
    pub fn next(self) -> Self {
        SessionNum(self.0.wrapping_add(1))
    }
}

impl Default for SessionNum {
    fn default() -> Self {
        SessionNum::NONE
    }
}

impl fmt::Display for SessionNum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Ops for a peer task.
pub enum PeerOp {
    /// Routes to send in the given session.
    SendRoutes {
        session_num: SessionNum,
        routes: QueuedRoutes,
    },
    SendRouteRefresh {
        afi: Afi,
        safi: Safi,
        subtype: RouteRefreshSubtype,
    },
    GetStatistics(oneshot::Sender<PeerStatistics>),
    /// Graceful shutdown - sends CEASE NOTIFICATION with given subcode and closes connection.
    /// The sender fires once the CEASE is written, or right away if there is none.
    Shutdown(CeaseSubcode, oneshot::Sender<()>),
    /// RFC 4271 Event 8: AutomaticStop - sends CEASE and stays down until a manual start,
    /// keeping the task alive
    AutomaticStop(CeaseSubcode),
    /// Hard reset - sends CEASE/ADMINISTRATIVE_RESET, closes connection, but keeps task alive
    /// Peer will auto-reconnect after idle hold timer
    HardReset,
    /// RFC 4271 Event 1: ManualStart - admin starts the peer connection
    ManualStart,
    /// RFC 4271 Event 2: ManualStop - admin stops the peer connection. The sender is as
    /// in `Shutdown`.
    ManualStop(oneshot::Sender<()>),
    /// RFC 4271 Event 3: AutomaticStart - system automatically starts (non-passive)
    AutomaticStart,
    /// RFC 4271 Event 4: ManualStart_with_PassiveTcpEstablishment
    ManualStartPassive,
    /// RFC 4271 Event 5: AutomaticStartPassive - system automatically starts (passive)
    AutomaticStartPassive,
    /// Incoming TCP connection accepted - peer should transition to OpenSent
    TcpConnectionAccepted {
        tcp_tx: OwnedWriteHalf,
        tcp_rx: OwnedReadHalf,
    },
    /// Config for the running session, changed by a commit.
    SetConfig(Box<PeerConfig>),
    /// Address families whose routes still wait for selection after our restart.
    SetDeferredAfiSafis(AfiSafiMask),
    /// Send End-of-RIB for an AFI/SAFI, once per session.
    SendEndOfRib {
        session_num: SessionNum,
        afi_safi: AfiSafi,
    },
}

/// Statistics for BGP messages
#[derive(Debug, Clone, Default)]
pub struct PeerStatistics {
    pub open_sent: u64,
    pub keepalive_sent: u64,
    pub update_sent: u64,
    pub notification_sent: u64,
    pub open_received: u64,
    pub keepalive_received: u64,
    pub update_received: u64,
    pub notification_received: u64,
    pub route_refresh_received: u64,
    pub route_refresh_sent: u64,
    pub adj_rib_in_count: u64,
}

pub struct Peer {
    pub addr: IpAddr,
    pub port: u16,
    pub fsm: Fsm,
    pub asn: Option<Asn>,
    /// Peer's BGP Router ID from OPEN message
    pub bgp_id: Option<std::net::Ipv4Addr>,
    pub session_type: Option<SessionType>,
    pub statistics: PeerStatistics,
    pub config: PeerConfig,
    /// TCP connection - None when disconnected (Idle/Connect/Active states)
    conn: Option<PeerConn>,
    /// A second connection from the peer, held next to `conn` (collision.rs).
    conn_pending: Option<PendingConn>,
    /// True if `conn` was initiated by us (dialed), false if accepted.
    conn_dialed: bool,
    /// Our dial in flight.
    dial: Option<Dial>,
    peer_op_rx: mpsc::UnboundedReceiver<PeerOp>,
    peer_event_tx: PeerEventSender,
    /// Local router configuration
    local_config: LocalConfig,
    /// Address families whose routes the kernel preserved over our restart.
    preserved_afi_safis: AfiSafiMask,
    /// Address families whose routes still wait for selection after our restart.
    deferred_afi_safis: AfiSafiMask,
    krib: KribClient,
    /// Consecutive disconnect count for DampPeerOscillations backoff (RFC 4271 8.1.1)
    consecutive_down_count: u32,
    /// RFC 5492: peer rejected capabilities (NOTIFICATION code 2 subcode 4).
    /// When true, OPEN messages are sent without capabilities.
    capabilities_suppressed: bool,
    /// Stopped by the operator or over the max prefix limit. Stays down until
    /// a manual start.
    stopped: bool,
    /// Timestamp when Established state was entered (for stability-based damping reset)
    established_at: Option<Instant>,
    /// Number of the current or last Established session, counted from 1.
    session_num: SessionNum,
    /// RFC 4271 9.2.1.1: Last time we sent an UPDATE
    last_update_sent: Option<Instant>,
    /// UPDATEs and ROUTE-REFRESHes, sent in order by the MRAI timer so none
    /// overtakes another
    send_queue: Vec<QueuedMessage>,
    /// MinRouteAdvertisementIntervalTimer from config
    mrai_interval: Duration,
    /// OPEN message sent to peer (for BMP PeerUp)
    sent_open: Option<OpenMessage>,
    /// OPEN message received from peer (for BMP PeerUp)
    received_open: Option<OpenMessage>,
    /// Peer capabilities
    capabilities: PeerCapabilities,
    /// Graceful Restart runtime state (RFC 4724)
    gr_state: Option<GracefulRestartState>,
    /// Accumulated route events awaiting flush to server, in temporal order.
    pending_routes: Vec<PendingRoute>,
    /// Flush `pending_routes` once it holds this many.
    route_flush_watermark: usize,
    /// Each `PeerUpdate` takes one until the server drops it. The peer stops
    /// reading while none are free.
    route_update_permits: Arc<Semaphore>,
    /// AFI/SAFIs whose End-of-RIB arrived this session.
    eor_received: HashSet<AfiSafi>,
    /// AFI/SAFIs whose End-of-RIB we sent this session.
    eor_sent: HashSet<AfiSafi>,
}

impl Peer {
    /// Create a new Peer in Idle state (RFC 4271 8.2.2).
    /// Peer starts without TCP connection - use ManualStart to initiate connection.
    pub fn new(
        addr: IpAddr,
        peer_op_rx: mpsc::UnboundedReceiver<PeerOp>,
        peer_event_tx: PeerEventSender,
        local_config: LocalConfig,
        preserved_afi_safis: AfiSafiMask,
        config: PeerConfig,
        krib: KribClient,
    ) -> Self {
        Peer {
            addr,
            port: config.port,
            fsm: Fsm::new(config.delay_open_time(), config.passive_mode),
            conn: None,
            conn_pending: None,
            conn_dialed: false,
            dial: None,
            asn: None,
            bgp_id: None,
            session_type: None,
            statistics: PeerStatistics::default(),
            mrai_interval: Duration::from_secs(
                config.min_route_advertisement_interval_secs.unwrap_or(0),
            ),
            last_update_sent: None,
            send_queue: Vec::new(),
            peer_op_rx,
            peer_event_tx,
            local_config,
            preserved_afi_safis,
            deferred_afi_safis: AfiSafiMask::NONE,
            krib,
            consecutive_down_count: 0,
            capabilities_suppressed: false,
            // Admin-down peers must not auto-start or accept connections
            // until an explicit ManualStart.
            stopped: config.admin_down,
            config,
            established_at: None,
            session_num: SessionNum::NONE,
            sent_open: None,
            received_open: None,
            capabilities: PeerCapabilities::default(),
            gr_state: None,
            pending_routes: Vec::new(),
            route_flush_watermark: ROUTE_FLUSH_WATERMARK,
            route_update_permits: Arc::new(Semaphore::new(ROUTE_UPDATE_PERMITS)),
            eor_received: HashSet::new(),
            eor_sent: HashSet::new(),
        }
    }

    /// Hand a metric to the server, which emits it. Arguments as in
    /// `MetricRecord::new`.
    fn metric(
        &self,
        name: &str,
        value: impl Into<Value>,
        unit: Unit,
        dimensions: &[(&str, &dyn fmt::Display)],
        dimension_sets: &[&[&str]],
        context: &[(&str, &dyn fmt::Display)],
    ) {
        let record = MetricRecord::new(name, value, unit, dimensions, dimension_sets, context);
        self.peer_event_tx.send(PeerEventBody::Metric(record));
    }

    /// Attribute types skipped unparsed in UPDATEs from this peer.
    /// RFC 9012 Section 11: a filtered Tunnel Encapsulation attribute is
    /// neither processed nor distributed.
    fn skip_attrs(&self) -> &'static [u8] {
        if self.config.tunnel_encap_accept {
            &[]
        } else {
            &[attr_type_code::TUNNEL_ENCAPSULATION]
        }
    }

    fn pending_route_count(&self) -> usize {
        self.pending_routes.len()
    }

    /// Flush accumulated route events to the server in temporal order.
    fn flush_pending_routes(&mut self) {
        let routes = std::mem::take(&mut self.pending_routes);
        self.peer_event_tx.send(PeerEventBody::Update {
            routes,
            permit: self.route_update_permits.clone().try_acquire_owned().ok(),
        });
    }

    /// True while all route update permits are at the server.
    fn no_route_update_permit(&self) -> bool {
        self.route_update_permits.available_permits() == 0
    }

    /// Main peer task - handles the full lifecycle of a BGP peer.
    /// Runs until shut down or the server is gone.
    pub async fn run(mut self) {
        let peer_ip = self.addr;
        debug!(peer_ip = %peer_ip, "starting peer task");

        loop {
            let must_stop = match self.fsm.state() {
                BgpState::Idle => self.handle_idle_state().await,
                BgpState::Connect => self.handle_connect_state().await,
                BgpState::Active => self.handle_active_state().await,
                BgpState::OpenSent | BgpState::OpenConfirm => self.handle_open_states().await,
                BgpState::Established => self.handle_established().await,
            };
            if must_stop {
                return;
            }
        }
    }

    /// Handle PeerOp::AutomaticStop in a state other than Idle.
    async fn automatic_stop(&mut self, subcode: CeaseSubcode) {
        self.try_process_event(&FsmEvent::AutomaticStop(subcode))
            .await;
        // After disconnect, so a GR restart timer is cancelled too
        self.set_stopped();
    }

    /// Stay down until a manual start: no automatic restart, and no GR restart
    /// timer, since the server drops the routes GR would have kept.
    fn set_stopped(&mut self) {
        self.stopped = true;
        self.cancel_gr_restart_timer();
        self.peer_event_tx.send(PeerEventBody::SessionStopped);
    }

    /// Disconnect TCP and transition FSM.
    fn disconnect(&mut self, apply_damping: bool, reason: PeerDownReason) {
        let had_connection = self.conn.is_some();
        let was_established = self.established_at.is_some();

        if was_established {
            self.metric(
                metrics::SESSION_DOWN_COUNT,
                1,
                Unit::Count,
                &[("Peer", &self.addr)],
                &[&["Peer"]],
                &[("Reason", &reason)],
            );
        }

        // RFC 4724: Extract GR AFI/SAFIs if routes should be preserved
        let gr_afi_safis = if self.should_preserve_routes_with_gr(&reason) {
            self.capabilities.gr_afi_safis()
        } else {
            vec![]
        };

        if let Some(mut conn) = self.conn.take() {
            while let Ok(event) = conn.write_event_rx.try_recv() {
                self.handle_write_event(event);
            }
        }
        self.conn_pending = None;
        self.conn_dialed = false;
        self.dial = None;
        self.established_at = None;
        // MRAI state belongs to the session (RFC 4271 Section 8.2.2).
        self.send_queue.clear();
        self.last_update_sent = None;
        self.fsm.timers.stop_hold_timer();
        self.fsm.timers.stop_keepalive_timer();
        self.fsm.timers.stop_delay_open_timer();

        if had_connection {
            // A collision loss is not peer oscillation: the loser reconnects
            // on the base idle hold. Connection Rejected is damped (RFC 4486
            // Section 4).
            let is_collision = matches!(
                &reason,
                PeerDownReason::RemoteNotification(n)
                    if matches!(
                        n.error(),
                        BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution)
                    )
            );
            if apply_damping && !is_collision {
                self.consecutive_down_count += 1;
            }

            // Start GR timer if applicable
            if !gr_afi_safis.is_empty() {
                self.start_gr_restart_timer();
            }

            // Routes received before the drop go to the server ahead of it.
            if !self.pending_routes.is_empty() {
                self.flush_pending_routes();
            }
            self.peer_event_tx.send(PeerEventBody::Disconnected {
                reason,
                was_established,
                gr_afi_safis,
            });
        }
    }

    /// Compute idle hold time with DampPeerOscillations backoff (RFC 4271 8.1.1).
    /// Returns None if automatic restart is disabled.
    fn get_idle_hold_time(&self) -> Option<Duration> {
        let cfg = &self.config;
        let base = Duration::from_secs(cfg.idle_hold_time_secs?);
        if !cfg.damp_peer_oscillations || self.consecutive_down_count == 0 {
            Some(base)
        } else {
            let exp = self.consecutive_down_count.min(6);
            let backoff = base * 2u32.pow(exp);
            Some(backoff.min(MAX_IDLE_HOLD_TIME))
        }
    }

    /// Notify server of state change.
    fn notify_state_change(&self) {
        self.peer_event_tx.send(PeerEventBody::StateChanged {
            state: self.fsm.state(),
            session_num: self.session_num,
        });
    }

    /// Get current BGP state
    pub fn state(&self) -> BgpState {
        self.fsm.state()
    }

    fn handle_write_event(&mut self, event: WriteEvent) {
        match event {
            WriteEvent::UpdateWritten => self.statistics.update_sent += 1,
        }
    }

    /// Check if NOTIFICATION can be sent (RFC 4271 8.2.1.5).
    fn can_send_notification(&self) -> bool {
        self.conn.is_some()
            && (self.config.send_notification_without_open || self.statistics.open_sent > 0)
    }

    /// Parse BGP message from raw bytes received from TCP connection.
    ///
    /// RFC 4271 Section 4.1: BGP header is 19 bytes, message type at byte 18.
    ///
    /// # Arguments
    /// * `bytes` - Complete BGP message including header
    /// * `format` - Message encoding format based on negotiated capabilities
    ///
    /// # Note on format during OPEN exchange
    /// During OPEN message exchange, `format` MUST have `use_4byte_asn: false` because:
    /// - RFC 6793: OPEN messages always use 2-byte ASN encoding
    /// - If peer ASN > 65535, OPEN uses AS_TRANS (23456) and real ASN goes in capability
    /// - Only after OPEN negotiation can we determine if peer supports 4-byte ASNs
    fn parse_bgp_message(
        bytes: &[u8],
        format: MessageFormat,
        skip_attrs: &[u8],
    ) -> Result<BgpMessage, ParserError> {
        let message_type = bytes[18];
        let body = bytes[19..].to_vec();
        BgpMessage::from_bytes(message_type, body, bytes, format, skip_attrs)
    }

    /// Convert BGP parse error to FSM event for error handling.
    ///
    /// RFC 4271 Events 21, 22: Different error types trigger different FSM events.
    fn parse_error_to_fsm_event(error: &ParserError) -> FsmEvent {
        if let Some(notif) = NotificationMessage::from_parser_error(error) {
            match notif.error() {
                BgpError::MessageHeaderError(_) => FsmEvent::BgpHeaderErr(notif),
                BgpError::OpenMessageError(_) => FsmEvent::BgpOpenMsgErr(notif),
                _ => FsmEvent::TcpConnectionFails,
            }
        } else {
            FsmEvent::TcpConnectionFails
        }
    }

    /// Handle received message during DelayOpen timer wait.
    ///
    /// Common logic for both Active and Connect states while waiting for DelayOpenTimer.
    /// Handles messages, parse errors, and connection failures.
    ///
    /// RFC 4271 Section 8: DelayOpen optional session attribute allows delaying
    /// OPEN message to reduce resource consumption from connection collisions.
    async fn handle_delay_open_message(&mut self, result: Option<Result<Vec<u8>, ParserError>>) {
        match result {
            Some(Ok(bytes)) => match Self::parse_bgp_message(&bytes, PRE_OPEN_FORMAT, &[]) {
                Ok(message) => {
                    self.track_received_message(&message);
                    match message {
                        BgpMessage::Open(open) => {
                            if self.on_conn_open(&open).await {
                                return;
                            }
                            self.process_delay_open(open).await;
                        }
                        BgpMessage::Notification(notif) => {
                            if self.on_conn_lost().await {
                                return;
                            }
                            self.handle_notification_received(&notif).await;
                        }
                        // The FSM goes to Idle on these (RFC 4271 Section 8.2.2, Events
                        // 26-27). ROUTE-REFRESH has no event, so we handle it like an
                        // UPDATE.
                        BgpMessage::Keepalive(_) => {
                            self.try_process_event(&FsmEvent::BgpKeepaliveReceived)
                                .await;
                        }
                        BgpMessage::Update(_) | BgpMessage::RouteRefresh(_) => {
                            self.try_process_event(&FsmEvent::BgpUpdateReceived).await;
                        }
                    }
                }
                Err(e) => {
                    debug!(peer_ip = %self.addr, error = ?e, "parse error while waiting for DelayOpen");
                    let event = Self::parse_error_to_fsm_event(&e);
                    self.try_process_event(&event).await;
                }
            },
            Some(Err(e)) => {
                // Header validation error from read task
                debug!(peer_ip = %self.addr, error = %e, "connection error while waiting for DelayOpen");
                if self.can_take_over() {
                    if self.config.send_notification_without_open {
                        if let Some(notif) = NotificationMessage::from_parser_error(&e) {
                            let _ = self.send_notification(notif);
                        }
                    }
                    self.on_conn_lost().await;
                    return;
                }
                let event = Self::parse_error_to_fsm_event(&e);
                self.try_process_event(&event).await;
            }
            None => {
                if self.on_conn_lost().await {
                    return;
                }
                // Read task exited without error - connection failure
                debug!(peer_ip = %self.addr, "read task exited unexpectedly");
                self.try_process_event(&FsmEvent::TcpConnectionFails).await;
            }
        }
    }

    /// Process the peer's OPEN received while the DelayOpen timer runs
    /// (RFC 4271 Event 20).
    pub(super) async fn process_delay_open(&mut self, open: OpenMessage) {
        debug!(peer_ip = %self.addr, "OPEN received while DelayOpen running");
        self.fsm.timers.stop_delay_open_timer();
        // Mirror the normal OPEN path (handle_message): store the peer's BGP
        // Router ID and negotiate capabilities from the received OPEN.
        self.bgp_id = Some(std::net::Ipv4Addr::from(open.bgp_identifier.to_be_bytes()));
        let peer_capabilities = msg::extract_capabilities(&open);
        let event = FsmEvent::BgpOpenWithDelayOpenTimer(BgpOpenParams {
            peer_asn: open.asn,
            peer_hold_time: open.hold_time,
            local_asn: self.local_config.asn,
            local_hold_time: self.local_config.hold_time,
            peer_capabilities,
            peer_bgp_id: open.bgp_identifier,
        });
        // Store received OPEN for BMP PeerUp.
        self.received_open = Some(open);
        if let Err(e) = self.process_event(&event).await {
            error!(peer_ip = %self.addr, error = %e, "failed to send response to OPEN");
            self.disconnect(true, PeerDownReason::LocalNoNotification(Some(event)));
        }
    }
}

#[cfg(test)]
pub mod test_helpers {
    use super::*;
    use crate::bgp::server::test_helpers::peer_task_id;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    pub async fn create_test_peer_with_state(state: BgpState) -> Peer {
        // Create a test TCP connection
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Spawn task to accept connection and drain data
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (mut rx, _tx) = stream.into_split();
                let mut buf = vec![0u8; 4096];
                while rx.read(&mut buf).await.is_ok() {}
            }
        });

        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (tcp_rx, tcp_tx) = client.into_split();

        // Create dummy channels for testing
        let (_peer_op_tx, peer_op_rx) = mpsc::unbounded_channel();
        let (peer_event_tx, _peer_event_rx) = mpsc::unbounded_channel();

        // Create peer directly for testing
        let local_config = LocalConfig {
            asn: Asn::new(65000).unwrap(),
            bgp_id: std::net::Ipv4Addr::new(1, 1, 1, 1),
            hold_time: HoldTime::default(),
            cluster_id: std::net::Ipv4Addr::new(1, 1, 1, 1),
            llgr: None,
            connect_retry_secs: 120,
        };
        Peer {
            addr: addr.ip(),
            port: addr.port(),
            fsm: Fsm::with_state(state, false),
            conn: Some(PeerConn::new(tcp_tx, tcp_rx)),
            conn_pending: None,
            conn_dialed: false,
            dial: None,
            asn: Asn::new(65001),
            bgp_id: Some(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            session_type: Some(SessionType::Ebgp),
            statistics: PeerStatistics::default(),
            config: PeerConfig::default(),
            peer_op_rx,
            peer_event_tx: PeerEventSender::new(peer_task_id(), peer_event_tx),
            local_config,
            preserved_afi_safis: AfiSafiMask::NONE,
            deferred_afi_safis: AfiSafiMask::NONE,
            krib: KribClient::disconnected(),
            consecutive_down_count: 0,
            capabilities_suppressed: false,
            stopped: false,
            established_at: None,
            session_num: SessionNum::NONE,
            mrai_interval: Duration::from_secs(0),
            last_update_sent: None,
            send_queue: Vec::new(),
            sent_open: None,
            received_open: None,
            capabilities: PeerCapabilities::default(),
            gr_state: None,
            pending_routes: Vec::new(),
            route_flush_watermark: ROUTE_FLUSH_WATERMARK,
            route_update_permits: Arc::new(Semaphore::new(ROUTE_UPDATE_PERMITS)),
            eor_received: HashSet::new(),
            eor_sent: HashSet::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;
    use crate::bgp::wire::msg::Message;
    use crate::bgp::wire::msg_keepalive::KeepaliveMessage;
    use crate::bgp::wire::msg_route_refresh::RouteRefreshMessage;
    use crate::bgp::wire::msg_update::UpdateMessage;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    #[test]
    fn test_is_multihop() {
        // (multihop, session type, multihop in effect)
        let cases = [
            (None, SessionType::Ebgp, false),
            (None, SessionType::Ibgp, true),
            (Some(true), SessionType::Ebgp, true),
            (Some(false), SessionType::Ibgp, false),
        ];
        for (configured, session_type, expected) in cases {
            let config = PeerConfig {
                multihop: configured,
                ..Default::default()
            };
            assert_eq!(
                is_multihop(&config, session_type),
                expected,
                "{:?} {:?}",
                configured,
                session_type
            );
        }
    }

    #[test]
    fn test_outgoing_ttl() {
        // (multihop, peer AS, ttl-min, TTL) with local AS 65001
        let cases = [
            (None, Some(65002), None, TTL_ONE_HOP),
            (None, Some(65001), None, TTL_MAX),
            (None, None, None, TTL_MAX),
            (Some(true), Some(65002), None, TTL_MAX),
            (Some(false), Some(65001), None, TTL_ONE_HOP),
            (Some(false), None, None, TTL_ONE_HOP),
            (None, Some(65002), Some(255), TTL_MAX),
            (Some(false), Some(65002), Some(254), TTL_MAX),
        ];
        for (multihop, asn, ttl_min, expected) in cases {
            let peer = PeerConfig {
                multihop,
                asn: asn.and_then(Asn::new),
                ttl_min,
                ..Default::default()
            };
            assert_eq!(
                outgoing_ttl(&peer, Asn::new(65001).unwrap()),
                expected,
                "{:?} {:?} {:?}",
                multihop,
                asn,
                ttl_min
            );
        }
    }

    #[tokio::test]
    async fn test_run_stops() {
        // Nothing listens on this port, so a dial in Connect fails.
        let closed_port = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };
        // (state, close the channel instead of sending Shutdown)
        for (state, close) in [
            (BgpState::Idle, false),
            (BgpState::Idle, true),
            (BgpState::Connect, false),
            (BgpState::Connect, true),
            (BgpState::Active, false),
            (BgpState::Active, true),
            (BgpState::OpenSent, false),
            (BgpState::OpenSent, true),
            (BgpState::OpenConfirm, false),
            (BgpState::OpenConfirm, true),
            (BgpState::Established, false),
            (BgpState::Established, true),
        ] {
            let mut peer = create_test_peer_with_state(state).await;
            let (peer_op_tx, peer_op_rx) = mpsc::unbounded_channel();
            peer.peer_op_rx = peer_op_rx;
            if matches!(state, BgpState::Idle | BgpState::Connect | BgpState::Active) {
                peer.conn = None;
            }
            peer.port = closed_port;
            if close {
                drop(peer_op_tx);
            } else {
                peer_op_tx
                    .send(PeerOp::Shutdown(
                        CeaseSubcode::AdministrativeShutdown,
                        oneshot::channel().0,
                    ))
                    .unwrap();
            }
            let task = tokio::spawn(peer.run());
            assert!(
                timeout(Duration::from_secs(10), task).await.is_ok(),
                "peer task still running in {state:?} (close={close})"
            );
        }
    }

    #[tokio::test]
    async fn test_peer_stopped_fires_after_cease() {
        let removed = CeaseSubcode::PeerDeconfigured;
        let stopped = CeaseSubcode::AdministrativeShutdown;
        for (state, subcode) in [
            (BgpState::OpenSent, &removed),
            (BgpState::OpenSent, &stopped),
            (BgpState::Established, &removed),
            (BgpState::Established, &stopped),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut remote, _) = listener.accept().await.unwrap();
            let (tcp_rx, tcp_tx) = client.into_split();
            let mut peer = create_test_peer_with_state(state).await;
            peer.statistics.open_sent = 1;
            let (peer_op_tx, peer_op_rx) = mpsc::unbounded_channel();
            peer.peer_op_rx = peer_op_rx;

            // More than the socket buffers hold, so the Cease has to wait
            // until the remote reads.
            let conn = PeerConn::new(tcp_tx, tcp_rx);
            conn.write(vec![0; 16 * 1024 * 1024]).unwrap();
            remote.readable().await.unwrap();
            peer.conn = Some(conn);

            let (peer_stopped_tx, mut peer_stopped_rx) = oneshot::channel();
            let stop = if *subcode == removed {
                PeerOp::Shutdown(subcode.clone(), peer_stopped_tx)
            } else {
                PeerOp::ManualStop(peer_stopped_tx)
            };
            peer_op_tx.send(stop).unwrap();
            tokio::spawn(peer.run());
            assert!(
                timeout(Duration::from_millis(300), &mut peer_stopped_rx)
                    .await
                    .is_err(),
                "{state:?} {subcode:?}: fired before the Cease was written"
            );

            let mut received = Vec::new();
            timeout(Duration::from_secs(10), remote.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            let cease = NotificationMessage::new(BgpError::Cease(subcode.clone()), Vec::new());
            assert!(
                received.ends_with(&cease.serialize()),
                "{state:?} {subcode:?}"
            );
            let stopped = timeout(Duration::from_secs(10), peer_stopped_rx).await;
            assert_eq!(stopped, Ok(Ok(())), "{state:?} {subcode:?}");
        }
    }

    #[tokio::test]
    async fn test_peer_stopped_fires_without_connection() {
        for passive_mode in [false, true] {
            for remove in [false, true] {
                let mut peer = create_test_peer_with_state(BgpState::Idle).await;
                peer.conn = None;
                peer.config.passive_mode = passive_mode;
                let (peer_op_tx, peer_op_rx) = mpsc::unbounded_channel();
                peer.peer_op_rx = peer_op_rx;
                let (peer_stopped_tx, peer_stopped_rx) = oneshot::channel();
                let stop = if remove {
                    PeerOp::Shutdown(CeaseSubcode::PeerDeconfigured, peer_stopped_tx)
                } else {
                    PeerOp::ManualStop(peer_stopped_tx)
                };
                peer_op_tx.send(stop).unwrap();
                tokio::spawn(peer.run());
                let stopped = timeout(Duration::from_secs(10), peer_stopped_rx).await;
                assert_eq!(
                    stopped,
                    Ok(Ok(())),
                    "passive_mode={passive_mode} remove={remove}"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_delay_open_unexpected_message() {
        let messages = [
            BgpMessage::Keepalive(KeepaliveMessage {}),
            BgpMessage::Update(UpdateMessage::new_eor(
                Afi::Ipv4,
                Safi::Unicast,
                PRE_OPEN_FORMAT,
            )),
            BgpMessage::RouteRefresh(RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast)),
        ];
        for state in [BgpState::Connect, BgpState::Active] {
            for message in &messages {
                let mut peer = create_test_peer_with_state(state).await;
                peer.fsm.timers.start_delay_open_timer();

                peer.handle_delay_open_message(Some(Ok(message.serialize())))
                    .await;

                let case = format!("{message:?} in {state:?}");
                assert_eq!(peer.state(), BgpState::Idle, "{case}");
                assert!(peer.conn.is_none(), "{case}");
                assert!(!peer.fsm.timers.delay_open_timer_running(), "{case}");
                assert_eq!(peer.fsm.connect_retry_counter, 1, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn test_get_idle_hold_time() {
        // (idle_hold_secs, damping, down_count, expected_secs)
        let cases = [
            (Some(30), true, 0, Some(30)),   // No downs -> base
            (Some(30), true, 1, Some(60)),   // 1 down -> 30*2
            (Some(30), true, 2, Some(120)),  // 2 downs -> 30*4, capped at 120
            (Some(30), true, 3, Some(120)),  // 3 downs -> 30*8=240, capped at 120
            (Some(30), false, 5, Some(30)),  // Damping disabled -> base
            (Some(10), true, 1, Some(20)),   // 10*2
            (Some(10), true, 3, Some(80)),   // 10*8
            (Some(10), true, 6, Some(120)),  // 10*64=640, capped at 120
            (Some(10), true, 10, Some(120)), // exp capped at 6 -> 10*64=640, capped at 120
            (None, true, 0, None),           // Disabled -> None
            (None, true, 5, None),           // Disabled with damping -> still None
        ];
        for (idle, damp, count, expected) in cases {
            let mut peer = create_test_peer_with_state(BgpState::Idle).await;
            peer.config.idle_hold_time_secs = idle;
            peer.config.damp_peer_oscillations = damp;
            peer.consecutive_down_count = count;
            assert_eq!(
                peer.get_idle_hold_time(),
                expected.map(Duration::from_secs),
                "idle={:?}, damp={}, count={}",
                idle,
                damp,
                count
            );
        }
    }
}
