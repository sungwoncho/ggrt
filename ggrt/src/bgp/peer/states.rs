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

use super::fsm::{BgpState, FsmEvent};
use super::state_connect::wait_dial;
use super::{Peer, PeerError, PeerOp};
use crate::bgp::log::{debug, error, info};
use crate::bgp::metrics;
use crate::bgp::peer::PeerDownReason;
use crate::bgp::wire::msg::{BgpMessage, Message};
use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};
use crate::telemetry::Unit;
use std::time::Duration;
use tokio::sync::oneshot;

impl Peer {
    /// Handle OpenSent and OpenConfirm states
    /// Returns true if the task must stop.
    pub(super) async fn handle_open_states(&mut self) -> bool {
        let peer_ip = self.addr;

        // Timer interval for hold/keepalive checks
        let mut timer_interval = tokio::time::interval(Duration::from_millis(500));

        loop {
            let conn = match self.conn.as_mut() {
                Some(c) => c,
                None => {
                    // Connection lost, transition back to Idle
                    self.try_process_event(&FsmEvent::TcpConnectionFails).await;
                    return false;
                }
            };
            let pending_rx = self.conn_pending.as_mut().map(|p| &mut p.conn_mut().msg_rx);
            let dial = self.dial.as_mut();

            tokio::select! {
                result = conn.msg_rx.recv() => {
                    match result {
                        Some(Ok(bytes)) => {
                            let format = self.capabilities.receive_format(self.session_type);
                            let message_type = bytes[18]; // Type is in header byte 18
                            let body = bytes[19..].to_vec(); // Body starts after header

                            match BgpMessage::from_bytes(message_type, body, &bytes, format, self.skip_attrs()) {
                                Ok(message) => {
                                    if let BgpMessage::Open(open) = &message {
                                        if self.on_conn_open(open).await {
                                            return false;
                                        }
                                    }
                                    if let BgpMessage::Notification(_) = &message {
                                        // The peer closed `conn`, e.g. its side
                                        // of the collision.
                                        if self.can_take_over() {
                                            self.track_received_message(&message);
                                            self.on_conn_lost().await;
                                            return false;
                                        }
                                    }
                                    if let Err(e) = self.handle_received_message(message).await {
                                        error!(peer_ip = %peer_ip, error = %e, "error processing message");
                                        self.disconnect(true, PeerDownReason::RemoteNoNotification);
                                        return false;
                                    }
                                }
                                Err(e) => {
                                    // Parse error - convert to NOTIFICATION if possible
                                    error!(peer_ip = %peer_ip, error = ?e, "error parsing message");
                                    if let Some(notif) = NotificationMessage::from_parser_error(&e) {
                                        let _ = self.send_notification(notif.clone());
                                        self.disconnect(true, PeerDownReason::LocalNotification(notif));
                                    } else {
                                        self.disconnect(true, PeerDownReason::RemoteNoNotification);
                                    }
                                    return false;
                                }
                            }
                        }
                        Some(Err(e)) => {
                            // Header validation error from read task
                            error!(peer_ip = %peer_ip, error = ?e, "error reading message");
                            let notif = NotificationMessage::from_parser_error(&e);
                            if let Some(notif) = &notif {
                                let _ = self.send_notification(notif.clone());
                            }
                            if !self.on_conn_lost().await {
                                let reason = notif.map_or(
                                    PeerDownReason::RemoteNoNotification,
                                    PeerDownReason::LocalNotification,
                                );
                                self.disconnect(true, reason);
                            }
                            return false;
                        }
                        None => {
                            if self.on_conn_lost().await {
                                return false;
                            }
                            // Read task exited without error - connection failure
                            error!(peer_ip = %peer_ip, "read task exited unexpectedly");
                            self.disconnect(true, PeerDownReason::RemoteNoNotification);
                            return false;
                        }
                    }
                }

                result = async { match pending_rx { Some(rx) => rx.recv().await, None => std::future::pending().await } } => {
                    self.on_pending_msg(result).await;
                }

                result = wait_dial(dial) => {
                    self.on_late_dial(result);
                }

                op = self.peer_op_rx.recv() => {
                    // Channel closed: the server is gone.
                    let Some(op) = op else {
                        return true;
                    };
                    match op {
                        PeerOp::SendRoutes { .. } => {
                            // RFC violation: UPDATEs not allowed in OpenSent/OpenConfirm
                            // Drop silently
                        }
                        PeerOp::SendRouteRefresh { .. } => {
                            // ROUTE_REFRESH only allowed in Established state
                            // Drop silently
                        }
                        PeerOp::SendEndOfRib { .. } => {
                            // Only relevant in Established state
                            // Drop silently
                        }
                        PeerOp::GetStatistics(response) => {
                            let _ = response.send(self.statistics.clone());
                        }
                        PeerOp::HardReset => {
                            info!(peer_ip = %peer_ip, "hard reset requested");

                            // Send CEASE/ADMINISTRATIVE_RESET notification
                            let notif = NotificationMessage::new(
                                BgpError::Cease(CeaseSubcode::AdministrativeReset),
                                Vec::new()
                            );

                            if let Some(conn) = &mut self.conn {
                                if let Err(e) = conn.write_notification(notif.serialize()) {
                                    error!(peer_ip = %peer_ip, error = %e,
                                          "failed to send hard reset notification");
                                } else {
                                    self.statistics.notification_sent += 1;
                                }
                            }

                            // Close connection and transition to Idle (FSM handles this)
                            self.try_process_event(&FsmEvent::NotifMsgVerErr(notif)).await;

                            // Do NOT return true - keep task alive for reconnection
                            return false;
                        }
                        PeerOp::Shutdown(subcode, peer_stopped_tx) => {
                            self.notify_stopped(peer_stopped_tx);
                            info!(peer_ip = %peer_ip, "shutdown requested");
                            let notif = NotificationMessage::new(BgpError::Cease(subcode), Vec::new());
                            let _ = self.send_notification(notif);
                            return true;
                        }
                        PeerOp::AutomaticStop(subcode) => {
                            self.automatic_stop(subcode).await;
                            return false;
                        }
                        PeerOp::SetConfig(config) => self.config = *config,
                        PeerOp::SetDeferredAfiSafis(afi_safis) => {
                            self.deferred_afi_safis = afi_safis;
                        }
                        PeerOp::ManualStop(peer_stopped_tx) => {
                            info!(peer_ip = %peer_ip, "ManualStop received");
                            self.manual_stop(peer_stopped_tx).await;
                            return false;
                        }
                        PeerOp::ManualStart
                        | PeerOp::ManualStartPassive
                        | PeerOp::AutomaticStart
                        | PeerOp::AutomaticStartPassive => {
                            // Ignored when connected
                        }
                        PeerOp::TcpConnectionAccepted { tcp_tx, tcp_rx } => {
                            self.on_conn_accepted(tcp_tx, tcp_rx).await;
                        }
                    }
                }

                _ = timer_interval.tick() => {
                    // Hold timer check
                    if self.fsm.timers.hold_timer_expired() {
                        error!(peer_ip = %peer_ip, "hold timer expired");
                        self.try_process_event(&FsmEvent::HoldTimerExpires).await;
                        return false;
                    }

                    // Keepalive timer check
                    if self.fsm.timers.keepalive_timer_expired() {
                        if let Err(e) = self.process_event(&FsmEvent::KeepaliveTimerExpires).await {
                            error!(peer_ip = %peer_ip, error = %e, "failed to send keepalive");
                            self.disconnect(true, PeerDownReason::LocalNoNotification(Some(FsmEvent::KeepaliveTimerExpires)));
                            return false;
                        }
                    }
                }
            }

            // Check if we transitioned out of OpenSent/OpenConfirm
            match self.fsm.state() {
                BgpState::OpenSent | BgpState::OpenConfirm => {}
                BgpState::Established => {
                    self.on_established();
                    return false;
                }
                _ => return false,
            }
        }
    }

    /// Handle received NOTIFICATION and generate appropriate event (Event 24 or 25).
    /// Bookkeeping (stats, metric, RFC 5492 suppression) is done by
    /// track_received_message; callers run that first.
    pub(super) async fn handle_notification_received(&mut self, notif: &NotificationMessage) {
        let event = if notif.is_version_error() {
            debug!(peer_ip = %self.addr, "NOTIFICATION with version error received");
            FsmEvent::NotifMsgVerErr(notif.clone())
        } else {
            debug!(peer_ip = %self.addr, "NOTIFICATION received");
            FsmEvent::NotifMsg(notif.clone())
        };
        self.try_process_event(&event).await;
    }

    /// A TCP connection is in place (accepted, dialed, or attached at spawn):
    /// stop ConnectRetryTimer, then start DelayOpen or send OPEN.
    pub(super) async fn connection_ready(&mut self) {
        let direction = if self.conn_dialed {
            "Dialed"
        } else {
            "Accepted"
        };
        self.metric(
            metrics::TCP_CONNECTION_COUNT,
            1,
            Unit::Count,
            &[("Peer", &self.addr), ("Direction", &direction)],
            &[&["Peer"], &["Direction"], &["Peer", "Direction"]],
            &[],
        );
        self.fsm.timers.stop_connect_retry();
        if self.config.delay_open_time_secs.is_some() {
            self.fsm.timers.start_delay_open_timer();
        } else if let Err(e) = self.process_event(&FsmEvent::TcpConnectionConfirmed).await {
            error!(peer_ip = %self.addr, error = %e, "failed to send OPEN");
            self.disconnect(
                true,
                PeerDownReason::LocalNoNotification(Some(FsmEvent::TcpConnectionConfirmed)),
            );
        }
    }

    /// Process FSM event, transition state, and execute associated actions.
    pub(super) async fn process_event(&mut self, event: &FsmEvent) -> Result<(), PeerError> {
        let old_state = self.fsm.state();
        let new_state = self.fsm.handle_event(event);

        // Dispatch to state-specific transition handlers
        match old_state {
            BgpState::Idle => self.handle_idle_transitions(new_state, event).await?,
            BgpState::Connect => self.handle_connect_transitions(new_state, event).await?,
            BgpState::Active => self.handle_active_transitions(new_state, event).await?,
            BgpState::OpenSent => self.handle_opensent_transitions(new_state, event).await?,
            BgpState::OpenConfirm => {
                self.handle_openconfirm_transitions(new_state, event)
                    .await?
            }
            BgpState::Established => {
                self.handle_established_transitions(new_state, event)
                    .await?
            }
        }

        // Notify server of state change after all actions complete
        if old_state != new_state {
            self.notify_state_change();
        }

        Ok(())
    }

    /// Process FSM event and log any errors.
    pub(super) async fn try_process_event(&mut self, event: &FsmEvent) {
        if let Err(e) = self.process_event(event).await {
            error!(peer_ip = %self.addr,
                event = ?event,
                error = %e,
                "failed to process event");
        }
    }

    /// Stop session timers (hold timer and keepalive timer)
    pub(super) fn stop_session_timers(&mut self) {
        self.fsm.timers.stop_hold_timer();
        self.fsm.timers.stop_keepalive_timer();
    }

    /// Transition to Idle on error - increments retry counter and stops all timers
    pub(super) fn transition_to_idle_on_error(&mut self, reason: PeerDownReason) {
        self.disconnect(true, reason);
        self.fsm.timers.stop_connect_retry();
        self.fsm.increment_connect_retry_counter();
        self.stop_session_timers();
    }

    /// Fire `peer_stopped_tx` once the connection has written its last message.
    /// Without a connection it fires right away.
    pub(super) fn notify_stopped(&mut self, peer_stopped_tx: oneshot::Sender<()>) {
        let write_task = self.conn.as_mut().and_then(|conn| conn.write_task.take());
        // In its own task: the peer may not be reading.
        tokio::spawn(async move {
            if let Some(write_task) = write_task {
                // Wait until the Cease is written, if there is one.
                let _ = write_task.await;
            }
            let _ = peer_stopped_tx.send(());
        });
    }

    /// Stop the session and stay down until a manual start.
    pub(super) async fn manual_stop(&mut self, peer_stopped_tx: oneshot::Sender<()>) {
        self.notify_stopped(peer_stopped_tx);
        self.try_process_event(&FsmEvent::ManualStop).await;
    }

    /// Handle ManualStop event - sends admin shutdown notification and transitions to Idle
    pub(super) async fn handle_manual_stop(&mut self) -> Result<(), PeerError> {
        self.set_stopped();
        let notif = NotificationMessage::new(
            BgpError::Cease(CeaseSubcode::AdministrativeShutdown),
            Vec::new(),
        );
        let _ = self.send_notification(notif.clone());
        self.disconnect(true, PeerDownReason::LocalNotification(notif));
        self.fsm.timers.stop_connect_retry();
        self.fsm.reset_connect_retry_counter();
        self.stop_session_timers();
        Ok(())
    }

    /// Handle AutomaticStop event - sends cease notification and transitions to Idle
    pub(super) async fn handle_automatic_stop(
        &mut self,
        subcode: &CeaseSubcode,
    ) -> Result<(), PeerError> {
        let notif = NotificationMessage::new(BgpError::Cease(subcode.clone()), Vec::new());
        let _ = self.send_notification(notif.clone());
        self.disconnect(true, PeerDownReason::LocalNotification(notif));
        self.fsm.timers.stop_connect_retry();
        self.fsm.increment_connect_retry_counter();
        self.stop_session_timers();
        Err(PeerError::AutomaticStop(subcode.clone()))
    }

    /// Handle HoldTimer expiration - sends hold timer expired notification and transitions to Idle
    pub(super) async fn handle_hold_timer_expires(&mut self) -> Result<(), PeerError> {
        self.metric(
            metrics::HOLD_TIMER_EXPIRED_COUNT,
            1,
            Unit::Count,
            &[("Peer", &self.addr)],
            &[&["Peer"]],
            &[],
        );
        let notif = NotificationMessage::new(BgpError::HoldTimerExpired, vec![]);
        let _ = self.send_notification(notif.clone());
        self.disconnect(true, PeerDownReason::LocalNotification(notif));
        self.fsm.timers.stop_connect_retry();
        self.fsm.increment_connect_retry_counter();
        self.stop_session_timers();
        Ok(())
    }

    /// Handle BGP message error (header or open message) - sends notification and transitions to Idle
    pub(super) async fn handle_bgp_message_error(
        &mut self,
        notif: &NotificationMessage,
        in_session_state: bool,
    ) -> Result<(), PeerError> {
        let _ = self.send_notification(notif.clone());
        self.disconnect(true, PeerDownReason::LocalNotification(notif.clone()));
        self.fsm.timers.stop_connect_retry();
        self.fsm.increment_connect_retry_counter();
        if in_session_state {
            self.stop_session_timers();
        }
        Ok(())
    }

    /// Handle FSM error - sends FSM error notification and transitions to Idle
    pub(super) async fn handle_fsm_error(&mut self, in_session: bool) -> Result<(), PeerError> {
        let notif = NotificationMessage::new(BgpError::FiniteStateMachineError, vec![]);
        let _ = self.send_notification(notif.clone());
        self.disconnect(true, PeerDownReason::LocalNotification(notif));
        self.fsm.timers.stop_connect_retry();
        self.fsm.increment_connect_retry_counter();
        if in_session {
            self.stop_session_timers();
        }
        Err(PeerError::FsmError)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::bgp::peer::{BgpOpenParams, SessionNum};
    use crate::bgp::peer::{
        BgpState, Fsm, LocalConfig, PeerCapabilities, PeerConn, PeerStatistics, SessionType,
        ROUTE_FLUSH_WATERMARK, ROUTE_UPDATE_PERMITS,
    };
    use crate::bgp::server::ops_peer::PeerEventSender;
    use crate::bgp::server::test_helpers::peer_task_id;
    use crate::bgp::wire::msg::AfiSafiMask;
    use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, UpdateMessageError};
    use crate::conf::bgp::{Asn, HoldTime, PeerConfig};
    use crate::krib::KribClient;
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::sync::{mpsc, Semaphore};
    use tokio::time::timeout;

    pub(crate) async fn create_test_peer_with_state(state: BgpState) -> Peer {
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
            eor_received: HashSet::new(),
            eor_sent: HashSet::new(),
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
        }
    }

    #[tokio::test]
    async fn test_state() {
        let peer = create_test_peer_with_state(BgpState::Idle).await;
        assert_eq!(peer.state(), BgpState::Idle);

        let peer = create_test_peer_with_state(BgpState::Connect).await;
        assert_eq!(peer.state(), BgpState::Connect);

        let peer = create_test_peer_with_state(BgpState::Established).await;
        assert_eq!(peer.state(), BgpState::Established);
    }

    #[tokio::test]
    async fn test_manual_stop_session_states() {
        let test_cases = vec![
            BgpState::OpenSent,
            BgpState::OpenConfirm,
            BgpState::Established,
        ];

        for state in test_cases {
            let mut peer = create_test_peer_with_state(state).await;
            peer.fsm.connect_retry_counter = 5;
            peer.fsm.timers.start_connect_retry();
            peer.fsm.timers.start_hold_timer();
            peer.fsm.timers.start_keepalive_timer();

            peer.process_event(&FsmEvent::ManualStop).await.unwrap();

            assert_eq!(peer.state(), BgpState::Idle);
            assert!(peer.stopped);
            assert!(peer.conn.is_none());
            assert_eq!(
                peer.fsm.connect_retry_counter, 0,
                "ConnectRetryCounter should be reset to 0"
            );
            assert!(
                peer.fsm.timers.connect_retry_started.is_none(),
                "ConnectRetryTimer should be stopped"
            );
            assert!(peer.fsm.timers.hold_timer_started.is_none());
            assert!(peer.fsm.timers.keepalive_timer_started.is_none());
        }
    }

    #[tokio::test]
    async fn test_update_msg_err_in_session_states() {
        // RFC 4271 Event 28: UpdateMsgErr in session states should send NOTIFICATION
        for state in [
            BgpState::OpenSent,
            BgpState::OpenConfirm,
            BgpState::Established,
        ] {
            let mut peer = create_test_peer_with_state(state).await;
            peer.fsm.timers.start_hold_timer();
            peer.fsm.timers.start_keepalive_timer();
            peer.config.send_notification_without_open = true;

            let notif = NotificationMessage::new(
                BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList),
                vec![],
            );

            // Process the event - should send NOTIFICATION and transition to Idle
            peer.process_event(&FsmEvent::BgpUpdateMsgErr(notif.clone()))
                .await
                .unwrap_err(); // Should return error

            assert_eq!(peer.state(), BgpState::Idle);
            assert!(peer.fsm.timers.hold_timer_started.is_none());
            assert!(peer.fsm.timers.keepalive_timer_started.is_none());
            assert!(peer.conn.is_none());
            // Verify notification was sent (check statistics)
            assert_eq!(peer.statistics.notification_sent, 1);
        }
    }

    #[tokio::test]
    async fn test_automatic_stop_in_session_states() {
        for state in [
            BgpState::OpenSent,
            BgpState::OpenConfirm,
            BgpState::Established,
        ] {
            let mut peer = create_test_peer_with_state(state).await;
            peer.fsm.connect_retry_counter = 2;
            peer.fsm.timers.start_connect_retry();
            peer.fsm.timers.start_hold_timer();
            peer.fsm.timers.start_keepalive_timer();
            peer.statistics.open_sent = 1;

            let result = peer
                .process_event(&FsmEvent::AutomaticStop(CeaseSubcode::MaxPrefixesReached))
                .await;
            assert!(result.is_err(), "AutomaticStop should return error");

            assert_eq!(peer.state(), BgpState::Idle);
            assert!(
                peer.fsm.timers.connect_retry_started.is_none(),
                "ConnectRetryTimer should be set to zero"
            );
            assert_eq!(
                peer.fsm.connect_retry_counter, 3,
                "ConnectRetryCounter should be incremented"
            );
            assert!(peer.conn.is_none(), "TCP connection should be dropped");
            assert!(peer.fsm.timers.hold_timer_started.is_none());
            assert!(peer.fsm.timers.keepalive_timer_started.is_none());
            assert_eq!(
                peer.statistics.notification_sent, 1,
                "NOTIFICATION with Cease should be sent"
            );
        }
    }

    /// AutomaticStop in Connect and Active: Idle, without an automatic restart.
    #[tokio::test]
    async fn test_automatic_stop_before_open() {
        // (state, DelayOpen timer running, ops queued before AutomaticStop)
        let cases = [
            (BgpState::Connect, false, 0),
            // Connect takes the first op before it dials, the next one while dialing.
            (BgpState::Connect, false, 1),
            (BgpState::Connect, true, 0),
            (BgpState::Active, false, 0),
            (BgpState::Active, true, 0),
        ];
        for (state, delay_open, ops_before) in cases {
            let case = format!("{state:?}, delay open {delay_open}, ops before {ops_before}");
            let mut peer = create_test_peer_with_state(state).await;
            let (peer_op_tx, peer_op_rx) = mpsc::unbounded_channel();
            peer.peer_op_rx = peer_op_rx;
            peer.config.idle_hold_time_secs = Some(0);
            if delay_open {
                peer.fsm.timers.start_delay_open_timer();
            } else {
                peer.conn = None;
            }
            for _ in 0..ops_before {
                let config = Box::new(peer.config.clone());
                peer_op_tx.send(PeerOp::SetConfig(config)).unwrap();
            }
            peer_op_tx
                .send(PeerOp::AutomaticStop(CeaseSubcode::MaxPrefixesReached))
                .unwrap();

            let task = tokio::spawn(async move {
                while !peer.stopped {
                    match peer.state() {
                        BgpState::Connect => peer.handle_connect_state().await,
                        BgpState::Active => peer.handle_active_state().await,
                        _ => peer.handle_open_states().await,
                    };
                }
                peer
            });
            let mut peer = timeout(Duration::from_secs(10), task)
                .await
                .unwrap_or_else(|_| panic!("AutomaticStop ignored: {case}"))
                .unwrap();
            assert_eq!(peer.state(), BgpState::Idle, "{case}");
            assert!(peer.conn.is_none(), "{case}");
            assert!(
                timeout(Duration::from_millis(100), peer.handle_idle_state())
                    .await
                    .is_err(),
                "restarted: {case}"
            );
        }
    }

    #[tokio::test]
    async fn test_hold_timer_expires_in_session_states() {
        for state in [
            BgpState::OpenSent,
            BgpState::OpenConfirm,
            BgpState::Established,
        ] {
            let mut peer = create_test_peer_with_state(state).await;
            peer.fsm.connect_retry_counter = 1;
            peer.fsm.timers.start_connect_retry();
            peer.fsm.timers.start_hold_timer();
            peer.fsm.timers.start_keepalive_timer();
            peer.statistics.open_sent = 1;

            peer.process_event(&FsmEvent::HoldTimerExpires)
                .await
                .unwrap();

            assert_eq!(peer.state(), BgpState::Idle);
            assert!(
                peer.fsm.timers.connect_retry_started.is_none(),
                "ConnectRetryTimer should be set to zero"
            );
            assert_eq!(
                peer.fsm.connect_retry_counter, 2,
                "ConnectRetryCounter should be incremented"
            );
            assert!(peer.conn.is_none(), "TCP connection should be dropped");
            assert!(peer.fsm.timers.hold_timer_started.is_none());
            assert!(peer.fsm.timers.keepalive_timer_started.is_none());
            assert_eq!(
                peer.statistics.notification_sent, 1,
                "NOTIFICATION with HoldTimerExpired should be sent"
            );
        }
    }

    #[tokio::test]
    async fn test_open_received_hold_time_zero() {
        // RFC 4271 8.2.2: When hold time is zero, timers should not be started
        let mut peer = create_test_peer_with_state(BgpState::Connect).await;

        peer.process_event(&FsmEvent::BgpOpenWithDelayOpenTimer(BgpOpenParams {
            peer_asn: Asn::new(65001).unwrap(),
            peer_hold_time: HoldTime::new(0).unwrap(), // Peer wants no hold timer
            peer_bgp_id: 0x02020202,
            local_asn: Asn::new(65000).unwrap(),
            local_hold_time: HoldTime::default(),
            peer_capabilities: PeerCapabilities::default(),
        }))
        .await
        .unwrap();

        // Verify state transition
        assert_eq!(peer.state(), BgpState::OpenConfirm);
        // Verify hold time negotiated to zero (min of 0 and 180)
        assert_eq!(peer.fsm.timers.hold_time.as_secs(), 0);
        assert_eq!(peer.fsm.timers.keepalive_time.as_secs(), 0);
        // Verify timers are NOT started when hold_time is zero
        assert!(peer.fsm.timers.hold_timer_started.is_none());
        assert!(peer.fsm.timers.keepalive_timer_started.is_none());
        // Verify KEEPALIVE was still sent (RFC requires it)
        assert_eq!(peer.statistics.keepalive_sent, 1);
    }
}
