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
use super::{BgpOpenParams, PeerCapabilities, PeerDownReason, PendingRoute, QueuedMessage};
use crate::bgp::log::{debug, info, warn};
use crate::bgp::metrics;
use crate::bgp::peer::SessionNum;
use crate::bgp::server::ops_peer::PeerEventBody;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg::{AfiSafiMask, BgpMessage, Message};
use crate::bgp::wire::msg_keepalive::KeepaliveMessage;
use crate::bgp::wire::msg_notification::{BgpError, NotificationMessage, OpenMessageError};
use crate::bgp::wire::msg_open::OpenMessage;
use crate::bgp::wire::msg_open_types::{
    AddPathMode, BgpCapabiltyCode, Capability, GracefulRestartFamily, LlgrEntry, OptionalParam,
};
use crate::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use crate::conf::bgp::{Asn, HoldTime, LlgrConfig};
use crate::telemetry::Unit;
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::time::Instant;

use crate::conf::bgp::{AddPathSend, PeerConfig};

use super::{Peer, RouteChanges, SessionType};

/// Convert LLGR config to capability entries for OPEN message building.
fn llgr_to_entries(config: &LlgrConfig, restart_flags: RestartFlags) -> Vec<LlgrEntry> {
    let stale_time = config.stale_time.unwrap_or_default();
    let afi_safis = config.afi_safis.as_deref().unwrap_or(&[]);
    afi_safis
        .iter()
        .map(|afi_safi| LlgrEntry {
            afi_safi: *afi_safi,
            forwarding_preserved: restart_flags.preserved_afi_safis.contains(afi_safi),
            stale_time,
        })
        .collect()
}

/// Restart flags of our OPEN (RFC 4724 Section 3).
#[derive(Clone, Copy, Debug)]
struct RestartFlags {
    /// Restart State (R) bit.
    restarting: bool,
    /// Address families whose forwarding state we can preserve when we restart.
    preservable_afi_safis: AfiSafiMask,
    /// Address families with the Forwarding State (F) bit.
    preserved_afi_safis: AfiSafiMask,
}

/// IPv4 AFI/SAFIs whose routes we can send and receive with an IPv6 next
/// hop, advertised in the extended next hop capability (RFC 8950 Section 3).
fn extended_next_hop_families() -> [AfiSafi; 1] {
    [AfiSafi::new(Afi::Ipv4, Safi::Unicast)]
}

/// Build optional parameters for OPEN message.
fn build_optional_params(
    asn: Asn,
    config: &PeerConfig,
    llgr: &Option<LlgrConfig>,
    restart_flags: RestartFlags,
) -> Vec<OptionalParam> {
    let afi_safis = config.advertised_afi_safis();
    let mut caps = Vec::new();

    // Multiprotocol capabilities (RFC 4760)
    for afi_safi in &afi_safis {
        caps.push(Capability::new_multiprotocol(afi_safi));
    }

    // Route Refresh (RFC 2918)
    caps.push(Capability::new_route_refresh());

    // Enhanced Route Refresh (RFC 7313)
    caps.push(Capability::new_enhanced_route_refresh());

    // RFC 9494: LLGR from resolved config
    let llgr_entries = llgr
        .as_ref()
        .map(|config| llgr_to_entries(config, restart_flags))
        .unwrap_or_default();

    // Graceful Restart (RFC 4724 Section 3) if enabled, with the AFI/SAFIs whose
    // forwarding state we can preserve and those with a nonzero LLGR stale time.
    if config.graceful_restart.enabled {
        let families: Vec<_> = afi_safis
            .iter()
            .filter(|afi_safi| {
                restart_flags.preservable_afi_safis.contains(afi_safi)
                    || llgr_entries
                        .iter()
                        .any(|entry| entry.afi_safi == **afi_safi && !entry.stale_time.is_zero())
            })
            .map(|afi_safi| GracefulRestartFamily {
                afi_safi: *afi_safi,
                forwarding_preserved: restart_flags.preserved_afi_safis.contains(afi_safi),
            })
            .collect();
        caps.push(Capability::new_graceful_restart(
            config.graceful_restart.restart_time,
            restart_flags.restarting,
            &families,
        ));
    }

    // Four-Octet ASN (RFC 6793) - always advertised
    caps.push(Capability::new_four_octet_asn(asn));

    if !llgr_entries.is_empty() {
        caps.push(Capability::new_llgr(&llgr_entries));
    }

    // RFC 8950: IPv6 next hops for the configured families that support it
    if config.extended_next_hop {
        let entries: Vec<_> = afi_safis
            .iter()
            .filter(|afi_safi| extended_next_hop_families().contains(afi_safi))
            .map(|afi_safi| (*afi_safi, Afi::Ipv6))
            .collect();
        if !entries.is_empty() {
            caps.push(Capability::new_extended_next_hop(&entries));
        }
    }

    // ADD-PATH (RFC 7911) if configured. We encode path IDs only for IP families.
    let add_path_send = !matches!(config.add_path_send, AddPathSend::Disabled);
    if let Some(mode) = AddPathMode::from_flags(add_path_send, config.add_path_receive) {
        let entries: Vec<_> = afi_safis
            .iter()
            .filter(|afi_safi| matches!(afi_safi.afi, Afi::Ipv4 | Afi::Ipv6))
            .map(|afi_safi| (*afi_safi, mode))
            .collect();
        if !entries.is_empty() {
            caps.push(Capability::new_add_path(&entries));
        }
    }

    vec![OptionalParam::from_capabilities(caps)]
}

/// Extract capabilities from OPEN message (RFC 4271, RFC 2918, RFC 4760, RFC 6793, RFC 4724).
///
/// RFC 5492: capabilities may arrive packed in one Optional Parameter or
/// split across multiple. Both forms must be processed identically.
pub(super) fn extract_capabilities(open_msg: &OpenMessage) -> PeerCapabilities {
    let mut capabilities = PeerCapabilities::default();

    for cap in open_msg
        .optional_params
        .iter()
        .flat_map(|p| p.capabilities())
    {
        match cap.code {
            BgpCapabiltyCode::Multiprotocol => {
                if let Ok(afi_safi) = crate::bgp::wire::mp::afi_safi_from_capability_bytes(&cap.val)
                {
                    capabilities.multiprotocol.insert(afi_safi);
                }
            }
            BgpCapabiltyCode::RouteRefresh => {
                capabilities.route_refresh = true;
            }
            BgpCapabiltyCode::FourOctetAsn => {
                capabilities.four_octet_asn = cap.as_four_octet_asn();
            }
            BgpCapabiltyCode::GracefulRestart => {
                // RFC 4724: Parse Graceful Restart capability
                capabilities.graceful_restart = cap.as_graceful_restart();
            }
            BgpCapabiltyCode::AddPath => {
                // Merge families from every ADD-PATH capability in the OPEN, even though
                // RFC 7911 Section 4 says a peer sends them all in a single one.
                if let Some(parsed) = cap.as_add_path() {
                    match capabilities.add_path.as_mut() {
                        Some(existing) => existing.entries.extend(parsed.entries),
                        None => capabilities.add_path = Some(parsed),
                    }
                }
            }
            BgpCapabiltyCode::EnhancedRouteRefresh => {
                capabilities.enhanced_route_refresh = true;
            }
            BgpCapabiltyCode::Llgr => {
                // RFC 9494: Parse LLGR capability
                capabilities.llgr = cap.as_llgr();
            }
            BgpCapabiltyCode::ExtendedNextHop => {
                if let Some(ext_nh) = cap.as_extended_next_hop() {
                    capabilities
                        .extended_next_hop
                        .entries
                        .extend(ext_nh.entries);
                }
            }
            _ => {}
        }
    }

    // RFC 9494 Section 4.5: LLGR without GR MUST be ignored
    if capabilities.llgr.is_some() && capabilities.graceful_restart.is_none() {
        warn!("ignoring LLGR capability: GR capability not present (RFC 9494 Section 4.5)");
        capabilities.llgr = None;
    }

    capabilities
}

/// Create an OPEN message with all capabilities
fn create_open_message(
    asn: Asn,
    hold_time: HoldTime,
    router_id: Ipv4Addr,
    config: &PeerConfig,
    llgr: &Option<LlgrConfig>,
    restart_flags: RestartFlags,
) -> OpenMessage {
    let optional_params = build_optional_params(asn, config, llgr, restart_flags);

    // Calculate total optional params length
    let optional_params_len = optional_params
        .iter()
        .map(|p| 2 + p.param_len as usize) // type(1) + len(1) + value
        .sum::<usize>() as u8;

    OpenMessage {
        version: 4,
        asn,
        hold_time,
        bgp_identifier: u32::from(router_id),
        optional_params_len,
        optional_params,
    }
}

impl Peer {
    /// Whether the peer had a session with us since we started.
    fn had_session(&self) -> bool {
        self.session_num != SessionNum::NONE
    }

    /// On the first session since we started, the peer may hold routes from
    /// before, so the kernel must have kept them over the restart. Later, it
    /// holds routes from this run, which are in the kernel if krib installs.
    /// Until a family is selected, only those from before are.
    fn restart_flags(&self) -> RestartFlags {
        let mut preservable_afi_safis = AfiSafiMask::NONE;
        let mut preserved_afi_safis = AfiSafiMask::NONE;
        // The kernel keeps the routes that krib installs.
        if self.krib.installs_routes() {
            for afi in [Afi::Ipv4, Afi::Ipv6] {
                let afi_safi = AfiSafi::new(afi, Safi::Unicast);
                preservable_afi_safis = preservable_afi_safis.with(&afi_safi);
                if !self.deferred_afi_safis.contains(&afi_safi)
                    || self.preserved_afi_safis.contains(&afi_safi)
                {
                    preserved_afi_safis = preserved_afi_safis.with(&afi_safi);
                }
            }
        }
        if !self.had_session() {
            return RestartFlags {
                restarting: !self.preserved_afi_safis.is_empty(),
                preservable_afi_safis,
                preserved_afi_safis: self.preserved_afi_safis,
            };
        }
        RestartFlags {
            restarting: !self.deferred_afi_safis.is_empty(),
            preservable_afi_safis,
            preserved_afi_safis,
        }
    }

    pub(super) fn build_open_message(&self) -> OpenMessage {
        if self.capabilities_suppressed {
            // RFC 5492: peer rejected capabilities, send bare OPEN.
            OpenMessage::new(
                self.local_config.asn,
                self.local_config.hold_time,
                u32::from(self.local_config.bgp_id),
            )
        } else {
            create_open_message(
                self.local_config.asn,
                self.local_config.hold_time,
                self.local_config.bgp_id,
                &self.config,
                &self.local_config.llgr,
                self.restart_flags(),
            )
        }
    }

    /// Whether our OPEN on the current connection had capabilities. None if no
    /// OPEN went out on it.
    pub(super) fn sent_open_has_capabilities(&self) -> Option<bool> {
        let open = self.conn.as_ref()?.sent_open.as_ref()?;
        Some(!open.optional_params.is_empty())
    }

    /// Whether the peer answered our OPEN on the current connection, which ends
    /// for `reason`: with its own OPEN, or by refusing ours.
    pub(super) fn open_answered(&self, reason: &PeerDownReason) -> bool {
        let refused = matches!(
            reason,
            PeerDownReason::RemoteNotification(notif)
                if matches!(notif.error(), BgpError::OpenMessageError(_))
        );
        let received_open = self
            .conn
            .as_ref()
            .is_some_and(|conn| conn.received_open.is_some());
        refused || received_open
    }

    /// Send OPEN message to peer, unless one already went out on this
    /// connection.
    pub(super) fn send_open(&mut self) -> Result<(), io::Error> {
        let open_msg = self.build_open_message();
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no TCP connection"))?;
        if let Some(sent) = &conn.sent_open {
            self.sent_open = Some(sent.clone());
            return Ok(());
        }
        conn.write(open_msg.serialize())?;
        conn.sent_open = Some(open_msg.clone());
        self.sent_open = Some(open_msg);
        self.statistics.open_sent += 1;
        info!(peer_ip = %self.addr, capabilities_suppressed = self.capabilities_suppressed, "sent OPEN message");
        Ok(())
    }

    /// RFC 6286 2.2: reject an OPEN from an internal peer carrying our own
    /// BGP Identifier (duplicate router ID).
    async fn validate_peer_bgp_id(&mut self, params: &BgpOpenParams) -> Result<(), io::Error> {
        if params.peer_asn == self.local_config.asn
            && params.peer_bgp_id == u32::from(self.local_config.bgp_id)
        {
            warn!(peer_ip = %self.addr, bgp_id = %self.local_config.bgp_id,
                  "rejecting session: internal peer presented our own BGP Identifier (duplicate router ID)");
            let notif = NotificationMessage::new(
                BgpError::OpenMessageError(OpenMessageError::BadBgpIdentifier),
                vec![],
            );
            self.send_notification(notif)?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate router ID",
            ));
        }
        Ok(())
    }

    /// Handle entering OpenConfirm state - negotiate timers, send KEEPALIVE, notify server
    pub(super) async fn enter_open_confirm(
        &mut self,
        params: &BgpOpenParams,
    ) -> Result<(), io::Error> {
        // Past OpenSent a late dial is no collision candidate.
        self.dial = None;
        let peer_asn = params.peer_asn;
        let peer_capabilities = &params.peer_capabilities;
        // RFC 5492: a capability is used only if both sides advertised it.
        // What we advertised is our sent OPEN, which has none after a bare OPEN.
        let local_capabilities = self
            .sent_open
            .as_ref()
            .map(extract_capabilities)
            .unwrap_or_default();

        self.validate_peer_bgp_id(params).await?;

        // Validate peer ASN if configured
        if let Some(expected_asn) = self.config.asn {
            if peer_asn != expected_asn {
                warn!(peer_ip = %self.addr,
                      %expected_asn,
                      received_asn = %peer_asn,
                      "rejecting session: peer ASN mismatch");

                let notif = NotificationMessage::new(
                    BgpError::OpenMessageError(OpenMessageError::BadPeerAs),
                    vec![],
                );
                self.send_notification(notif)?;

                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "remote ASN mismatch: expected {}, received {}",
                        expected_asn, peer_asn
                    ),
                ));
            }
        }

        // Set peer ASN and determine session type
        self.asn = Some(peer_asn);
        self.session_type = Some(SessionType::new(params.local_asn, peer_asn));

        // Negotiate multiprotocol capabilities (intersection of local and peer)
        let negotiated = PeerCapabilities::negotiate(&local_capabilities, peer_capabilities);

        // RFC 5492 Section 5: reject if peer advertised multiprotocol but
        // none overlap with ours. Skip the check when peer sent no multiprotocol
        // caps — base BGP-4 (RFC 4271) carries IPv4 Unicast without capabilities.
        if negotiated.multiprotocol.is_empty() && !peer_capabilities.multiprotocol.is_empty() {
            warn!(peer_ip = %self.addr, "no common AFI/SAFI with peer");
            let data: Vec<u8> = local_capabilities
                .afi_safis()
                .iter()
                .flat_map(|afi_safi| Capability::new_multiprotocol(afi_safi).to_bytes())
                .collect();
            let notif = NotificationMessage::new(
                BgpError::OpenMessageError(OpenMessageError::UnsupportedCapability),
                data,
            );
            self.send_notification(notif)?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no common AFI/SAFI",
            ));
        }
        self.capabilities = negotiated;

        // RFC 4724: Update FSM with GR status
        // GR is active if peer advertised it (received, not what we sent)
        let gr_active = self.capabilities.graceful_restart.is_some();
        self.fsm.set_graceful_restart_negotiated(gr_active);

        info!(multiprotocol = ?self.capabilities.multiprotocol,
              route_refresh = self.capabilities.route_refresh,
              four_octet_asn = ?self.capabilities.four_octet_asn,
              graceful_restart = ?self.capabilities.graceful_restart,
              add_path = ?self.capabilities.add_path,
              llgr = ?self.capabilities.llgr,
              peer_ip = %self.addr,
              "peer capabilities");

        // Negotiate hold time: use minimum (RFC 4271).
        let hold_time = params.local_hold_time.min(params.peer_hold_time);
        self.fsm.timers.set_negotiated_hold_time(hold_time);

        // Send KEEPALIVE message
        self.send_keepalive()?;

        // RFC 4271 Section 8.2.2: restart the HoldTimer with the negotiated value
        self.fsm.timers.reset_hold_timer();

        info!(peer_ip = %self.addr, %hold_time, "timers initialized");

        // Notify server that handshake is complete
        self.peer_event_tx
            .send(PeerEventBody::HandshakeComplete { asn: peer_asn });

        Ok(())
    }

    /// Send KEEPALIVE message and restart keepalive timer
    pub(super) fn send_keepalive(&mut self) -> Result<(), io::Error> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no TCP connection"))?;
        conn.write(KeepaliveMessage {}.serialize())?;
        self.statistics.keepalive_sent += 1;
        debug!(peer_ip = %self.addr, "sent KEEPALIVE message");
        self.fsm.timers.start_keepalive_timer();
        Ok(())
    }

    /// Send NOTIFICATION message (RFC 4271 Section 6.1)
    ///
    /// RFC 4271 8.2.1.5: SendNOTIFICATIONwithoutOPEN controls whether NOTIFICATION
    /// can be sent before OPEN. If disabled (default), NOTIFICATION is only sent
    /// after OPEN has been sent.
    ///
    /// Messages still queued are dropped. It goes out even after the
    /// connection is dropped.
    pub(super) fn send_notification(
        &mut self,
        notif_msg: NotificationMessage,
    ) -> Result<(), io::Error> {
        let can_send = self.can_send_notification();
        let Some(conn) = self.conn.as_mut().filter(|_| can_send) else {
            warn!(peer_ip = %self.addr, error = ?notif_msg.error(), "skipping NOTIFICATION");
            return Ok(());
        };
        conn.write_notification(notif_msg.serialize())?;
        self.statistics.notification_sent += 1;
        self.metric(
            metrics::NOTIFICATION_SENT_COUNT,
            1,
            Unit::Count,
            &[
                ("Peer", &self.addr),
                ("Code", &notif_msg.error().error_code()),
            ],
            &[&["Peer"], &["Code"], &["Peer", "Code"]],
            &[("Subcode", &notif_msg.error().error_subcode())],
        );
        warn!(peer_ip = %self.addr, error = ?notif_msg.error(), "sent NOTIFICATION");
        Ok(())
    }

    /// Process a received BGP message from the TCP stream
    /// Returns Err if should disconnect (notification or processing error)
    pub(super) async fn handle_received_message(
        &mut self,
        message: BgpMessage,
    ) -> Result<(), io::Error> {
        match &message {
            BgpMessage::Notification(_) => {
                let _ = self.handle_message(message).await;
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "notification received",
                ))
            }
            BgpMessage::Update(_) => {
                let delta = self.handle_message(message).await?;
                self.fsm.timers.reset_hold_timer();

                // Accumulate into ordered event list; the established loop
                // flushes periodically so multiple UPDATEs coalesce into
                // a single PeerEventBody::Update preserving temporal order.
                if let Some((announced, withdrawn)) = delta {
                    self.pending_routes
                        .extend(withdrawn.into_iter().map(PendingRoute::Withdraw));
                    self.pending_routes
                        .extend(announced.into_iter().map(PendingRoute::Announce));
                }
                Ok(())
            }
            BgpMessage::Keepalive(_) => {
                let _ = self.handle_message(message).await;
                self.fsm.timers.reset_hold_timer();
                Ok(())
            }
            BgpMessage::Open(_) => {
                self.handle_message(message).await?;
                Ok(())
            }
            BgpMessage::RouteRefresh(_) => {
                let _ = self.handle_message(message).await;
                Ok(())
            }
        }
    }

    /// Track statistics for received BGP messages
    pub(super) fn track_received_message(&mut self, message: &BgpMessage) {
        match message {
            BgpMessage::Open(open_msg) => {
                self.statistics.open_received += 1;
                info!(peer_ip = %self.addr, asn = %open_msg.asn, hold_time = %open_msg.hold_time, "received OPEN from peer");
            }
            BgpMessage::Update(_) => {
                self.statistics.update_received += 1;
                info!(peer_ip = %self.addr, "received UPDATE");
            }
            BgpMessage::Keepalive(_) => {
                self.statistics.keepalive_received += 1;
                debug!(peer_ip = %self.addr, "received KEEPALIVE");
            }
            BgpMessage::Notification(notif) => {
                self.statistics.notification_received += 1;
                warn!(peer_ip = %self.addr, notification = ?notif, "received NOTIFICATION");
                self.metric(
                    metrics::NOTIFICATION_RECEIVED_COUNT,
                    1,
                    Unit::Count,
                    &[("Peer", &self.addr), ("Code", &notif.error().error_code())],
                    &[&["Peer"], &["Code"], &["Peer", "Code"]],
                    &[("Subcode", &notif.error().error_subcode())],
                );
                // RFC 5492 Section 3: the peer refused the capabilities in our OPEN,
                // suppress them on retry.
                if matches!(
                    notif.error(),
                    BgpError::OpenMessageError(OpenMessageError::UnsupportedOptionalParameter)
                ) && self.fsm.state() != BgpState::Established
                    && self.sent_open_has_capabilities() == Some(true)
                {
                    info!(peer_ip = %self.addr, "peer does not support capabilities, suppressing on retry");
                    self.capabilities_suppressed = true;
                }
            }
            BgpMessage::RouteRefresh(msg) => {
                self.statistics.route_refresh_received += 1;
                info!(peer_ip = %self.addr, afi = ?msg.afi, safi = ?msg.safi, "received ROUTE_REFRESH");
            }
        }
    }

    /// Process a BGP message and return route changes for Loc-RIB update if applicable
    /// Returns RouteChanges (announced, withdrawn) or None if not an UPDATE
    pub(super) async fn handle_message(
        &mut self,
        message: BgpMessage,
    ) -> Result<Option<RouteChanges>, io::Error> {
        self.track_received_message(&message);

        // Process FSM event
        match &message {
            BgpMessage::Open(open_msg) => {
                if let Some(conn) = self.conn.as_mut() {
                    conn.received_open = Some(open_msg.clone());
                }
                // Store peer's BGP Router ID
                self.bgp_id = Some(std::net::Ipv4Addr::from(
                    open_msg.bgp_identifier.to_be_bytes(),
                ));

                // Extract capabilities from OPEN message
                let peer_capabilities = extract_capabilities(open_msg);

                self.process_event(&FsmEvent::BgpOpenReceived(BgpOpenParams {
                    peer_asn: open_msg.asn,
                    peer_hold_time: open_msg.hold_time,
                    peer_bgp_id: open_msg.bgp_identifier,
                    local_asn: self.local_config.asn,
                    local_hold_time: self.local_config.hold_time,
                    peer_capabilities,
                }))
                .await?;
            }
            BgpMessage::Update(_) => {
                self.process_event(&FsmEvent::BgpUpdateReceived).await?;
            }
            BgpMessage::Keepalive(_) => {
                self.process_event(&FsmEvent::BgpKeepaliveReceived).await?;
            }
            BgpMessage::Notification(notif) => {
                self.handle_notification_received(notif).await;
                return Ok(None);
            }
            BgpMessage::RouteRefresh(msg) => {
                self.handle_route_refresh(msg.afi, msg.safi, msg.subtype)
                    .await;
                return Ok(None);
            }
        }

        // Process UPDATE message content
        let BgpMessage::Update(update_msg) = message else {
            return Ok(None);
        };

        // RFC 4724: Check for End-of-RIB marker
        if let Some(afi_safi) = update_msg.eor_afi_safi() {
            info!(peer_ip = %self.addr, %afi_safi, "received End-of-RIB marker");
            self.handle_eor_received(afi_safi).await;
            return Ok(None);
        }

        Ok(Some(self.handle_update(update_msg)))
    }

    /// Handle received ROUTE_REFRESH message
    async fn handle_route_refresh(&mut self, afi: Afi, safi: Safi, subtype: RouteRefreshSubtype) {
        // RFC 2918: ROUTE_REFRESH capability must be negotiated
        if !self.capabilities.route_refresh {
            warn!(peer_ip = %self.addr,
                  "ROUTE_REFRESH received but capability not negotiated");
            return;
        }

        // Validate against negotiated AFI/SAFIs
        let requested = AfiSafi::new(afi, safi);
        if !self.capabilities.supports_afi_safi(&requested) {
            warn!(peer_ip = %self.addr,
                  afi = ?afi,
                  safi = ?safi,
                  "ROUTE_REFRESH for non-negotiated AFI/SAFI");
            return;
        }

        match subtype {
            RouteRefreshSubtype::Normal => {
                self.peer_event_tx.send(PeerEventBody::RouteRefresh {
                    afi,
                    safi,
                    received_at: Instant::now(),
                });
            }
            RouteRefreshSubtype::BoRR => {
                if !self.capabilities.enhanced_route_refresh {
                    warn!(peer_ip = %self.addr, "BoRR received but enhanced route refresh not negotiated");
                    return;
                }
                if self.awaiting_gr_eor(&requested) {
                    warn!(peer_ip = %self.addr, ?afi, ?safi,
                          "ignoring BoRR received before EoR (RFC 7313)");
                    return;
                }
                // Routes received before BoRR must be marked stale by it.
                self.flush_pending_routes();
                self.peer_event_tx
                    .send(PeerEventBody::RouteRefreshBoRR { afi, safi });
            }
            RouteRefreshSubtype::EoRR => {
                if !self.capabilities.enhanced_route_refresh {
                    warn!(peer_ip = %self.addr, "EoRR received but enhanced route refresh not negotiated");
                    return;
                }
                // Its BoRR was ignored, so only End-of-RIB may sweep GR-stale routes.
                if self.awaiting_gr_eor(&requested) {
                    warn!(peer_ip = %self.addr, ?afi, ?safi,
                          "ignoring EoRR received before EoR (RFC 7313)");
                    return;
                }
                // Flush pending routes so the server processes them
                // before the stale sweep triggered by EoRR.
                self.flush_pending_routes();
                self.peer_event_tx
                    .send(PeerEventBody::RouteRefreshEoRR { afi, safi });
            }
            RouteRefreshSubtype::Unknown(val) => {
                // RFC 7313 Section 5: unknown subtypes silently ignored
                debug!(peer_ip = %self.addr, subtype = val, "ignoring ROUTE_REFRESH with unknown subtype");
            }
        }
    }

    /// GR is negotiated and End-of-RIB for the AFI/SAFI has not arrived in
    /// this session (RFC 7313 Section 4).
    fn awaiting_gr_eor(&self, afi_safi: &AfiSafi) -> bool {
        self.capabilities.graceful_restart.is_some() && !self.eor_received.contains(afi_safi)
    }

    /// Send the queue in order.
    pub(super) fn flush_send_queue(&mut self) -> Result<(), io::Error> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no TCP connection"))?;
        for msg in mem::take(&mut self.send_queue) {
            match msg {
                QueuedMessage::Update(bytes) => {
                    conn.write(bytes)?;
                    self.statistics.update_sent += 1;
                    self.last_update_sent = Some(Instant::now());
                    // RFC 4271 Section 4.4: sending an UPDATE restarts the KeepaliveTimer
                    self.fsm.timers.reset_keepalive_timer();
                }
                QueuedMessage::EndOfRib(bytes) => {
                    conn.write(bytes)?;
                    self.statistics.update_sent += 1;
                    self.fsm.timers.reset_keepalive_timer();
                }
                QueuedMessage::RouteRefresh(bytes) => {
                    conn.write(bytes)?;
                    self.statistics.route_refresh_sent += 1;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::states::tests::create_test_peer_with_state;
    use crate::bgp::table::{Path, PathAttrs, RouteSource};
    use crate::bgp::wire::msg_notification::CeaseSubcode;
    use crate::bgp::wire::msg_open_types::{
        BgpCapabiltyCode, Capability, ExtendedNextHopCapability, LlgrEntry, OptionalParam,
    };
    use crate::bgp::wire::msg_update::{
        AsPathSegment, AsPathSegmentType, NextHopAddr, Origin, UpdateMessage,
    };
    use crate::bgp::wire::DEFAULT_FORMAT;
    use crate::conf::bgp::{AfiSafiConfig, LlgrConfig, StaleTime};
    use crate::krib::{self, MemoryKernel, RouteInstall};
    use crate::telemetry::Telemetry;
    use std::net::Ipv4Addr;
    use thin_vec::{thin_vec, ThinVec};

    /// Our OPEN when we haven't restarted.
    fn open_message(asn: Asn, config: &PeerConfig, llgr: &Option<LlgrConfig>) -> OpenMessage {
        let router_id = Ipv4Addr::new(1, 1, 1, 1);
        let restart_flags = RestartFlags {
            restarting: false,
            preservable_afi_safis: AfiSafiMask::NONE,
            preserved_afi_safis: AfiSafiMask::NONE,
        };
        create_open_message(
            asn,
            HoldTime::default(),
            router_id,
            config,
            llgr,
            restart_flags,
        )
    }

    fn test_path() -> Path {
        Path::new(PathAttrs {
            origin: Origin::IGP,
            as_path: thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65001).unwrap()],
            }],
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            source: RouteSource::Local,
            local_pref: None,
            med: None,
            atomic_aggregate: false,
            aggregator: None,
            communities: ThinVec::new(),
            extended_communities: ThinVec::new(),
            large_communities: ThinVec::new(),
            unknown_attrs: ThinVec::new(),
            originator_id: None,
            cluster_list: ThinVec::new(),
            ls_attr: None,
            tunnel_encap: None,
            evpn_attrs: None,
            partial_attrs: ThinVec::new(),
        })
    }

    #[test]
    fn test_extract_capabilities() {
        let config = PeerConfig {
            afi_safis: vec![
                AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast),
                AfiSafiConfig::new(Afi::Ipv6, Safi::Unicast),
            ],
            ..PeerConfig::default()
        };
        let open_msg = open_message(Asn::new(65001).unwrap(), &config, &None);
        let capabilities = extract_capabilities(&open_msg);

        // Check multiprotocol capabilities
        assert_eq!(capabilities.multiprotocol.len(), 2);
        assert!(capabilities
            .multiprotocol
            .contains(&AfiSafi::new(Afi::Ipv4, Safi::Unicast)));
        assert!(capabilities
            .multiprotocol
            .contains(&AfiSafi::new(Afi::Ipv6, Safi::Unicast)));

        // Check route refresh capability
        assert!(capabilities.route_refresh);

        // Check four-octet ASN capability
        assert_eq!(capabilities.four_octet_asn, Asn::new(65001));

        // Check graceful restart capability (enabled by default)
        assert!(capabilities.graceful_restart.is_some());

        // Check add_path capability (disabled by default)
        assert!(capabilities.add_path.is_none());
    }

    /// The flags when a peer comes back.
    #[tokio::test]
    async fn test_restart_flags_on_reconnect() {
        let install = RouteInstall::On {
            metric: 20,
            retain_fib: false,
            fib_sync_interval: None,
        };
        let mut peer = create_test_peer_with_state(BgpState::Idle).await;
        peer.krib = krib::start(MemoryKernel::new(), install, Telemetry::default())
            .await
            .unwrap();
        peer.session_num = SessionNum(1);

        let none = AfiSafiMask::NONE;
        let ipv4 = none.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast));
        let ipv6 = none.with(&AfiSafi::new(Afi::Ipv6, Safi::Unicast));
        let both = ipv4.with(&AfiSafi::new(Afi::Ipv6, Safi::Unicast));
        // (preserved, not selected yet, Restart State, Forwarding State)
        let cases = [
            (none, none, false, both),
            (both, none, false, both),
            (ipv4, both, true, ipv4),
            (ipv4, ipv6, true, ipv4),
            (ipv6, ipv6, true, both),
        ];
        for (preserved, deferred, restarting, forwarding) in cases {
            peer.preserved_afi_safis = preserved;
            peer.deferred_afi_safis = deferred;
            let flags = peer.restart_flags();
            assert_eq!(
                (flags.restarting, flags.preserved_afi_safis),
                (restarting, forwarding),
                "preserved {:?}, deferred {:?}",
                preserved,
                deferred
            );
        }
    }

    #[test]
    fn test_restart_flags() {
        let families = [
            AfiSafi::new(Afi::Ipv4, Safi::Unicast),
            AfiSafi::new(Afi::Ipv6, Safi::Unicast),
            AfiSafi::new(Afi::LinkState, Safi::LinkState),
        ];
        let config = PeerConfig {
            afi_safis: families
                .iter()
                .map(|family| AfiSafiConfig::new(family.afi, family.safi))
                .collect(),
            ..PeerConfig::default()
        };
        let llgr = Some(LlgrConfig {
            stale_time: StaleTime::new(3600),
            afi_safis: Some(families.to_vec()),
            enabled: true,
        });
        let none = AfiSafiMask::NONE;
        let ipv4 = none.with(&families[0]);
        // (Restart State, preserved AFI/SAFIs, Forwarding State of each family)
        let cases = [
            (false, none, [false, false, false]),
            (true, none, [false, false, false]),
            (true, ipv4, [true, false, false]),
            (false, ipv4.with(&families[1]), [true, true, false]),
        ];
        for (restarting, preserved_afi_safis, expected) in cases {
            let restart_flags = RestartFlags {
                restarting,
                preservable_afi_safis: ipv4.with(&families[1]),
                preserved_afi_safis,
            };
            let router_id = Ipv4Addr::new(1, 1, 1, 1);
            let open_msg = create_open_message(
                Asn::new(65001).unwrap(),
                HoldTime::default(),
                router_id,
                &config,
                &llgr,
                restart_flags,
            );
            let capabilities = extract_capabilities(&open_msg);
            let capability = capabilities.graceful_restart.unwrap();
            assert_eq!(capability.restart_state, restarting, "{:?}", restart_flags);
            let flags = families.map(|family| capability.forwarding_preserved(family));
            assert_eq!(flags, expected.map(Some), "{:?}", restart_flags);
            let entries = capabilities.llgr.unwrap().entries;
            let flags: Vec<bool> = entries
                .iter()
                .map(|entry| entry.forwarding_preserved)
                .collect();
            assert_eq!(flags, expected, "{:?}", restart_flags);
        }
    }

    #[test]
    fn test_extract_capabilities_add_path() {
        let ipv4_uni = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv6_uni = AfiSafi::new(Afi::Ipv6, Safi::Unicast);

        let test_cases = vec![
            ("send", AddPathSend::All, false, AddPathMode::Send),
            ("receive", AddPathSend::Disabled, true, AddPathMode::Receive),
            ("both", AddPathSend::All, true, AddPathMode::Both),
        ];

        for (name, send, receive, expected_mode) in test_cases {
            let config = PeerConfig {
                add_path_send: send,
                add_path_receive: receive,
                // BGP-LS and EVPN get no ADD-PATH
                afi_safis: vec![
                    AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast),
                    AfiSafiConfig::new(Afi::Ipv6, Safi::Unicast),
                    AfiSafiConfig::new(Afi::LinkState, Safi::LinkState),
                    AfiSafiConfig::new(Afi::LinkState, Safi::LinkStateVpn),
                    AfiSafiConfig::new(Afi::L2vpn, Safi::Evpn),
                ],
                ..PeerConfig::default()
            };
            let open_msg = open_message(Asn::new(65001).unwrap(), &config, &None);
            let caps = extract_capabilities(&open_msg);
            let add_path = caps
                .add_path
                .unwrap_or_else(|| panic!("expected add_path for {}", name));
            assert_eq!(add_path.entries.len(), 2, "{}", name);
            assert!(
                add_path.entries.contains(&(ipv4_uni, expected_mode)),
                "{}",
                name
            );
            assert!(
                add_path.entries.contains(&(ipv6_uni, expected_mode)),
                "{}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_capability_negotiation_intersection() {
        use std::collections::HashSet;

        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv4_multicast = AfiSafi::new(Afi::Ipv4, Safi::Multicast);
        let ipv6_unicast = AfiSafi::new(Afi::Ipv6, Safi::Unicast);

        // (local_caps, peer_caps, expected_negotiated)
        let cases = vec![
            (vec![ipv4_unicast], vec![ipv4_unicast], vec![ipv4_unicast]),
            (
                vec![ipv4_unicast],
                vec![ipv4_unicast, ipv4_multicast],
                vec![ipv4_unicast],
            ),
            (vec![ipv4_unicast], vec![ipv6_unicast], vec![]),
            (
                vec![ipv4_unicast, ipv6_unicast],
                vec![ipv4_unicast, ipv6_unicast],
                vec![ipv4_unicast, ipv6_unicast],
            ),
            (
                vec![ipv4_unicast, ipv6_unicast],
                vec![ipv4_unicast],
                vec![ipv4_unicast],
            ),
        ];

        for (local_caps, peer_caps, expected) in cases {
            let local_set: HashSet<_> = local_caps.iter().copied().collect();
            let peer_set: HashSet<_> = peer_caps.iter().copied().collect();
            let negotiated: HashSet<_> = local_set.intersection(&peer_set).copied().collect();
            let expected_set: HashSet<_> = expected.iter().copied().collect();

            assert_eq!(
                negotiated, expected_set,
                "local={:?} peer={:?}",
                local_caps, peer_caps
            );
        }
    }

    #[test]
    fn test_admin_shutdown_notification() {
        let notif = NotificationMessage::new(
            BgpError::Cease(CeaseSubcode::AdministrativeShutdown),
            Vec::new(),
        );
        let bytes = notif.to_bytes();
        assert_eq!(bytes[0], 6); // Cease error code
        assert_eq!(bytes[1], 2); // AdministrativeShutdown subcode
        assert_eq!(bytes.len(), 2); // No data
    }

    #[tokio::test]
    async fn test_update_rejected_in_non_established_states() {
        // RFC 4271 Section 9: "An UPDATE message may be received only in the Established state.
        // Receiving an UPDATE message in any other state is an error."

        let non_established_states = vec![
            BgpState::Connect,
            BgpState::Active,
            BgpState::OpenSent,
            BgpState::OpenConfirm,
        ];

        for state in non_established_states {
            let mut peer = create_test_peer_with_state(state).await;
            peer.config.send_notification_without_open = true;

            let path = test_path();
            let update = UpdateMessage::new(&path, vec![], DEFAULT_FORMAT);

            let result = peer.handle_message(BgpMessage::Update(update)).await;

            assert!(
                result.is_err(),
                "UPDATE should cause error in {:?} state",
                state
            );
            assert_eq!(
                peer.state(),
                BgpState::Idle,
                "Peer should transition to Idle after UPDATE in {:?}",
                state
            );
            assert_eq!(
                peer.statistics.notification_sent, 1,
                "FSM error NOTIFICATION should be sent in {:?}",
                state
            );
        }
    }

    #[tokio::test]
    async fn test_update_accepted_in_established() {
        // RFC 4271 Section 9: UPDATE is processed normally in Established state

        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.timers.start_hold_timer();

        let path = test_path();
        let update = UpdateMessage::new(&path, vec![], DEFAULT_FORMAT);

        let result = peer.handle_message(BgpMessage::Update(update)).await;

        assert!(
            result.is_ok(),
            "UPDATE should be accepted in Established state"
        );
        assert_eq!(
            peer.state(),
            BgpState::Established,
            "Peer should remain in Established state"
        );
        assert_eq!(
            peer.statistics.notification_sent, 0,
            "No NOTIFICATION should be sent for valid UPDATE"
        );
    }

    #[test]
    fn test_llgr_capability_advertised() {
        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);

        let llgr = Some(LlgrConfig {
            enabled: true,
            stale_time: StaleTime::new(3600),
            afi_safis: Some(vec![ipv4_unicast]),
        });

        let config = PeerConfig::default();
        // GR is enabled by default
        assert!(config.graceful_restart.enabled);

        let open_msg = open_message(Asn::new(65001).unwrap(), &config, &llgr);

        // Find LLGR capability (code 71) in OPEN
        let has_llgr = open_msg
            .optional_params
            .iter()
            .flat_map(|p| p.capabilities())
            .any(|cap| matches!(cap.code, BgpCapabiltyCode::Llgr));
        assert!(has_llgr, "OPEN should contain LLGR capability (code 71)");

        // Verify it round-trips through extract_capabilities
        let caps = extract_capabilities(&open_msg);
        let llgr = caps.llgr.expect("should have LLGR capability");
        assert_eq!(llgr.entries.len(), 1);
        assert_eq!(llgr.entries[0].afi_safi, ipv4_unicast);
        assert!(!llgr.entries[0].forwarding_preserved);
        assert_eq!(llgr.entries[0].stale_time.get(), 3600);
    }

    #[test]
    fn test_graceful_restart_capability_families() {
        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv6_unicast = AfiSafi::new(Afi::Ipv6, Safi::Unicast);
        let link_state = AfiSafi::new(Afi::LinkState, Safi::LinkState);
        let llgr = |afi_safi, stale_time| {
            Some(LlgrConfig {
                enabled: true,
                stale_time: StaleTime::new(stale_time),
                afi_safis: Some(vec![afi_safi]),
            })
        };
        let none = AfiSafiMask::NONE;
        let unicast = none.with(&ipv4_unicast).with(&ipv6_unicast);

        // (name, families we can preserve, llgr, expected GR families)
        let cases = vec![
            ("no llgr", none, None, vec![]),
            (
                "llgr ipv4",
                none,
                llgr(ipv4_unicast, 3600),
                vec![ipv4_unicast],
            ),
            ("llgr stale time 0", none, llgr(ipv4_unicast, 0), vec![]),
            (
                "preservable",
                unicast,
                None,
                vec![ipv4_unicast, ipv6_unicast],
            ),
            (
                "preservable, llgr link-state",
                unicast,
                llgr(link_state, 3600),
                vec![ipv4_unicast, ipv6_unicast, link_state],
            ),
        ];

        let config = PeerConfig {
            afi_safis: vec![
                AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast),
                AfiSafiConfig::new(Afi::Ipv6, Safi::Unicast),
                AfiSafiConfig::new(Afi::LinkState, Safi::LinkState),
            ],
            ..PeerConfig::default()
        };
        for (name, preservable_afi_safis, llgr, expected) in cases {
            let restart_flags = RestartFlags {
                restarting: false,
                preservable_afi_safis,
                preserved_afi_safis: none,
            };
            let open_msg = create_open_message(
                Asn::new(65001).unwrap(),
                HoldTime::default(),
                Ipv4Addr::new(1, 1, 1, 1),
                &config,
                &llgr,
                restart_flags,
            );
            let caps = extract_capabilities(&open_msg);
            let gr = caps.graceful_restart.expect("should have GR capability");
            assert!(!gr.restart_state, "{name}");
            let expected: Vec<_> = expected
                .into_iter()
                .map(|afi_safi| GracefulRestartFamily {
                    afi_safi,
                    forwarding_preserved: false,
                })
                .collect();
            assert_eq!(gr.families, expected, "{name}");
        }
    }

    /// OPEN message roundtrip: encode -> decode -> extract_capabilities.
    #[test]
    fn test_open_message_roundtrip() {
        let config = PeerConfig {
            afi_safis: vec![
                AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast),
                AfiSafiConfig::new(Afi::Ipv6, Safi::Unicast),
            ],
            ..PeerConfig::default()
        };
        let open_msg = open_message(Asn::new(4242423930).unwrap(), &config, &None);

        // Serialize and reparse.
        let bytes = open_msg.to_bytes();
        let parsed = OpenMessage::from_bytes(bytes).expect("encoded OPEN must reparse");

        assert_eq!(
            parsed.asn,
            Asn::new(4242423930).unwrap(),
            "AS4 must survive roundtrip"
        );
        assert_eq!(parsed.hold_time, open_msg.hold_time);
        assert_eq!(parsed.bgp_identifier, open_msg.bgp_identifier);
        assert_eq!(parsed.optional_params, open_msg.optional_params);

        // Capabilities must survive the roundtrip.
        let caps = extract_capabilities(&parsed);
        assert!(caps
            .multiprotocol
            .contains(&AfiSafi::new(Afi::Ipv4, Safi::Unicast)));
        assert!(caps
            .multiprotocol
            .contains(&AfiSafi::new(Afi::Ipv6, Safi::Unicast)));
        assert!(caps.route_refresh);
        assert!(caps.enhanced_route_refresh);
        assert!(caps.graceful_restart.is_some());
        assert_eq!(caps.four_octet_asn, Asn::new(4242423930));
    }

    /// RFC 5492: "a BGP speaker MUST be prepared to receive an OPEN message
    /// that contains multiple Capabilities Optional Parameters"
    #[test]
    fn test_extract_capabilities_split_params() {
        let open_msg = OpenMessage {
            version: 4,
            asn: Asn::new(65001).unwrap(),
            hold_time: HoldTime::default(),
            bgp_identifier: u32::from(Ipv4Addr::new(1, 1, 1, 1)),
            optional_params_len: 0,
            optional_params: vec![
                OptionalParam::from_capabilities(vec![Capability::new_multiprotocol(
                    &AfiSafi::new(Afi::Ipv4, Safi::Unicast),
                )]),
                OptionalParam::from_capabilities(vec![Capability::new_route_refresh()]),
                OptionalParam::from_capabilities(vec![Capability::new_four_octet_asn(
                    Asn::new(65001).unwrap(),
                )]),
                OptionalParam::from_capabilities(vec![Capability::new_add_path(&[(
                    AfiSafi::new(Afi::Ipv4, Safi::Unicast),
                    AddPathMode::Both,
                )])]),
                OptionalParam::from_capabilities(vec![Capability::new_add_path(&[(
                    AfiSafi::new(Afi::Ipv6, Safi::Unicast),
                    AddPathMode::Receive,
                )])]),
            ],
        };

        let caps = extract_capabilities(&open_msg);
        assert!(caps
            .multiprotocol
            .contains(&AfiSafi::new(Afi::Ipv4, Safi::Unicast)));
        assert!(caps.route_refresh);
        assert_eq!(caps.four_octet_asn, Asn::new(65001));
        assert_eq!(
            caps.add_path.unwrap().entries,
            vec![
                (AfiSafi::new(Afi::Ipv4, Safi::Unicast), AddPathMode::Both),
                (AfiSafi::new(Afi::Ipv6, Safi::Unicast), AddPathMode::Receive),
            ]
        );
    }

    #[test]
    fn test_extract_capabilities_llgr_ignored_without_gr() {
        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);

        // Build an OPEN with LLGR but no GR capability
        let llgr_cap = Capability::new_llgr(&[LlgrEntry {
            afi_safi: ipv4_unicast,
            forwarding_preserved: false,
            stale_time: StaleTime::new(3600).unwrap(),
        }]);
        let open_msg = OpenMessage {
            version: 4,
            asn: Asn::new(65002).unwrap(),
            hold_time: HoldTime::default(),
            bgp_identifier: u32::from(Ipv4Addr::new(2, 2, 2, 2)),
            optional_params_len: 0,
            optional_params: vec![OptionalParam::from_capabilities(vec![llgr_cap])],
        };

        let caps = extract_capabilities(&open_msg);
        assert!(caps.llgr.is_none(), "LLGR should be ignored without GR");
    }

    #[test]
    fn test_extract_capabilities_afi_safis() {
        let ls = AfiSafi::new(Afi::LinkState, Safi::LinkState);
        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv6_unicast = AfiSafi::new(Afi::Ipv6, Safi::Unicast);

        // Empty afi_safis: implicit IPv4 Unicast default only.
        let config = PeerConfig::default();
        assert!(config.afi_safis.is_empty());
        let open_msg = open_message(Asn::new(65001).unwrap(), &config, &None);
        let caps = extract_capabilities(&open_msg);
        assert_eq!(caps.multiprotocol.len(), 1);
        assert!(caps.multiprotocol.contains(&ipv4_unicast));

        // Explicit list: only configured families are advertised, no implicit defaults.
        let config = PeerConfig {
            afi_safis: vec![
                AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast),
                AfiSafiConfig::new(Afi::Ipv6, Safi::Unicast),
                AfiSafiConfig::new(Afi::LinkState, Safi::LinkState),
                AfiSafiConfig::new(Afi::L2vpn, Safi::Evpn),
            ],
            ..PeerConfig::default()
        };
        let open_msg = open_message(Asn::new(65001).unwrap(), &config, &None);
        let caps = extract_capabilities(&open_msg);
        assert_eq!(caps.multiprotocol.len(), 4);
        assert!(caps
            .multiprotocol
            .contains(&AfiSafi::new(Afi::L2vpn, Safi::Evpn)));
        assert!(caps.multiprotocol.contains(&ipv4_unicast));
        assert!(caps.multiprotocol.contains(&ipv6_unicast));
        assert!(caps.multiprotocol.contains(&ls));
    }

    #[test]
    fn test_extended_next_hop_capability_advertised() {
        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv6_only = vec![AfiSafiConfig::new(Afi::Ipv6, Safi::Unicast)];

        // (name, extended_next_hop, afi_safis, expected entries)
        let cases = vec![
            ("disabled", false, vec![], vec![]),
            (
                "enabled, implicit IPv4 Unicast",
                true,
                vec![],
                vec![(ipv4_unicast, Afi::Ipv6)],
            ),
            ("enabled, no IPv4 Unicast", true, ipv6_only, vec![]),
        ];

        for (name, extended_next_hop, afi_safis, expected) in cases {
            let config = PeerConfig {
                extended_next_hop,
                afi_safis,
                ..PeerConfig::default()
            };
            let open_msg = open_message(Asn::new(65001).unwrap(), &config, &None);
            let advertised = open_msg
                .optional_params
                .iter()
                .flat_map(|p| p.capabilities())
                .any(|cap| matches!(cap.code, BgpCapabiltyCode::ExtendedNextHop));
            assert_eq!(advertised, !expected.is_empty(), "{name}");

            let caps = extract_capabilities(&open_msg);
            assert_eq!(caps.extended_next_hop.entries, expected, "{name}");
            assert_eq!(
                caps.extended_next_hop_mask().contains(&ipv4_unicast),
                !expected.is_empty(),
                "{name}"
            );
        }
    }

    #[test]
    fn test_extended_next_hop_negotiation() {
        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let with_enhe = PeerCapabilities {
            extended_next_hop: ExtendedNextHopCapability {
                entries: vec![(ipv4_unicast, Afi::Ipv6)],
            },
            ..PeerCapabilities::default()
        };
        let without = PeerCapabilities::default();

        let cases = vec![
            ("both", &with_enhe, &with_enhe, true),
            ("local only", &with_enhe, &without, false),
            ("peer only", &without, &with_enhe, false),
        ];
        for (name, local, peer, expected) in cases {
            let negotiated = PeerCapabilities::negotiate(local, peer);
            for format in [
                negotiated.receive_format(None),
                negotiated.send_format(None),
            ] {
                assert_eq!(
                    format.extended_next_hop.contains(&ipv4_unicast),
                    expected,
                    "{name}"
                );
            }
        }
    }
}
