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

//! What the server knows about a peer.

use super::ops_peer::PeerTaskId;
use super::{BmpPeerIdentity, PeerEventTimers};
use crate::bgp::peer::{BgpState, SessionNum};
use crate::bgp::peer::{PeerCapabilities, PeerOp, PeerStatistics};
use crate::bgp::policy::{AfiSafiPolicies, Policy};
use crate::bgp::wire::mp::AfiSafi;
use crate::bgp::wire::msg::{MessageFormat, PRE_OPEN_FORMAT};
use crate::bgp::wire::msg_open::OpenMessage;
use crate::conf::bgp::Asn;
use crate::krib::IfaceIndex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tokio::sync::{mpsc, oneshot};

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

/// Connection info (stored only while peer is Established)
#[derive(Clone)]
pub struct ConnectionInfo {
    pub sent_open: OpenMessage,
    pub received_open: OpenMessage,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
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
    pub asn: Option<Asn>,
    pub bgp_id: Option<u32>,
    pub conn_info: Option<ConnectionInfo>,
    /// None until the connection info arrives.
    pub next_hops: Option<LocalNextHops>,
    pub capabilities: Option<PeerCapabilities>,
    /// When this connection entered its current state. None until the first
    /// state change.
    pub state_changed_at: Option<Instant>,
    /// Wall-clock time the session reached Established. None when it isn't.
    pub established_at: Option<SystemTime>,
    /// The peer task's session number.
    pub session_num: SessionNum,
}

impl ConnectionState {
    /// Reset session fields when the connection drops. The entry survives;
    /// the peer task reconnects and repopulates it.
    pub fn reset(&mut self) {
        self.state = BgpState::Idle;
        self.asn = None;
        self.bgp_id = None;
        self.conn_info = None;
        self.next_hops = None;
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
    pub peer_op_tx: mpsc::UnboundedSender<PeerOp>,
    /// The peer's current task.
    pub task_id: PeerTaskId,
    /// Session state reported by the peer task.
    pub conn: ConnectionState,
    /// RFC 9494: Running LLGR stale timers per AFI/SAFI
    pub llgr_timers: PeerEventTimers<AfiSafi>,
    /// RFC 7313: Running enhanced route refresh stale timers per AFI/SAFI
    pub rr_stale_timers: PeerEventTimers<AfiSafi>,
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
    /// routes. None once the interface is gone, or if we can't tell which it is.
    pub last_iface: Option<IfaceIndex>,
}

/// Peer ASN and local address of a peer's last established session.
#[derive(Clone, Copy)]
pub struct LastSession {
    pub asn: Asn,
    pub local_addr: Option<IpAddr>,
}

/// Tells a peer's sessions apart, also after the peer is removed and added
/// again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionId {
    task_id: PeerTaskId,
    session_num: SessionNum,
}

impl PeerInfo {
    pub fn new(
        task_id: PeerTaskId,
        admin_down: bool,
        peer_op_tx: mpsc::UnboundedSender<PeerOp>,
    ) -> Self {
        let admin_state = if admin_down {
            AdminState::Down
        } else {
            AdminState::Up
        };
        Self {
            admin_state,
            import_policies: HashMap::new(),
            export_policies: HashMap::new(),
            peer_op_tx,
            task_id,
            conn: ConnectionState::default(),
            llgr_timers: PeerEventTimers::new(),
            rr_stale_timers: PeerEventTimers::new(),
            last_resend: HashMap::new(),
            gr_stale_afi_safis: HashSet::new(),
            bmp_session: None,
            last_session: None,
            last_iface: None,
        }
    }

    /// Peer ASN of the live session, else of the last established one.
    pub fn last_known_asn(&self) -> Option<Asn> {
        self.conn
            .asn
            .or(self.last_session.map(|session| session.asn))
    }

    /// Get the connection state if the session is Established
    pub fn established_conn(&self) -> Option<&ConnectionState> {
        (self.conn.state == BgpState::Established).then_some(&self.conn)
    }

    /// The current session. None if it isn't Established.
    pub fn session_id(&self) -> Option<SessionId> {
        self.established_conn().map(|conn| SessionId {
            task_id: self.task_id,
            session_num: conn.session_num,
        })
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
    pub fn established_peer_op_tx(&self) -> Option<&mpsc::UnboundedSender<PeerOp>> {
        (self.conn.state == BgpState::Established).then_some(&self.peer_op_tx)
    }

    /// Ask the peer task for its statistics if the session is Established.
    pub fn request_statistics(&self) -> Option<oneshot::Receiver<PeerStatistics>> {
        let peer_op_tx = self.established_peer_op_tx()?;
        let (tx, rx) = oneshot::channel();
        peer_op_tx.send(PeerOp::GetStatistics(tx)).ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
