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

//! The peer tasks: spawning, stopping, and handing them connections.

use super::config::{session_effect, SessionEffect};
use super::ops_peer::{PeerEventSender, PeerTaskId};
use super::{AdminState, BgpServer, BmpOp, PeerInfo};
use crate::bgp::log::{error, info, warn};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::bgp::peer::outgoing_ttl;
use crate::bgp::peer::{LocalConfig, Peer, PeerCapabilities, PeerDownReason, PeerOp};
use crate::bgp::table::RouteDelta;
use crate::bgp::wire::msg::Message;
use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};
use crate::conf::bgp::{get_peer_llgr, BgpConfig, PeerConfig};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::net::apply_gtsm;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::net::apply_tcp_md5;
use crate::net::local_ip;
#[cfg(target_os = "freebsd")]
use crate::net::remove_tcp_md5;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::net::set_outgoing_ttl;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::os::unix::io::{AsRawFd, RawFd};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

/// How long a commit waits for the Ceases of the peers it stops.
const CEASE_TIMEOUT_SECS: Duration = Duration::from_secs(1);

/// What a commit changes on the configured peers. A peer that becomes
/// admin-down is in both lists.
struct PeerChanges {
    stops: Vec<PeerStop>,
    in_place: Vec<InPlacePeerChange>,
}

pub(super) struct PeerStop {
    pub(super) peer_ip: IpAddr,
    pub(super) kind: PeerStopKind,
}

/// How to stop a peer.
pub(super) enum PeerStopKind {
    /// The peer's task ends. The Cease has this subcode.
    Remove(CeaseSubcode),
    /// The peer stays, without a session or routes.
    AdminDown,
}

/// A config change that the peer's task takes without a restart.
struct InPlacePeerChange {
    peer_ip: IpAddr,
    config: PeerConfig,
    /// No longer admin-down.
    enabled: bool,
    /// Import and export must run again.
    rerun_routes: bool,
    /// The peer must send its routes again.
    route_refresh: bool,
}

impl BgpServer {
    /// Check if a connection from `remote` to our `local_ip` should be accepted
    /// (the peer must be pre-configured). One to an address other than the
    /// peer's local-addr is another peering (RFC 4271 Section 8.2.1). A
    /// link-local address names a peer only on the peer's interface.
    pub(super) async fn should_accept_peer(&self, remote: SocketAddr, local_ip: IpAddr) -> bool {
        if !self.peers.contains_key(&remote.ip()) {
            return false;
        }
        // An unspecified local-addr is any address, as when we connect.
        let local_addr = self
            .config
            .find_peer(remote.ip())
            .and_then(|cfg| cfg.local_addr)
            .filter(|addr| !addr.is_unspecified());
        if local_addr.is_some_and(|addr| addr.to_canonical() != local_ip.to_canonical()) {
            return false;
        }
        let SocketAddr::V6(remote_v6) = remote else {
            return true;
        };
        if !remote_v6.ip().is_unicast_link_local() {
            return true;
        }
        let Some(name) = self.named_iface(remote.ip()) else {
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
    pub(super) fn setup_listener_tcp_md5(&mut self, fd: RawFd) {
        self.listener_fd = Some(fd);
        for config in self.config.peers.clone() {
            if let Some(peer_ip) = config.ip() {
                self.set_listener_md5(peer_ip, &config);
            }
        }
    }

    /// Set the peer's TCP MD5 key on the listener, if it has one.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    fn set_listener_md5(&mut self, peer_ip: IpAddr, config: &PeerConfig) {
        let Some(fd) = self.listener_fd else {
            return;
        };
        let result = match config.read_md5_key() {
            Ok(Some(key)) => apply_tcp_md5(fd, peer_ip, &key),
            Ok(None) => return,
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => {
                self.listener_md5_peers.insert(peer_ip);
            }
            Err(e) => {
                error!(peer = %peer_ip, error = %e, "failed to set TCP MD5 on listener");
            }
        }
    }

    /// Initialize configured peers from `self.config.peers` and spawn their
    /// tasks. Per-peer config stays in `self.config.peers` for the lifetime
    /// of the server; `PeerInfo` only carries runtime state.
    pub(super) fn init_configured_peers(&mut self) {
        let peer_specs: Vec<PeerConfig> = self.config.peers.clone();
        for peer_cfg in peer_specs {
            let Some(peer_ip) = peer_cfg.ip() else {
                error!(peer = %peer_cfg.name, "peer has no address in config");
                continue;
            };
            let passive = peer_cfg.passive_mode;
            let admin_down = peer_cfg.admin_down;
            let allow_auto_start = peer_cfg.allow_automatic_start();

            let peer_op_tx = self.spawn_peer(peer_ip, peer_cfg);

            // RFC 4271: AutomaticStart for configured peers (if allowed and not admin-down)
            if allow_auto_start && !admin_down {
                if passive {
                    let _ = peer_op_tx.send(PeerOp::AutomaticStartPassive);
                } else {
                    let _ = peer_op_tx.send(PeerOp::AutomaticStart);
                }
            }
            info!(%peer_ip, passive, admin_down, "configured peer");
        }
    }

    /// Diff `self.config.peers` vs `new.peers` and apply: spawn added, drop
    /// removed, restart changed. Changes that don't need a session reset keep
    /// the session. Returns the peers whose import and export must run again
    /// and the route changes to propagate.
    pub(crate) async fn reconfigure_peers(&mut self, new: &BgpConfig) -> (Vec<IpAddr>, RouteDelta) {
        let changes = self.diff_peers(new);
        // Every Cease goes first: a session may run over routes learned from
        // another of these peers.
        self.stop_peers(&changes.stops, CEASE_TIMEOUT_SECS).await;
        let delta = self.remove_stopped_peers(&changes.stops);

        // Added peers, and the removed ones that restart.
        for new_cfg in &new.peers {
            let Some(ip) = new_cfg.ip() else {
                continue;
            };
            if !self.peers.contains_key(&ip) {
                self.spawn_and_start_peer(ip, new_cfg.clone());
            }
        }

        (self.apply_in_place_changes(changes.in_place), delta)
    }

    /// Compare the running peers with those in `new`.
    fn diff_peers(&self, new: &BgpConfig) -> PeerChanges {
        let mut stops = Vec::new();
        let mut in_place = Vec::new();
        for old_cfg in &self.config.peers {
            let Some(peer_ip) = old_cfg.ip() else {
                continue;
            };
            let Some(new_cfg) = new.find_peer(peer_ip) else {
                stops.push(PeerStop {
                    peer_ip,
                    kind: PeerStopKind::Remove(CeaseSubcode::PeerDeconfigured),
                });
                continue;
            };
            if old_cfg == new_cfg {
                continue;
            }
            match session_effect(old_cfg, new_cfg) {
                SessionEffect::InPlace {
                    rerun_routes,
                    route_refresh,
                } if !(route_refresh && self.lacks_route_refresh(peer_ip)) => {
                    if new_cfg.admin_down && !old_cfg.admin_down {
                        stops.push(PeerStop {
                            peer_ip,
                            kind: PeerStopKind::AdminDown,
                        });
                    }
                    in_place.push(InPlacePeerChange {
                        peer_ip,
                        config: new_cfg.clone(),
                        enabled: old_cfg.admin_down && !new_cfg.admin_down,
                        rerun_routes,
                        route_refresh,
                    });
                }
                _ => {
                    info!(ip = %peer_ip, "peer config changed -- restarting session");
                    stops.push(PeerStop {
                        peer_ip,
                        kind: PeerStopKind::Remove(CeaseSubcode::PeerDeconfigured),
                    });
                }
            }
        }
        PeerChanges { stops, in_place }
    }

    /// Send every peer in `stops` a Cease, and wait until they are written, at
    /// most `limit`.
    pub(super) async fn stop_peers(&mut self, stops: &[PeerStop], limit: Duration) {
        let mut peer_stopped_rxs = Vec::new();
        for stop in stops {
            let Some(peer) = self.peers.get(&stop.peer_ip) else {
                continue;
            };
            let (peer_stopped_tx, peer_stopped_rx) = oneshot::channel();
            let _ = peer.peer_op_tx.send(match &stop.kind {
                PeerStopKind::Remove(subcode) => PeerOp::Shutdown(subcode.clone(), peer_stopped_tx),
                PeerStopKind::AdminDown => PeerOp::ManualStop(peer_stopped_tx),
            });
            peer_stopped_rxs.push(peer_stopped_rx);
        }
        let peers_stopped = async {
            for peer_stopped_rx in peer_stopped_rxs {
                // An error means that the peer ended without an answer.
                let _ = peer_stopped_rx.await;
            }
        };
        if timeout(limit, peers_stopped).await.is_err() {
            warn!(?limit, "not every Cease was written in time");
        }
    }

    /// Drop the stopped peers and their routes. An admin-down peer stays.
    /// Returns the route changes to propagate.
    fn remove_stopped_peers(&mut self, stops: &[PeerStop]) -> RouteDelta {
        let mut delta = RouteDelta::new();
        for stop in stops {
            match stop.kind {
                PeerStopKind::Remove(_) => delta.extend(self.remove_peer(stop.peer_ip)),
                PeerStopKind::AdminDown => {
                    if let Some(peer) = self.peers.get_mut(&stop.peer_ip) {
                        peer.admin_state = AdminState::Down;
                        delta.extend(self.remove_peer_routes(stop.peer_ip));
                    }
                }
            }
        }
        delta
    }

    /// Apply config changes that keep the peer. Returns the peers whose import
    /// and export must run again.
    fn apply_in_place_changes(&mut self, changes: Vec<InPlacePeerChange>) -> Vec<IpAddr> {
        let mut refresh_peers = Vec::new();
        for change in changes {
            let ip = change.peer_ip;
            let passive = change.config.passive_mode;
            if let Some(peer) = self.peers.get(&ip) {
                let _ = peer
                    .peer_op_tx
                    .send(PeerOp::SetConfig(Box::new(change.config)));
            }
            if change.enabled {
                self.admin_start_peer(ip, passive);
            }
            if change.route_refresh {
                self.refresh_received_routes(ip);
            }
            if change.rerun_routes {
                refresh_peers.push(ip);
            }
        }
        refresh_peers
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

    /// Start an admin-down peer. Returns false if unknown.
    pub(crate) fn admin_start_peer(&mut self, peer_ip: IpAddr, passive: bool) -> bool {
        let Some(entry) = self.peers.get_mut(&peer_ip) else {
            return false;
        };
        entry.admin_state = AdminState::Up;
        // RFC 4271 Section 8.1.2: ManualStart for admin-enabled peers.
        let _ = entry.peer_op_tx.send(if passive {
            PeerOp::ManualStartPassive
        } else {
            PeerOp::ManualStart
        });
        true
    }

    /// Spawn a new Peer task in Idle state and add its `PeerInfo`.
    fn spawn_peer(&mut self, peer_ip: IpAddr, config: PeerConfig) -> mpsc::UnboundedSender<PeerOp> {
        let (peer_op_tx, peer_op_rx) = mpsc::unbounded_channel();
        let admin_down = config.admin_down;
        self.last_peer_task_num += 1;
        let task_id = PeerTaskId {
            peer_ip,
            num: self.last_peer_task_num,
        };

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
            peer_ip,
            peer_op_rx,
            PeerEventSender::new(task_id, self.peer_events.tx.clone()),
            local_config,
            self.restart_mgr.preserved_afi_safis(),
            config,
            self.krib.client.clone(),
        );
        let deferred_afi_safis = self.restart_mgr.deferred_afi_safis();
        let _ = peer_op_tx.send(PeerOp::SetDeferredAfiSafis(deferred_afi_safis));

        tokio::spawn(async move {
            peer.run().await;
        });

        self.peers.insert(
            peer_ip,
            PeerInfo::new(task_id, admin_down, peer_op_tx.clone()),
        );
        peer_op_tx
    }

    /// Spawn a peer task and start it. Honors `config.admin_down`: the task is
    /// spawned but no Start op is sent.
    pub(crate) fn spawn_and_start_peer(&mut self, peer_ip: IpAddr, config: PeerConfig) {
        let peer_op_tx = self.spawn_peer(peer_ip, config.clone());

        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        self.set_listener_md5(peer_ip, &config);

        if !config.admin_down {
            if config.passive_mode {
                let _ = peer_op_tx.send(PeerOp::ManualStartPassive);
            } else {
                let _ = peer_op_tx.send(PeerOp::ManualStart);
            }
        }

        info!(%peer_ip, passive = config.passive_mode, admin_down = config.admin_down, total_peers = self.peers.len(), "peer added");
    }

    /// Drop a peer and its routes. Call `stop_peers` first, to send the Cease.
    /// Returns the route changes to propagate.
    fn remove_peer(&mut self, peer_ip: IpAddr) -> RouteDelta {
        let Some(entry) = self.peers.get(&peer_ip) else {
            return RouteDelta::new();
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

        self.listener_md5_peers.remove(&peer_ip);

        let Some(mut peer_info) = self.peers.remove(&peer_ip) else {
            return RouteDelta::new();
        };
        peer_info.llgr_timers.cancel_all();
        peer_info.rr_stale_timers.cancel_all();
        self.rib.clear_adj_out(peer_ip);
        self.restart_mgr.remove_eors(peer_ip);
        info!(%peer_ip, "peer removed");
        self.rib.remove_peer(peer_ip)
    }

    /// Empty the accept queue: close the connections from `drop_ips` and
    /// accept the others.
    pub(crate) async fn drain_accept_queue(&mut self, drop_ips: &HashSet<IpAddr>) {
        while let Some(accepted) = self.listener.as_ref().map(|listener| listener.accept()) {
            let (stream, remote) = match accepted {
                Ok(accepted) => accepted,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    warn!(error = %e, "failed to empty the accept queue");
                    return;
                }
            };
            let peer_ip = remote.ip().to_canonical();
            if drop_ips.contains(&peer_ip) {
                info!(%peer_ip, "dropping connection made before the TCP MD5 key was set");
                continue;
            }
            let stream = stream
                .set_nonblocking(true)
                .and_then(|()| TcpStream::from_std(stream));
            match stream {
                Ok(stream) => self.accept_peer(stream).await,
                Err(e) => warn!(%peer_ip, error = %e, "failed to accept queued connection"),
            }
        }
    }

    pub(super) async fn accept_peer(&mut self, stream: TcpStream) {
        let Ok(remote) = stream.peer_addr() else {
            error!("failed to get peer address");
            return;
        };
        let Some(local_ip) = local_ip(&stream) else {
            error!(peer = %remote, "failed to get local address");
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

        if !self.should_accept_peer(remote, local_ip).await {
            info!(peer = %remote, %local_ip, "rejecting connection: no such peering configured");
            Self::send_rejection(stream);
            return;
        }

        // Without a key on the listener the kernel doesn't authenticate the peer.
        let needs_md5 = self
            .config
            .find_peer(peer_ip)
            .is_some_and(|config| config.md5_key_file.is_some());
        if needs_md5 && !self.listener_md5_peers.contains(&peer_ip) {
            error!(%peer_ip, "no TCP MD5 key on listener, dropping incoming connection");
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
            .peer_op_tx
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::metrics;
    use crate::bgp::peer::{BgpState, SessionNum};
    use crate::bgp::server::ops_peer::PeerEventBody;
    use crate::bgp::server::test_helpers::{
        announce, make_server, peer_info, peer_ip, peer_task_id, received_prefixes,
    };
    use crate::conf::bgp::{Asn, PeerAddr};
    use crate::krib::{start as start_krib, IfaceIndex, IfaceInfo, MemoryKernel, RouteInstall};
    use crate::telemetry::{CaptureSink, MetricRecord, Telemetry, Unit};
    use std::net::{Ipv6Addr, SocketAddrV6};
    use std::sync::Arc;
    use tokio::time::Instant;

    #[tokio::test]
    async fn test_should_accept_peer() {
        let kernel = MemoryKernel::new();
        kernel.set_ifaces(vec![IfaceInfo {
            index: IfaceIndex::new(2).unwrap(),
            name: "eth0".to_string(),
            addrs: vec![],
            up: true,
        }]);
        let krib = start_krib(kernel, RouteInstall::Off, Telemetry::default())
            .await
            .unwrap();
        let eth0_index = 2;
        let ll_v6: Ipv6Addr = "fe80::1".parse().unwrap();
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let local_ip: IpAddr = "10.0.0.2".parse().unwrap();
        let ll_from = |scope_id| SocketAddr::V6(SocketAddrV6::new(ll_v6, 179, 0, scope_id));

        struct TestCase {
            desc: &'static str,
            configured: Option<&'static str>,
            local_addr: Option<&'static str>,
            remote: SocketAddr,
            expected: bool,
        }
        let cases = [
            TestCase {
                desc: "unconfigured peer",
                configured: None,
                local_addr: None,
                remote: SocketAddr::new(v4, 179),
                expected: false,
            },
            TestCase {
                desc: "configured peer",
                configured: Some("10.0.0.1"),
                local_addr: None,
                remote: SocketAddr::new(v4, 179),
                expected: true,
            },
            TestCase {
                desc: "link-local peer on its interface",
                configured: Some("fe80::1%eth0"),
                local_addr: None,
                remote: ll_from(eth0_index),
                expected: true,
            },
            TestCase {
                desc: "link-local peer address on another interface",
                configured: Some("fe80::1%eth0"),
                local_addr: None,
                remote: ll_from(eth0_index + 1),
                expected: false,
            },
            TestCase {
                desc: "link-local peer whose interface is gone",
                configured: Some("fe80::1%eth1"),
                local_addr: None,
                remote: ll_from(eth0_index),
                expected: false,
            },
            TestCase {
                desc: "connection to the peer's local-addr",
                configured: Some("10.0.0.1"),
                local_addr: Some("10.0.0.2"),
                remote: SocketAddr::new(v4, 179),
                expected: true,
            },
            TestCase {
                desc: "v4-mapped local-addr",
                configured: Some("10.0.0.1"),
                local_addr: Some("::ffff:10.0.0.2"),
                remote: SocketAddr::new(v4, 179),
                expected: true,
            },
            TestCase {
                desc: "unspecified local-addr",
                configured: Some("10.0.0.1"),
                local_addr: Some("0.0.0.0"),
                remote: SocketAddr::new(v4, 179),
                expected: true,
            },
            TestCase {
                desc: "connection to another of our addresses",
                configured: Some("10.0.0.1"),
                local_addr: Some("10.0.0.3"),
                remote: SocketAddr::new(v4, 179),
                expected: false,
            },
        ];

        for tc in cases {
            let (mut server, _dir) = make_server();
            server.set_krib(krib.clone());
            if let Some(addr) = tc.configured {
                let addr: PeerAddr = addr.parse().unwrap();
                server.peers.insert(addr.ip(), peer_info());
                let mut peer_cfg = PeerConfig::new(addr, Asn::new(65001).unwrap());
                peer_cfg.local_addr = tc.local_addr.map(|local| local.parse().unwrap());
                server.config.insert_peer(peer_cfg).unwrap();
            }
            assert_eq!(
                server.should_accept_peer(tc.remote, local_ip).await,
                tc.expected,
                "{}",
                tc.desc
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_reconfigure_stops_every_peer_before_going_on() {
        let addrs: [Ipv4Addr; 2] = ["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
        let peer = |addr: Ipv4Addr| PeerConfig {
            addr: Some(addr.into()),
            asn: Asn::new(65001),
            ..Default::default()
        };
        let removed = |_| None;
        let admin_down = |addr| {
            let mut config = peer(addr);
            config.admin_down = true;
            Some(config)
        };
        let restarted = |addr| {
            let mut config = peer(addr);
            config.multihop = Some(true);
            Some(config)
        };
        type Change<'a> = &'a dyn Fn(Ipv4Addr) -> Option<PeerConfig>;
        let cases: [(&str, [Change; 2]); 4] = [
            ("removed", [&removed, &removed]),
            ("admin-down", [&admin_down, &admin_down]),
            ("restarted", [&restarted, &restarted]),
            ("admin-down and removed", [&admin_down, &removed]),
        ];
        for (name, changes) in cases {
            let (mut server, _dir) = make_server();
            let mut peer_op_rxs = Vec::new();
            for addr in addrs {
                server.config.insert_peer(peer(addr)).unwrap();
                let (peer_op_tx, peer_op_rx) = mpsc::unbounded_channel();
                server.peers.insert(
                    addr.into(),
                    PeerInfo::new(peer_task_id(), false, peer_op_tx),
                );
                peer_op_rxs.push(peer_op_rx);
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
                timeout(Duration::from_millis(100), &mut commit)
                    .await
                    .is_err(),
                "{name}: did not wait for the Ceases"
            );
            let peer_stopped_txs: Vec<oneshot::Sender<()>> = peer_op_rxs
                .iter_mut()
                .map(|peer_op_rx| match peer_op_rx.try_recv() {
                    Ok(PeerOp::Shutdown(CeaseSubcode::PeerDeconfigured, peer_stopped_tx)) => {
                        peer_stopped_tx
                    }
                    Ok(PeerOp::ManualStop(peer_stopped_tx)) => peer_stopped_tx,
                    _ => panic!("{name}: a peer was not told to stop"),
                })
                .collect();
            let written_at = Instant::now();
            for peer_stopped_tx in peer_stopped_txs {
                peer_stopped_tx.send(()).unwrap();
            }
            commit.await;
            assert_eq!(
                written_at.elapsed(),
                Duration::ZERO,
                "{name}: still waited after the Ceases"
            );
        }
    }

    #[tokio::test]
    async fn test_events_of_removed_peer_dropped() {
        // (name, removed, added again, expected state, expected routes)
        let cases = [
            ("replaced", true, true, Some(BgpState::Idle), vec![]),
            ("removed", true, false, None, vec![]),
            (
                "kept",
                false,
                false,
                Some(BgpState::Established),
                vec!["10.1.0.0/24"],
            ),
        ];
        for (name, removed, added_again, expected_state, expected_routes) in cases {
            let (mut server, _dir) = make_server();
            let capture = CaptureSink::new();
            server.telemetry.set_sink(Some(Arc::new(capture.clone())));
            // Admin-down, so that the task itself sends nothing.
            let config = PeerConfig {
                addr: Some("10.0.0.1".parse().unwrap()),
                admin_down: true,
                ..Default::default()
            };
            server.spawn_and_start_peer(peer_ip(), config.clone());

            let task_id = server.peers[&peer_ip()].task_id;
            let peer_event_tx = PeerEventSender::new(task_id, server.peer_events.tx.clone());
            peer_event_tx.send(PeerEventBody::HandshakeComplete {
                asn: Asn::new(65000).unwrap(),
            });
            peer_event_tx.send(PeerEventBody::StateChanged {
                state: BgpState::Established,
                session_num: SessionNum(1),
            });
            peer_event_tx.send(PeerEventBody::Update {
                routes: vec![announce("10.1.0.0/24")],
                permit: None,
            });
            peer_event_tx.send(PeerEventBody::Metric(MetricRecord::new(
                metrics::SESSION_DOWN_COUNT,
                1,
                Unit::Count,
                &[],
                &[],
                &[],
            )));
            if removed {
                let stops = [PeerStop {
                    peer_ip: peer_ip(),
                    kind: PeerStopKind::Remove(CeaseSubcode::PeerDeconfigured),
                }];
                server.stop_peers(&stops, CEASE_TIMEOUT_SECS).await;
                server.remove_stopped_peers(&stops);
            }
            if added_again {
                server.spawn_and_start_peer(peer_ip(), config);
            }

            while let Ok(event) = server.peer_events.rx.try_recv() {
                server.handle_peer_event(event).await;
            }

            let state = server.peers.get(&peer_ip()).map(|peer| peer.conn.state);
            assert_eq!(state, expected_state, "{name}");
            assert_eq!(received_prefixes(&server), expected_routes, "{name}");
            // Metrics are never dropped.
            let session_downs = capture.find(metrics::SESSION_DOWN_COUNT, &[]);
            assert_eq!(session_downs.len(), 1, "{name}");
        }
    }
}
