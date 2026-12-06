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

//! The BMP tasks, one per BMP server.

use super::{BgpServer, PeerInfo};
use crate::bgp::bmp::dest::{BmpDestination, BmpTcpClient};
use crate::bgp::bmp::task::BmpTask;
use crate::bgp::log::{error, info};
use crate::bgp::peer::PeerDownReason;
use crate::bgp::wire::msg::{MessageFormat, PRE_OPEN_FORMAT};
use crate::bgp::wire::msg_open::OpenMessage;
use crate::bgp::wire::msg_update::UpdateMessage;
use crate::conf::bgp::{Asn, BgpConfig, BmpConfig};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct BmpPeerStats {
    pub peer_ip: IpAddr,
    pub peer_as: Asn,
    pub peer_bgp_id: u32,
    pub adj_rib_in_count: u64,
}

// BMP operations sent from server to BMP sender task
pub enum BmpOp {
    PeerUp {
        peer_ip: IpAddr,
        peer_as: Asn,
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
        peer_as: Asn,
        peer_bgp_id: u32,
        reason: PeerDownReason,
        use_4byte_asn: bool,
    },
    RouteMonitoring {
        peer_ip: IpAddr,
        peer_as: Asn,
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

/// Peer identity captured when a BMP PeerUp is emitted. Reused for the matching
/// PeerDown so the two agree even after the connection has been reset.
#[derive(Clone, Copy)]
pub struct BmpPeerIdentity {
    pub peer_as: Asn,
    pub peer_bgp_id: u32,
    pub use_4byte_asn: bool,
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

impl BgpServer {
    pub(super) fn init_configured_bmp_servers(&mut self) {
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
    /// timeout. The task asks for the established-peer initial state each time
    /// its session to the collector starts. Used by both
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
    }

    /// Drop the BMP task for `addr` if running. Idempotent.
    pub(crate) fn stop_single_bmp_task(&mut self, addr: SocketAddr) {
        if let Some(task_info) = self.bmp_tasks.remove(&addr) {
            drop(task_info.task_tx);
            info!(%addr, "BMP task stopped");
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::{BgpState, PeerCapabilities};
    use crate::bgp::server::test_helpers::peer_info;

    #[test]
    fn test_bmp_route_format() {
        let peer = |state, four_octet_asn| {
            let mut peer = peer_info();
            peer.conn.state = state;
            peer.conn.capabilities = Some(PeerCapabilities {
                four_octet_asn,
                ..Default::default()
            });
            peer
        };
        // (name, peer, whether ASNs are 4 bytes)
        let cases = [
            ("no peer", None, true),
            ("no session", Some(peer(BgpState::Idle, None)), true),
            (
                "2-byte session",
                Some(peer(BgpState::Established, None)),
                false,
            ),
            (
                "4-byte session",
                Some(peer(BgpState::Established, Asn::new(65001))),
                true,
            ),
        ];
        for (name, peer, use_4byte_asn) in cases {
            let format = bmp_route_format(peer.as_ref());
            assert_eq!(format.use_4byte_asn, use_4byte_asn, "{name}");
        }
    }
}
