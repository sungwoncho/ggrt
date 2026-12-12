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

//! RtrManager: orchestrates RTR cache sessions, computes VRP diffs,
//! manages preference-based failover, and delivers updates to the server.

use crate::bgp::log::{debug, info, warn};
use crate::bgp::rpki::rtr::Serial;
use crate::bgp::rpki::session::CacheSession;
use crate::bgp::rpki::vrp::Vrp;
use crate::bgp::server::ops::ServerOp;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// SSH transport configuration for RTR cache connections.
#[derive(Clone, Debug)]
pub struct SshTransport {
    pub username: String,
    pub private_key_file: String,
    pub known_hosts_file: Option<String>,
}

/// Transport type for RTR cache connections.
#[derive(Clone, Debug)]
pub enum RtrTransport {
    Tcp,
    Ssh(SshTransport),
}

impl RtrTransport {
    pub fn to_str(&self) -> &'static str {
        match self {
            RtrTransport::Tcp => "tcp",
            RtrTransport::Ssh(_) => "ssh",
        }
    }
}

/// Configuration for a single RTR cache server.
#[derive(Clone, Debug)]
pub struct RtrCacheConfig {
    pub addr: SocketAddr,
    /// Lower values are preferred. A tier runs while no better tier has data.
    pub preference: u8,
    /// Transport to use for cache connection.
    pub transport: RtrTransport,
    /// Override cache-provided retry interval (seconds).
    pub retry_interval: Option<u64>,
    /// Override cache-provided refresh interval (seconds).
    pub refresh_interval: Option<u64>,
    /// Override cache-provided expire interval (seconds).
    pub expire_interval: Option<u64>,
}

/// Snapshot of a single RPKI cache for diagnostics.
pub struct RpkiCacheState {
    pub addr: SocketAddr,
    pub preference: u8,
    pub transport_name: &'static str,
    pub session_active: bool,
    pub vrp_count: usize,
}

/// Snapshot of all RPKI manager state for diagnostics.
pub struct RpkiManagerState {
    pub caches: Vec<RpkiCacheState>,
}

/// Operations sent from the server to the RtrManager.
pub enum RpkiOp {
    AddCache(RtrCacheConfig),
    RemoveCache(SocketAddr),
    GetState {
        response: oneshot::Sender<RpkiManagerState>,
    },
}

/// A batch of VRP changes from a single cache sync cycle.
#[derive(Debug)]
/// Complete VRP state from a cache after a sync cycle.
/// The session computes this from protocol-level incremental/reset logic.
/// The manager diffs it against the previous state.
pub struct VrpBatch {
    pub cache_addr: SocketAddr,
    pub session_id: u16,
    pub serial: Serial,
    /// Complete VRP set for this cache after this sync.
    pub vrps: HashSet<Vrp>,
}

/// Events sent from CacheSession to RtrManager.
pub enum CacheEvent {
    /// Successful sync cycle completed.
    Batch(VrpBatch),
    /// TCP connection lost. Data stays until expire.
    Disconnected(SocketAddr),
    /// Expire timer fired -- data from this cache is no longer valid.
    Expired(SocketAddr),
}

impl CacheEvent {
    fn cache_addr(&self) -> SocketAddr {
        match self {
            CacheEvent::Batch(batch) => batch.cache_addr,
            CacheEvent::Disconnected(addr) | CacheEvent::Expired(addr) => *addr,
        }
    }
}

/// A CacheEvent tagged with the generation of the session that sent it.
pub struct SessionEvent {
    pub generation: u64,
    pub event: CacheEvent,
}

/// How far a cache session got with its cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncState {
    /// Spawned, or connected with no unexpired data.
    Connecting,
    /// Delivered a batch since its last disconnect, not yet expired.
    Synced,
    /// Disconnected since its last batch. The task keeps retrying.
    Down,
}

/// Handle to a running CacheSession task.
struct CacheSessionHandle {
    config: RtrCacheConfig,
    /// Tells this session's events from those of a stopped one at the same address.
    generation: u64,
    state: SyncState,
    shutdown_tx: oneshot::Sender<()>,
    /// Held to prevent the spawned task from being detached.
    _join_handle: JoinHandle<()>,
}

/// Manages RTR cache sessions and delivers merged VRP diffs to the server.
pub struct RtrManager {
    /// Receives commands (AddCache, RemoveCache) from the server.
    command_rx: mpsc::UnboundedReceiver<RpkiOp>,
    /// Receives events (Batch, Disconnected, Expired) from cache sessions.
    event_rx: mpsc::UnboundedReceiver<SessionEvent>,
    /// Cloned to each cache session so they can send events back.
    event_tx: mpsc::UnboundedSender<SessionEvent>,
    /// Sends VRP updates to the server.
    server_tx: mpsc::UnboundedSender<ServerOp>,
    sessions: HashMap<SocketAddr, CacheSessionHandle>,
    /// VRPs currently held by each cache, for cross-cache diff computation.
    per_cache_vrps: HashMap<SocketAddr, HashSet<Vrp>>,
    /// All configured caches, keyed by address.
    all_configs: HashMap<SocketAddr, RtrCacheConfig>,
    /// Generation of the next spawned session.
    next_generation: u64,
}

impl RtrManager {
    pub fn new(
        command_rx: mpsc::UnboundedReceiver<RpkiOp>,
        server_tx: mpsc::UnboundedSender<ServerOp>,
    ) -> Self {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        RtrManager {
            command_rx,
            event_rx,
            event_tx,
            server_tx,
            sessions: HashMap::new(),
            per_cache_vrps: HashMap::new(),
            all_configs: HashMap::new(),
            next_generation: 0,
        }
    }

    pub async fn run(mut self) {
        info!("RTR manager started");
        loop {
            tokio::select! {
                rpki_op = self.command_rx.recv() => {
                    match rpki_op {
                        Some(RpkiOp::AddCache(config)) => {
                            self.handle_add_cache(config);
                        }
                        Some(RpkiOp::RemoveCache(addr)) => {
                            self.handle_remove_cache(addr);
                        }
                        Some(RpkiOp::GetState { response }) => {
                            self.handle_get_state(response);
                        }
                        None => {
                            info!("command channel closed, stopping RTR manager");
                            break;
                        }
                    }
                }
                event = self.event_rx.recv() => {
                    match event {
                        Some(event) => {
                            self.handle_event(event);
                        }
                        None => {
                            // All senders dropped (shouldn't happen while we hold event_tx)
                            break;
                        }
                    }
                }
            }
            self.update_active_tiers();
        }

        // Shutdown all sessions
        for (addr, handle) in self.sessions.drain() {
            let _ = handle.shutdown_tx.send(());
            info!(%addr, "shut down cache session");
        }
        info!("RTR manager stopped");
    }

    fn handle_add_cache(&mut self, config: RtrCacheConfig) {
        let addr = config.addr;
        if self.all_configs.contains_key(&addr) {
            warn!(%addr, "cache already exists, ignoring add");
            return;
        }

        self.all_configs.insert(addr, config);
    }

    fn handle_get_state(&self, response: oneshot::Sender<RpkiManagerState>) {
        let caches = self
            .all_configs
            .values()
            .map(|config| {
                let addr = config.addr;
                RpkiCacheState {
                    addr,
                    preference: config.preference,
                    transport_name: config.transport.to_str(),
                    session_active: self.sessions.contains_key(&addr),
                    vrp_count: self.per_cache_vrps.get(&addr).map_or(0, |s| s.len()),
                }
            })
            .collect();
        let _ = response.send(RpkiManagerState { caches });
    }

    fn handle_remove_cache(&mut self, addr: SocketAddr) {
        if let Some(handle) = self.sessions.remove(&addr) {
            let _ = handle.shutdown_tx.send(());
            info!(%addr, "cache session removed");
        }
        self.all_configs.remove(&addr);

        // Compute diff: VRPs unique to this cache become removals
        let removed = self.compute_removal_diff(addr);
        self.per_cache_vrps.remove(&addr);

        if !removed.is_empty() {
            self.send_vrp_update(vec![], removed);
        }
    }

    /// Handle an event from a cache session. Events from a session we stopped
    /// or removed are dropped: they may still be queued after the stop.
    fn handle_event(&mut self, event: SessionEvent) {
        let addr = event.event.cache_addr();
        let live = self
            .sessions
            .get(&addr)
            .is_some_and(|handle| handle.generation == event.generation);
        if !live {
            debug!(%addr, "dropping event from stopped cache session");
            return;
        }
        match event.event {
            CacheEvent::Batch(batch) => self.handle_batch(batch),
            CacheEvent::Disconnected(addr) => self.handle_disconnected(addr),
            CacheEvent::Expired(addr) => self.handle_expired(addr),
        }
    }

    fn handle_batch(&mut self, batch: VrpBatch) {
        let addr = batch.cache_addr;
        // The session was stopped after it sent this batch.
        let Some(handle) = self.sessions.get_mut(&addr) else {
            debug!(%addr, "ignoring VRP batch from stopped cache session");
            return;
        };
        handle.state = SyncState::Synced;
        info!(%addr, session_id = batch.session_id, serial = ?batch.serial,
              vrps = batch.vrps.len(), "received VRP batch");

        let old_vrps = self
            .per_cache_vrps
            .insert(addr, batch.vrps.clone())
            .unwrap_or_default();

        // Diff old vs new, filtering out VRPs covered by other caches
        let mut added = Vec::new();
        let mut removed = Vec::new();

        for vrp in batch.vrps.difference(&old_vrps) {
            if !self.any_other_cache_has(addr, vrp) {
                added.push(vrp.clone());
            }
        }

        for vrp in old_vrps.difference(&self.per_cache_vrps[&addr]) {
            if !self.any_other_cache_has(addr, vrp) {
                removed.push(vrp.clone());
            }
        }

        if !added.is_empty() || !removed.is_empty() {
            self.send_vrp_update(added, removed);
        }
    }

    fn handle_disconnected(&mut self, addr: SocketAddr) {
        info!(%addr, "cache session disconnected");
        if let Some(handle) = self.sessions.get_mut(&addr) {
            handle.state = SyncState::Down;
        }
    }

    fn handle_expired(&mut self, addr: SocketAddr) {
        warn!(%addr, "cache data expired");
        if let Some(handle) = self.sessions.get_mut(&addr) {
            if handle.state == SyncState::Synced {
                handle.state = SyncState::Connecting;
            }
        }

        let removed = self.compute_removal_diff(addr);
        self.per_cache_vrps.remove(&addr);

        if !removed.is_empty() {
            // Check if any other cache has data
            let any_cache_has_data = self.per_cache_vrps.values().any(|vrps| !vrps.is_empty());
            if !any_cache_has_data {
                warn!(%addr, "no RPKI cache has data -- routes will be NotFound");
            }
            self.send_vrp_update(vec![], removed);
        }
    }

    // -- Preference tiers --

    /// Run every tier up to the best one with a synced cache, or all tiers if
    /// none is synced. Stop tiers worse than the best synced one.
    fn update_active_tiers(&mut self) {
        let mut tiers: Vec<u8> = self.all_configs.values().map(|c| c.preference).collect();
        tiers.sort_unstable();
        tiers.dedup();

        let Some(&worst) = tiers.last() else {
            return;
        };
        let synced_tier = tiers
            .iter()
            .copied()
            .find(|pref| self.tier_states(*pref).contains(&SyncState::Synced));
        let run_up_to = synced_tier.unwrap_or(worst);

        let to_spawn: Vec<RtrCacheConfig> = self
            .all_configs
            .values()
            .filter(|c| c.preference <= run_up_to && !self.sessions.contains_key(&c.addr))
            .cloned()
            .collect();
        for config in to_spawn {
            self.spawn_session(config);
        }

        if let Some(pref) = synced_tier {
            self.stop_tiers_worse_than(pref);
        }
    }

    /// Sync states of the caches at `pref`. A cache with no session yet
    /// counts as connecting, since update_active_tiers starts it.
    fn tier_states(&self, pref: u8) -> Vec<SyncState> {
        self.all_configs
            .values()
            .filter(|c| c.preference == pref)
            .map(|c| {
                self.sessions
                    .get(&c.addr)
                    .map_or(SyncState::Connecting, |handle| handle.state)
            })
            .collect()
    }

    /// Stop sessions at tiers worse than `pref`, remove their VRPs, and send
    /// the diff to the server.
    fn stop_tiers_worse_than(&mut self, pref: u8) {
        let addrs_to_kill: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, handle)| handle.config.preference > pref)
            .map(|(addr, _)| *addr)
            .collect();

        if addrs_to_kill.is_empty() {
            return;
        }

        let mut all_removed = Vec::new();
        for addr in addrs_to_kill {
            if let Some(handle) = self.sessions.remove(&addr) {
                let _ = handle.shutdown_tx.send(());
                info!(%addr, "killed less-preferred cache session");
            }
            let removed = self.compute_removal_diff(addr);
            self.per_cache_vrps.remove(&addr);
            all_removed.extend(removed);
        }

        if !all_removed.is_empty() {
            self.send_vrp_update(vec![], all_removed);
        }
    }

    // -- Session management --

    fn spawn_session(&mut self, config: RtrCacheConfig) {
        let addr = config.addr;
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let manager_tx = self.event_tx.clone();
        let generation = self.next_generation;
        self.next_generation += 1;

        let session = CacheSession::new(config.clone(), generation, manager_tx, shutdown_rx);
        let join_handle = tokio::spawn(async move {
            session.run().await;
        });

        self.sessions.insert(
            addr,
            CacheSessionHandle {
                config,
                generation,
                state: SyncState::Connecting,
                shutdown_tx,
                _join_handle: join_handle,
            },
        );
        info!(%addr, "spawned cache session");
    }

    // -- VRP diff helpers --

    /// Check if any cache other than `exclude_addr` has this VRP.
    fn any_other_cache_has(&self, exclude_addr: SocketAddr, vrp: &Vrp) -> bool {
        self.per_cache_vrps
            .iter()
            .any(|(addr, vrps)| *addr != exclude_addr && vrps.contains(vrp))
    }

    /// Compute VRPs that would be globally removed if this cache's data were deleted.
    fn compute_removal_diff(&self, addr: SocketAddr) -> Vec<Vrp> {
        let Some(cache_vrps) = self.per_cache_vrps.get(&addr) else {
            return vec![];
        };
        cache_vrps
            .iter()
            .filter(|vrp| !self.any_other_cache_has(addr, vrp))
            .cloned()
            .collect()
    }

    fn send_vrp_update(&self, added: Vec<Vrp>, removed: Vec<Vrp>) {
        info!(
            added = added.len(),
            removed = removed.len(),
            "sending VRP update to server"
        );
        let _ = self.server_tx.send(ServerOp::VrpUpdate { added, removed });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{}", port).parse().expect("valid addr")
    }

    fn vrp(prefix: &str, max_length: u8, origin_as: u32) -> Vrp {
        use crate::net::IpNetwork;
        Vrp {
            prefix: prefix.parse::<IpNetwork>().expect("valid prefix"),
            max_length,
            origin_as,
        }
    }

    fn config(port: u16, preference: u8) -> RtrCacheConfig {
        RtrCacheConfig {
            addr: addr(port),
            preference,
            transport: RtrTransport::Tcp,
            retry_interval: None,
            refresh_interval: None,
            expire_interval: None,
        }
    }

    /// Registers a cache with a session handle and no running task.
    fn add_session(manager: &mut RtrManager, port: u16, preference: u8, state: SyncState) {
        let (shutdown_tx, _) = oneshot::channel();
        manager
            .all_configs
            .insert(addr(port), config(port, preference));
        let generation = manager.next_generation;
        manager.next_generation += 1;
        manager.sessions.insert(
            addr(port),
            CacheSessionHandle {
                config: config(port, preference),
                generation,
                state,
                shutdown_tx,
                _join_handle: tokio::spawn(async {}),
            },
        );
    }

    // Test diff computation when two caches have overlapping VRPs
    #[tokio::test]
    async fn test_batch_diff_overlapping_vrps() {
        let (rpki_tx, command_rx) = mpsc::unbounded_channel();
        let (server_tx, mut server_op_rx) = mpsc::unbounded_channel();
        let mut manager = RtrManager::new(command_rx, server_tx);

        // Manually set up per_cache_vrps (bypassing session spawn)
        let vrp_a = vrp("10.0.0.0/8", 24, 65001);
        let vrp_b = vrp("192.168.0.0/16", 24, 65002);
        let vrp_shared = vrp("172.16.0.0/12", 24, 65003);

        // Cache 1 has vrp_a and vrp_shared
        let mut cache1_vrps = HashSet::new();
        cache1_vrps.insert(vrp_a.clone());
        cache1_vrps.insert(vrp_shared.clone());
        manager.per_cache_vrps.insert(addr(8282), cache1_vrps);

        // Cache 2 has vrp_b and vrp_shared
        add_session(&mut manager, 8283, 0, SyncState::Connecting);
        let batch = VrpBatch {
            cache_addr: addr(8283),
            session_id: 1,
            serial: Serial(1),
            vrps: HashSet::from([vrp_b.clone(), vrp_shared.clone()]),
        };

        manager.handle_batch(batch);

        // Only vrp_b should be in the server update (vrp_shared already covered by cache 1)
        let update = server_op_rx.try_recv().expect("should have update");
        match update {
            ServerOp::VrpUpdate { added, removed } => {
                assert_eq!(added.len(), 1);
                assert_eq!(added[0], vrp_b);
                assert!(removed.is_empty());
            }
            _ => panic!("expected VrpUpdate"),
        }

        drop(rpki_tx);
    }

    // Test removal diff when cache is removed but shared VRPs stay
    #[tokio::test]
    async fn test_remove_cache_shared_vrps_stay() {
        let (rpki_tx, command_rx) = mpsc::unbounded_channel();
        let (server_tx, _server_op_rx) = mpsc::unbounded_channel();
        let mut manager = RtrManager::new(command_rx, server_tx);

        let vrp_shared = vrp("10.0.0.0/8", 24, 65001);
        let vrp_unique = vrp("192.168.0.0/16", 24, 65002);

        // Both caches have vrp_shared, only cache 1 has vrp_unique
        let mut cache1 = HashSet::new();
        cache1.insert(vrp_shared.clone());
        cache1.insert(vrp_unique.clone());
        manager.per_cache_vrps.insert(addr(8282), cache1);

        let mut cache2 = HashSet::new();
        cache2.insert(vrp_shared.clone());
        manager.per_cache_vrps.insert(addr(8283), cache2);

        manager.all_configs.insert(addr(8282), config(8282, 0));
        manager.all_configs.insert(addr(8283), config(8283, 0));

        // Remove cache 1
        let removed = manager.compute_removal_diff(addr(8282));
        manager.per_cache_vrps.remove(&addr(8282));

        // Only vrp_unique should be removed (vrp_shared still in cache 2)
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0], vrp_unique);

        drop(rpki_tx);
    }

    // A second add for a configured address is ignored
    #[test]
    fn test_add_cache_ignores_duplicate() {
        let (_, command_rx) = mpsc::unbounded_channel();
        let (server_tx, _) = mpsc::unbounded_channel();
        let mut manager = RtrManager::new(command_rx, server_tx);

        manager.handle_add_cache(config(8282, 1));
        manager.handle_add_cache(config(8282, 0));
        assert_eq!(manager.all_configs[&addr(8282)].preference, 1);
    }

    // Test expired handling clears VRPs and sends diff
    #[tokio::test]
    async fn test_expired_clears_vrps() {
        let (_, command_rx) = mpsc::unbounded_channel();
        let (server_tx, mut server_op_rx) = mpsc::unbounded_channel();
        let mut manager = RtrManager::new(command_rx, server_tx);

        let vrp1 = vrp("10.0.0.0/8", 24, 65001);
        let mut cache_vrps = HashSet::new();
        cache_vrps.insert(vrp1.clone());
        manager.per_cache_vrps.insert(addr(8282), cache_vrps);
        add_session(&mut manager, 8282, 0, SyncState::Synced);

        manager.handle_expired(addr(8282));

        assert!(!manager.per_cache_vrps.contains_key(&addr(8282)));
        assert_eq!(manager.sessions[&addr(8282)].state, SyncState::Connecting);

        let update = server_op_rx.try_recv().expect("should have update");
        match update {
            ServerOp::VrpUpdate { added, removed } => {
                assert!(added.is_empty());
                assert_eq!(removed.len(), 1);
                assert_eq!(removed[0], vrp1);
            }
            _ => panic!("expected VrpUpdate"),
        }
    }

    // Test batch withdrawal removes globally unique VRP
    #[tokio::test]
    async fn test_batch_withdrawal() {
        let (_, command_rx) = mpsc::unbounded_channel();
        let (server_tx, mut server_op_rx) = mpsc::unbounded_channel();
        let mut manager = RtrManager::new(command_rx, server_tx);

        let vrp1 = vrp("10.0.0.0/8", 24, 65001);
        let mut cache_vrps = HashSet::new();
        cache_vrps.insert(vrp1.clone());
        manager.per_cache_vrps.insert(addr(8282), cache_vrps);

        // After withdrawal, cache has no VRPs
        add_session(&mut manager, 8282, 0, SyncState::Synced);
        let batch = VrpBatch {
            cache_addr: addr(8282),
            session_id: 1,
            serial: Serial(2),
            vrps: HashSet::new(),
        };

        manager.handle_batch(batch);

        let update = server_op_rx.try_recv().expect("should have update");
        match update {
            ServerOp::VrpUpdate { added, removed } => {
                assert!(added.is_empty());
                assert_eq!(removed.len(), 1);
                assert_eq!(removed[0], vrp1);
            }
            _ => panic!("expected VrpUpdate"),
        }
    }

    // A batch from a session that was stopped after sending it is dropped
    #[tokio::test]
    async fn test_batch_from_stopped_session_ignored() {
        let (_, command_rx) = mpsc::unbounded_channel();
        let (server_tx, mut server_op_rx) = mpsc::unbounded_channel();
        let mut manager = RtrManager::new(command_rx, server_tx);

        manager.handle_batch(VrpBatch {
            cache_addr: addr(8282),
            session_id: 1,
            serial: Serial(1),
            vrps: HashSet::from([vrp("10.0.0.0/8", 24, 65001)]),
        });

        assert!(manager.per_cache_vrps.is_empty());
        assert!(server_op_rx.try_recv().is_err());
    }

    // A batch already queued when its session was stopped or removed must not
    // bring the cache's VRPs back.
    #[tokio::test]
    async fn test_drop_events_from_stopped_session() {
        enum Stop {
            None,
            Tier,
            Remove,
            Restart,
        }
        let cases = [
            ("live session", Stop::None, true),
            ("stopped for a better tier", Stop::Tier, false),
            ("removed", Stop::Remove, false),
            ("stopped and started again", Stop::Restart, false),
        ];
        for (name, stop, want_vrps) in cases {
            let (_, command_rx) = mpsc::unbounded_channel();
            let (server_tx, _server_op_rx) = mpsc::unbounded_channel();
            let mut manager = RtrManager::new(command_rx, server_tx);
            let backup = config(1, 2);
            manager.handle_add_cache(backup.clone());
            manager.spawn_session(backup.clone());
            let generation = manager.sessions[&addr(1)].generation;

            match stop {
                Stop::None => {}
                Stop::Tier => manager.stop_tiers_worse_than(1),
                Stop::Remove => manager.handle_remove_cache(addr(1)),
                Stop::Restart => {
                    manager.stop_tiers_worse_than(1);
                    manager.spawn_session(backup);
                }
            }

            manager.handle_event(SessionEvent {
                generation,
                event: CacheEvent::Batch(VrpBatch {
                    cache_addr: addr(1),
                    session_id: 1,
                    serial: Serial(1),
                    vrps: HashSet::from([vrp("10.99.0.0/24", 24, 65099)]),
                }),
            });
            assert_eq!(
                manager.per_cache_vrps.contains_key(&addr(1)),
                want_vrps,
                "{name}"
            );
        }
    }
}
