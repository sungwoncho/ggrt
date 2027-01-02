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

//! The krib task: applies ops to the route manager and writes selected routes to
//! the kernel.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{sleep_until, Instant};
use tracing::{debug, error, info, warn};

use super::iface::{IfaceIndex, IfaceInfo, IfaceTable};
use super::kernel::{
    FibSnapshot, Gateway, IfaceChange, Kernel, KernelError, KernelEvent, LinkChange, NhGroupId,
    NhId, NhObject, ObservedRoute,
};
use super::metrics::{KribMetrics, ReadResult};
use super::mgr_nhg::{GroupWrite, NhGroupManager};
use super::mgr_route::{RouteManager, RouteWrite};
use super::nh::NhMode;
use super::tbl_route::{ObservedInstall, ObservedNhs};
use super::{
    IntendedRoute, KribClient, KribEvent, KribOp, KribStats, NhUpdate, RouteInstall, SessionAddrs,
    Weight,
};
use crate::channel::{take_waiting, UnboundedChannel};
use crate::net::IpNetwork;
use crate::telemetry::Telemetry;
use crate::thread::TaskThread;

/// Most groups or routes written to the kernel at once. Ops are handled
/// between chunks.
const WRITE_CHUNK: usize = 1000;

/// Most ids to try for a new next hop or group, if others have them.
const MAX_ID_ATTEMPTS: usize = 1000;

/// Least time between two reads when events get lost: a big table takes seconds
/// to read, and more can get lost meanwhile.
const LOST_EVENTS_READ_INTERVAL: Duration = Duration::from_secs(60);

/// Starts the krib task on its own thread. It reads interfaces and routes, and
/// follows their changes. To install routes, krib keeps our routes left in the
/// kernel until the protocols have sent theirs.
pub async fn start<B: Kernel>(
    kernel: B,
    route_install: RouteInstall,
    telemetry: Telemetry,
) -> Result<KribClient, KernelError> {
    let (task, krib) = new_task(kernel, route_install, telemetry).await?;
    tokio::spawn(TaskThread::spawn(task.run()).wait());
    Ok(krib)
}

/// A krib task that has read the kernel but doesn't run yet, and its client.
pub(super) async fn new_task<B: Kernel>(
    kernel: B,
    route_install: RouteInstall,
    telemetry: Telemetry,
) -> Result<(KribTask<B>, KribClient), KernelError> {
    let krib_ops = UnboundedChannel::new();
    let mut task = KribTask::new(kernel, route_install, telemetry, krib_ops.rx);
    task.init().await?;
    let krib = KribClient {
        tx: krib_ops.tx,
        metric: route_install.metric(),
    };
    Ok((task, krib))
}

/// What to write to the kernel next. The kinds don't mix, as the kernel needs them
/// in this order.
enum KernelWrites {
    Groups(Vec<GroupWrite>),
    Routes(Vec<RouteWrite>),
    /// Groups that nothing uses anymore.
    DeleteGroups(Vec<NhGroupId>),
}

pub(super) struct KribTask<B: Kernel> {
    kernel: B,
    /// Decides which routes the kernel should have.
    route_mgr: RouteManager,
    /// Decides which next hops and groups the kernel should have for them.
    nhg_mgr: NhGroupManager,
    route_install: RouteInstall,
    metrics: KribMetrics,
    /// From clients.
    krib_op_rx: mpsc::UnboundedReceiver<KribOp>,
    /// To the protocols that watch krib.
    krib_event_txs: Vec<mpsc::UnboundedSender<KribEvent>>,
    /// When we last read the kernel's routes, also if it failed.
    last_fib_sync: Instant,
    /// Events were lost since `last_fib_sync`.
    events_lost: bool,
    /// The protocols have sent their routes.
    converged: bool,
}

impl<B: Kernel> KribTask<B> {
    fn new(
        kernel: B,
        route_install: RouteInstall,
        telemetry: Telemetry,
        krib_op_rx: mpsc::UnboundedReceiver<KribOp>,
    ) -> Self {
        KribTask {
            kernel,
            route_mgr: RouteManager::new(route_install.metric(), NhMode::Inline),
            nhg_mgr: NhGroupManager::default(),
            route_install,
            metrics: KribMetrics::new(telemetry, route_install.is_on()),
            krib_op_rx,
            krib_event_txs: Vec::new(),
            last_fib_sync: Instant::now(),
            events_lost: false,
            converged: false,
        }
    }

    /// Takes the install lock if we install routes, then reads the kernel's interfaces
    /// and routes. Keeps our routes and next hop groups left in it from the last run.
    async fn init(&mut self) -> Result<(), KernelError> {
        if self.route_install.is_on() {
            self.kernel.acquire_install_lock()?;
        }
        self.init_mgrs().await?;
        match self.kernel.fib_snapshot().await {
            Ok(snapshot) => {
                self.apply_snapshot(snapshot).await?;
            }
            Err(err) if self.route_install.is_on() => return Err(err),
            Err(err) => self.read_failed(err),
        }
        Ok(())
    }

    async fn init_mgrs(&mut self) -> Result<(), KernelError> {
        let ifaces = self.kernel.ifaces().await?;
        let nh_mode = self.detect_nh_mode().await;
        self.init_nhg_mgr(nh_mode).await?;
        self.init_route_mgr(nh_mode, ifaces);
        Ok(())
    }

    /// With installs, we write next hop groups if this kernel has them.
    async fn detect_nh_mode(&mut self) -> NhMode {
        if !self.route_install.is_on() {
            return NhMode::Inline;
        }
        match self.kernel.nh_objects().await {
            Ok(_) => NhMode::Group,
            Err(err) => {
                info!(%err, "no next hop groups in this kernel, writing plain routes");
                NhMode::Inline
            }
        }
    }

    /// Keeps the next hop groups left from the last run.
    async fn init_nhg_mgr(&mut self, nh_mode: NhMode) -> Result<(), KernelError> {
        if nh_mode == NhMode::Group {
            let objects = self.kernel.nh_objects().await?;
            self.nhg_mgr = NhGroupManager::with_stale(objects);
            self.delete_unused_nhs().await;
        }
        Ok(())
    }

    fn init_route_mgr(&mut self, nh_mode: NhMode, ifaces: Vec<IfaceInfo>) {
        self.route_mgr = RouteManager::new(self.route_install.metric(), nh_mode);
        self.route_mgr
            .set_source_addrs(self.route_install.source_addrs());
        self.route_mgr.replace_ifaces(ifaces.into());
    }

    /// Our routes in the kernel that the route manager doesn't have as installed.
    fn missing_routes(&self, routes: &[ObservedRoute]) -> Vec<ObservedRoute> {
        let mut missing = Vec::new();
        for route in routes {
            let installed = self.route_mgr.observed(&route.prefix).may_be_installed();
            if route.ours && Some(route.metric) == self.route_mgr.metric() && !installed {
                missing.push(route.clone());
            }
        }
        missing
    }

    /// Adds our routes left from the last run. They stay until the protocols have
    /// sent theirs.
    fn add_stale_routes(&mut self, routes: Vec<ObservedRoute>) {
        if routes.is_empty() {
            return;
        }
        info!(
            routes = routes.len(),
            "keeping our routes left in the kernel"
        );
        self.route_mgr.add_stale_routes(routes);
    }

    /// Adds the gateways to a route of ours that may be stale: if it points to a
    /// group, the kernel's route has only the group's id.
    fn add_group_nhs(&self, route: &mut ObservedRoute) {
        if self.converged || !route.ours || Some(route.metric) != self.route_mgr.metric() {
            return;
        }
        if let Some(id) = route.nh_id {
            route.nhs = self.nhg_mgr.observed_nhs(id.into());
        }
    }

    /// Deletes our routes left from a run with another metric in the config.
    async fn delete_old_metric_routes(
        &mut self,
        routes: &[ObservedRoute],
    ) -> Result<(), KernelError> {
        let mut by_metric: BTreeMap<u32, Vec<IpNetwork>> = BTreeMap::new();
        for route in routes {
            if route.ours && Some(route.metric) != self.route_mgr.metric() {
                by_metric
                    .entry(route.metric)
                    .or_default()
                    .push(route.prefix);
            }
        }
        for (metric, prefixes) in by_metric {
            let results = self.kernel.delete_routes(metric, &prefixes).await;
            for (prefix, result) in prefixes.iter().zip(results) {
                match result {
                    Ok(()) | Err(KernelError::NotFound) => {}
                    Err(KernelError::Permission) => return Err(KernelError::Permission),
                    Err(err) => warn!(%prefix, metric, %err, "failed to delete stale route"),
                }
            }
        }
        Ok(())
    }

    /// Each round handles everything that waits, then writes a batch.
    pub(super) async fn run(mut self) {
        loop {
            let mut ops = Vec::new();
            if !self.has_work() {
                let timers = [self.next_fib_sync(), self.next_retry()];
                let wake_at = timers.into_iter().flatten().min();
                tokio::select! {
                    op = self.krib_op_rx.recv() => match op {
                        Some(op) => ops.push(op),
                        None => break,
                    },
                    () = self.kernel.wait_for_events() => {}
                    () = sleep_until(wake_at.unwrap_or_else(Instant::now)), if wake_at.is_some() => {}
                }
            }
            // Ops are taken first and handled last, so that they see every event
            // that came before them.
            take_waiting(&mut self.krib_op_rx, &mut ops);
            let events = self.kernel.take_events().await;
            self.handle_kernel_events(events).await;
            self.sync_fib_if_due().await;
            for op in ops {
                if self.handle_op(op).await {
                    return;
                }
            }
            // One batch per round, so that ops and events don't wait for all writes.
            self.reconcile().await;
        }
        self.clean_up().await;
    }

    /// Whether there is anything to resolve, or to write to the kernel.
    fn has_work(&self) -> bool {
        self.route_mgr.has_work() || self.nhg_mgr.has_work()
    }

    /// When to retry what the kernel refused. None if nothing failed.
    fn next_retry(&self) -> Option<Instant> {
        let next = [self.route_mgr.next_due(), self.nhg_mgr.next_due()];
        next.into_iter().flatten().min()
    }

    /// Deletes the stale routes that no protocol sent.
    fn delete_stale(&mut self) {
        let routes = self.route_mgr.delete_stale();
        self.nhg_mgr.release_stale();
        if routes > 0 {
            info!(routes, "deleting stale routes that no protocol sent again");
        }
    }

    /// Handles an op. Returns true after a shutdown, with everything cleaned up.
    async fn handle_op(&mut self, op: KribOp) -> bool {
        match op {
            KribOp::IfaceByName(name, reply) => {
                let found = self
                    .route_mgr
                    .ifaces()
                    .iter()
                    .find(|iface| iface.name == name);
                let _ = reply.send(found.cloned());
            }
            KribOp::GetSessionIface(addrs, reply) => {
                let _ = reply.send(self.session_iface(addrs));
            }
            KribOp::GetNhIface(addrs, reply) => {
                let _ = reply.send(self.nh_iface(addrs));
            }
            KribOp::FibLookup(addr, reply) => {
                let _ = reply.send(self.route_mgr.kernel_lookup(addr));
            }
            KribOp::TrackNhs(nhs) => {
                let updates = self.route_mgr.track_nhs(&nhs);
                self.send_nh_updates(updates);
            }
            KribOp::UntrackNhs(nhs) => self.route_mgr.untrack_nhs(&nhs),
            KribOp::Watch(events_tx) => self.krib_event_txs.push(events_tx),
            KribOp::ListIfaces(reply) => {
                let _ = reply.send(self.route_mgr.ifaces().to_vec());
            }
            KribOp::ListPrefixes(reply) => {
                let _ = reply.send(self.route_mgr.all_prefixes());
            }
            KribOp::ListRoutes(prefixes, reply) => {
                let routes = prefixes
                    .iter()
                    .flat_map(|prefix| self.route_mgr.route_infos(prefix));
                let _ = reply.send(routes.collect());
            }
            KribOp::ListNextHops(reply) => {
                let _ = reply.send(self.route_mgr.nh_infos());
            }
            KribOp::GetRetainFib(reply) => {
                let _ = reply.send(self.route_install.retain_fib());
            }
            KribOp::SetRetainFib(new) => {
                if let RouteInstall::On { retain_fib, .. } = &mut self.route_install {
                    *retain_fib = new;
                }
            }
            KribOp::SetFibSyncInterval(new) => {
                if let RouteInstall::On {
                    fib_sync_interval, ..
                } = &mut self.route_install
                {
                    *fib_sync_interval = new;
                }
            }
            KribOp::SetSourceAddrs(new) => {
                if let RouteInstall::On { source_addrs, .. } = &mut self.route_install {
                    *source_addrs = new;
                    self.route_mgr.set_source_addrs(new);
                }
            }
            KribOp::Stats(reply) => {
                let stats = match self.route_install {
                    RouteInstall::Off => None,
                    RouteInstall::On { .. } => Some(KribStats {
                        routes_installed: self.route_mgr.installed_count(),
                        install_failures: self.metrics.install_failures(),
                        route_reads: self.metrics.route_reads(),
                        route_repairs: self.metrics.route_repairs(),
                    }),
                };
                let _ = reply.send(stats);
            }
            KribOp::Shutdown(reply) => {
                self.clean_up().await;
                self.kernel.release_install_lock();
                let _ = reply.send(());
                return true;
            }
            // We install nothing, so we keep no routes.
            KribOp::BestRouteChange(_) | KribOp::RemoveProtocol(_)
                if !self.route_install.is_on() => {}
            KribOp::BestRouteChange(changes) => self.route_mgr.apply_changes(changes),
            KribOp::RemoveProtocol(protocol) => self.route_mgr.remove_protocol(protocol),
            KribOp::StaleFamilies(reply) => {
                let _ = reply.send(self.route_mgr.stale_families());
            }
            KribOp::Converged => {
                // A route still waiting to be written may be the same as a stale
                // one.
                while self.has_work() {
                    self.reconcile().await;
                }
                self.converged = true;
                self.delete_stale();
            }
        }
        false
    }

    /// Answers `KribOp::GetSessionIface`.
    fn session_iface(&self, addrs: SessionAddrs) -> Option<IfaceInfo> {
        let with_addr = self.ifaces_with_addr(addrs.local);
        let Some(route) = self.peer_route(addrs.peer) else {
            return match with_addr[..] {
                [iface] => Some(iface.clone()),
                // No interface has our address, or several do and a wrong guess sends the
                // peer's traffic to another peer.
                _ => None,
            };
        };
        let on_route = |iface: &&IfaceInfo| {
            route
                .nhs_not_dead()
                .any(|nh| nh.via.ifindex() == iface.index)
        };
        with_addr.into_iter().find(on_route).cloned()
    }

    /// Answers `KribOp::GetNhIface`.
    fn nh_iface(&self, addrs: SessionAddrs) -> Option<IfaceInfo> {
        if let Some(iface) = self.session_iface(addrs) {
            return Some(iface);
        }
        // Without a route, the peer could be on any of them.
        if !self.has_peer_route(addrs.peer) {
            return None;
        }
        self.ifaces_with_addr(addrs.local).first().copied().cloned()
    }

    fn ifaces_with_addr(&self, addr: IpAddr) -> Vec<&IfaceInfo> {
        self.route_mgr
            .ifaces()
            .iter()
            .filter(|iface| iface.addrs.contains(&addr))
            .collect()
    }

    /// The kernel's route to a peer. None for a default route or a blackhole:
    /// they don't say where the peer is.
    fn peer_route(&self, peer_addr: IpAddr) -> Option<ObservedRoute> {
        let route = self.route_mgr.kernel_lookup(peer_addr)?;
        let is_default = route.prefix.prefix_len() == 0;
        let is_blackhole = route.nhs.is_empty();
        if is_default || is_blackhole {
            return None;
        }
        Some(route)
    }

    fn has_peer_route(&self, peer_addr: IpAddr) -> bool {
        self.peer_route(peer_addr).is_some()
    }

    /// Applies events, then reads what they don't tell from the kernel, once. The
    /// routes are left to the FIB sync: a big table takes seconds to read.
    async fn handle_kernel_events(&mut self, events: Vec<KernelEvent>) {
        let mut read_ifaces = false;
        let mut read_nh_groups = false;
        for event in events {
            match event {
                KernelEvent::IfaceChanged(ifindex, change) => {
                    self.route_mgr.update_route_nhs::<B>(ifindex, change);
                    if change == IfaceChange::Link(LinkChange::Deleted) {
                        self.drop_iface(ifindex);
                    }
                    read_ifaces = true;
                    // Even if they look the same: a link that went down and
                    // straight back up lost its next hops.
                    read_nh_groups = true;
                }
                KernelEvent::AddrAdded(addr) => self.route_mgr.source_addr_added(addr),
                KernelEvent::AddrDeleted(addr) => self.route_mgr.source_addr_deleted(addr),
                KernelEvent::RouteAdded(mut route) => {
                    self.add_group_nhs(&mut route);
                    self.route_mgr.observed_route_added(route);
                }
                KernelEvent::RouteReplaced(mut route) => {
                    self.add_group_nhs(&mut route);
                    self.route_mgr.observed_route_replaced(route);
                }
                KernelEvent::RouteDeleted(route) => self.route_mgr.observed_route_deleted(&route),
                KernelEvent::EventsLost => {
                    warn!("lost events from the kernel, reading its routes again");
                    self.events_lost = true;
                    read_ifaces = true;
                    read_nh_groups = true;
                }
                KernelEvent::NhGroupsChanged => read_nh_groups = true,
            }
        }
        if read_ifaces {
            if let Err(err) = self.read_ifaces().await {
                warn!(%err, "failed to read interfaces");
            }
        }
        if read_nh_groups {
            self.read_nh_groups().await;
        }
    }

    /// Reads the kernel's interfaces again. On failure, keeps the old ones.
    async fn read_ifaces(&mut self) -> Result<(), KernelError> {
        let ifaces = IfaceTable::from(self.kernel.ifaces().await?);
        if *self.route_mgr.ifaces() != ifaces {
            self.replace_ifaces(ifaces);
        }
        Ok(())
    }

    /// Drops a deleted interface, so that clients see it go even if another
    /// one has its index when we read them again.
    fn drop_iface(&mut self, index: IfaceIndex) {
        let mut ifaces = self.route_mgr.ifaces().clone();
        if ifaces.remove(index) {
            self.replace_ifaces(ifaces);
        }
    }

    fn replace_ifaces(&mut self, ifaces: IfaceTable) {
        let changed = KribEvent::IfacesChanged(ifaces.to_vec());
        self.route_mgr.replace_ifaces(ifaces);
        self.send_event(changed);
    }

    /// When to read the kernel's routes again: early if events were lost. None if
    /// never.
    fn next_fib_sync(&self) -> Option<Instant> {
        let interval = if self.events_lost {
            Some(LOST_EVENTS_READ_INTERVAL)
        } else {
            self.route_install.fib_sync_interval()
        };
        interval.map(|interval| self.last_fib_sync + interval)
    }

    async fn sync_fib_if_due(&mut self) {
        let due = self.next_fib_sync();
        if due.is_some_and(|check_at| check_at <= Instant::now()) {
            self.sync_fib().await;
        }
    }

    /// Reads all the kernel's routes, and corrects what we got wrong.
    async fn sync_fib(&mut self) {
        let read = self.kernel.fib_snapshot().await;
        // The read can have their changes already. We handle them after it, as it
        // can also be older.
        let events = self.kernel.take_events().await;
        let repaired = match read {
            Ok(snapshot) => self.apply_snapshot(snapshot).await,
            Err(err) => {
                self.read_failed(err);
                Ok(HashSet::new())
            }
        };
        match repaired {
            Ok(repaired) => self.count_repairs(repaired, &events),
            Err(err) => warn!(%err, "failed to delete stale routes"),
        }
        self.handle_kernel_events(events).await;
    }

    /// Counts the prefixes in `repaired`, but not those that `events`, not handled
    /// yet, may have changed.
    fn count_repairs(&mut self, mut repaired: HashSet<IpNetwork>, events: &[KernelEvent]) {
        let mut iface_changed = false;
        let mut changed_prefixes = HashSet::new();
        for event in events {
            match event {
                KernelEvent::RouteAdded(route)
                | KernelEvent::RouteReplaced(route)
                | KernelEvent::RouteDeleted(route) => {
                    changed_prefixes.insert(route.prefix);
                }
                KernelEvent::IfaceChanged(_, change) => {
                    iface_changed |= change.needs_nh_update();
                }
                KernelEvent::AddrDeleted(_) => iface_changed = true,
                KernelEvent::AddrAdded(_)
                | KernelEvent::EventsLost
                | KernelEvent::NhGroupsChanged => {}
            }
        }
        let has_pending_change =
            |prefix: &IpNetwork| iface_changed || changed_prefixes.contains(prefix);
        repaired.retain(|prefix| !has_pending_change(prefix));
        let Some(first) = repaired.iter().next() else {
            return;
        };
        self.metrics.add_route_repairs(repaired.len());
        warn!(
            prefixes = repaired.len(),
            %first,
            "the kernel had other routes than we thought, using those now"
        );
        for prefix in repaired {
            debug!(%prefix, "the kernel had other routes than we thought");
        }
    }

    fn read_failed(&mut self, err: KernelError) {
        if err != KernelError::Unsupported {
            warn!(%err, "failed to read kernel routes");
        }
        self.last_fib_sync = Instant::now();
        self.events_lost = false;
        self.metrics.add_route_read(ReadResult::Failed);
    }

    fn record_read(&mut self, snapshot: &FibSnapshot) {
        self.last_fib_sync = Instant::now();
        self.events_lost = false;
        self.metrics.add_route_read(if snapshot.complete {
            ReadResult::Complete
        } else {
            ReadResult::Incomplete
        });
    }

    /// Returns the prefixes where the kernel had other routes than we thought.
    async fn apply_snapshot(
        &mut self,
        mut snapshot: FibSnapshot,
    ) -> Result<HashSet<IpNetwork>, KernelError> {
        self.record_read(&snapshot);
        for route in &mut snapshot.routes {
            self.add_group_nhs(route);
        }
        let mut repaired = HashSet::new();
        if self.route_install.is_on() {
            self.delete_old_metric_routes(&snapshot.routes).await?;
            let missing = self.missing_routes(&snapshot.routes);
            repaired.extend(missing.iter().map(|route| route.prefix));
            if self.converged {
                self.route_mgr.add_installed_routes(missing);
            } else {
                self.add_stale_routes(missing);
            }
        }
        repaired.extend(self.route_mgr.apply_snapshot(snapshot));
        Ok(repaired)
    }

    /// Reads our next hop groups again, and finds those to write.
    async fn read_nh_groups(&mut self) {
        if self.route_mgr.nh_mode() == NhMode::Inline {
            return;
        }
        match self.kernel.nh_objects().await {
            Ok(objects) => {
                let lost = self.nhg_mgr.observe(objects);
                self.route_mgr.groups_lost(lost);
                self.delete_unused_nhs().await;
            }
            Err(err) => warn!(%err, "failed to load next hop groups"),
        }
    }

    fn send_nh_updates(&mut self, updates: Vec<NhUpdate>) {
        if !updates.is_empty() {
            self.send_event(KribEvent::NhUpdates(updates));
        }
    }

    fn send_event(&mut self, event: KribEvent) {
        self.krib_event_txs
            .retain(|events_tx| events_tx.send(event.clone()).is_ok());
    }

    /// Resolves next hops, then writes the next batch of differences between the
    /// routes we intend and those in the kernel.
    async fn reconcile(&mut self) {
        let updates = self.route_mgr.resolve_nhs();
        self.send_nh_updates(updates);
        let RouteInstall::On { metric, .. } = self.route_install else {
            return;
        };
        match self.take_writes(WRITE_CHUNK) {
            Some(KernelWrites::Groups(groups)) => self.write_groups(groups).await,
            Some(KernelWrites::Routes(routes)) => self.write_routes(metric, routes).await,
            Some(KernelWrites::DeleteGroups(ids)) => self.delete_groups(ids).await,
            None => {}
        }
    }

    /// Takes what to write to the kernel next, up to `max` groups or routes. Next hops
    /// have to be resolved before. The results have to be reported before the next
    /// call: a route needs its group's id, and a group can go only after its routes.
    fn take_writes(&mut self, max: usize) -> Option<KernelWrites> {
        self.nhg_mgr
            .apply_group_events(self.route_mgr.take_group_events());
        while self.nhg_mgr.has_changed() {
            let route_count = self.route_mgr.route_count();
            let (writes, state_changes) = self.nhg_mgr.plan_group_changes(max, route_count);
            self.route_mgr.update_groups(state_changes);
            if !writes.is_empty() {
                return Some(KernelWrites::Groups(writes));
            }
        }
        while self.route_mgr.needs_writing() {
            let writes = self.route_mgr.plan_route_changes(max);
            if !writes.is_empty() {
                return Some(KernelWrites::Routes(writes));
            }
        }
        let unused = self.nhg_mgr.take_to_delete();
        (!unused.is_empty()).then_some(KernelWrites::DeleteGroups(unused))
    }

    async fn write_groups(&mut self, groups: Vec<GroupWrite>) {
        let gateways = groups
            .iter()
            .flat_map(|write| write.resolved().gateway_addrs());
        self.delete_unintended_covering(gateways).await;
        for write in groups {
            self.write_group(write).await;
        }
    }

    /// Writes a group, and its missing next hops before it. Then deletes next hops
    /// that no group has anymore.
    async fn write_group(&mut self, write: GroupWrite) {
        let result = self.try_write_group(&write).await;
        let changes = self.nhg_mgr.apply_write_result(write, result);
        self.route_mgr.update_groups(changes);
        self.delete_unused_nhs().await;
    }

    /// Returns the group's id.
    async fn try_write_group(&mut self, write: &GroupWrite) -> Result<NhGroupId, KernelError> {
        let gateways = &write.resolved().gateways;
        let mut members = Vec::with_capacity(gateways.len());
        for (gateway, weight) in gateways {
            let nh_id = match self.nhg_mgr.nh_id(gateway) {
                Some(nh_id) => nh_id,
                None => self.create_nh(gateway).await?,
            };
            members.push((nh_id, *weight));
        }
        match write {
            GroupWrite::Create { .. } => self.create_group(&members).await,
            GroupWrite::Replace { id, .. } => {
                self.kernel.replace_nh_group(*id, &members).await?;
                Ok(*id)
            }
        }
    }

    async fn create_nh(&mut self, gateway: &Gateway) -> Result<NhId, KernelError> {
        for _ in 0..MAX_ID_ATTEMPTS {
            let id = NhId::from(self.nhg_mgr.next_id());
            match self.kernel.create_nh(id, gateway).await {
                Ok(()) => {
                    self.nhg_mgr.add_nh(*gateway, id);
                    return Ok(id);
                }
                Err(KernelError::Exists) => {}
                Err(err) => return Err(err),
            }
        }
        Err(KernelError::Exists)
    }

    async fn create_group(&mut self, members: &[(NhId, Weight)]) -> Result<NhGroupId, KernelError> {
        for _ in 0..MAX_ID_ATTEMPTS {
            let id = NhGroupId::from(self.nhg_mgr.next_id());
            match self.kernel.create_nh_group(id, members).await {
                Ok(()) => return Ok(id),
                Err(KernelError::Exists) => {}
                Err(err) => return Err(err),
            }
        }
        Err(KernelError::Exists)
    }

    /// Deletes groups that no route uses, and their next hops that no other group
    /// has.
    async fn delete_groups(&mut self, ids: Vec<NhGroupId>) {
        for id in ids {
            match ignore_not_found(self.kernel.delete_nh_group(id).await) {
                Ok(()) => self.nhg_mgr.group_deleted(id),
                Err(err) => {
                    warn!(id = id.get(), %err, "failed to delete next hop group");
                    self.nhg_mgr.group_delete_failed(id);
                }
            }
        }
        self.delete_unused_nhs().await;
    }

    async fn delete_unused_nhs(&mut self) {
        for id in self.nhg_mgr.take_unused_nhs() {
            if let Err(err) = ignore_not_found(self.kernel.delete_nh(id).await) {
                warn!(id = %NonZeroU32::from(id), %err, "failed to delete next hop");
            }
        }
    }

    /// Deletes every next hop and group of ours. Fails only if we can't read them, or
    /// without permission. Logs other errors.
    async fn delete_all_nhs(&mut self) -> Result<(), KernelError> {
        let objects = self.kernel.nh_objects().await?;
        self.nhg_mgr.clear();
        // Groups first: deleting a next hop changes each group that has it.
        let (groups, nhs): (Vec<_>, Vec<_>) = objects
            .into_iter()
            .partition(|object| matches!(object, NhObject::Group(..)));
        for object in groups.into_iter().chain(nhs) {
            let result = match &object {
                NhObject::Group(id, _) => self.kernel.delete_nh_group(*id).await,
                NhObject::Nh(id, _) => self.kernel.delete_nh(*id).await,
            };
            match ignore_not_found(result) {
                Ok(()) => {}
                Err(KernelError::Permission) => return Err(KernelError::Permission),
                Err(err) => warn!(?object, %err, "failed to delete next hop or group"),
            }
        }
        Ok(())
    }

    async fn write_routes(&mut self, metric: u32, routes: Vec<RouteWrite>) {
        let mut adds = Vec::new();
        let mut failed = Vec::new();
        let mut deletes = Vec::new();
        for route in routes {
            match route {
                RouteWrite::Add(route) => adds.push(route),
                RouteWrite::Refused(prefix, err) => failed.push((prefix, err)),
                RouteWrite::Delete(prefix) => deletes.push(prefix),
            }
        }

        let gateways = adds.iter().flat_map(|route| route.nhs.gateway_addrs());
        self.delete_unintended_covering(gateways).await;
        failed.extend(self.add_routes(metric, &adds).await);
        self.record_failures(&failed);
        // A failed replace leaves the old route in the kernel.
        deletes.extend(failed.into_iter().map(|(prefix, _)| prefix));
        deletes.retain(|prefix| self.route_mgr.observed(prefix).may_be_installed());
        self.delete(deletes).await;
    }

    /// Adds routes to the kernel. Returns the prefixes that failed.
    async fn add_routes(
        &mut self,
        metric: u32,
        routes: &[IntendedRoute],
    ) -> Vec<(IpNetwork, KernelError)> {
        let results = self.kernel.add_routes(metric, routes).await;
        let mut failed = Vec::new();
        // One copy of the next hops for all routes that have the same ones.
        let mut shared = HashMap::new();
        for (route, result) in routes.iter().zip(results) {
            if let Err(err) = result {
                failed.push((route.prefix, self.add_route_err(route, err)));
                self.route_mgr.route_failed(route.prefix);
                continue;
            }
            let nhs = shared
                .entry(&route.nhs)
                .or_insert_with(|| ObservedNhs::from(&route.nhs));
            let observed = ObservedInstall::Installed {
                nhs: nhs.clone(),
                source: route.source.map(Box::new),
            };
            self.route_mgr.route_added(&route.prefix, observed);
        }
        failed
    }

    /// Why adding `route` failed. The kernel returns a bare `EINVAL` when no
    /// interface has the route's source address.
    fn add_route_err(&self, route: &IntendedRoute, err: KernelError) -> KernelError {
        match route.source {
            Some(source)
                if err == KernelError::Io(libc::EINVAL)
                    && self.ifaces_with_addr(source).is_empty() =>
            {
                KernelError::NoSourceAddress
            }
            _ => err,
        }
    }

    /// Records the routes that the kernel doesn't accept: saves the error, logs and
    /// counts them. Not those that failed with the same error before.
    fn record_failures(&mut self, failed: &[(IpNetwork, KernelError)]) {
        let mut by_err: BTreeMap<&KernelError, Vec<IpNetwork>> = BTreeMap::new();
        for (prefix, err) in failed {
            if self.route_mgr.install_err(prefix) == Some(err) {
                continue;
            }
            by_err.entry(err).or_default().push(*prefix);
            self.route_mgr.set_install_err(prefix, Some(err.clone()));
        }
        // One line per error, not per route: a dead next hop can fail a full table.
        for (err, prefixes) in by_err {
            self.log_failed(err, &prefixes);
            self.metrics
                .add_install_failures(err.reason(), prefixes.len());
        }
    }

    /// Logs how many routes failed with `err`, and the first of them.
    fn log_failed(&self, err: &KernelError, prefixes: &[IpNetwork]) {
        let count = prefixes.len();
        let Some(prefix) = prefixes.first() else {
            return;
        };
        match err {
            KernelError::Permission => error!(
                count,
                %prefix,
                %err,
                "failed to install routes; installing routes needs CAP_NET_ADMIN or root"
            ),
            _ => warn!(
                count,
                %prefix,
                gateways = ?self
                    .route_mgr
                    .route_nhs(prefix)
                    .iter()
                    .flatten()
                    .map(|nh| nh.gateway.addr)
                    .collect::<Vec<_>>(),
                %err,
                "failed to install routes"
            ),
        }
    }

    /// Deletes our routes that we don't intend anymore and that cover one of
    /// `gateways`. Linux refuses an IPv6 gateway behind another gateway, so they have
    /// to go before the write.
    async fn delete_unintended_covering(&mut self, gateways: impl Iterator<Item = IpAddr>) {
        let prefixes = self.route_mgr.unintended_covering(gateways);
        if !prefixes.is_empty() {
            self.delete(prefixes.into_iter().collect()).await;
        }
    }

    /// Deletes our routes for these prefixes. A route that fails stays installed, and
    /// is retried.
    async fn delete(&mut self, prefixes: Vec<IpNetwork>) {
        let RouteInstall::On { metric, .. } = self.route_install else {
            return;
        };
        let results = self.kernel.delete_routes(metric, &prefixes).await;
        let mut by_err: BTreeMap<KernelError, Vec<IpNetwork>> = BTreeMap::new();
        for (prefix, result) in prefixes.into_iter().zip(results) {
            match result {
                Ok(()) | Err(KernelError::NotFound) => {
                    self.route_mgr.route_deleted(&prefix);
                }
                Err(err) => {
                    by_err.entry(err).or_default().push(prefix);
                    self.route_mgr.route_failed(prefix);
                }
            }
        }
        for (err, prefixes) in by_err {
            if let Some(prefix) = prefixes.first() {
                warn!(count = prefixes.len(), %prefix, %err, "failed to delete routes");
            }
        }
    }

    /// Deletes every installed route and our next hop groups, unless they stay
    /// for the next start.
    async fn clean_up(&mut self) {
        if self.route_install.retain_fib() {
            let routes = self.route_mgr.installed_count();
            info!(routes, "our routes stay in the kernel");
            return;
        }
        self.delete(self.route_mgr.installed_prefixes()).await;
        if self.route_mgr.nh_mode() == NhMode::Group {
            if let Err(err) = self.delete_all_nhs().await {
                warn!(%err, "failed to delete next hop groups");
            }
        }
    }
}

/// The result of a delete: what is gone already counts as deleted.
fn ignore_not_found(result: Result<(), KernelError>) -> Result<(), KernelError> {
    match result {
        Err(KernelError::NotFound) => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::slice;
    use std::sync::Arc;
    use std::thread;

    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use tokio::sync::oneshot;
    use tokio::time::{advance, sleep, timeout};
    use AddrChange::{Ipv4Added, NoIpv4Left};
    use IfaceChange::{Addr, Link};
    use LinkChange::{CarrierDown, CarrierUp, Deleted, Down, Up};

    use crate::krib::backoff::RETRY_MAX_DELAY_SECS;
    use crate::krib::iface::iface_index;
    use crate::krib::kernel::AddrChange;
    use crate::krib::mgr_nhg::FIRST_ID;
    use crate::krib::nh::ResolvedGroup;
    use crate::krib::{
        IntendedNh, IntendedNhs, KribChange, MemoryKernel, Nh, NhState, ObservedNh,
        ObservedRouteKind, ProtocolRoute, RouteFamilies, RouteLookup, RouteProtocol, RouteState,
        SourceAddrs, Via,
    };
    use crate::telemetry::{CaptureSink, Value};

    const INSTALL: RouteInstall = RouteInstall::On {
        metric: 20,
        retain_fib: false,
        fib_sync_interval: Some(Duration::from_secs(600)),
        source_addrs: SourceAddrs {
            ipv4: None,
            ipv6: None,
        },
    };

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(prefix: &str, gateway: &str) -> ProtocolRoute {
        ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: net(prefix),
            nhs: BTreeMap::from([(Nh::Direct(gateway.parse().unwrap()), Weight::ONE)]),
            source: None,
        }
    }

    fn installed(prefix: &str, gateway: &str) -> IntendedRoute {
        installed_ecmp(prefix, &[gateway])
    }

    /// A route through each of `gateways` on eth0.
    fn installed_ecmp(prefix: &str, gateways: &[&str]) -> IntendedRoute {
        IntendedRoute {
            prefix: net(prefix),
            nhs: IntendedNhs::Inline(
                gateways
                    .iter()
                    .map(|gateway| IntendedNh {
                        gateway: Gateway {
                            addr: gateway.parse().unwrap(),
                            ifindex: iface_index(2),
                            onlink: false,
                        },
                        weight: Weight::ONE,
                    })
                    .collect(),
            ),
            source: None,
        }
    }

    /// A route through `gateway` on the interface with index `ifindex`.
    fn installed_on(prefix: &str, gateway: &str, ifindex: u32) -> IntendedRoute {
        IntendedRoute {
            prefix: net(prefix),
            nhs: IntendedNhs::Inline(vec![IntendedNh {
                gateway: Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex: iface_index(ifindex),
                    onlink: false,
                },
                weight: Weight::ONE,
            }]),
            source: None,
        }
    }

    fn set(prefix: &str, gateway: &str) -> KribChange {
        KribChange::Set(route(prefix, gateway))
    }

    /// A link-local next hop on the interface with index `ifindex`.
    fn link_local(ifindex: u32) -> Nh {
        Nh::LinkLocal("fe80::2".parse().unwrap(), iface_index(ifindex))
    }

    fn remove(prefix: &str) -> KribChange {
        KribChange::Remove(RouteProtocol::Bgp, net(prefix))
    }

    /// A kernel with eth0 up, on 192.0.2.0/24 and 198.51.100.0/24.
    fn connected_kernel() -> MemoryKernel {
        connect(MemoryKernel::new())
    }

    fn connect(kernel: MemoryKernel) -> MemoryKernel {
        kernel.set_ifaces(vec![iface(2, "eth0", &["192.0.2.10"])]);
        kernel.add_other_route(connected_route("192.0.2.0/24", 2), false);
        kernel.add_other_route(connected_route("198.51.100.0/24", 2), false);
        kernel
    }

    async fn new_task(kernel: &MemoryKernel) -> KribTask<MemoryKernel> {
        new_task_with_client(kernel).await.0
    }

    /// Handles the waiting kernel events and ops.
    async fn handle_waiting(task: &mut KribTask<MemoryKernel>) {
        let events = task.kernel.take_events().await;
        task.handle_kernel_events(events).await;
        task.sync_fib_if_due().await;
        while let Ok(op) = task.krib_op_rx.try_recv() {
            task.handle_op(op).await;
        }
    }

    /// Writes until nothing is left to write.
    async fn write_all(task: &mut KribTask<MemoryKernel>) {
        task.reconcile().await;
        while task.has_work() {
            task.reconcile().await;
        }
    }

    /// Waits until every backoff is over, then writes.
    async fn retry(task: &mut KribTask<MemoryKernel>) {
        advance(Duration::from_secs(RETRY_MAX_DELAY_SECS)).await;
        write_all(task).await;
    }

    async fn new_task_with_client(kernel: &MemoryKernel) -> (KribTask<MemoryKernel>, KribClient) {
        super::new_task(kernel.clone(), INSTALL, Telemetry::default())
            .await
            .unwrap()
    }

    /// Another program's route through `gateway` on eth0.
    fn other_route(prefix: &str, metric: u32, gateway: &str) -> ObservedRoute {
        ObservedRoute {
            prefix: net(prefix),
            metric,
            ours: false,
            connected: false,
            kind: ObservedRouteKind::Unicast,
            nhs: vec![ObservedNh::new(
                Via::Gateway(Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex: iface_index(2),
                    onlink: false,
                }),
                Weight::ONE,
            )],
            nh_id: None,
            other_attrs: Box::default(),
            source: None,
        }
    }

    /// The kernel's route for a subnet of the interface with index `ifindex`.
    fn connected_route(prefix: &str, ifindex: u32) -> ObservedRoute {
        ObservedRoute {
            prefix: net(prefix),
            metric: 0,
            ours: false,
            connected: true,
            kind: ObservedRouteKind::Unicast,
            nhs: vec![ObservedNh::new(
                Via::Iface(iface_index(ifindex)),
                Weight::ONE,
            )],
            nh_id: None,
            other_attrs: Box::default(),
            source: None,
        }
    }

    fn iface(index: u32, name: &str, addrs: &[&str]) -> IfaceInfo {
        IfaceInfo {
            index: iface_index(index),
            name: name.to_string(),
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            up: true,
        }
    }

    /// Whether the kernel has our route, or why it refused it.
    fn install_result<K: Kernel>(
        task: &KribTask<K>,
        prefix: &IpNetwork,
    ) -> Result<bool, KernelError> {
        match task.route_mgr.install_err(prefix) {
            Some(err) => Err(err.clone()),
            None => Ok(task.route_mgr.observed(prefix).may_be_installed()),
        }
    }

    #[tokio::test]
    async fn test_kernel_writes() {
        struct Case {
            name: &'static str,
            /// Prefixes whose writes fail, and how.
            errors: Vec<(&'static str, KernelError)>,
            /// Each batch is handled, then written.
            batches: Vec<Vec<KribChange>>,
            kernel: Vec<(&'static str, &'static str)>,
            /// Whether the kernel has the route, or why it refused it.
            states: Vec<(&'static str, Result<bool, KernelError>)>,
        }

        let cases = vec![
            Case {
                name: "add",
                errors: vec![],
                batches: vec![vec![set("10.0.0.0/24", "192.0.2.1")]],
                kernel: vec![("10.0.0.0/24", "192.0.2.1")],
                states: vec![("10.0.0.0/24", Ok(true))],
            },
            Case {
                name: "replace next hop",
                errors: vec![],
                batches: vec![
                    vec![set("10.0.0.0/24", "192.0.2.1")],
                    vec![set("10.0.0.0/24", "192.0.2.2")],
                ],
                kernel: vec![("10.0.0.0/24", "192.0.2.2")],
                states: vec![("10.0.0.0/24", Ok(true))],
            },
            Case {
                name: "remove",
                errors: vec![],
                batches: vec![
                    vec![set("10.0.0.0/24", "192.0.2.1")],
                    vec![remove("10.0.0.0/24")],
                ],
                kernel: vec![],
                states: vec![("10.0.0.0/24", Ok(false))],
            },
            Case {
                name: "unreachable fails, others stay installed",
                errors: vec![("10.0.1.0/24", KernelError::Unreachable)],
                batches: vec![vec![
                    set("10.0.0.0/24", "192.0.2.1"),
                    set("10.0.1.0/24", "198.51.100.1"),
                ]],
                kernel: vec![("10.0.0.0/24", "192.0.2.1")],
                states: vec![
                    ("10.0.0.0/24", Ok(true)),
                    ("10.0.1.0/24", Err(KernelError::Unreachable)),
                ],
            },
            Case {
                name: "exists fails",
                errors: vec![("10.0.0.0/24", KernelError::Exists)],
                batches: vec![vec![set("10.0.0.0/24", "192.0.2.1")]],
                kernel: vec![],
                states: vec![("10.0.0.0/24", Err(KernelError::Exists))],
            },
            Case {
                name: "removing a failed route clears it",
                errors: vec![("10.0.0.0/24", KernelError::Unreachable)],
                batches: vec![
                    vec![set("10.0.0.0/24", "198.51.100.1")],
                    vec![remove("10.0.0.0/24")],
                ],
                kernel: vec![],
                states: vec![("10.0.0.0/24", Ok(false))],
            },
        ];

        for case in cases {
            let kernel = connected_kernel();
            for (prefix, error) in case.errors {
                kernel.set_error(net(prefix), Some(error));
            }
            let mut task = new_task(&kernel).await;
            for batch in case.batches {
                task.handle_op(KribOp::BestRouteChange(batch)).await;
                write_all(&mut task).await;
            }
            let expected: HashMap<IpNetwork, IntendedRoute> = case
                .kernel
                .into_iter()
                .map(|(prefix, gateway)| (net(prefix), installed(prefix, gateway)))
                .collect();
            assert_eq!(kernel.routes(), expected, "{}", case.name);
            for (prefix, state) in case.states {
                assert_eq!(
                    install_result(&task, &net(prefix)),
                    state,
                    "{} {}",
                    case.name,
                    prefix
                );
            }
        }
    }

    #[tokio::test]
    async fn test_link_local_nh() {
        let cases = [("interface up", 3, Some(3)), ("no such interface", 9, None)];
        for (name, key, expected) in cases {
            let kernel = MemoryKernel::new();
            kernel.set_ifaces(vec![
                iface(2, "eth0", &["fe80::1"]),
                iface(3, "eth1", &["fe80::1", "2001:db8:1::1"]),
            ]);
            let mut task = new_task(&kernel).await;
            let change = KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net("2001:db8:100::/48"),
                nhs: BTreeMap::from([(link_local(key), Weight::ONE)]),
                source: None,
            });
            task.handle_op(KribOp::BestRouteChange(vec![change])).await;
            write_all(&mut task).await;
            assert_eq!(
                kernel.routes().remove(&net("2001:db8:100::/48")),
                expected.map(|ifindex| installed_on("2001:db8:100::/48", "fe80::2", ifindex)),
                "{}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_link_local_route_follows_its_iface() {
        let prefix = net("2001:db8:100::/48");
        let kernel = MemoryKernel::new();
        let mut task = new_task(&kernel).await;
        let change = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix,
            nhs: BTreeMap::from([(link_local(3), Weight::ONE)]),
            source: None,
        });
        task.handle_op(KribOp::BestRouteChange(vec![change])).await;
        write_all(&mut task).await;
        assert_eq!(kernel.routes().get(&prefix), None);

        // (name, the interface: index, name and whether it is up, whether
        // the route is in the kernel)
        let cases = [
            ("interface appears", Some((3, "eth1", true)), true),
            ("interface renamed", Some((3, "lnkb", true)), true),
            ("interface goes down", Some((3, "lnkb", false)), false),
            ("interface comes back up", Some((3, "lnkb", true)), true),
            ("interface created again", Some((4, "lnkb", true)), false),
            ("interface goes away", None, false),
        ];
        for (name, link, expected) in cases {
            let ifaces = link
                .map(|(ifindex, ifname, up)| IfaceInfo {
                    up,
                    ..iface(ifindex, ifname, &["fe80::1"])
                })
                .into_iter()
                .collect();
            kernel.set_ifaces(ifaces);
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            let installed_route = installed_on("2001:db8:100::/48", "fe80::2", 3);
            assert_eq!(
                kernel.routes().remove(&prefix),
                expected.then_some(installed_route),
                "{}",
                name
            );
        }
    }

    /// When a link or its last IPv4 address goes away, the kernel deletes the
    /// routes through it without an event. We work out which, without a read.
    #[tokio::test]
    async fn test_iface_change_reinstalls_lost_routes() {
        let lost = net("10.0.0.0/24");
        let kept = net("10.0.1.0/24");
        let eth0 = iface(2, "eth0", &["192.0.2.10"]);
        let eth1 = iface(3, "eth1", &["198.51.100.10"]);
        let subnet = connected_route("192.0.2.0/24", 2);
        let eth0_down = IfaceInfo {
            up: false,
            ..eth0.clone()
        };
        // (name, eth0 after the changes, changes). If eth0 looks the same, it
        // was too quick for us to see.
        let cases = [
            ("link down", Some(eth0_down), vec![Link(Down)]),
            ("last address deleted", Some(iface(2, "eth0", &[])), vec![]),
            ("link deleted", None, vec![]),
            ("quick flap", Some(eth0.clone()), vec![Link(Down), Link(Up)]),
            (
                "address changed quickly",
                Some(eth0.clone()),
                vec![Addr(NoIpv4Left), Addr(Ipv4Added)],
            ),
            (
                "link deleted and created quickly",
                Some(eth0.clone()),
                vec![Link(Deleted)],
            ),
        ];
        for (name, changed, changes) in cases {
            let kernel = connected_kernel();
            kernel.set_ifaces(vec![eth0.clone(), eth1.clone()]);
            kernel.add_other_route(connected_route("198.51.100.0/24", 3), false);
            let mut task = new_task(&kernel).await;
            task.handle_op(KribOp::BestRouteChange(vec![
                set("10.0.0.0/24", "192.0.2.1"),
                set("10.0.1.0/24", "198.51.100.1"),
            ]))
            .await;
            write_all(&mut task).await;

            // The kernel deletes the routes through eth0.
            kernel.remove_route(&lost);
            kernel.delete_other_route(subnet.prefix, subnet.metric, false);
            kernel.flap_iface(iface_index(2), &changes);
            kernel.set_ifaces(changed.into_iter().chain([eth1.clone()]).collect());
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            let peer_route = task.route_mgr.kernel_lookup("192.0.2.1".parse().unwrap());
            assert_eq!(peer_route, None, "{}", name);
            let kept_route = installed_on("10.0.1.0/24", "198.51.100.1", 3);
            assert_eq!(
                kernel.routes(),
                HashMap::from([(kept, kept_route.clone())]),
                "{}",
                name
            );

            // It tells us about the subnet's new route.
            kernel.set_ifaces(vec![eth0.clone(), eth1.clone()]);
            kernel.add_other_route(subnet.clone(), true);
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            assert_eq!(
                kernel.routes(),
                HashMap::from([
                    (lost, installed("10.0.0.0/24", "192.0.2.1")),
                    (kept, kept_route),
                ]),
                "{}",
                name
            );
            assert_eq!(stats(&mut task).await.route_reads, [("Complete", 1)]);
        }
    }

    /// The link of our route goes down and up before we look, and the route to
    /// its next hop is still there: we write it again.
    #[tokio::test]
    async fn test_quick_flap_writes_our_route_again() {
        // (changes of eth0, whether Linux deletes our route)
        let cases = [
            (vec![Link(Down), Link(Up)], true),
            (vec![Addr(NoIpv4Left), Addr(Ipv4Added)], true),
            (vec![Link(CarrierDown), Link(CarrierUp)], false),
        ];
        for (changes, deletes) in cases {
            let kernel = connected_kernel();
            let mut task = new_task(&kernel).await;
            let route = vec![set("10.0.0.0/24", "192.0.2.1")];
            task.handle_op(KribOp::BestRouteChange(route)).await;
            write_all(&mut task).await;
            let before = kernel.routes();
            let writes = kernel.route_writes();

            if deletes {
                kernel.remove_route(&net("10.0.0.0/24"));
            }
            kernel.flap_iface(iface_index(2), &changes);
            if deletes {
                kernel.add_other_route(connected_route("192.0.2.0/24", 2), true);
            }
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            assert_eq!(kernel.routes(), before, "{:?}", changes);
            let written = kernel.route_writes() - writes;
            assert_eq!(written, usize::from(deletes), "{:?}", changes);
        }
    }

    #[tokio::test]
    async fn test_iface_index_reused() {
        let kernel = connected_kernel();
        let (mut task, client) = new_task_with_client(&kernel).await;
        let mut events_rx = client.watch();
        handle_waiting(&mut task).await;

        // eth9 has eth0's index before we read the interfaces.
        let eth9 = iface(2, "eth9", &["203.0.113.1"]);
        kernel.set_ifaces(vec![eth9.clone()]);
        let deleted = KernelEvent::IfaceChanged(iface_index(2), Link(Deleted));
        task.handle_kernel_events(vec![deleted]).await;
        for expected in [vec![], vec![eth9]] {
            assert_eq!(events_rx.try_recv(), Ok(KribEvent::IfacesChanged(expected)));
        }
    }

    #[tokio::test]
    async fn test_recursive_route_follows_its_nh() {
        let kernel = connected_kernel();
        let (mut task, _client) = new_task_with_client(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![KribChange::Set(
            ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net("10.0.0.0/24"),
                nhs: BTreeMap::from([(Nh::Recursive("10.255.0.1".parse().unwrap()), Weight::ONE)]),
                source: None,
            },
        )]))
        .await;
        write_all(&mut task).await;
        assert!(kernel.routes().is_empty(), "no route to the next hop");

        // (name, another's route added, or deleted with None, gateway we install)
        let steps = [
            (
                "IGP route appears",
                other_route("10.255.0.0/16", 0, "192.0.2.254"),
                true,
                Some("192.0.2.254"),
            ),
            (
                "more specific IGP route",
                other_route("10.255.0.1/32", 0, "192.0.2.253"),
                true,
                Some("192.0.2.253"),
            ),
            (
                "more specific IGP route goes",
                other_route("10.255.0.1/32", 0, "192.0.2.253"),
                false,
                Some("192.0.2.254"),
            ),
            (
                "IGP route goes",
                other_route("10.255.0.0/16", 0, "192.0.2.254"),
                false,
                None,
            ),
        ];
        for (name, route, added, gateway) in steps {
            if added {
                kernel.add_other_route(route, true);
            } else {
                kernel.delete_other_route(route.prefix, route.metric, true);
            }
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            let expected: HashMap<IpNetwork, IntendedRoute> = gateway
                .map(|gateway| (net("10.0.0.0/24"), installed("10.0.0.0/24", gateway)))
                .into_iter()
                .collect();
            assert_eq!(kernel.routes(), expected, "{}", name);
        }
    }

    /// Events that fit several routes cause no read. The next FIB sync corrects
    /// what we got wrong.
    #[tokio::test(start_paused = true)]
    async fn test_fib_sync_repairs_ambiguous_events() {
        let on_eth0 = |metric| ObservedRoute {
            metric,
            ..connected_route("203.0.113.0/24", 2)
        };
        let on_eth1 = || connected_route("203.0.113.0/24", 3);
        let via_router = || other_route("203.0.113.0/24", 0, "192.0.2.1");
        let first_seen = |task: &KribTask<MemoryKernel>| {
            let infos = task.route_mgr.route_infos(&net("203.0.113.0/24"));
            infos.iter().map(|info| info.gateways[0].via).collect()
        };
        let (eth0, eth1) = (on_eth0(0).nhs[0].via, on_eth1().nhs[0].via);
        let router = via_router().nhs[0].via;
        // (name, event, routes we have after it, the route that the kernel has).
        // Before, we have the subnet on eth0 and on eth1.
        let cases: [(&str, KernelEvent, Vec<Via>, ObservedRoute); 4] = [
            (
                "third added",
                KernelEvent::RouteAdded(via_router()),
                vec![eth0, eth1, router],
                via_router(),
            ),
            (
                "one replaced",
                KernelEvent::RouteReplaced(via_router()),
                vec![eth0, eth1, router],
                via_router(),
            ),
            (
                "one deleted",
                KernelEvent::RouteDeleted(on_eth0(0)),
                vec![eth1],
                on_eth0(0),
            ),
            (
                "unknown one deleted",
                KernelEvent::RouteDeleted(via_router()),
                vec![eth0, eth1],
                on_eth1(),
            ),
        ];
        for (name, event, expected, in_kernel) in cases {
            let kernel = connected_kernel();
            kernel.add_other_route(on_eth0(0), false);
            let mut task = new_task(&kernel).await;
            task.handle_kernel_events(vec![KernelEvent::RouteAdded(on_eth1())])
                .await;
            let before: Vec<Via> = first_seen(&task);
            assert_eq!(before, [eth0, eth1], "{}", name);

            kernel.add_other_route(in_kernel.clone(), false);
            task.handle_kernel_events(vec![event]).await;
            handle_after(&mut task, 599).await;
            let found: Vec<Via> = first_seen(&task);
            assert_eq!(found, expected, "{}", name);
            assert_eq!(stats(&mut task).await.route_reads, [("Complete", 1)]);

            handle_after(&mut task, 1).await;
            let found: Vec<Via> = first_seen(&task);
            assert_eq!(found, [in_kernel.nhs[0].via], "{}", name);
            let stats = stats(&mut task).await;
            assert_eq!(stats.route_reads, [("Complete", 2)], "{}", name);
            assert_eq!(stats.route_repairs, 1, "{}", name);
        }
    }

    /// Lost events make us read the routes once, at most once a minute. Also if the
    /// FIB sync is off or the read is incomplete.
    #[tokio::test(start_paused = true)]
    async fn test_lost_events_cause_a_read() {
        for interval in [Some(Duration::from_secs(600)), None] {
            let kernel = connected_kernel();
            let mut task = new_task(&kernel).await;
            task.handle_op(KribOp::SetFibSyncInterval(interval)).await;
            // (seconds to wait, whether events are lost then, whether reads are
            // complete, reads after it)
            let steps = [
                (100, false, true, 1),
                (0, true, true, 2),
                (10, true, true, 2),
                (0, true, true, 2),
                (49, false, true, 2),
                (1, false, true, 3),
                (100, false, true, 3),
                (0, true, false, 4),
                (100, false, true, 4),
                (0, true, true, 5),
            ];
            for (step, (secs, lost, complete, expected)) in steps.into_iter().enumerate() {
                let context = format!("interval {:?} step {}", interval, step);
                kernel.skip_in_reads((!complete).then(Vec::new));
                let missed = other_route("10.254.0.0/16", step as u32, "192.0.2.1");
                if lost {
                    kernel.add_other_route(missed.clone(), false);
                    kernel.lose_events();
                }
                let before = task.metrics.route_reads();
                handle_after(&mut task, secs).await;
                let counts = task.metrics.route_reads();
                let reads: u64 = counts.iter().map(|(_, count)| count).sum();
                assert_eq!(reads, expected, "{}", context);
                if lost && counts != before {
                    let infos = task.route_mgr.route_infos(&missed.prefix);
                    let found = infos.iter().any(|info| info.metric == missed.metric);
                    assert!(found, "{}", context);
                }
            }
        }
    }

    /// The FIB sync corrects both kinds of mistakes, for others' routes and
    /// ours, and counts each.
    #[tokio::test(start_paused = true)]
    async fn test_fib_sync_corrects_a_wrong_copy() {
        let mut kernel = connected_kernel();
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        task.handle_op(KribOp::Converged).await;
        write_all(&mut task).await;
        handle_after(&mut task, 600).await;
        assert_eq!(stats(&mut task).await.route_repairs, 0, "nothing wrong");

        // We miss a route of another program and have one too many, ours is gone,
        // and the kernel has one of ours that we don't intend.
        let missed = other_route("10.254.0.0/16", 0, "192.0.2.1");
        kernel.add_other_route(missed.clone(), false);
        let gone = other_route("10.255.0.0/16", 0, "192.0.2.1");
        task.handle_kernel_events(vec![KernelEvent::RouteAdded(gone)])
            .await;
        let ours = kernel.routes();
        kernel.remove_route(&net("10.0.0.0/24"));
        let unintended = installed("10.0.9.0/24", "192.0.2.1");
        kernel.add_routes(20, &[unintended]).await;

        handle_after(&mut task, 600).await;
        let found = ["10.254.0.1", "10.255.0.1"]
            .map(|addr| task.route_mgr.kernel_lookup(addr.parse().unwrap()));
        assert_eq!(found, [Some(missed), None]);
        assert_eq!(kernel.routes(), ours);
        assert_eq!(stats(&mut task).await.route_repairs, 4);
        handle_after(&mut task, 600).await;
        assert_eq!(stats(&mut task).await.route_repairs, 4);
    }

    /// A read can have changes whose events we haven't handled yet, or whose routes we
    /// haven't written again yet. Those aren't mistakes.
    #[tokio::test]
    async fn test_waiting_events_are_no_repairs() {
        let kernel = connected_kernel();
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.1"), false);
        let mut task = new_task(&kernel).await;
        let route = vec![set("10.0.0.0/24", "192.0.2.1")];
        task.handle_op(KribOp::BestRouteChange(route)).await;
        write_all(&mut task).await;

        kernel.add_other_route(other_route("10.254.0.0/16", 0, "192.0.2.1"), true);
        kernel.flap_iface(iface_index(2), &[Link(Down), Link(Up)]);
        kernel.remove_route(&net("10.0.0.0/24"));
        kernel.delete_other_route(net("10.255.0.0/16"), 0, false);
        kernel.add_other_route(connected_route("192.0.2.0/24", 2), true);
        kernel.add_other_route(connected_route("198.51.100.0/24", 2), true);
        kernel.add_other_route(other_route("10.254.0.0/16", 0, "192.0.2.1"), true);
        task.sync_fib().await;
        write_all(&mut task).await;
        assert_eq!(stats(&mut task).await.route_repairs, 0);
        assert_eq!(kernel.routes().len(), 1);
        let found = ["10.254.0.1", "10.255.0.1"].map(|addr| {
            task.route_mgr
                .kernel_lookup(addr.parse().unwrap())
                .is_some()
        });
        assert_eq!(found, [true, false]);

        type Change = fn(&MemoryKernel);
        // (name, what another program does, whether events are lost)
        let cases: [(&str, Change, bool); 3] = [
            (
                "ours deleted",
                |kernel| kernel.delete_route_by_other(&net("10.0.0.0/24")),
                false,
            ),
            (
                "ours deleted, events lost",
                |kernel| kernel.delete_route_by_other(&net("10.0.0.0/24")),
                true,
            ),
            (
                "route added next to ours",
                |kernel| kernel.add_other_route(other_route("10.0.0.0/24", 20, "192.0.2.9"), true),
                false,
            ),
        ];
        for (name, change, events_lost) in cases {
            change(&kernel);
            if events_lost {
                kernel.lose_events();
            }
            let events = task.kernel.take_events().await;
            task.handle_kernel_events(events).await;
            task.sync_fib().await;
            let repairs = stats(&mut task).await.route_repairs;
            assert_eq!(repairs, 0, "{}", name);
            write_all(&mut task).await;
            assert_eq!(kernel.routes().len(), 1, "{}", name);
        }
    }

    /// NetworkManager adds a route per address: two in one subnet differ only
    /// in the source address.
    #[tokio::test]
    async fn test_route_that_differs_in_other_attrs() {
        let subnet = |src: u8| ObservedRoute {
            other_attrs: Box::new([src]),
            ..connected_route("192.0.2.0/24", 2)
        };
        let kernel = connected_kernel();
        kernel.add_other_route(subnet(1), false);
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        // (name, event, whether our route stays)
        let steps = [
            ("second added", KernelEvent::RouteAdded(subnet(2)), true),
            ("second deleted", KernelEvent::RouteDeleted(subnet(2)), true),
            (
                "deleted, but a read came first",
                KernelEvent::RouteDeleted(subnet(2)),
                true,
            ),
            ("first deleted", KernelEvent::RouteDeleted(subnet(1)), false),
        ];
        for (name, event, stays) in steps {
            task.handle_kernel_events(vec![event]).await;
            write_all(&mut task).await;
            assert_eq!(!kernel.routes().is_empty(), stays, "{}", name);
        }
    }

    #[tokio::test]
    async fn test_looping_routes_stay_uninstalled() {
        let kernel = connected_kernel();
        kernel.add_other_route(other_route("172.16.0.0/12", 0, "192.0.2.250"), false);
        let mut task = new_task(&kernel).await;
        task.sync_fib().await;
        let looping = |prefix: &str, nh: &str| {
            KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net(prefix),
                nhs: BTreeMap::from([(Nh::Recursive(nh.parse().unwrap()), Weight::ONE)]),
                source: None,
            })
        };
        task.handle_op(KribOp::BestRouteChange(vec![
            looping("172.18.0.0/16", "172.19.0.1"),
            looping("172.19.0.0/16", "172.18.0.1"),
        ]))
        .await;
        for round in 0..3 {
            write_all(&mut task).await;
            assert!(kernel.routes().is_empty(), "round {}", round);
        }
    }

    #[tokio::test]
    async fn test_route_changed_by_other_is_installed_again() {
        let prefix = net("10.0.0.0/24");
        let kernel = connected_kernel();
        let (mut task, _client) = new_task_with_client(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        write_all(&mut task).await;

        kernel.delete_route_by_other(&prefix);
        assert!(kernel.routes().is_empty());
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        assert_eq!(
            kernel.routes(),
            HashMap::from([(prefix, installed("10.0.0.0/24", "192.0.2.1"))])
        );

        // (name, event, whether we write our route again)
        let ours = |metric: u32, gateway: &str| ObservedRoute {
            ours: true,
            ..other_route("10.0.0.0/24", metric, gateway)
        };
        let mut extra_nh = ours(20, "192.0.2.1");
        extra_nh.nhs.push(ObservedNh::new(
            Via::Gateway(Gateway {
                addr: "192.0.2.9".parse().unwrap(),
                ifindex: iface_index(2),
                onlink: false,
            }),
            Weight::ONE,
        ));
        let mut other_weight = ours(20, "192.0.2.1");
        other_weight.nhs[0].weight = Weight::new(2).unwrap();
        let cases = [
            (
                "the route we have already",
                KernelEvent::RouteAdded(ours(20, "192.0.2.1")),
                true,
            ),
            (
                "our route with another weight",
                KernelEvent::RouteAdded(other_weight),
                true,
            ),
            (
                "our route with another next hop added",
                KernelEvent::RouteAdded(extra_nh),
                true,
            ),
            (
                "our route replaced with another gateway",
                KernelEvent::RouteAdded(ours(20, "192.0.2.9")),
                true,
            ),
            (
                "our marking with another metric",
                KernelEvent::RouteDeleted(ours(30, "192.0.2.9")),
                false,
            ),
            (
                "another route for the prefix",
                KernelEvent::RouteAdded(other_route("10.0.0.0/24", 0, "192.0.2.9")),
                false,
            ),
        ];
        for (name, event, rewritten) in cases {
            task.handle_kernel_events(vec![event]).await;
            assert_eq!(task.route_mgr.needs_writing(), rewritten, "{}", name);
            write_all(&mut task).await;
        }
    }

    /// A BGP route for a connected subnet stays out of the kernel for as
    /// long as the subnet is connected.
    #[tokio::test]
    async fn test_connected_subnet_not_installed() {
        type Step = fn(&MemoryKernel, ObservedRoute);
        const NOTHING: Step = |_, _| {};
        const CONNECT: Step = |kernel, connected| kernel.add_other_route(connected, true);
        const DISCONNECT: Step =
            |kernel, connected| kernel.delete_other_route(connected.prefix, connected.metric, true);
        const CONNECT_SILENTLY: Step = |kernel, connected| {
            kernel.add_other_route(connected, false);
            kernel.lose_events();
        };
        const DISCONNECT_SILENTLY: Step = |kernel, connected| {
            kernel.delete_other_route(connected.prefix, connected.metric, false);
            kernel.lose_events();
        };
        // The gateway is on eth0, the subnet on eth1.
        const LINK_DOWN: Step = |kernel, _| {
            kernel.set_ifaces(vec![
                iface(2, "eth0", &[]),
                IfaceInfo {
                    up: false,
                    ..iface(3, "eth1", &[])
                },
            ])
        };
        const LINK_UP: Step =
            |kernel, _| kernel.set_ifaces(vec![iface(2, "eth0", &[]), iface(3, "eth1", &[])]);

        // (name, step, whether our route is in the kernel after it)
        let steps = [
            ("not connected", NOTHING, true),
            ("connected", CONNECT, false),
            ("disconnected", DISCONNECT, true),
            ("connected, event lost", CONNECT_SILENTLY, false),
            ("link down", LINK_DOWN, true),
            ("link up", LINK_UP, false),
            ("disconnected, event lost", DISCONNECT_SILENTLY, true),
        ];
        // (prefix, metric of its connected route, gateway)
        let subnets = [
            ("2001:db8:1::/64", 256, "2001:db8:2::11"),
            ("203.0.113.0/24", 100, "192.0.2.11"),
            ("203.0.113.0/24", 0, "192.0.2.11"),
        ];
        let cases = subnets
            .into_iter()
            .flat_map(|subnet| [(subnet, false), (subnet, true)]);
        for ((prefix, metric, gateway), nh_groups) in cases {
            let connected = ObservedRoute {
                metric,
                ..connected_route(prefix, 3)
            };
            let kernel = connect(if nh_groups {
                MemoryKernel::with_nh_groups()
            } else {
                MemoryKernel::new()
            });
            kernel.add_other_route(connected_route("2001:db8:2::/64", 2), false);
            LINK_UP(&kernel, connected.clone());
            let (mut task, _client) = new_task_with_client(&kernel).await;
            task.handle_op(KribOp::BestRouteChange(vec![set(prefix, gateway)]))
                .await;
            for (name, step, in_kernel) in steps {
                step(&kernel, connected.clone());
                handle_waiting(&mut task).await;
                if name.ends_with("event lost") {
                    task.sync_fib().await;
                }
                write_all(&mut task).await;
                let gateways = kernel.route_nhs().remove(&net(prefix)).map(|nhs| {
                    let gateways = nhs.iter().map(|nh| nh.gateway.addr.to_string());
                    gateways.collect::<Vec<_>>()
                });
                assert_eq!(
                    gateways,
                    in_kernel.then(|| vec![gateway.to_string()]),
                    "{} metric {} groups {}: {}",
                    prefix,
                    metric,
                    nh_groups,
                    name
                );
            }

            // Withdrawn while connected: nothing to install afterwards.
            CONNECT(&kernel, connected.clone());
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            task.handle_op(KribOp::BestRouteChange(vec![remove(prefix)]))
                .await;
            write_all(&mut task).await;
            DISCONNECT(&kernel, connected);
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            assert!(kernel.routes().is_empty(), "{}: withdrawn", prefix);
        }
    }

    /// The kernel's event for a route we have replaced since doesn't make us
    /// forget the new one.
    #[tokio::test]
    async fn test_late_event_for_replaced_route() {
        let prefix = "2001:db8:100::/48";
        let old_gateway = "2001:db8:1::1";
        let old = ObservedRoute {
            ours: true,
            ..other_route(prefix, 20, old_gateway)
        };
        let events = [
            ("ours deleted", KernelEvent::RouteDeleted(old)),
            (
                "ours replaced by another program",
                KernelEvent::RouteReplaced(other_route(prefix, 20, "2001:db8:1::9")),
            ),
        ];
        let withdraw = || KribOp::BestRouteChange(vec![remove(prefix)]);
        // (name, ops after the event, whether the kernel keeps our route)
        type Ops = Box<dyn Fn() -> Vec<KribOp>>;
        let cases: Vec<(&str, Ops, bool)> = vec![
            ("route kept", Box::new(Vec::new), true),
            ("withdrawn", Box::new(move || vec![withdraw()]), false),
            (
                "shutdown",
                Box::new(|| vec![KribOp::Shutdown(oneshot::channel().0)]),
                false,
            ),
        ];
        for (event_name, event) in events {
            for (name, ops, kept) in &cases {
                let kernel = connected_kernel();
                kernel.add_other_route(connected_route("2001:db8:1::/64", 2), false);
                let mut task = new_task(&kernel).await;
                for gateway in [old_gateway, "2001:db8:1::2"] {
                    task.handle_op(KribOp::BestRouteChange(vec![set(prefix, gateway)]))
                        .await;
                    write_all(&mut task).await;
                }

                task.handle_kernel_events(vec![event.clone()]).await;
                let mut stopped = false;
                for op in ops() {
                    stopped = task.handle_op(op).await;
                }
                if !stopped {
                    write_all(&mut task).await;
                }
                let expected = kept.then(|| installed(prefix, "2001:db8:1::2"));
                assert_eq!(
                    kernel.routes().remove(&net(prefix)),
                    expected,
                    "{}, {}",
                    event_name,
                    name
                );
                assert_eq!(
                    task.route_mgr.installed_count(),
                    usize::from(*kept),
                    "{}, {}",
                    event_name,
                    name
                );
            }
        }
    }

    /// After an event at our metric for a stale route's prefix, the kernel has our
    /// route only if BGP sends it again.
    #[tokio::test]
    async fn test_event_for_stale_route() {
        const PREFIX: &str = "10.0.0.0/24";
        type Change = fn(&MemoryKernel);
        // (name, what another program does, whether BGP sends the route again)
        let cases: [(&str, Change, bool); 3] = [
            (
                "route added next to it, not sent again",
                |kernel| kernel.add_other_route(other_route(PREFIX, 20, "192.0.2.9"), true),
                false,
            ),
            (
                "deleted, sent again",
                |kernel| kernel.delete_route_by_other(&net(PREFIX)),
                true,
            ),
            (
                "replaced, sent again",
                |kernel| {
                    kernel.remove_route(&net(PREFIX));
                    kernel.add_other_route(other_route(PREFIX, 20, "192.0.2.9"), true);
                },
                true,
            ),
        ];
        for (name, change, sent_again) in cases {
            let mut kernel = connected_kernel();
            let route = installed(PREFIX, "192.0.2.1");
            assert_eq!(kernel.add_routes(20, &[route]).await, vec![Ok(())]);
            let mut task = new_task(&kernel).await;

            change(&kernel);
            handle_waiting(&mut task).await;
            if sent_again {
                let routes = vec![set(PREFIX, "192.0.2.1")];
                task.handle_op(KribOp::BestRouteChange(routes)).await;
            }
            write_all(&mut task).await;
            let expected = sent_again.then(|| installed(PREFIX, "192.0.2.1"));
            assert_eq!(kernel.routes().remove(&net(PREFIX)), expected, "{}", name);

            task.delete_stale();
            write_all(&mut task).await;
            assert_eq!(
                kernel.routes().remove(&net(PREFIX)),
                expected,
                "{}: converged",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_refused_route_is_installed_once_the_other_is_deleted() {
        let prefix = net("10.0.0.0/24");
        let kernel = connected_kernel();
        let (mut task, _client) = new_task_with_client(&kernel).await;
        let change = KribOp::BestRouteChange(vec![set("10.0.0.0/24", "192.0.2.1")]);
        task.handle_op(change).await;
        write_all(&mut task).await;

        // `ip route prepend`: the kernel then refuses to replace ours.
        kernel.set_error(prefix, Some(KernelError::Exists));
        kernel.add_other_route(other_route("10.0.0.0/24", 20, "192.0.2.9"), true);
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        assert_eq!(install_result(&task, &prefix), Err(KernelError::Exists));
        assert!(kernel.routes().is_empty());

        kernel.set_error(prefix, None);
        kernel.delete_other_route(prefix, 20, true);
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        assert_eq!(
            kernel.routes(),
            HashMap::from([(prefix, installed("10.0.0.0/24", "192.0.2.1"))])
        );
    }

    #[tokio::test]
    async fn test_ecmp_route() {
        let prefix = net("2001:db8:100::/48");
        let kernel = MemoryKernel::new();
        let link = |index: u32, up: bool| IfaceInfo {
            up,
            ..iface(index, &format!("eth{}", index), &["fe80::1"])
        };
        kernel.set_ifaces(vec![link(3, true), link(4, true), link(5, true)]);
        kernel.add_other_route(connected_route("2001:db8::/64", 5), false);
        let mut task = new_task(&kernel).await;
        let change = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix,
            nhs: BTreeMap::from([
                (link_local(4), Weight::ONE),
                (
                    Nh::Direct("2001:db8::1".parse().unwrap()),
                    Weight::new(2).unwrap(),
                ),
                (link_local(3), Weight::ONE),
            ]),
            source: None,
        });
        task.handle_op(KribOp::BestRouteChange(vec![change])).await;
        write_all(&mut task).await;

        let global = IntendedNh {
            gateway: Gateway {
                addr: "2001:db8::1".parse().unwrap(),
                ifindex: iface_index(5),
                onlink: false,
            },
            weight: Weight::new(2).unwrap(),
        };
        let on = |ifindex: u32| IntendedNh {
            gateway: Gateway {
                addr: "fe80::2".parse().unwrap(),
                ifindex: iface_index(ifindex),
                onlink: false,
            },
            weight: Weight::ONE,
        };
        // (name, whether eth3 and eth4 are up, next hops in the kernel)
        let cases = [
            ("all up", (true, true), vec![global.clone(), on(3), on(4)]),
            ("eth3 down", (false, true), vec![global.clone(), on(4)]),
            (
                "both down",
                (false, false),
                vec![IntendedNh {
                    weight: Weight::ONE,
                    ..global.clone()
                }],
            ),
            ("both up", (true, true), vec![global.clone(), on(3), on(4)]),
        ];
        for (name, (eth3, eth4), expected) in cases {
            kernel.set_ifaces(vec![link(3, eth3), link(4, eth4), link(5, true)]);
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            assert_eq!(
                kernel.route_nhs().remove(&prefix),
                Some(expected),
                "{}",
                name
            );
        }
    }

    /// krib writes routes while the runtime's only thread is busy.
    #[tokio::test]
    async fn test_runs_on_own_thread() {
        let kernel = connected_kernel();
        let krib = start(kernel.clone(), INSTALL, Telemetry::default())
            .await
            .unwrap();
        krib.update(vec![set("10.0.0.0/24", "192.0.2.1")]);
        // No await until the route is there.
        let deadline = Instant::now() + Duration::from_secs(10);
        while kernel.routes().is_empty() && Instant::now() < deadline {
            thread::yield_now();
        }
        assert!(kernel.routes().contains_key(&net("10.0.0.0/24")));
    }

    #[tokio::test]
    async fn test_kernel_routes() {
        let addr: IpAddr = "10.1.2.3".parse().unwrap();
        let kernel = connected_kernel();
        kernel.add_other_route(other_route("0.0.0.0/0", 0, "192.0.2.1"), false);
        let krib = start(kernel.clone(), INSTALL, Telemetry::default())
            .await
            .unwrap();
        // Ours don't count.
        krib.update(vec![set("10.1.0.0/16", "192.0.2.5")]);

        type Step = Box<dyn Fn(&MemoryKernel)>;
        let steps: Vec<(&str, Step, &str)> = vec![
            ("read at startup", Box::new(|_| {}), "192.0.2.1"),
            (
                "added",
                Box::new(|kernel| {
                    kernel.add_other_route(other_route("10.0.0.0/8", 0, "192.0.2.2"), true)
                }),
                "192.0.2.2",
            ),
            (
                "replaced",
                Box::new(|kernel| {
                    kernel.add_other_route(other_route("10.0.0.0/8", 0, "192.0.2.3"), true)
                }),
                "192.0.2.3",
            ),
            (
                "deleted",
                Box::new(|kernel| kernel.delete_other_route(net("10.0.0.0/8"), 0, true)),
                "192.0.2.1",
            ),
        ];
        for (name, step, expected) in steps {
            step(&kernel);
            let found = krib.fib_lookup(addr).await.map(|route| route.nhs[0].via);
            let expected = Via::Gateway(Gateway {
                addr: expected.parse().unwrap(),
                ifindex: iface_index(2),
                onlink: false,
            });
            assert_eq!(found, Some(expected), "{}", name);
        }
        krib.shutdown().await;
        assert_eq!(KribClient::disconnected().fib_lookup(addr).await, None);
    }

    /// The gateways of our routes in the kernel, by prefix. Each must use a group.
    fn kernel_gateways(kernel: &MemoryKernel) -> BTreeMap<String, Vec<String>> {
        for (prefix, route) in kernel.routes() {
            assert!(route.nhs.nh_group().is_some(), "{}", prefix);
        }
        route_gateways(kernel)
    }

    fn route_gateways(kernel: &MemoryKernel) -> BTreeMap<String, Vec<String>> {
        let routes = kernel.route_nhs().into_iter();
        routes
            .map(|(prefix, nhs)| {
                let gateways = nhs.iter().map(|nh| nh.gateway.addr.to_string());
                (prefix.to_string(), gateways.collect())
            })
            .collect()
    }

    /// Like `route_gateways`, for routes with one gateway: (prefix, gateway).
    fn one_gateway_each(routes: &[(&str, &str)]) -> BTreeMap<String, Vec<String>> {
        let routes = routes.iter();
        routes
            .map(|(prefix, gateway)| (prefix.to_string(), vec![gateway.to_string()]))
            .collect()
    }

    #[tokio::test]
    async fn test_nh_groups() {
        let kernel = connect(MemoryKernel::with_nh_groups());
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.1"), false);
        let (mut task, _client) = new_task_with_client(&kernel).await;
        let via = |prefix: &str, nhs: &[&str]| {
            KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net(prefix),
                nhs: nhs
                    .iter()
                    .map(|nh| (Nh::Recursive(nh.parse().unwrap()), Weight::ONE))
                    .collect(),
                source: None,
            })
        };
        let igp = |kernel: &MemoryKernel, gateway| {
            kernel.add_other_route(other_route("10.255.0.0/16", 0, gateway), true)
        };

        struct Step {
            name: &'static str,
            changes: Vec<KribChange>,
            kernel: Box<dyn Fn(&MemoryKernel)>,
            /// Gateways of 10.0.0.0/24, 10.0.1.0/24 and 10.0.2.0/24.
            gateways: [&'static [&'static str]; 3],
            route_writes: usize,
            groups: usize,
        }
        let recursive = "10.255.0.1";
        let steps = vec![
            Step {
                name: "routes with the same next hops use one group",
                changes: vec![
                    via("10.0.0.0/24", &[recursive]),
                    via("10.0.1.0/24", &[recursive]),
                    via("10.0.2.0/24", &["192.0.2.7", "192.0.2.8"]),
                ],
                kernel: Box::new(|_| {}),
                gateways: [&["192.0.2.1"], &["192.0.2.1"], &["192.0.2.7", "192.0.2.8"]],
                route_writes: 3,
                groups: 2,
            },
            Step {
                name: "the IGP's gateway moves: no route is written",
                changes: vec![],
                kernel: Box::new(move |kernel| igp(kernel, "192.0.2.2")),
                gateways: [&["192.0.2.2"], &["192.0.2.2"], &["192.0.2.7", "192.0.2.8"]],
                route_writes: 0,
                groups: 2,
            },
            Step {
                name: "a link goes down and up before we read interfaces",
                changes: vec![],
                kernel: Box::new(move |kernel| {
                    kernel.remove_gateway("192.0.2.2".parse().unwrap());
                    assert_eq!(kernel.routes().len(), 1);
                    kernel.flap_iface(iface_index(2), &[Link(Down), Link(Up)]);
                    kernel.add_other_route(connected_route("192.0.2.0/24", 2), true);
                    igp(kernel, "192.0.2.2");
                }),
                gateways: [&["192.0.2.2"], &["192.0.2.2"], &["192.0.2.7", "192.0.2.8"]],
                route_writes: 2,
                groups: 2,
            },
            Step {
                name: "one of a group's gateways is gone: only the group is written",
                changes: vec![],
                kernel: Box::new(|kernel| {
                    kernel.remove_gateway("192.0.2.7".parse().unwrap());
                    kernel.nh_groups_changed();
                }),
                gateways: [&["192.0.2.2"], &["192.0.2.2"], &["192.0.2.7", "192.0.2.8"]],
                route_writes: 0,
                groups: 2,
            },
            Step {
                name: "a route moves to another group",
                changes: vec![via("10.0.1.0/24", &["192.0.2.7", "192.0.2.8"])],
                kernel: Box::new(|_| {}),
                gateways: [
                    &["192.0.2.2"],
                    &["192.0.2.7", "192.0.2.8"],
                    &["192.0.2.7", "192.0.2.8"],
                ],
                route_writes: 1,
                groups: 2,
            },
            Step {
                name: "a group goes after its last route",
                changes: vec![via("10.0.0.0/24", &["192.0.2.9"])],
                kernel: Box::new(|_| {}),
                gateways: [
                    &["192.0.2.9"],
                    &["192.0.2.7", "192.0.2.8"],
                    &["192.0.2.7", "192.0.2.8"],
                ],
                route_writes: 1,
                groups: 2,
            },
            Step {
                name: "nothing in the group resolves",
                changes: vec![via("10.0.0.0/24", &["203.0.113.1"])],
                kernel: Box::new(|_| {}),
                gateways: [
                    &[],
                    &["192.0.2.7", "192.0.2.8"],
                    &["192.0.2.7", "192.0.2.8"],
                ],
                route_writes: 0,
                groups: 1,
            },
            Step {
                name: "all removed",
                changes: vec![
                    remove("10.0.0.0/24"),
                    remove("10.0.1.0/24"),
                    remove("10.0.2.0/24"),
                ],
                kernel: Box::new(|_| {}),
                gateways: [&[], &[], &[]],
                route_writes: 0,
                groups: 0,
            },
        ];
        for step in steps {
            let writes_before = kernel.route_writes();
            (step.kernel)(&kernel);
            handle_waiting(&mut task).await;
            task.handle_op(KribOp::BestRouteChange(step.changes)).await;
            write_all(&mut task).await;
            let expected: BTreeMap<String, Vec<String>> =
                ["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"]
                    .iter()
                    .zip(step.gateways)
                    .filter(|(_, gateways)| !gateways.is_empty())
                    .map(|(prefix, gateways)| {
                        let gateways = gateways.iter().map(|gateway| gateway.to_string());
                        (prefix.to_string(), gateways.collect())
                    })
                    .collect();
            assert_eq!(kernel_gateways(&kernel), expected, "{}", step.name);
            assert_eq!(
                kernel.route_writes() - writes_before,
                step.route_writes,
                "{}",
                step.name
            );
            assert_eq!(kernel.nh_groups().len(), step.groups, "{}", step.name);
            assert!(!task.has_work(), "{}", step.name);
        }
    }

    #[tokio::test]
    async fn test_equal_groups_share_one() {
        let kernel = connect(MemoryKernel::with_nh_groups());
        let (mut task, _client) = new_task_with_client(&kernel).await;
        let igp = |prefix: &str, gateway: &str| {
            kernel.add_other_route(other_route(prefix, 0, gateway), true)
        };
        igp("10.255.1.0/24", "192.0.2.1");
        igp("10.255.2.0/24", "192.0.2.1");
        let via = |prefix: &str, nh: &str| {
            KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net(prefix),
                nhs: BTreeMap::from([(Nh::Recursive(nh.parse().unwrap()), Weight::ONE)]),
                source: None,
            })
        };
        let changes = vec![
            via("20.0.0.0/24", "10.255.1.1"),
            via("20.0.1.0/24", "10.255.2.1"),
            via("20.0.2.0/24", "10.255.2.2"),
            via("20.0.3.0/24", "192.0.2.1"),
        ];
        task.handle_op(KribOp::BestRouteChange(changes)).await;

        // (name, the IGP's gateways for 10.255.1.0/24 and 10.255.2.0/24, route
        // writes, groups in the kernel)
        let steps = [
            ("one gateway: they share one group", (1, 1), 4, 1),
            ("some move: they leave the group", (2, 2), 3, 2),
            ("one of them moves on: it gets another one", (3, 2), 1, 3),
            (
                "they join one that has their gateway, or replace it",
                (2, 2),
                0,
                3,
            ),
            (
                "all move: both groups are replaced, and stay apart",
                (4, 4),
                0,
                3,
            ),
        ];
        for (name, (first, second), route_writes, groups) in steps {
            let writes_before = kernel.route_writes();
            let gateways = [first, second].map(|host| format!("192.0.2.{}", host));
            igp("10.255.1.0/24", &gateways[0]);
            igp("10.255.2.0/24", &gateways[1]);
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            let expected: BTreeMap<String, Vec<String>> = [
                ("20.0.0.0/24", gateways[0].as_str()),
                ("20.0.1.0/24", &gateways[1]),
                ("20.0.2.0/24", &gateways[1]),
                ("20.0.3.0/24", "192.0.2.1"),
            ]
            .map(|(prefix, gateway)| (prefix.to_string(), vec![gateway.to_string()]))
            .into();
            assert_eq!(kernel_gateways(&kernel), expected, "{}", name);
            assert_eq!(
                kernel.route_writes() - writes_before,
                route_writes,
                "{}",
                name
            );
            assert_eq!(kernel.nh_groups().len(), groups, "{}", name);
        }
    }

    /// Small groups that move aren't replaced: their routes move to a shared
    /// group.
    #[tokio::test]
    async fn test_small_groups_are_merged() {
        // (name, prefixes of our routes, of the others in the table, and of the
        // IGP's, our next hops and gateways)
        let families = [
            ("IPv4", "20.0", "30.0", "10.255", "192.0.2."),
            (
                "IPv6",
                "2001:db8:1",
                "2001:db8:2",
                "2001:db8:ff",
                "2001:db8::",
            ),
        ];
        for (family, ours, others, igp, gateway) in families {
            let is_ipv4 = family == "IPv4";
            let prefix = |start: &str, idx: usize| match is_ipv4 {
                true => format!("{}.{}.0/24", start, idx),
                false => format!("{}:{:x}::/64", start, idx),
            };
            let kernel = connect(MemoryKernel::with_nh_groups());
            kernel.add_other_route(connected_route("2001:db8::/64", 2), false);
            let (mut task, _client) = new_task_with_client(&kernel).await;
            let move_igp = |idx: usize, host: usize| {
                let route = other_route(&prefix(igp, idx), 0, &format!("{}{}", gateway, host));
                kernel.add_other_route(route, true);
            };
            // Two small groups, and a large one with 10 routes.
            let nh_of = |idx: usize| idx.min(2);
            let mut changes: Vec<KribChange> = (0..12)
                .map(|idx| {
                    let nh = match is_ipv4 {
                        true => format!("{}.{}.1", igp, nh_of(idx)),
                        false => format!("{}:{:x}::1", igp, nh_of(idx)),
                    };
                    let nh = Nh::Recursive(nh.parse().unwrap());
                    KribChange::Set(ProtocolRoute {
                        protocol: RouteProtocol::Bgp,
                        prefix: net(&prefix(ours, idx)),
                        nhs: BTreeMap::from([(nh, Weight::ONE)]),
                        source: None,
                    })
                })
                .collect();
            let far = format!("{}99", gateway);
            changes.extend((0..250).map(|idx| set(&prefix(others, idx), &far)));
            for idx in 0..3 {
                move_igp(idx, idx + 1);
            }
            task.handle_op(KribOp::BestRouteChange(changes)).await;

            // (name, the IGP's gateways for each group, route writes, groups in
            // the kernel)
            let steps = [
                ("each has its own gateway", [1, 2, 3], 262, 4),
                ("one small group moves", [4, 2, 3], 1, 4),
                ("it moves to the other's gateway", [2, 2, 3], 1, 3),
                ("both move", [5, 5, 3], 2, 3),
                ("the large one moves, and is replaced", [5, 5, 6], 0, 3),
                ("both join the large one", [6, 6, 6], 2, 2),
                ("all move with one write", [7, 7, 7], 0, 2),
            ];
            for (name, hosts, route_write_count, group_count) in steps {
                let write_count_before = kernel.route_writes();
                for (idx, host) in hosts.into_iter().enumerate() {
                    move_igp(idx, host);
                }
                handle_waiting(&mut task).await;
                write_all(&mut task).await;
                let gateways = kernel_gateways(&kernel);
                for idx in 0..12 {
                    let expected = format!("{}{}", gateway, hosts[nh_of(idx)]);
                    let found = &gateways[&net(&prefix(ours, idx)).to_string()];
                    assert_eq!(*found, [expected], "{} {}: {}", family, name, idx);
                }
                let write_count = kernel.route_writes() - write_count_before;
                assert_eq!(write_count, route_write_count, "{} {}", family, name);
                assert_eq!(kernel.nh_groups().len(), group_count, "{} {}", family, name);
            }
        }
    }

    /// Random changes, with and without next hop groups in the kernel: the
    /// routes must come out the same.
    #[tokio::test]
    async fn test_random_changes_with_nh_groups() {
        let mut random = StdRng::seed_from_u64(1);
        let kernels = [
            connect(MemoryKernel::new()),
            connect(MemoryKernel::with_nh_groups()),
        ];
        let mut tasks = Vec::new();
        for kernel in &kernels {
            tasks.push(new_task_with_client(kernel).await);
        }
        // Enough other routes for groups with a few of ours to be small.
        let others: Vec<String> = (0..400)
            .map(|idx| format!("30.{}.{}.0/24", idx / 256, idx % 256))
            .collect();
        for kernel in &kernels {
            for prefix in &others {
                kernel.add_other_route(other_route(prefix, 0, "192.0.2.1"), true);
            }
        }
        for step in 0..5000 {
            if step == 2500 {
                for kernel in &kernels {
                    for prefix in &others {
                        kernel.delete_other_route(net(prefix), 0, true);
                    }
                }
            }
            let host = random.gen_range(1..5);
            let gateway = format!("192.0.2.{}", host);
            let igp = format!("10.255.{}.0/24", random.gen_range(0..4));
            let prefix = format!("20.0.{}.0/24", random.gen_range(0..12));
            let kind = random.gen_range(0..10);
            let nhs: BTreeMap<Nh, Weight> = (0..random.gen_range(1..3))
                .map(|_| {
                    let nh = match random.gen_range(0..4) {
                        0 => format!("192.0.2.{}", random.gen_range(1..5)),
                        _ => format!("10.255.{}.1", random.gen_range(0..4)),
                    };
                    let weight = Weight::new(random.gen_range(1..3)).unwrap();
                    (Nh::Recursive(nh.parse().unwrap()), weight)
                })
                .collect();
            let write = random.gen_bool(0.5);
            for (kernel, (task, _)) in kernels.iter().zip(&mut tasks) {
                match kind {
                    0..=3 => {
                        let change = KribChange::Set(ProtocolRoute {
                            protocol: RouteProtocol::Bgp,
                            prefix: net(&prefix),
                            nhs: nhs.clone(),
                            source: None,
                        });
                        task.handle_op(KribOp::BestRouteChange(vec![change])).await;
                    }
                    4 => {
                        task.handle_op(KribOp::BestRouteChange(vec![remove(&prefix)]))
                            .await;
                    }
                    5..=6 => kernel.add_other_route(other_route(&igp, 0, &gateway), true),
                    7 => kernel.delete_other_route(net(&igp), 0, true),
                    8 => {
                        // As on a fast link bounce.
                        kernel.remove_gateway(gateway.parse().unwrap());
                        kernel.nh_groups_changed();
                    }
                    _ => {
                        let error = (host == 1).then_some(KernelError::Unreachable);
                        kernel.set_nh_group_error(error);
                        if host != 1 {
                            kernel.nh_groups_changed();
                        }
                    }
                }
                handle_waiting(task).await;
            }
            if !write {
                continue;
            }
            // Refused groups are tried again on the next event.
            kernels[1].set_nh_group_error(None);
            kernels[1].nh_groups_changed();
            for (task, _) in &mut tasks {
                handle_waiting(task).await;
                write_all(task).await;
            }
            let [plain, grouped] = [&kernels[0], &kernels[1]].map(MemoryKernel::route_nhs);
            assert_eq!(plain, grouped, "step {}", step);
            let used: HashSet<_> = kernels[1]
                .routes()
                .into_values()
                .filter_map(|route| route.nhs.nh_group())
                .collect();
            let groups: HashSet<_> = kernels[1].nh_groups().into_keys().collect();
            assert_eq!(used, groups, "step {}", step);
            let nhs = kernels[1].nh_groups().into_values().flatten();
            let used: HashSet<Gateway> = nhs.map(|nh| nh.gateway).collect();
            let gateways = kernels[1].nh_gateways();
            assert_eq!(gateways.len(), used.len(), "step {}", step);
            assert_eq!(used, gateways.into_iter().collect(), "step {}", step);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_refused_nh_group() {
        let prefix = net("10.0.0.0/24");
        let refused = Err(KernelError::Unreachable);
        let kernel = connect(MemoryKernel::with_nh_groups());
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.1"), false);
        let (mut task, _client) = new_task_with_client(&kernel).await;
        let change = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix,
            nhs: BTreeMap::from([(Nh::Recursive("10.255.0.1".parse().unwrap()), Weight::ONE)]),
            source: None,
        });
        task.handle_op(KribOp::BestRouteChange(vec![change])).await;
        write_all(&mut task).await;
        assert_eq!(kernel.routes().len(), 1);

        // A refused replace leaves the old group in the kernel: its routes go.
        kernel.set_nh_group_error(Some(KernelError::Unreachable));
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.2"), true);
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        assert!(kernel.routes().is_empty());
        assert!(kernel.nh_groups().is_empty());
        assert_eq!(install_result(&task, &prefix), refused);

        // Not a failure while the prefix is a connected subnet.
        let connected = connected_route("10.0.0.0/24", 2);
        kernel.add_other_route(connected.clone(), true);
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        assert_eq!(install_result(&task, &prefix), Ok(false));
        kernel.delete_other_route(connected.prefix, connected.metric, true);
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        assert_eq!(install_result(&task, &prefix), refused);

        retry(&mut task).await;
        assert_eq!(install_result(&task, &prefix), refused);
        assert!(!task.has_work());

        kernel.set_nh_group_error(None);
        retry(&mut task).await;
        assert_eq!(kernel_gateways(&kernel)["10.0.0.0/24"], ["192.0.2.2"]);
        assert!(task.next_retry().is_none());

        task.clean_up().await;
        assert!(kernel.routes().is_empty());
        assert!(kernel.nh_groups().is_empty());
    }

    #[tokio::test]
    async fn test_failed_replace_deletes_old_route() {
        let prefix = net("10.0.0.0/24");
        let kernel = connected_kernel();
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        write_all(&mut task).await;

        // The kernel keeps the old route when a replace fails.
        kernel.set_error(prefix, Some(KernelError::Unreachable));
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "198.51.100.1",
        )]))
        .await;
        write_all(&mut task).await;
        assert!(kernel.routes().is_empty());
        assert_eq!(
            install_result(&task, &prefix),
            Err(KernelError::Unreachable)
        );
    }

    /// Linux refuses an IPv6 gateway behind another gateway, so a withdrawn
    /// route that covers it has to be deleted first.
    #[tokio::test]
    async fn test_withdrawn_route_covers_gateway() {
        const LEAF: &str = "2001:db8:100::/48";
        const COVER: &str = "2001:db8:1::1/128";
        const ROUTER1: &str = "2001:db8:1::1";
        const ROUTER2: &str = "2001:db8:1::2";
        let leaf = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: net(LEAF),
            nhs: BTreeMap::from([(Nh::Recursive(ROUTER1.parse().unwrap()), Weight::ONE)]),
            source: None,
        });
        // (changes, gateways in the kernel after them)
        let steps = [
            (
                vec![leaf, set(COVER, ROUTER2)],
                vec![(LEAF, ROUTER2), (COVER, ROUTER2)],
            ),
            (vec![remove(COVER)], vec![(LEAF, ROUTER1)]),
        ];
        for kernel in [MemoryKernel::new(), MemoryKernel::with_nh_groups()] {
            let kernel = connect(kernel);
            kernel.add_other_route(connected_route("2001:db8:1::/64", 2), false);
            let mut task = new_task(&kernel).await;
            for (changes, gateways) in steps.clone() {
                task.handle_op(KribOp::BestRouteChange(changes)).await;
                write_all(&mut task).await;
                assert_eq!(route_gateways(&kernel), one_gateway_each(&gateways));
            }
            assert!(task.metrics.install_failures().is_empty());
        }
    }

    /// Our route for a subnet that gets connected has to be deleted first, for
    /// the same reason.
    #[tokio::test]
    async fn test_connected_subnet_covers_gateway() {
        const LEAF: &str = "2001:db8:100::/48";
        const SUBNET: &str = "2001:db8:3::/64";
        const ROUTER1: &str = "2001:db8:3::1";
        const ROUTER2: &str = "2001:db8:1::2";
        let leaf = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: net(LEAF),
            nhs: BTreeMap::from([(Nh::Recursive(ROUTER1.parse().unwrap()), Weight::ONE)]),
            source: None,
        });
        let subnet = set(SUBNET, ROUTER2);
        let connected = ObservedRoute {
            metric: 256,
            ..connected_route(SUBNET, 2)
        };
        // (name, whether we restart before the subnet is connected, what BGP
        // sends after it)
        let cases = [
            ("running", false, vec![]),
            ("stale", true, vec![leaf.clone()]),
            (
                "stale, sent again",
                true,
                vec![leaf.clone(), subnet.clone()],
            ),
        ];
        for (name, restart, changes) in cases {
            for kernel in [MemoryKernel::new(), MemoryKernel::with_nh_groups()] {
                let kernel = connect(kernel);
                kernel.add_other_route(connected_route("2001:db8:1::/64", 2), false);
                let (mut task, mut client) = new_task_with_client(&kernel).await;
                let sent = vec![leaf.clone(), subnet.clone()];
                task.handle_op(KribOp::BestRouteChange(sent)).await;
                write_all(&mut task).await;
                assert_eq!(kernel.routes().len(), 2, "{}", name);

                kernel.add_other_route(connected.clone(), !restart);
                if restart {
                    drop(task);
                    (task, client) = new_task_with_client(&kernel).await;
                }
                handle_waiting(&mut task).await;
                task.handle_op(KribOp::BestRouteChange(changes.clone()))
                    .await;
                write_all(&mut task).await;
                let expected = BTreeMap::from([(LEAF.to_string(), vec![ROUTER1.to_string()])]);
                assert_eq!(route_gateways(&kernel), expected, "{}", name);
                assert!(task.metrics.install_failures().is_empty(), "{}", name);
                drop(client);
            }
        }
    }

    /// Linux refuses an IPv6 gateway behind another gateway. A route refused for
    /// that is installed by a retry once the route that covers its gateway changes
    /// or goes away.
    #[tokio::test(start_paused = true)]
    async fn test_refused_route_is_retried() {
        const LEAF: &str = "2001:db8:100::/48";
        const COVER: &str = "2001:db8:1::1/128";
        const SUBNET: &str = "2001:db8:1::/65";
        const ROUTER1: &str = "2001:db8:1::1";
        const ROUTER2: &str = "2001:db8:1::2";
        const ROUTER2_HOST: &str = "2001:db8:1::2/128";
        const ROUTER3: &str = "2001:db8:1:0:8000::1";

        #[derive(Clone)]
        enum Step {
            Bgp(Vec<KribChange>),
            /// Adds or replaces another program's route.
            AddOther(ObservedRoute),
            /// Deletes the other program's `COVER` with this metric.
            DeleteOther(u32),
        }
        let leaves = [
            LEAF,
            "2001:db8:101::/48",
            "2001:db8:102::/48",
            "2001:db8:103::/48",
        ];
        let set_leaves = |gateway| leaves.map(|prefix| set(prefix, gateway)).to_vec();
        let leaves_via = |gateway| leaves.map(|prefix| (prefix, gateway)).to_vec();
        // (name, steps and the gateways in the kernel after each, failed
        // installs). A retry that fails again isn't counted.
        let cases = [
            (
                "ours is withdrawn",
                vec![
                    (Step::Bgp(vec![set(COVER, ROUTER2)]), vec![(COVER, ROUTER2)]),
                    (Step::Bgp(vec![set(LEAF, ROUTER1)]), vec![(COVER, ROUTER2)]),
                    (Step::Bgp(vec![remove(COVER)]), vec![(LEAF, ROUTER1)]),
                ],
                1,
            ),
            (
                "another program's two are deleted",
                vec![
                    (Step::AddOther(other_route(COVER, 0, ROUTER2)), vec![]),
                    (Step::AddOther(other_route(COVER, 1, ROUTER2)), vec![]),
                    (Step::Bgp(vec![set(LEAF, ROUTER1)]), vec![]),
                    (Step::DeleteOther(0), vec![]),
                    (Step::DeleteOther(1), vec![(LEAF, ROUTER1)]),
                ],
                1,
            ),
            (
                "another program's is replaced",
                vec![
                    (Step::AddOther(other_route(COVER, 0, ROUTER2)), vec![]),
                    (Step::Bgp(vec![set(LEAF, ROUTER1)]), vec![]),
                    (
                        Step::AddOther(connected_route(COVER, 2)),
                        vec![(LEAF, ROUTER1)],
                    ),
                ],
                1,
            ),
            (
                "its own old route is deleted",
                vec![
                    (
                        Step::Bgp(vec![set(SUBNET, ROUTER3)]),
                        vec![(SUBNET, ROUTER3)],
                    ),
                    (
                        Step::Bgp(vec![set(SUBNET, ROUTER1)]),
                        vec![(SUBNET, ROUTER1)],
                    ),
                ],
                1,
            ),
            (
                "the old route of another refused one is deleted",
                vec![
                    (
                        Step::AddOther(other_route(ROUTER2_HOST, 0, ROUTER3)),
                        vec![],
                    ),
                    (
                        Step::Bgp([set_leaves(ROUTER3), vec![set(SUBNET, ROUTER3)]].concat()),
                        [leaves_via(ROUTER3), vec![(SUBNET, ROUTER3)]].concat(),
                    ),
                    (
                        Step::Bgp([set_leaves(ROUTER1), vec![set(SUBNET, ROUTER2)]].concat()),
                        leaves_via(ROUTER1),
                    ),
                ],
                5,
            ),
        ];
        let kernels = [MemoryKernel::new, MemoryKernel::with_nh_groups];
        for (name, steps, expected_failures) in cases {
            for new_kernel in kernels {
                let kernel = connect(new_kernel());
                kernel.add_other_route(connected_route("2001:db8:1::/64", 2), false);
                let (mut task, _client) = new_task_with_client(&kernel).await;
                for (idx, (step, gateways)) in steps.clone().into_iter().enumerate() {
                    match step {
                        Step::Bgp(changes) => {
                            task.handle_op(KribOp::BestRouteChange(changes)).await;
                        }
                        Step::AddOther(route) => kernel.add_other_route(route, true),
                        Step::DeleteOther(metric) => {
                            kernel.delete_other_route(net(COVER), metric, true);
                        }
                    }
                    handle_waiting(&mut task).await;
                    write_all(&mut task).await;
                    retry(&mut task).await;
                    let expected = one_gateway_each(&gateways);
                    assert_eq!(route_gateways(&kernel), expected, "{} step {}", name, idx);
                }
                let failures = task.metrics.install_failures();
                let failures: u64 = failures.iter().map(|(_, count)| count).sum();
                assert_eq!(failures, expected_failures, "{}", name);
            }
        }
    }

    #[tokio::test]
    async fn test_stats() {
        let kernel = connected_kernel();
        kernel.set_error(net("10.0.1.0/24"), Some(KernelError::Unreachable));
        kernel.set_error(net("10.0.2.0/24"), Some(KernelError::Unreachable));
        kernel.set_error(net("10.0.3.0/24"), Some(KernelError::Exists));
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![
            set("10.0.0.0/24", "192.0.2.1"),
            set("10.0.1.0/24", "192.0.2.1"),
            set("10.0.2.0/24", "192.0.2.1"),
            set("10.0.3.0/24", "192.0.2.1"),
        ]))
        .await;
        write_all(&mut task).await;

        assert_eq!(
            stats(&mut task).await,
            KribStats {
                routes_installed: 1,
                install_failures: vec![("Exists", 1), ("Unreachable", 2)],
                route_reads: vec![("Complete", 1)],
                route_repairs: 0,
            }
        );
    }

    /// Each metric has what happened since the last one, not a total.
    #[tokio::test]
    async fn test_event_metrics() {
        let count = |name: &str, dimension: Option<(&str, &str)>, value: u64| {
            let dimension = dimension.map(|(key, val)| (key.to_string(), val.to_string()));
            (name.to_string(), dimension, Value::UInt(value))
        };
        let complete = || count("KribRouteReadCount", Some(("Result", "Complete")), 1);
        let unreachable = count(
            "KribInstallFailureCount",
            Some(("Reason", "Unreachable")),
            2,
        );
        let repairs = count("KribRouteRepairCount", None, 1);
        let cases = [
            (
                INSTALL,
                vec![complete(), unreachable, complete(), repairs, complete()],
            ),
            (RouteInstall::Off, vec![]),
        ];
        for (route_install, expected) in cases {
            let kernel = connected_kernel();
            for prefix in ["10.0.1.0/24", "10.0.2.0/24"] {
                kernel.set_error(net(prefix), Some(KernelError::Unreachable));
            }
            let capture = CaptureSink::new();
            let telemetry = Telemetry::default();
            telemetry.set_sink(Some(Arc::new(capture.clone())));
            let krib_ops = UnboundedChannel::new();
            let mut task = KribTask::new(kernel.clone(), route_install, telemetry, krib_ops.rx);
            task.init().await.unwrap();
            task.handle_op(KribOp::BestRouteChange(vec![
                set("10.0.1.0/24", "192.0.2.1"),
                set("10.0.2.0/24", "192.0.2.1"),
            ]))
            .await;
            write_all(&mut task).await;

            // The first sync finds a route that we missed, the second nothing.
            kernel.add_other_route(other_route("10.254.0.0/16", 0, "192.0.2.1"), false);
            task.sync_fib().await;
            task.sync_fib().await;

            let records = capture.records().into_iter();
            let found: Vec<_> = records
                .map(|record| {
                    (
                        record.name,
                        record.dimensions.into_iter().next(),
                        record.value,
                    )
                })
                .collect();
            assert_eq!(found, expected, "{:?}", route_install);
        }
    }

    async fn stats(task: &mut KribTask<MemoryKernel>) -> KribStats {
        let (reply_tx, reply_rx) = oneshot::channel();
        task.handle_op(KribOp::Stats(reply_tx)).await;
        reply_rx.await.unwrap().unwrap()
    }

    /// Waits, then handles what is due, as `KribTask::run` does.
    async fn handle_after(task: &mut KribTask<MemoryKernel>, secs: u64) {
        advance(Duration::from_secs(secs)).await;
        handle_waiting(task).await;
        write_all(task).await;
    }

    /// Reads that skip routes lose none: neither others' route to a next hop
    /// nor ours. Events and withdraws still count. The next read is the next
    /// sync, and what is really gone goes with the first complete one.
    #[tokio::test(start_paused = true)]
    async fn test_incomplete_reads_lose_no_route() {
        let kernel = connected_kernel();
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.1"), false);
        kernel.add_other_route(other_route("10.254.0.0/16", 0, "192.0.2.1"), false);
        let mut task = new_task(&kernel).await;
        let via_nh = |prefix: &str, nh: &str| {
            KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net(prefix),
                nhs: BTreeMap::from([(Nh::Recursive(nh.parse().unwrap()), Weight::ONE)]),
                source: None,
            })
        };
        task.handle_op(KribOp::BestRouteChange(vec![
            via_nh("10.0.0.0/24", "10.255.0.1"),
            via_nh("10.0.1.0/24", "10.255.0.1"),
            via_nh("10.0.2.0/24", "10.254.0.1"),
        ]))
        .await;
        write_all(&mut task).await;
        let before = kernel.routes();
        assert_eq!(before.len(), 3);
        let writes = kernel.route_writes();

        // Every read skips these, and one is really gone.
        let gone = net("10.0.1.0/24");
        kernel.skip_in_reads(Some(vec![
            net("10.255.0.0/16"),
            net("10.254.0.0/16"),
            net("10.0.0.0/24"),
        ]));
        kernel.remove_route(&gone);
        // (seconds to wait, incomplete reads after it)
        for (secs, reads) in [(600, 1), (599, 1), (1, 2)] {
            handle_after(&mut task, secs).await;
            assert_eq!(kernel.route_writes(), writes);
            let stats = stats(&mut task).await;
            assert_eq!(stats.route_reads, [("Complete", 1), ("Incomplete", reads)]);
            assert_eq!((stats.routes_installed, stats.route_repairs), (3, 0));
        }

        // A withdraw deletes ours, and an event others' route.
        task.handle_op(KribOp::BestRouteChange(vec![remove("10.0.0.0/24")]))
            .await;
        kernel.delete_other_route(net("10.254.0.0/16"), 0, true);
        handle_after(&mut task, 0).await;
        assert_eq!(kernel.routes(), HashMap::new());

        kernel.skip_in_reads(None);
        handle_after(&mut task, 600).await;
        assert_eq!(
            kernel.routes(),
            HashMap::from([(gone, before[&gone].clone())])
        );
        let stats = stats(&mut task).await;
        assert_eq!(stats.route_reads, [("Complete", 2), ("Incomplete", 2)]);
        assert_eq!(stats.route_repairs, 1);
    }

    /// An incomplete read keeps a route it lacks next to one with the same
    /// prefix that it has.
    #[tokio::test]
    async fn test_incomplete_read_with_a_new_route() {
        let on_eth0 = connected_route("203.0.113.0/24", 2);
        let on_eth1 = connected_route("203.0.113.0/24", 3);
        let kernel = connected_kernel();
        kernel.add_other_route(on_eth1, false);
        let mut task = new_task(&kernel).await;
        kernel.add_other_route(on_eth0, false);
        kernel.skip_in_reads(Some(vec![]));
        for _ in 0..2 {
            task.sync_fib().await;
            assert_eq!(task.route_mgr.route_infos(&net("203.0.113.0/24")).len(), 2);
            assert_eq!(stats(&mut task).await.route_repairs, 1);
        }
    }

    /// Our routes from the last run that the read at startup skips are found
    /// by the next sync, before or after the protocols have sent theirs.
    #[tokio::test(start_paused = true)]
    async fn test_stale_routes_missed_at_startup() {
        for converged in [false, true] {
            let mut kernel = connected_kernel();
            let ours = ["10.0.0.0/24", "10.0.1.0/24"];
            let leftovers = ours.map(|prefix| installed(prefix, "192.0.2.1"));
            kernel.add_routes(20, &leftovers).await;
            let old_metric = installed("10.0.2.0/24", "192.0.2.1");
            kernel.add_routes(30, &[old_metric]).await;
            let skipped = [ours[0], ours[1], "10.0.2.0/24"].map(net);
            kernel.skip_in_reads(Some(skipped.to_vec()));
            let mut task = new_task(&kernel).await;
            assert_eq!(task.route_mgr.installed_count(), 0);
            if converged {
                task.handle_op(KribOp::Converged).await;
            }

            kernel.skip_in_reads(None);
            handle_after(&mut task, 600).await;
            assert_eq!(kernel.metric(&net("10.0.2.0/24")), None);
            let expected = if converged { 0 } else { 2 };
            assert_eq!(kernel.routes().len(), expected, "converged: {}", converged);

            // The one that BGP sends again stays.
            task.handle_op(KribOp::BestRouteChange(vec![set(ours[0], "192.0.2.1")]))
                .await;
            write_all(&mut task).await;
            task.handle_op(KribOp::Converged).await;
            write_all(&mut task).await;
            let expected = HashMap::from([(net(ours[0]), installed(ours[0], "192.0.2.1"))]);
            assert_eq!(kernel.routes(), expected, "converged: {}", converged);
        }
    }

    /// A route of ours that is found once BGP has converged ends up as BGP has it.
    /// BGP's is via 203.0.113.1, which only the read with the found route can
    /// resolve.
    #[tokio::test(start_paused = true)]
    async fn test_routes_found_after_convergence() {
        let prefix = "10.0.0.0/24";
        let bgp_route = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: net(prefix),
            nhs: BTreeMap::from([(Nh::Recursive("203.0.113.1".parse().unwrap()), Weight::ONE)]),
            source: None,
        });
        let resolved = installed(prefix, "192.0.2.1");
        // (name, gateway of the found route, BGP's route, route in the end)
        let cases = [
            ("same", "192.0.2.1", Some(&bgp_route), Some(&resolved)),
            ("different", "192.0.2.2", Some(&bgp_route), Some(&resolved)),
            ("not in BGP", "192.0.2.1", None, None),
        ];
        for (name, gateway, bgp_route, expected) in cases {
            let kernel = connected_kernel();
            let mut task = new_task(&kernel).await;
            let changes = bgp_route.into_iter().cloned().collect();
            task.handle_op(KribOp::BestRouteChange(changes)).await;
            task.handle_op(KribOp::Converged).await;
            assert!(kernel.routes().is_empty(), "{}", name);

            kernel
                .clone()
                .add_routes(20, &[installed(prefix, gateway)])
                .await;
            let covering = other_route("203.0.113.0/24", 0, "192.0.2.1");
            kernel.add_other_route(covering, false);
            handle_after(&mut task, 600).await;
            assert_eq!(kernel.routes().get(&net(prefix)), expected, "{}", name);
            // The found route and the one to 203.0.113.0/24.
            assert_eq!(stats(&mut task).await.route_repairs, 2, "{}", name);
        }
    }

    /// The running task syncs the routes by itself, as often as it is told.
    #[tokio::test(start_paused = true)]
    async fn test_fib_sync_interval() {
        let secs = |secs| Some(Duration::from_secs(secs));
        let reads = |krib: KribClient| async move {
            let stats = krib.stats().await.unwrap();
            stats
                .route_reads
                .iter()
                .map(|(_, count)| count)
                .sum::<u64>()
        };
        let kernel = connected_kernel();
        let (task, krib) = new_task_with_client(&kernel).await;
        tokio::spawn(task.run());
        // (new interval, seconds to wait, reads after it)
        let steps = [
            (None, 599, 1),
            (None, 2, 2),
            (Some(None), 100_000, 2),
            // The last read was long ago.
            (Some(secs(60)), 1, 3),
            (None, 60, 4),
            (Some(secs(100)), 98, 4),
            (None, 10, 5),
        ];
        for (idx, (interval, wait, expected)) in steps.into_iter().enumerate() {
            if let Some(interval) = interval {
                krib.set_fib_sync_interval(interval);
            }
            sleep(Duration::from_secs(wait)).await;
            assert_eq!(reads(krib.clone()).await, expected, "step {}", idx);
        }
    }

    /// The running task retries after 1, 2, 4, 8, 16 and then every 32 seconds.
    /// Other changes don't wait for that.
    #[tokio::test(start_paused = true)]
    async fn test_retry_backoff() {
        let prefix = net("10.0.0.0/24");
        // (seconds until the kernel accepts the route, when it is installed)
        let cases = [(0, 1), (2, 3), (30, 31), (32, 63), (64, 95)];
        for new_kernel in [MemoryKernel::new, MemoryKernel::with_nh_groups] {
            let kernel = connect(new_kernel());
            let (task, krib) = new_task_with_client(&kernel).await;
            tokio::spawn(task.run());
            for (accepted, installed) in cases {
                let context = format!("accepted after {}s", accepted);
                let start = Instant::now();
                let at = |secs: u64, millis| {
                    sleep_until(start + Duration::from_millis(secs * 1000 + millis))
                };
                kernel.set_error(prefix, Some(KernelError::Unreachable));
                krib.tx
                    .send(KribOp::BestRouteChange(vec![set(
                        "10.0.0.0/24",
                        "192.0.2.1",
                    )]))
                    .unwrap();
                at(accepted, 500).await;
                kernel.set_error(prefix, None);
                krib.tx
                    .send(KribOp::BestRouteChange(vec![set(
                        "10.0.1.0/24",
                        "192.0.2.1",
                    )]))
                    .unwrap();
                at(installed - 1, 900).await;
                assert!(!kernel.routes().contains_key(&prefix), "{}", context);
                assert!(
                    kernel.routes().contains_key(&net("10.0.1.0/24")),
                    "{}",
                    context
                );
                at(installed, 100).await;
                assert!(kernel.routes().contains_key(&prefix), "{}", context);

                krib.tx
                    .send(KribOp::BestRouteChange(vec![
                        remove("10.0.0.0/24"),
                        remove("10.0.1.0/24"),
                    ]))
                    .unwrap();
                at(installed, 200).await;
                assert!(kernel.routes().is_empty(), "{}", context);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_failed_delete_is_retried() {
        let prefix = net("10.0.0.0/24");
        let kernel = connected_kernel();
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        write_all(&mut task).await;

        kernel.set_error(prefix, Some(KernelError::Permission));
        task.handle_op(KribOp::BestRouteChange(vec![remove("10.0.0.0/24")]))
            .await;
        write_all(&mut task).await;
        assert!(kernel.routes().contains_key(&prefix));
        assert!(task.next_retry().is_some());

        kernel.set_error(prefix, None);
        retry(&mut task).await;
        assert!(kernel.routes().is_empty());
        assert!(task.next_retry().is_none());
    }

    #[tokio::test]
    async fn test_coalesced_flap_writes_last_route() {
        let kernel = connected_kernel();
        let mut task = new_task(&kernel).await;
        for batch in [
            vec![set("10.0.0.0/24", "192.0.2.1")],
            vec![remove("10.0.0.0/24")],
            vec![set("10.0.0.0/24", "192.0.2.2")],
        ] {
            task.handle_op(KribOp::BestRouteChange(batch)).await;
        }
        // The failed write shows which route reached the kernel.
        kernel.set_error(net("10.0.0.0/24"), Some(KernelError::Io(libc::EIO)));
        write_all(&mut task).await;
        assert_eq!(
            install_result(&task, &net("10.0.0.0/24")),
            Err(KernelError::Io(libc::EIO))
        );
        assert!(!task.route_mgr.needs_writing());
    }

    #[tokio::test]
    async fn test_remove_protocol_deletes_its_routes() {
        let kernel = connected_kernel();
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![
            set("10.0.0.0/24", "192.0.2.1"),
            set("10.0.1.0/24", "192.0.2.1"),
        ]))
        .await;
        write_all(&mut task).await;
        assert_eq!(kernel.routes().len(), 2);

        task.handle_op(KribOp::RemoveProtocol(RouteProtocol::Bgp))
            .await;
        write_all(&mut task).await;
        assert!(kernel.routes().is_empty());
    }

    #[tokio::test]
    async fn test_start_and_shutdown_clean_the_kernel() {
        let mut kernel = connected_kernel();
        let leftover = installed("10.9.0.0/24", "192.0.2.9");
        assert_eq!(kernel.add_routes(30, &[leftover]).await, vec![Ok(())]);

        let krib = start(kernel.clone(), INSTALL, Telemetry::default())
            .await
            .unwrap();
        assert!(kernel.routes().is_empty());
        krib.shutdown().await;

        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![set(
            "10.0.0.0/24",
            "192.0.2.1",
        )]))
        .await;
        write_all(&mut task).await;
        assert_eq!(kernel.metric(&net("10.0.0.0/24")), Some(20));
        task.clean_up().await;
        assert!(kernel.routes().is_empty());
    }

    /// After a crash, routes that BGP sends again stay as they are, with and
    /// without next hop groups.
    #[tokio::test]
    async fn test_routes_are_kept_after_a_crash() {
        let kernels = [
            ("plain", connect(MemoryKernel::new())),
            ("groups", connect(MemoryKernel::with_nh_groups())),
        ];
        for (name, kernel) in kernels {
            let mut task = new_task(&kernel).await;
            let before = vec![
                set("20.0.0.0/24", "192.0.2.1"),
                set("20.0.1.0/24", "192.0.2.1"),
                set("20.0.2.0/24", "192.0.2.2"),
                set("20.0.3.0/24", "192.0.2.3"),
            ];
            task.handle_op(KribOp::BestRouteChange(before)).await;
            write_all(&mut task).await;
            let installed = kernel.routes();
            let writes = kernel.route_writes();
            drop(task);

            let mut task = new_task(&kernel).await;
            write_all(&mut task).await;
            assert_eq!(kernel.routes(), installed, "{}: started", name);
            assert_eq!(task.route_mgr.installed_count(), 4, "{}", name);

            // The first is the same, the second has another gateway. The kernel
            // loses the third. The last one never comes back.
            let after = vec![
                set("20.0.0.0/24", "192.0.2.1"),
                set("20.0.1.0/24", "192.0.2.4"),
                set("20.0.2.0/24", "192.0.2.2"),
            ];
            kernel.remove_route(&net("20.0.2.0/24"));
            task.sync_fib().await;
            task.handle_op(KribOp::BestRouteChange(after)).await;
            write_all(&mut task).await;
            assert_eq!(kernel.route_writes() - writes, 2, "{}", name);
            let first = net("20.0.0.0/24");
            assert_eq!(kernel.routes()[&first], installed[&first], "{}", name);
            let gateways = |routes: &[(&str, &str)]| -> BTreeMap<String, Vec<String>> {
                let routes = routes.iter();
                routes
                    .map(|(prefix, gateway)| (prefix.to_string(), vec![gateway.to_string()]))
                    .collect()
            };
            let mut expected = gateways(&[
                ("20.0.0.0/24", "192.0.2.1"),
                ("20.0.1.0/24", "192.0.2.4"),
                ("20.0.2.0/24", "192.0.2.2"),
                ("20.0.3.0/24", "192.0.2.3"),
            ]);
            assert_eq!(route_gateways(&kernel), expected, "{}: relearned", name);

            task.delete_stale();
            write_all(&mut task).await;
            expected.remove("20.0.3.0/24");
            assert_eq!(route_gateways(&kernel), expected, "{}: converged", name);
            assert_eq!(kernel.route_writes() - writes, 2, "{}", name);
            if name == "groups" {
                assert_eq!(kernel.nh_groups().len(), 3);
                assert_eq!(kernel.nh_gateways().len(), 3);
            }
        }
    }

    /// Next hops resolve through a stale route while no protocol has one for its
    /// prefix, until it is deleted.
    #[tokio::test]
    async fn test_nhs_resolve_through_stale_routes() {
        let nh = Nh::Recursive("10.255.0.5".parse().unwrap());
        let via_nh = |prefix: &str| {
            KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net(prefix),
                nhs: BTreeMap::from([(nh, Weight::ONE)]),
                source: None,
            })
        };
        let is_reachable = |task: &mut KribTask<MemoryKernel>| {
            let updates = task.route_mgr.track_nhs(&[nh]);
            matches!(updates[0].state, NhState::Reachable { .. })
        };
        let to_nh = || set("10.255.0.0/24", "192.0.2.1");
        let remove = KribChange::Remove(RouteProtocol::Bgp, net("10.255.0.0/24"));
        // (name, changes for the route to the next hop, whether the next hop is
        // reachable after each, whether the routes stay in the end)
        let cases = [
            ("sent again", vec![(to_nh(), true)], true),
            ("not sent again", vec![], false),
            // It can't be reached through itself. Then the stale route is used
            // again: the kernel still has it.
            (
                "sent with itself as next hop, then removed",
                vec![(via_nh("10.255.0.0/24"), false), (remove, true)],
                false,
            ),
        ];
        for (name, changes, stay) in cases {
            for kernel in [MemoryKernel::new(), MemoryKernel::with_nh_groups()] {
                let kernel = connect(kernel);
                let mut task = new_task(&kernel).await;
                let before = vec![to_nh(), via_nh("20.0.0.0/24")];
                task.handle_op(KribOp::BestRouteChange(before)).await;
                write_all(&mut task).await;
                let installed = kernel.routes();
                assert_eq!(installed.len(), 2, "{}", name);
                let writes = kernel.route_writes();
                drop(task);

                let mut task = new_task(&kernel).await;
                assert!(is_reachable(&mut task), "{}: started", name);
                let ifaces = task.route_mgr.ifaces().clone();
                task.route_mgr.replace_ifaces(IfaceTable::default());
                assert!(!is_reachable(&mut task), "{}: interface down", name);
                task.route_mgr.replace_ifaces(ifaces);
                assert!(is_reachable(&mut task), "{}: interface up", name);

                task.handle_op(KribOp::BestRouteChange(vec![via_nh("20.0.0.0/24")]))
                    .await;
                write_all(&mut task).await;
                for (change, reachable) in changes.clone() {
                    task.handle_op(KribOp::BestRouteChange(vec![change])).await;
                    write_all(&mut task).await;
                    assert_eq!(is_reachable(&mut task), reachable, "{}", name);
                }
                task.delete_stale();
                write_all(&mut task).await;
                assert_eq!(is_reachable(&mut task), stay, "{}: converged", name);
                if stay {
                    assert_eq!(kernel.routes(), installed, "{}", name);
                    assert_eq!(kernel.route_writes(), writes, "{}", name);
                } else {
                    assert!(kernel.routes().is_empty(), "{}", name);
                }
            }
        }
    }

    /// While stale routes may use a group, it isn't replaced.
    #[tokio::test]
    async fn test_stale_routes_keep_their_gateway() {
        let kernel = connect(MemoryKernel::with_nh_groups());
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.1"), false);
        let via_igp = |prefix: &str| {
            KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net(prefix),
                nhs: BTreeMap::from([(Nh::Recursive("10.255.0.1".parse().unwrap()), Weight::ONE)]),
                source: None,
            })
        };
        let mut task = new_task(&kernel).await;
        let before = vec![via_igp("20.0.0.0/24"), set("20.0.1.0/24", "192.0.2.1")];
        task.handle_op(KribOp::BestRouteChange(before)).await;
        write_all(&mut task).await;
        assert_eq!(kernel.nh_groups().len(), 1);
        drop(task);

        let (mut task, _client) = new_task_with_client(&kernel).await;
        task.handle_op(KribOp::BestRouteChange(vec![via_igp("20.0.0.0/24")]))
            .await;
        write_all(&mut task).await;
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.2"), true);
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        let routes = kernel_gateways(&kernel);
        assert_eq!(routes["20.0.0.0/24"], ["192.0.2.2"]);
        assert_eq!(routes["20.0.1.0/24"], ["192.0.2.1"]);

        // The kernel deletes the stale route's group, and the route with it.
        kernel.remove_gateway("192.0.2.1".parse().unwrap());
        kernel.nh_groups_changed();
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        assert_eq!(task.route_mgr.installed_count(), 1);
        task.delete_stale();
        write_all(&mut task).await;
        assert_eq!(kernel.routes().len(), 1);
        assert_eq!(kernel.nh_groups().len(), 1);
    }

    /// Someone points a stale route to another group of ours. The group it had
    /// is deleted once we converge.
    #[tokio::test]
    async fn test_stale_route_changes_group() {
        let mut kernel = connect(MemoryKernel::with_nh_groups());
        let mut task = new_task(&kernel).await;
        let before = vec![
            set("20.0.0.0/24", "192.0.2.1"),
            set("20.0.1.0/24", "192.0.2.2"),
        ];
        task.handle_op(KribOp::BestRouteChange(before)).await;
        write_all(&mut task).await;
        assert_eq!(kernel.nh_groups().len(), 2);
        let nhs = kernel.routes()[&net("20.0.1.0/24")].nhs.clone();
        drop(task);

        let mut task = new_task(&kernel).await;
        let prefix = net("20.0.0.0/24");
        let changed = IntendedRoute {
            prefix,
            nhs,
            source: None,
        };
        assert_eq!(kernel.add_routes(20, &[changed]).await, vec![Ok(())]);
        task.sync_fib().await;
        let writes = kernel.route_writes();
        let after = vec![
            set("20.0.0.0/24", "192.0.2.2"),
            set("20.0.1.0/24", "192.0.2.2"),
        ];
        task.handle_op(KribOp::BestRouteChange(after)).await;
        write_all(&mut task).await;
        task.delete_stale();
        write_all(&mut task).await;
        assert_eq!(kernel.route_writes(), writes);
        assert_eq!(kernel.routes().len(), 2);
        assert_eq!(kernel.nh_groups().len(), 1);
    }

    /// Our IPv4 and IPv6 routes: the source address of each in the kernel, None
    /// if it isn't there, and its state.
    fn sources(
        kernel: &MemoryKernel,
        task: &KribTask<MemoryKernel>,
    ) -> [(Option<Option<IpAddr>>, RouteState); 2] {
        ["10.0.0.0/24", "2001:db8:1::/48"].map(|prefix| {
            let source = kernel.routes().get(&net(prefix)).map(|route| route.source);
            let infos = task.route_mgr.route_infos(&net(prefix));
            (source, infos[0].state.clone())
        })
    }

    #[tokio::test]
    async fn test_source_addrs() {
        let ipv4: IpAddr = "172.23.211.1".parse().unwrap();
        let ipv6: IpAddr = "fd00::1".parse().unwrap();
        let source_addrs = SourceAddrs {
            ipv4: Some("172.23.211.1".parse().unwrap()),
            ipv6: Some("fd00::1".parse().unwrap()),
        };
        let with_addrs = || vec![iface(2, "eth0", &["192.0.2.10", "172.23.211.1", "fd00::1"])];
        let without_addrs = || vec![iface(2, "eth0", &["192.0.2.10"])];
        let refused = (None, RouteState::Failed(KernelError::NoSourceAddress));
        let installed = |source| (Some(source), RouteState::Installed);

        for (name, kernel) in [
            ("groups", MemoryKernel::with_nh_groups()),
            ("no groups", MemoryKernel::new()),
        ] {
            let kernel = connect(kernel);
            let mut task = new_task(&kernel).await;
            let routes = ["10.0.0.0/24", "2001:db8:1::/48"].map(|prefix| {
                KribChange::Set(ProtocolRoute {
                    nhs: BTreeMap::from([(link_local(2), Weight::ONE)]),
                    ..route(prefix, "192.0.2.1")
                })
            });
            task.handle_op(KribOp::BestRouteChange(routes.to_vec()))
                .await;
            write_all(&mut task).await;
            let expected = [installed(None), installed(None)];
            assert_eq!(sources(&kernel, &task), expected, "{}: not set", name);

            task.handle_op(KribOp::SetSourceAddrs(source_addrs)).await;
            write_all(&mut task).await;
            let expected = [refused.clone(), refused.clone()];
            assert_eq!(sources(&kernel, &task), expected, "{}: missing", name);

            kernel.set_ifaces(with_addrs());
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            let all_installed = [installed(Some(ipv4)), installed(Some(ipv6))];
            assert_eq!(sources(&kernel, &task), all_installed, "{}: added", name);

            // The kernel deletes only IPv4 routes, and clears the source of IPv6
            // ones without a group.
            kernel.set_ifaces(without_addrs());
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            let ipv6_route = match task.route_mgr.nh_mode() {
                NhMode::Group => installed(Some(ipv6)),
                NhMode::Inline => refused.clone(),
            };
            let expected = [refused.clone(), ipv6_route];
            assert_eq!(sources(&kernel, &task), expected, "{}: removed", name);

            kernel.set_ifaces(with_addrs());
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            assert_eq!(sources(&kernel, &task), all_installed, "{}: back", name);

            // Removed and added at once, the interfaces look the same.
            kernel.set_ifaces(without_addrs());
            kernel.set_ifaces(with_addrs());
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            assert_eq!(sources(&kernel, &task), all_installed, "{}: bounced", name);

            let ipv6_only = SourceAddrs {
                ipv4: None,
                ..source_addrs
            };
            let writes = kernel.route_writes();
            task.handle_op(KribOp::SetSourceAddrs(ipv6_only)).await;
            write_all(&mut task).await;
            let expected = [installed(None), installed(Some(ipv6))];
            assert_eq!(sources(&kernel, &task), expected, "{}: unset", name);
            assert_eq!(kernel.route_writes(), writes + 1, "{}: unset", name);
        }
    }

    /// Two routes: one has the default source address, the other its own.
    #[tokio::test]
    async fn test_route_with_own_source_addr() {
        let own: IpAddr = "172.23.211.1".parse().unwrap();
        let defaults = |addr: &str| SourceAddrs {
            ipv4: Some(addr.parse().unwrap()),
            ipv6: None,
        };
        let set_own = |source| {
            let route = route("10.0.1.0/24", "192.0.2.1");
            KribOp::BestRouteChange(vec![KribChange::Set(ProtocolRoute { source, ..route })])
        };
        let with_own = || {
            vec![iface(
                2,
                "eth0",
                &["192.0.2.10", "192.0.2.11", "172.23.211.1"],
            )]
        };
        let without_own = || vec![iface(2, "eth0", &["192.0.2.10", "192.0.2.11"])];
        let events = |kernel: &MemoryKernel, step: &str| match step {
            "own removed" => kernel.set_ifaces(without_own()),
            "own back" => kernel.set_ifaces(with_own()),
            // The interfaces look the same.
            "own removed and added at once" => {
                kernel.set_ifaces(without_own());
                kernel.set_ifaces(with_own());
            }
            _ => {}
        };
        // (step, op, source address of each route in the kernel, routes written)
        let steps = [
            (
                "both sent",
                Some(set_own(Some(own))),
                ["192.0.2.10", "172.23.211.1"],
                2,
            ),
            ("own removed", None, ["192.0.2.10", "failed"], 0),
            ("own back", None, ["192.0.2.10", "172.23.211.1"], 1),
            (
                "own removed and added at once",
                None,
                ["192.0.2.10", "172.23.211.1"],
                1,
            ),
            (
                "default changed",
                Some(KribOp::SetSourceAddrs(defaults("192.0.2.11"))),
                ["192.0.2.11", "172.23.211.1"],
                1,
            ),
            (
                "own sent again",
                Some(set_own(Some(own))),
                ["192.0.2.11", "172.23.211.1"],
                0,
            ),
            (
                "own changed",
                Some(set_own(Some("192.0.2.10".parse().unwrap()))),
                ["192.0.2.11", "192.0.2.10"],
                1,
            ),
            (
                "own unset",
                Some(set_own(None)),
                ["192.0.2.11", "192.0.2.11"],
                1,
            ),
        ];
        let kernel = connect(MemoryKernel::with_nh_groups());
        kernel.set_ifaces(with_own());
        let mut task = new_task(&kernel).await;
        task.handle_op(KribOp::SetSourceAddrs(defaults("192.0.2.10")))
            .await;
        let default_route = set("10.0.0.0/24", "192.0.2.1");
        task.handle_op(KribOp::BestRouteChange(vec![default_route]))
            .await;
        for (step, op, expected, writes) in steps {
            let before = kernel.route_writes();
            if let Some(op) = op {
                task.handle_op(op).await;
            }
            events(&kernel, step);
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            let sources = ["10.0.0.0/24", "10.0.1.0/24"].map(|prefix| {
                match task.route_mgr.install_err(&net(prefix)) {
                    Some(KernelError::NoSourceAddress) => "failed".to_string(),
                    _ => kernel.routes()[&net(prefix)].source.unwrap().to_string(),
                }
            });
            assert_eq!(sources, expected, "{}", step);
            assert_eq!(kernel.route_writes() - before, writes, "{}", step);
        }
    }

    /// The source address of a route from before a restart is removed and added
    /// at once, before BGP sends the route again.
    #[tokio::test]
    async fn test_stale_route_loses_source_addr() {
        let ifaces = |addrs: &[&str]| vec![iface(2, "eth0", addrs)];
        let mut kernel = connected_kernel();
        kernel.set_ifaces(ifaces(&["192.0.2.10", "172.23.211.1"]));
        let source = Some("172.23.211.1".parse().unwrap());
        let in_kernel = IntendedRoute {
            source,
            ..installed("10.0.0.0/24", "192.0.2.1")
        };
        assert_eq!(
            kernel.add_routes(20, slice::from_ref(&in_kernel)).await,
            vec![Ok(())]
        );

        let mut task = new_task(&kernel).await;
        kernel.set_ifaces(ifaces(&["192.0.2.10"]));
        kernel.set_ifaces(ifaces(&["192.0.2.10", "172.23.211.1"]));
        handle_waiting(&mut task).await;
        let route = ProtocolRoute {
            source,
            ..route("10.0.0.0/24", "192.0.2.1")
        };
        task.handle_op(KribOp::BestRouteChange(vec![KribChange::Set(route)]))
            .await;
        write_all(&mut task).await;
        assert_eq!(kernel.routes()[&net("10.0.0.0/24")], in_kernel);
    }

    /// The kernel refuses an IPv6 source address until it knows that nobody else
    /// has it. The interfaces look the same before and after.
    #[tokio::test(start_paused = true)]
    async fn test_source_addr_becomes_usable() {
        let kernel = connected_kernel();
        let mut task = new_task(&kernel).await;
        let source_addrs = SourceAddrs {
            ipv4: Some("192.0.2.10".parse().unwrap()),
            ipv6: None,
        };
        task.handle_op(KribOp::SetSourceAddrs(source_addrs)).await;
        let prefix = net("10.0.0.0/24");
        let err = KernelError::Io(libc::EINVAL);
        kernel.set_error(prefix, Some(err.clone()));
        let routes = vec![set("10.0.0.0/24", "192.0.2.1")];
        task.handle_op(KribOp::BestRouteChange(routes)).await;
        write_all(&mut task).await;
        assert_eq!(install_result(&task, &prefix), Err(err));

        kernel.set_error(prefix, None);
        // (address that became usable, whether the route is installed then)
        for (addr, installed) in [("192.0.2.11", false), ("192.0.2.10", true)] {
            kernel.addr_usable(addr.parse().unwrap());
            handle_waiting(&mut task).await;
            write_all(&mut task).await;
            assert_eq!(kernel.routes().len(), usize::from(installed), "{}", addr);
        }
    }

    /// After a restart, only routes with another source address are written.
    #[tokio::test]
    async fn test_source_addr_changed_before_restart() {
        let source = |addr: &str| SourceAddrs {
            ipv4: Some(addr.parse().unwrap()),
            ipv6: None,
        };
        // (source address after the restart, routes written then)
        for (addr, writes) in [("192.0.2.10", 0), ("192.0.2.11", 1)] {
            let kernel = connect(MemoryKernel::with_nh_groups());
            kernel.set_ifaces(vec![iface(2, "eth0", &["192.0.2.10", "192.0.2.11"])]);
            for (addr, writes) in [("192.0.2.10", 1), (addr, writes)] {
                let before = kernel.route_writes();
                let install = RouteInstall::On {
                    metric: 20,
                    retain_fib: true,
                    fib_sync_interval: None,
                    source_addrs: source(addr),
                };
                let (mut task, _) = super::new_task(kernel.clone(), install, Telemetry::default())
                    .await
                    .unwrap();
                let routes = vec![set("10.0.0.0/24", "192.0.2.1")];
                task.handle_op(KribOp::BestRouteChange(routes)).await;
                task.handle_op(KribOp::Converged).await;
                write_all(&mut task).await;
                assert_eq!(kernel.route_writes() - before, writes, "{}", addr);
                let in_kernel = kernel.routes()[&net("10.0.0.0/24")].source;
                assert_eq!(in_kernel, Some(addr.parse().unwrap()));
            }
        }
    }

    #[tokio::test]
    async fn test_retain_fib() {
        // (retain the FIB at start, changed to, stopped by an op or because
        // every client is gone)
        let cases = [
            (true, None, true),
            (true, None, false),
            (false, None, true),
            (false, None, false),
            (true, Some(false), true),
            (false, Some(true), true),
        ];
        for (retain_fib, change, by_op) in cases {
            let kernel = connect(MemoryKernel::with_nh_groups());
            let krib_ops = UnboundedChannel::new();
            let route_install = RouteInstall::On {
                metric: 20,
                retain_fib,
                fib_sync_interval: None,
                source_addrs: SourceAddrs::default(),
            };
            let mut task = KribTask::new(
                kernel.clone(),
                route_install,
                Telemetry::default(),
                krib_ops.rx,
            );
            task.init().await.unwrap();
            let route = vec![set("10.0.0.0/24", "192.0.2.1")];
            task.handle_op(KribOp::BestRouteChange(route)).await;
            write_all(&mut task).await;
            assert_eq!((kernel.routes().len(), kernel.nh_groups().len()), (1, 1));

            if let Some(change) = change {
                krib_ops.tx.send(KribOp::SetRetainFib(change)).unwrap();
            }
            if by_op {
                let (reply_tx, _reply_rx) = oneshot::channel();
                krib_ops.tx.send(KribOp::Shutdown(reply_tx)).unwrap();
            }
            drop(krib_ops.tx);
            task.run().await;
            let left = usize::from(change.unwrap_or(retain_fib));
            assert_eq!(
                (kernel.routes().len(), kernel.nh_groups().len()),
                (left, left),
                "retain {}, change {:?}, op {}",
                retain_fib,
                change,
                by_op
            );
        }
    }

    #[tokio::test]
    async fn test_stale_routes_are_deleted_once_converged() {
        let mut kernel = connected_kernel();
        let krib = start(kernel.clone(), INSTALL, Telemetry::default())
            .await
            .unwrap();
        assert_eq!(krib.stale_families().await, Some(RouteFamilies::default()));
        krib.shutdown().await;

        let leftover = installed("10.9.0.0/24", "192.0.2.9");
        assert_eq!(kernel.add_routes(20, &[leftover]).await, vec![Ok(())]);
        let krib = start(kernel.clone(), INSTALL, Telemetry::default())
            .await
            .unwrap();
        let ipv4 = RouteFamilies {
            ipv4: true,
            ipv6: false,
        };
        assert_eq!(krib.stale_families().await, Some(ipv4));
        assert_eq!(krib.stats().await.unwrap().routes_installed, 1);

        krib.converged();
        let deleted = async {
            while !kernel.routes().is_empty() {
                tokio::task::yield_now().await;
            }
        };
        assert!(timeout(Duration::from_secs(10), deleted).await.is_ok());
        assert!(krib.is_connected());
    }

    #[tokio::test]
    async fn test_start_fails_without_permission() {
        let mut kernel = connected_kernel();
        let leftover = installed("10.9.0.0/24", "192.0.2.9");
        assert_eq!(kernel.add_routes(30, &[leftover]).await, vec![Ok(())]);
        kernel.set_error(net("10.9.0.0/24"), Some(KernelError::Permission));

        let result = start(kernel, INSTALL, Telemetry::default()).await;
        assert!(matches!(result, Err(KernelError::Permission)));
    }

    #[tokio::test]
    async fn test_second_start_leaves_routes_alone() {
        let mut kernel = MemoryKernel::new();
        let krib = start(kernel.clone(), INSTALL, Telemetry::default())
            .await
            .unwrap();
        let route = installed("10.0.0.0/24", "192.0.2.1");
        assert_eq!(kernel.add_routes(20, &[route]).await, vec![Ok(())]);

        // Our routes at another metric are deleted at startup.
        let other_metric = RouteInstall::On {
            metric: 30,
            retain_fib: false,
            fib_sync_interval: None,
            source_addrs: SourceAddrs::default(),
        };
        let second = start(kernel.clone(), other_metric, Telemetry::default()).await;
        assert!(matches!(second, Err(KernelError::InUse)));
        assert_eq!(kernel.routes().len(), 1);

        krib.shutdown().await;
        assert!(start(kernel, INSTALL, Telemetry::default()).await.is_ok());
    }

    #[tokio::test]
    async fn test_without_table_leaves_the_kernel_alone() {
        let mut kernel = connected_kernel();
        let leftover = installed("10.9.0.0/24", "192.0.2.9");
        assert_eq!(
            kernel.add_routes(20, slice::from_ref(&leftover)).await,
            vec![Ok(())]
        );

        let krib = start(kernel.clone(), RouteInstall::Off, Telemetry::default())
            .await
            .unwrap();
        krib.update(vec![set("10.0.0.0/24", "192.0.2.1")]);
        assert_eq!(krib.stats().await, None);
        krib.shutdown().await;
        assert_eq!(
            kernel.routes(),
            HashMap::from([(leftover.prefix, leftover)])
        );
    }

    #[tokio::test]
    async fn test_nh_states_are_sent() {
        let kernel = connected_kernel();
        let krib = start(kernel.clone(), INSTALL, Telemetry::default())
            .await
            .unwrap();
        let mut events_rx = krib.watch();
        let nh = Nh::Recursive("10.255.0.1".parse().unwrap());
        let update = |state| KribEvent::NhUpdates(vec![NhUpdate { nh, state }]);
        let igp_route = other_route("10.255.0.0/16", 5, "192.0.2.9");
        let reachable = NhState::Reachable {
            metric: 5,
            lookups: vec![RouteLookup {
                addr: "10.255.0.1".parse().unwrap(),
                prefix: igp_route.prefix,
                metric: 5,
            }],
        };

        // Tracking it again sends its state again.
        for _ in 0..2 {
            krib.track_nhs(vec![nh]);
            assert_eq!(events_rx.recv().await, Some(update(NhState::Unreachable)));
        }
        kernel.add_other_route(igp_route.clone(), true);
        assert_eq!(events_rx.recv().await, Some(update(reachable.clone())));
        kernel.delete_other_route(igp_route.prefix, igp_route.metric, true);

        // It changes while untracked, with an old state not read yet: the last
        // one sent is right.
        krib.untrack_nhs(vec![nh]);
        kernel.add_other_route(igp_route, true);
        krib.track_nhs(vec![nh]);
        krib.shutdown().await;
        let mut last = None;
        while let Some(event) = events_rx.recv().await {
            last = Some(event);
        }
        assert_eq!(last, Some(update(reachable)));
    }

    #[tokio::test]
    async fn test_iface_lookup() {
        let kernel = connected_kernel();
        kernel.set_ifaces(vec![
            iface(1, "lo", &["127.0.0.1"]),
            iface(2, "eth0", &["10.0.0.1", "fe80::1"]),
            iface(3, "wg0", &["172.20.0.1", "fd00::1"]),
            iface(4, "wg1", &["172.20.0.1", "fd00::1"]),
            iface(5, "wg2", &["172.20.0.1", "fd00::1"]),
        ]);
        for (prefix, ifindex) in [
            ("10.0.0.0/24", 2),
            ("172.20.0.20/32", 3),
            ("172.20.0.30/32", 4),
            ("fd00::40/128", 5),
        ] {
            kernel.add_other_route(connected_route(prefix, ifindex), false);
        }
        let blackhole = ObservedRoute {
            kind: ObservedRouteKind::Blackhole,
            nhs: Vec::new(),
            ..connected_route("172.20.0.60/32", 2)
        };
        kernel.add_other_route(blackhole, false);
        let krib = start(kernel.clone(), RouteInstall::Off, Telemetry::default())
            .await
            .unwrap();

        let by_name = [("eth0", Some(2)), ("eth1", None)];
        for (name, expected) in by_name {
            let found = krib.iface(name).await.map(|iface| iface.index.get());
            assert_eq!(found, expected, "{}", name);
        }
        // The interface of the session, and the one for our next hops.
        let lookup = |local_addr: &str, peer_addr: &str| {
            let krib = krib.clone();
            let addrs = SessionAddrs {
                local: local_addr.parse().unwrap(),
                peer: peer_addr.parse().unwrap(),
            };
            async move {
                let session_iface = krib.get_session_iface(addrs).await;
                let nh_iface = krib.get_nh_iface(addrs).await;
                [session_iface, nh_iface].map(|found| found.map(|iface| iface.index.get()))
            }
        };
        // (our address, peer, expected)
        let cases = [
            ("127.0.0.1", "127.0.0.2", [Some(1), Some(1)]),
            ("10.0.0.9", "10.0.0.2", [None, None]),
            // On one interface: with no route, a blackhole or a route that uses it.
            ("10.0.0.1", "172.20.0.50", [Some(2), Some(2)]),
            ("10.0.0.1", "172.20.0.60", [Some(2), Some(2)]),
            ("10.0.0.1", "10.0.0.2", [Some(2), Some(2)]),
            // The route uses wg0, which doesn't have the address.
            ("10.0.0.1", "172.20.0.20", [None, Some(2)]),
            // On three tunnels: the one the peer is on.
            ("172.20.0.1", "172.20.0.20", [Some(3), Some(3)]),
            ("172.20.0.1", "172.20.0.30", [Some(4), Some(4)]),
            ("fd00::1", "fd00::40", [Some(5), Some(5)]),
            // The route uses eth0, which doesn't have the address.
            ("172.20.0.1", "192.0.2.1", [None, Some(3)]),
            // No route, or a blackhole.
            ("172.20.0.1", "172.20.0.50", [None, None]),
            ("172.20.0.1", "172.20.0.60", [None, None]),
        ];
        for (local_addr, peer_addr, expected) in cases {
            let found = lookup(local_addr, peer_addr).await;
            assert_eq!(found, expected, "{} to {}", local_addr, peer_addr);
        }

        // A default route doesn't count, also not on one with our address.
        for ifindex in [2, 4] {
            kernel.add_other_route(connected_route("0.0.0.0/0", ifindex), true);
            let found = lookup("172.20.0.1", "172.20.0.50").await;
            assert_eq!(found, [None, None], "default route on {}", ifindex);
            let found = lookup("10.0.0.1", "172.20.0.50").await;
            assert_eq!(
                found,
                [Some(2), Some(2)],
                "one interface, default route on {}",
                ifindex
            );
        }

        // The kernel tells us about a new route to a peer.
        kernel.add_other_route(connected_route("172.20.0.50/32", 5), true);
        let found = lookup("172.20.0.1", "172.20.0.50").await;
        assert_eq!(found, [Some(5), Some(5)]);

        // A change is read again before the next lookup.
        kernel.set_ifaces(vec![iface(3, "eth0", &["10.0.0.2"])]);
        assert_eq!(
            krib.iface("eth0").await,
            Some(iface(3, "eth0", &["10.0.0.2"]))
        );

        let disconnected = KribClient::disconnected();
        assert!(!disconnected.is_connected());
        assert_eq!(disconnected.iface("eth0").await, None);
    }

    /// The writes come one kind at a time, in the order the kernel needs them.
    #[tokio::test]
    async fn test_take_writes() {
        // (kernel, writes for a new route, writes once it is removed)
        let cases = [
            (
                MemoryKernel::with_nh_groups(),
                vec!["groups", "routes"],
                vec!["routes", "delete groups"],
            ),
            (MemoryKernel::new(), vec!["routes"], vec!["routes"]),
        ];
        for (kernel, added, removed) in cases {
            let kernel = connect(kernel);
            let mut task = new_task(&kernel).await;
            let steps = [
                (set("10.0.0.0/24", "192.0.2.1"), added),
                (remove("10.0.0.0/24"), removed),
            ];
            for (change, expected) in steps {
                task.route_mgr.apply_changes(vec![change]);
                task.route_mgr.resolve_nhs();
                let mut kinds = Vec::new();
                while let Some(writes) = task.take_writes(WRITE_CHUNK) {
                    kinds.push(match writes {
                        KernelWrites::Groups(groups) => {
                            task.write_groups(groups).await;
                            "groups"
                        }
                        KernelWrites::Routes(routes) => {
                            task.write_routes(20, routes).await;
                            "routes"
                        }
                        KernelWrites::DeleteGroups(ids) => {
                            task.delete_groups(ids).await;
                            "delete groups"
                        }
                    });
                }
                assert_eq!(kinds, expected);
                assert!(!task.has_work(), "{:?}", expected);
            }
            assert!(kernel.nh_groups().is_empty());
            assert!(kernel.nh_gateways().is_empty());
        }
    }

    /// Gateways on interface 2, all with weight 1.
    fn resolved_group(addrs: &[&str]) -> ResolvedGroup {
        let gateways = addrs.iter().map(|addr| Gateway {
            addr: addr.parse().unwrap(),
            ifindex: iface_index(2),
            onlink: false,
        });
        ResolvedGroup {
            gateways: gateways.map(|gateway| (gateway, Weight::ONE)).collect(),
        }
    }

    fn create_group(addrs: &[&str]) -> GroupWrite {
        GroupWrite::Create {
            resolved: resolved_group(addrs),
            groups: Vec::new(),
        }
    }

    fn replace_group(id: NhGroupId, addrs: &[&str]) -> GroupWrite {
        GroupWrite::Replace {
            id,
            resolved: resolved_group(addrs),
        }
    }

    /// The kernel must have these groups, and only the next hops they use.
    fn assert_nh_groups(kernel: &MemoryKernel, groups: &[(NhGroupId, &[&str])], name: &str) {
        let expected: HashMap<_, _> = groups
            .iter()
            .map(|(id, addrs)| (*id, resolved_group(addrs).into_nhs()))
            .collect();
        assert_eq!(kernel.nh_groups(), expected, "{}", name);
        let used: HashSet<Gateway> = expected.values().flatten().map(|nh| nh.gateway).collect();
        let mut gateways = kernel.nh_gateways();
        assert_eq!(gateways.len(), used.len(), "{}", name);
        gateways.retain(|gateway| !used.contains(gateway));
        assert_eq!(gateways, vec![], "{}", name);
    }

    #[tokio::test]
    async fn test_write_and_delete_groups() {
        let (first, second, third) = ("192.0.2.1", "192.0.2.2", "192.0.2.3");
        let kernel = MemoryKernel::with_nh_groups();
        let mut task = new_task(&kernel).await;
        let group_id = |offset| NhGroupId::new(FIRST_ID.get() + offset).unwrap();

        // Another program has the first two ids.
        kernel.take_nh_id(FIRST_ID);
        kernel.take_nh_id(FIRST_ID.checked_add(1).unwrap());
        let (both, one) = (group_id(4), group_id(5));
        task.write_group(create_group(&[first, second])).await;
        assert_nh_groups(&kernel, &[(both, &[first, second])], "ids taken");

        task.write_group(create_group(&[first])).await;
        let groups: [(_, &[&str]); 2] = [(both, &[first, second]), (one, &[first])];
        assert_nh_groups(&kernel, &groups, "a next hop is shared");

        kernel.set_gateway_error(third.parse().unwrap(), Some(KernelError::Unreachable));
        let addrs = ["192.0.2.4", third];
        for write in [create_group(&addrs), replace_group(both, &addrs)] {
            task.write_group(write).await;
            assert_nh_groups(&kernel, &groups, "next hop refused");
        }
        kernel.set_gateway_error(third.parse().unwrap(), None);

        task.write_group(replace_group(both, &[first, third])).await;
        let groups: [(_, &[&str]); 2] = [(both, &[first, third]), (one, &[first])];
        assert_nh_groups(&kernel, &groups, "replaced");

        // As when a link goes down: `one` is left empty, so it goes too.
        kernel.remove_gateway(first.parse().unwrap());
        task.read_nh_groups().await;
        task.write_group(replace_group(both, &[first, third])).await;
        assert_nh_groups(&kernel, &[(both, &[first, third])], "written again");

        // Gone already counts as deleted.
        for name in ["deleted", "deleted again"] {
            task.delete_groups(vec![both]).await;
            assert_nh_groups(&kernel, &[], name);
            assert!(task.nhg_mgr.next_due().is_none(), "{}", name);
        }
    }

    #[tokio::test]
    async fn test_groups_after_a_restart() {
        let (first, second) = ("192.0.2.1", "192.0.2.2");
        let mut kernel = MemoryKernel::with_nh_groups();
        let both = NhGroupId::new(FIRST_ID.get() + 2).unwrap();
        let mut task = new_task(&kernel).await;
        task.write_group(create_group(&[first, second])).await;
        // We crashed before we wrote its group.
        let unused = NhId::from(FIRST_ID.checked_add(5).unwrap());
        let gateways = resolved_group(&["192.0.2.3"]).gateways;
        for gateway in gateways.keys() {
            kernel.create_nh(unused, gateway).await.unwrap();
        }
        drop(task);

        let mut task = new_task(&kernel).await;
        assert_nh_groups(&kernel, &[(both, &[first, second])], "loaded");

        // New ids start after the highest one left.
        let one = NhGroupId::new(FIRST_ID.get() + 6).unwrap();
        task.write_group(create_group(&[first])).await;
        let groups: [(_, &[&str]); 2] = [(both, &[first, second]), (one, &[first])];
        assert_nh_groups(&kernel, &groups, "the next hop is shared");
    }
}
