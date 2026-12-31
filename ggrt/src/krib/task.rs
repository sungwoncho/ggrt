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

//! The krib task: applies ops to the rib and writes selected routes to
//! the kernel.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Display;
use std::net::IpAddr;

use tokio::sync::mpsc;
use tokio::time::{sleep_until, Instant};
use tracing::{debug, error, info, warn};

use super::iface::{IfaceIndex, IfaceInfo};
use super::kernel::{
    FibSnapshot, IfaceChange, Kernel, KernelError, KernelEvent, LinkChange, NextHopGroupId,
    ObservedRoute,
};
use super::metrics;
use super::nh::NextHopManager;
use super::rib::{KernelWrites, Rib, RouteWrite};
use super::route_reads::{ReadResult, RouteReads};
use super::tbl_group::{GroupWrite, NextHopMode};
use super::tbl_route::InstallState;
use super::{
    IntendedNextHops, KribClient, KribEvent, KribOp, KribStats, RouteInstall, SessionAddrs,
};
use crate::channel::UnboundedChannel;
use crate::net::IpNetwork;
use crate::telemetry::{Telemetry, Unit};

/// Most groups or routes written to the kernel at once. Ops are handled
/// between chunks.
const WRITE_CHUNK: usize = 1000;

/// Starts the krib task. It reads interfaces and routes, and follows their
/// changes. To install routes, krib keeps our routes left in the kernel until
/// the protocols have sent theirs.
pub async fn start<B: Kernel>(
    kernel: B,
    route_install: RouteInstall,
    telemetry: Telemetry,
) -> Result<KribClient, KernelError> {
    let krib_ops = UnboundedChannel::new();
    let mut task = KribTask::new(kernel, route_install, telemetry, krib_ops.rx);
    task.init().await?;
    tokio::spawn(task.run());
    Ok(KribClient {
        tx: krib_ops.tx,
        metric: route_install.metric(),
    })
}

struct KribTask<B: Kernel> {
    rib: Rib,
    kernel: B,
    nh_mgr: NextHopManager,
    route_install: RouteInstall,
    telemetry: Telemetry,
    /// From clients.
    krib_op_rx: mpsc::UnboundedReceiver<KribOp>,
    kernel_events: UnboundedChannel<KernelEvent>,
    ifaces: Vec<IfaceInfo>,
    watchers: Vec<mpsc::UnboundedSender<KribEvent>>,
    /// Failed installs since start, per error reason.
    install_failures: BTreeMap<&'static str, u64>,
    route_reads: RouteReads,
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
            rib: Rib::new(route_install.metric().unwrap_or(0), NextHopMode::Inline),
            kernel,
            nh_mgr: NextHopManager::new(),
            route_install,
            telemetry,
            krib_op_rx,
            kernel_events: UnboundedChannel::new(),
            ifaces: Vec::new(),
            watchers: Vec::new(),
            install_failures: BTreeMap::new(),
            route_reads: RouteReads::new(),
            converged: false,
        }
    }

    /// Follows the kernel's changes, and reads its interfaces and routes. Keeps
    /// our routes and next hop groups left in it from the last run.
    async fn init(&mut self) -> Result<(), KernelError> {
        // Before the first read, so that we miss no change.
        self.kernel.subscribe(self.kernel_events.tx.clone()).await?;
        self.ifaces = self.kernel.ifaces().await?;
        if let RouteInstall::On { metric, .. } = self.route_install {
            let (mode, groups) = self.nh_mgr.init(&mut self.kernel).await;
            self.rib = Rib::new(metric, mode);
            self.rib.add_stale_groups(groups);
        }
        self.rib.replace_up_ifaces(up_ifaces(&self.ifaces));
        match self.kernel.fib_snapshot().await {
            Ok(snapshot) => {
                self.apply_snapshot(snapshot).await?;
            }
            Err(err) if self.route_install != RouteInstall::Off => return Err(err),
            Err(err) => self.read_failed(err),
        }
        Ok(())
    }

    /// Keeps our routes in the kernel that we don't know: from the last run, or
    /// ones we took for gone. Returns their prefixes.
    async fn add_stale_routes(
        &mut self,
        metric: u32,
        routes: &[ObservedRoute],
    ) -> Result<Vec<IpNetwork>, KernelError> {
        let ours = routes.iter().filter(|route| route.ours).cloned();
        // Those at another metric are from before a config change.
        let (mut stale, other_metrics): (Vec<_>, Vec<_>) =
            ours.partition(|route| route.metric == metric);
        self.delete_other_metrics(other_metrics).await?;
        stale.retain(|route| !self.rib.install_state(&route.prefix).is_installed());
        let prefixes = stale.iter().map(|route| route.prefix).collect();
        if !stale.is_empty() {
            info!(
                routes = stale.len(),
                "keeping our routes left in the kernel"
            );
            self.rib.add_stale_routes(stale);
        }
        Ok(prefixes)
    }

    /// Deletes our routes at metrics we don't use anymore.
    async fn delete_other_metrics(
        &mut self,
        routes: Vec<ObservedRoute>,
    ) -> Result<(), KernelError> {
        let mut prefixes: BTreeMap<u32, Vec<IpNetwork>> = BTreeMap::new();
        for route in routes {
            prefixes.entry(route.metric).or_default().push(route.prefix);
        }
        for (metric, prefixes) in prefixes {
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
    async fn run(mut self) {
        'run: loop {
            let mut ops = Vec::new();
            let mut events = Vec::new();
            if !self.rib.has_work() {
                let check_at = self.next_fib_sync();
                tokio::select! {
                    op = self.krib_op_rx.recv() => match op {
                        Some(op) => ops.push(op),
                        None => break,
                    },
                    Some(event) = self.kernel_events.rx.recv() => events.push(event),
                    () = sleep_until(check_at.unwrap_or_else(Instant::now)), if check_at.is_some() => {}
                }
            }
            // Ops are taken first and handled last, so that they see every event
            // that came before them.
            take_waiting(&mut self.krib_op_rx, &mut ops);
            take_waiting(&mut self.kernel_events.rx, &mut events);
            self.handle_kernel_events(events).await;
            self.sync_fib_if_due().await;
            for op in ops {
                if self.handle_op(op).await {
                    break 'run;
                }
            }
            // Also if more came meanwhile: changes that keep coming must not hold
            // up writes.
            if self.rib.has_work() {
                self.write_next().await;
            }
        }
        self.clean_up().await;
    }

    /// Deletes the stale routes that no protocol sent.
    fn delete_stale(&mut self) {
        let routes = self.rib.delete_stale();
        if routes > 0 {
            info!(routes, "deleting stale routes that no protocol sent again");
        }
    }

    /// Handles an op. Returns true after a shutdown.
    async fn handle_op(&mut self, op: KribOp) -> bool {
        match op {
            KribOp::IfaceByName(name, reply) => {
                let found = self.ifaces.iter().find(|iface| iface.name == name);
                let _ = reply.send(found.cloned());
            }
            KribOp::GetSessionIface(addrs, reply) => {
                let _ = reply.send(self.session_iface(addrs));
            }
            KribOp::GetNextHopIface(addrs, reply) => {
                let _ = reply.send(self.nh_iface(addrs));
            }
            KribOp::FibLookup(addr, reply) => {
                let _ = reply.send(self.rib.kernel_lookup(addr));
            }
            KribOp::TrackNextHops(nhs) => {
                self.rib.track_nhs(&nhs);
                self.send_nh_changes();
            }
            KribOp::UntrackNextHops(nhs) => self.rib.untrack_nhs(&nhs),
            KribOp::Watch(events_tx) => self.watchers.push(events_tx),
            KribOp::ListIfaces(reply) => {
                let _ = reply.send(self.ifaces.clone());
            }
            KribOp::ListPrefixes(reply) => {
                let _ = reply.send(self.rib.all_prefixes());
            }
            KribOp::ListRoutes(prefixes, reply) => {
                let routes = prefixes
                    .iter()
                    .flat_map(|prefix| self.rib.route_infos(prefix));
                let _ = reply.send(routes.collect());
            }
            KribOp::ListNextHops(reply) => {
                let _ = reply.send(self.rib.nh_infos());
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
            KribOp::Stats(reply) => {
                let stats = match self.route_install {
                    RouteInstall::Off => None,
                    RouteInstall::On { .. } => Some(KribStats {
                        routes_installed: self.rib.installed_count(),
                        install_failures: self
                            .install_failures
                            .iter()
                            .map(|(reason, count)| (*reason, *count))
                            .collect(),
                        route_reads: self.route_reads.counts(),
                        route_repairs: self.route_reads.repairs(),
                    }),
                };
                let _ = reply.send(stats);
            }
            KribOp::Shutdown(reply) => {
                self.clean_up().await;
                let _ = reply.send(());
                return true;
            }
            // We install nothing, so we keep no routes.
            KribOp::BestRouteChange(_) | KribOp::RemoveProtocol(_)
                if self.route_install == RouteInstall::Off => {}
            KribOp::BestRouteChange(changes) => self.rib.apply(changes),
            KribOp::RemoveProtocol(protocol) => self.rib.remove_protocol(protocol),
            KribOp::StaleFamilies(reply) => {
                let _ = reply.send(self.rib.stale_families());
            }
            KribOp::Converged => {
                // A route still waiting to be written may be the same as a stale
                // one.
                while self.rib.has_work() {
                    self.write_next().await;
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

    /// Answers `KribOp::GetNextHopIface`.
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
        self.ifaces
            .iter()
            .filter(|iface| iface.addrs.contains(&addr))
            .collect()
    }

    /// The kernel's route to a peer. None for a default route or a blackhole:
    /// they don't say where the peer is.
    fn peer_route(&self, peer_addr: IpAddr) -> Option<ObservedRoute> {
        let route = self.rib.kernel_lookup(peer_addr)?;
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
                    self.rib.iface_changed::<B>(ifindex, change);
                    if change == IfaceChange::Link(LinkChange::Deleted) {
                        self.drop_iface(ifindex);
                    }
                    read_ifaces = true;
                    // Even if they look the same: a link that went down and
                    // straight back up lost its next hops.
                    read_nh_groups = true;
                }
                KernelEvent::RouteAdded(route) => self.rib.kernel_route_added(route),
                KernelEvent::RouteReplaced(route) => self.rib.kernel_route_replaced(route),
                KernelEvent::RouteDeleted(route) => self.rib.kernel_route_deleted(&route),
                KernelEvent::EventsLost => {
                    warn!("lost events from the kernel, reading its routes again");
                    self.route_reads.events_lost();
                    read_ifaces = true;
                    read_nh_groups = true;
                }
                KernelEvent::NextHopGroupsChanged => read_nh_groups = true,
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
        let ifaces = self.kernel.ifaces().await?;
        if self.ifaces != ifaces {
            self.replace_ifaces(ifaces);
        }
        Ok(())
    }

    /// Drops a deleted interface, so that clients see it go even if another
    /// one has its index when we read them again.
    fn drop_iface(&mut self, index: IfaceIndex) {
        let mut ifaces = self.ifaces.clone();
        ifaces.retain(|iface| iface.index != index);
        if ifaces.len() != self.ifaces.len() {
            self.replace_ifaces(ifaces);
        }
    }

    fn replace_ifaces(&mut self, ifaces: Vec<IfaceInfo>) {
        self.ifaces = ifaces;
        self.rib.replace_up_ifaces(up_ifaces(&self.ifaces));
        self.send_event(KribEvent::IfacesChanged(self.ifaces.clone()));
    }

    /// When to read the kernel's routes again. None if never.
    fn next_fib_sync(&self) -> Option<Instant> {
        self.route_reads
            .next_read_at(self.route_install.fib_sync_interval())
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
        let mut events = Vec::new();
        take_waiting(&mut self.kernel_events.rx, &mut events);
        let wrong = match read {
            Ok(snapshot) => self.apply_snapshot(snapshot).await,
            Err(err) => {
                self.read_failed(err);
                Ok(Vec::new())
            }
        };
        match wrong {
            Ok(wrong) => self.count_repairs(wrong, &events),
            Err(err) => warn!(%err, "failed to delete stale routes"),
        }
        self.handle_kernel_events(events).await;
    }

    /// Counts the prefixes in `wrong`, but not those that `events`, not handled
    /// yet, may have changed.
    fn count_repairs(&mut self, mut wrong: Vec<IpNetwork>, events: &[KernelEvent]) {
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
                KernelEvent::EventsLost | KernelEvent::NextHopGroupsChanged => {}
            }
        }
        let has_pending_change =
            |prefix: &IpNetwork| iface_changed || changed_prefixes.contains(prefix);
        wrong.retain(|prefix| !has_pending_change(prefix));
        let Some(first) = wrong.first() else {
            return;
        };
        self.route_reads.add_repairs(wrong.len());
        self.emit_count(metrics::KRIB_ROUTE_REPAIR_COUNT, wrong.len(), &[], &[]);
        warn!(
            prefixes = wrong.len(),
            %first,
            "the kernel had other routes than we thought, using those now"
        );
        for prefix in wrong {
            debug!(%prefix, "the kernel had other routes than we thought");
        }
    }

    fn read_failed(&mut self, err: KernelError) {
        if err != KernelError::Unsupported {
            warn!(%err, "failed to read kernel routes");
        }
        self.record_read(ReadResult::Failed);
    }

    fn record_read(&mut self, result: ReadResult) {
        self.route_reads.record(result);
        self.emit_count(
            metrics::KRIB_ROUTE_READ_COUNT,
            1,
            &[("Result", &result.name())],
            &[&["Result"]],
        );
    }

    /// Emits an event metric. Does nothing without installs.
    fn emit_count(
        &self,
        name: &str,
        count: usize,
        dimensions: &[(&str, &dyn Display)],
        dimension_sets: &[&[&str]],
    ) {
        if self.route_install == RouteInstall::Off {
            return;
        }
        self.telemetry
            .metric(name, count, Unit::Count, dimensions, dimension_sets, &[]);
    }

    /// Returns the prefixes where the kernel had other routes than we thought.
    async fn apply_snapshot(
        &mut self,
        snapshot: FibSnapshot,
    ) -> Result<Vec<IpNetwork>, KernelError> {
        self.record_read(if snapshot.complete {
            ReadResult::Complete
        } else {
            ReadResult::Incomplete
        });
        let mut wrong = Vec::new();
        if let RouteInstall::On { metric, .. } = self.route_install {
            wrong = self.add_stale_routes(metric, &snapshot.routes).await?;
        }
        wrong.extend(self.rib.apply_snapshot(snapshot));
        // Now that the snapshot is applied: it may have others' routes that ours
        // need.
        if self.converged && self.rib.has_stale_routes() {
            self.delete_stale();
        }
        Ok(wrong)
    }

    /// Reads our next hop groups again, and finds those to write.
    async fn read_nh_groups(&mut self) {
        if self.rib.nh_mode() == NextHopMode::Inline {
            return;
        }
        match self.nh_mgr.load_groups(&mut self.kernel).await {
            Ok(groups) => self.rib.check_nh_groups(&groups),
            Err(err) => warn!(%err, "failed to load next hop groups"),
        }
    }

    fn send_nh_changes(&mut self) {
        let changed = self.rib.take_changed_nhs();
        if !changed.is_empty() {
            self.send_event(KribEvent::NextHopUpdates(changed));
        }
    }

    fn send_event(&mut self, event: KribEvent) {
        self.watchers
            .retain(|events_tx| events_tx.send(event.clone()).is_ok());
    }

    /// Resolves next hops, then writes the next batch to the kernel.
    async fn write_next(&mut self) {
        self.rib.resolve_nhs();
        self.send_nh_changes();
        let RouteInstall::On { metric, .. } = self.route_install else {
            return;
        };
        match self.rib.take_writes(WRITE_CHUNK) {
            Some(KernelWrites::Groups(groups)) => self.write_groups(groups).await,
            Some(KernelWrites::Routes(routes)) => self.write_routes(metric, routes).await,
            Some(KernelWrites::DeleteGroups(ids)) => self.delete_groups(ids).await,
            None => {}
        }
    }

    async fn write_groups(&mut self, groups: Vec<GroupWrite>) {
        let gateways = groups.iter().flat_map(|write| {
            let (GroupWrite::Create { resolved, .. } | GroupWrite::Replace { resolved, .. }) =
                write;
            resolved.gateway_addrs()
        });
        let first = self.rib.unwanted_covering(gateways);
        self.delete_unwanted(first).await;
        for write in groups {
            let result = self.nh_mgr.write_group(&mut self.kernel, &write).await;
            self.rib.group_written(write, result);
        }
    }

    async fn delete_groups(&mut self, ids: Vec<NextHopGroupId>) {
        for id in ids {
            if let Err(err) = self.nh_mgr.delete_group(&mut self.kernel, id).await {
                warn!(id = id.get(), %err, "failed to delete next hop group");
            }
        }
    }

    async fn write_routes(&mut self, metric: u32, routes: Vec<RouteWrite>) {
        let mut adds = Vec::new();
        let mut refused = Vec::new();
        let mut deletes = Vec::new();
        for route in routes {
            match route {
                RouteWrite::Add(route) => adds.push(route),
                RouteWrite::Refused(prefix, err) => refused.push((prefix, Err(err))),
                RouteWrite::Delete(prefix) => deletes.push((prefix, InstallState::NotInstalled)),
            }
        }

        let gateways = adds.iter().flat_map(|route| {
            let nhs = match &route.nhs {
                IntendedNextHops::Group(_) => &[],
                IntendedNextHops::Inline(nhs) => nhs.as_slice(),
            };
            nhs.iter().map(|nh| nh.gateway.addr)
        });
        let first = self.rib.unwanted_covering(gateways);
        self.delete_unwanted(first).await;
        deletes.retain(|(prefix, _)| self.rib.install_state(prefix).is_installed());

        let results = self.kernel.add_routes(metric, &adds).await;
        let written = adds.iter().zip(results).map(|(route, result)| {
            let installed = InstallState::Installed(route.nhs.nh_group());
            (route.prefix, result.map(|()| installed))
        });
        let mut failed_installs = FailedInstalls::default();
        for (prefix, result) in written.chain(refused) {
            match result {
                Ok(installed) => self.rib.set_install_state(&prefix, installed),
                Err(err) => {
                    failed_installs.add(prefix, &err);
                    // Before the deletes below: one may let the kernel accept it.
                    self.rib.route_refused(&prefix, &err);
                    *self.install_failures.entry(err.reason()).or_default() += 1;
                    // A failed replace leaves the old route in the kernel.
                    let failed = InstallState::Failed(err);
                    if self.rib.install_state(&prefix).is_installed() {
                        deletes.push((prefix, failed));
                    } else {
                        self.rib.set_install_state(&prefix, failed);
                    }
                }
            }
        }
        failed_installs.log(&self.rib);
        for (err, count, _) in &failed_installs.0 {
            self.emit_count(
                metrics::KRIB_INSTALL_FAILURE_COUNT,
                *count,
                &[("Reason", &err.reason())],
                &[&["Reason"]],
            );
        }
        self.delete(deletes).await;
    }

    async fn delete_unwanted(&mut self, prefixes: HashSet<IpNetwork>) {
        if prefixes.is_empty() {
            return;
        }
        let deletes = prefixes
            .into_iter()
            .map(|prefix| (prefix, InstallState::NotInstalled));
        self.delete(deletes.collect()).await;
    }

    /// Deletes our routes for these prefixes, each then set to its state. A
    /// route that fails stays installed.
    async fn delete(&mut self, deletes: Vec<(IpNetwork, InstallState)>) {
        let RouteInstall::On { metric, .. } = self.route_install else {
            return;
        };
        let prefixes: Vec<IpNetwork> = deletes.iter().map(|(prefix, _)| *prefix).collect();
        let results = self.kernel.delete_routes(metric, &prefixes).await;
        for ((prefix, state), result) in deletes.into_iter().zip(results) {
            match result {
                Ok(()) | Err(KernelError::NotFound) => {
                    self.rib.set_install_state(&prefix, state);
                }
                Err(err) => warn!(%prefix, %err, "failed to delete route"),
            }
        }
    }

    /// Deletes every installed route and our next hop groups, unless they stay
    /// for the next start.
    async fn clean_up(&mut self) {
        if self.route_install.retain_fib() {
            let routes = self.rib.installed_count();
            info!(routes, "our routes stay in the kernel");
            return;
        }
        let installed = self
            .rib
            .installed_prefixes()
            .into_iter()
            .map(|prefix| (prefix, InstallState::NotInstalled))
            .collect();
        self.delete(installed).await;
        if self.rib.nh_mode() == NextHopMode::Group {
            if let Err(err) = self.nh_mgr.delete_all(&mut self.kernel).await {
                warn!(%err, "failed to delete next hop groups");
            }
        }
    }
}

/// Failed installs of one write: per error, how many and the first prefix.
#[derive(Debug, Default, PartialEq)]
struct FailedInstalls(Vec<(KernelError, usize, IpNetwork)>);

impl FailedInstalls {
    fn add(&mut self, prefix: IpNetwork, err: &KernelError) {
        match self.0.iter_mut().find(|(seen, ..)| seen == err) {
            Some((_, count, _)) => *count += 1,
            None => self.0.push((err.clone(), 1, prefix)),
        }
    }

    /// One line per error, so a dead next hop under a full table doesn't
    /// log every route.
    fn log(&self, rib: &Rib) {
        for (err, count, prefix) in &self.0 {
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
                    gateways = ?rib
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
    }
}

/// Moves the messages that wait in a channel to `messages`.
fn take_waiting<T>(rx: &mut mpsc::UnboundedReceiver<T>, messages: &mut Vec<T>) {
    // Not those sent meanwhile, or a busy sender could keep us here.
    for _ in 0..rx.len() {
        messages.extend(rx.try_recv().ok());
    }
}

/// Indexes of the interfaces that are up.
fn up_ifaces(ifaces: &[IfaceInfo]) -> HashSet<IfaceIndex> {
    ifaces
        .iter()
        .filter(|iface| iface.up)
        .map(|iface| iface.index)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::slice;
    use std::sync::Arc;
    use std::time::Duration;

    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use tokio::sync::oneshot;
    use tokio::time::{advance, sleep, timeout};
    use AddrChange::{Ipv4Added, NoIpv4Left};
    use IfaceChange::{Addr, Link};
    use LinkChange::{CarrierDown, CarrierUp, Deleted, Down, Up};

    use crate::krib::iface::iface_index;
    use crate::krib::kernel::AddrChange;
    use crate::krib::{
        Gateway, IntendedNextHop, IntendedRoute, KribChange, MemoryKernel, NextHop, NextHopState,
        NextHopUpdate, ObservedNextHop, ObservedRouteKind, ProtocolRoute, RouteFamilies,
        RouteLookup, RouteProtocol, Via, Weight,
    };
    use crate::telemetry::{CaptureSink, Value};

    const INSTALL: RouteInstall = RouteInstall::On {
        metric: 20,
        retain_fib: false,
        fib_sync_interval: Some(Duration::from_secs(600)),
    };

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(prefix: &str, gateway: &str) -> ProtocolRoute {
        ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: net(prefix),
            nhs: BTreeMap::from([(NextHop::Direct(gateway.parse().unwrap()), Weight::ONE)]),
        }
    }

    fn installed(prefix: &str, gateway: &str) -> IntendedRoute {
        installed_ecmp(prefix, &[gateway])
    }

    /// A route through each of `gateways` on eth0.
    fn installed_ecmp(prefix: &str, gateways: &[&str]) -> IntendedRoute {
        IntendedRoute {
            prefix: net(prefix),
            nhs: IntendedNextHops::Inline(
                gateways
                    .iter()
                    .map(|gateway| IntendedNextHop {
                        gateway: Gateway {
                            addr: gateway.parse().unwrap(),
                            ifindex: iface_index(2),
                            onlink: false,
                        },
                        weight: Weight::ONE,
                    })
                    .collect(),
            ),
        }
    }

    /// A route through `gateway` on the interface with index `ifindex`.
    fn installed_on(prefix: &str, gateway: &str, ifindex: u32) -> IntendedRoute {
        IntendedRoute {
            prefix: net(prefix),
            nhs: IntendedNextHops::Inline(vec![IntendedNextHop {
                gateway: Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex: iface_index(ifindex),
                    onlink: false,
                },
                weight: Weight::ONE,
            }]),
        }
    }

    fn set(prefix: &str, gateway: &str) -> KribChange {
        KribChange::Set(route(prefix, gateway))
    }

    /// A link-local next hop on the interface with index `ifindex`.
    fn link_local(ifindex: u32) -> NextHop {
        NextHop::LinkLocal("fe80::2".parse().unwrap(), iface_index(ifindex))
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
        let mut events = Vec::new();
        take_waiting(&mut task.kernel_events.rx, &mut events);
        task.handle_kernel_events(events).await;
        task.sync_fib_if_due().await;
        while let Ok(op) = task.krib_op_rx.try_recv() {
            task.handle_op(op).await;
        }
    }

    /// Writes until nothing is left to write.
    async fn write_all(task: &mut KribTask<MemoryKernel>) {
        while task.rib.has_work() {
            task.write_next().await;
        }
    }

    async fn new_task_with_client(kernel: &MemoryKernel) -> (KribTask<MemoryKernel>, KribClient) {
        let krib_ops = UnboundedChannel::new();
        let mut task = KribTask::new(kernel.clone(), INSTALL, Telemetry::default(), krib_ops.rx);
        task.init().await.unwrap();
        let krib = KribClient {
            tx: krib_ops.tx,
            metric: INSTALL.metric(),
        };
        (task, krib)
    }

    /// Another program's route through `gateway` on eth0.
    fn other_route(prefix: &str, metric: u32, gateway: &str) -> ObservedRoute {
        ObservedRoute {
            prefix: net(prefix),
            metric,
            ours: false,
            connected: false,
            kind: ObservedRouteKind::Unicast,
            nhs: vec![ObservedNextHop::new(
                Via::Gateway(Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex: iface_index(2),
                    onlink: false,
                }),
                Weight::ONE,
            )],
            nh_id: None,
            other_attrs: Box::default(),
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
            nhs: vec![ObservedNextHop::new(
                Via::Iface(iface_index(ifindex)),
                Weight::ONE,
            )],
            nh_id: None,
            other_attrs: Box::default(),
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

    #[test]
    fn test_failed_installs() {
        let prefixes = ["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"].map(net);
        let mut failed = FailedInstalls::default();
        failed.add(prefixes[0], &KernelError::Unreachable);
        failed.add(prefixes[1], &KernelError::Exists);
        failed.add(prefixes[2], &KernelError::Unreachable);
        assert_eq!(
            failed,
            FailedInstalls(vec![
                (KernelError::Unreachable, 2, prefixes[0]),
                (KernelError::Exists, 1, prefixes[1]),
            ])
        );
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
            states: Vec<(&'static str, InstallState)>,
        }

        let cases = vec![
            Case {
                name: "add",
                errors: vec![],
                batches: vec![vec![set("10.0.0.0/24", "192.0.2.1")]],
                kernel: vec![("10.0.0.0/24", "192.0.2.1")],
                states: vec![("10.0.0.0/24", InstallState::Installed(None))],
            },
            Case {
                name: "replace next hop",
                errors: vec![],
                batches: vec![
                    vec![set("10.0.0.0/24", "192.0.2.1")],
                    vec![set("10.0.0.0/24", "192.0.2.2")],
                ],
                kernel: vec![("10.0.0.0/24", "192.0.2.2")],
                states: vec![("10.0.0.0/24", InstallState::Installed(None))],
            },
            Case {
                name: "remove",
                errors: vec![],
                batches: vec![
                    vec![set("10.0.0.0/24", "192.0.2.1")],
                    vec![remove("10.0.0.0/24")],
                ],
                kernel: vec![],
                states: vec![("10.0.0.0/24", InstallState::NotInstalled)],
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
                    ("10.0.0.0/24", InstallState::Installed(None)),
                    (
                        "10.0.1.0/24",
                        InstallState::Failed(KernelError::Unreachable),
                    ),
                ],
            },
            Case {
                name: "exists fails",
                errors: vec![("10.0.0.0/24", KernelError::Exists)],
                batches: vec![vec![set("10.0.0.0/24", "192.0.2.1")]],
                kernel: vec![],
                states: vec![("10.0.0.0/24", InstallState::Failed(KernelError::Exists))],
            },
            Case {
                name: "removing a failed route clears it",
                errors: vec![("10.0.0.0/24", KernelError::Unreachable)],
                batches: vec![
                    vec![set("10.0.0.0/24", "198.51.100.1")],
                    vec![remove("10.0.0.0/24")],
                ],
                kernel: vec![],
                states: vec![("10.0.0.0/24", InstallState::NotInstalled)],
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
                    task.rib.install_state(&net(prefix)),
                    &state,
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
            let peer_route = task.rib.kernel_lookup("192.0.2.1".parse().unwrap());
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
                nhs: BTreeMap::from([(
                    NextHop::Recursive("10.255.0.1".parse().unwrap()),
                    Weight::ONE,
                )]),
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
            let infos = task.rib.route_infos(&net("203.0.113.0/24"));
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
                let before = task.route_reads.counts();
                handle_after(&mut task, secs).await;
                let counts = task.route_reads.counts();
                let reads: u64 = counts.iter().map(|(_, count)| count).sum();
                assert_eq!(reads, expected, "{}", context);
                if lost && counts != before {
                    let infos = task.rib.route_infos(&missed.prefix);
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
        // and the kernel has one of ours that we don't want.
        let missed = other_route("10.254.0.0/16", 0, "192.0.2.1");
        kernel.add_other_route(missed.clone(), false);
        let gone = other_route("10.255.0.0/16", 0, "192.0.2.1");
        task.handle_kernel_events(vec![KernelEvent::RouteAdded(gone)])
            .await;
        let ours = kernel.routes();
        kernel.remove_route(&net("10.0.0.0/24"));
        let unwanted = installed("10.0.9.0/24", "192.0.2.1");
        kernel.add_routes(20, &[unwanted]).await;

        handle_after(&mut task, 600).await;
        let found =
            ["10.254.0.1", "10.255.0.1"].map(|addr| task.rib.kernel_lookup(addr.parse().unwrap()));
        assert_eq!(found, [Some(missed), None]);
        assert_eq!(kernel.routes(), ours);
        assert_eq!(stats(&mut task).await.route_repairs, 4);
        handle_after(&mut task, 600).await;
        assert_eq!(stats(&mut task).await.route_repairs, 4);
    }

    /// A read can have changes whose events we haven't handled yet. Those aren't
    /// mistakes.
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
        let found = ["10.254.0.1", "10.255.0.1"]
            .map(|addr| task.rib.kernel_lookup(addr.parse().unwrap()).is_some());
        assert_eq!(found, [true, false]);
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
                nhs: BTreeMap::from([(NextHop::Recursive(nh.parse().unwrap()), Weight::ONE)]),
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
        extra_nh.nhs.push(ObservedNextHop::new(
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
                "echo of our own write",
                KernelEvent::RouteAdded(ours(20, "192.0.2.1")),
                false,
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
            assert_eq!(task.rib.needs_writing(), rewritten, "{}", name);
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
                    NextHop::Direct("2001:db8::1".parse().unwrap()),
                    Weight::new(2).unwrap(),
                ),
                (link_local(3), Weight::ONE),
            ]),
        });
        task.handle_op(KribOp::BestRouteChange(vec![change])).await;
        write_all(&mut task).await;

        let global = IntendedNextHop {
            gateway: Gateway {
                addr: "2001:db8::1".parse().unwrap(),
                ifindex: iface_index(5),
                onlink: false,
            },
            weight: Weight::new(2).unwrap(),
        };
        let on = |ifindex: u32| IntendedNextHop {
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
                vec![IntendedNextHop {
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
                    .map(|nh| (NextHop::Recursive(nh.parse().unwrap()), Weight::ONE))
                    .collect(),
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
            assert!(!task.rib.has_work(), "{}", step.name);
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
                nhs: BTreeMap::from([(NextHop::Recursive(nh.parse().unwrap()), Weight::ONE)]),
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
        for step in 0..5000 {
            let host = random.gen_range(1..5);
            let gateway = format!("192.0.2.{}", host);
            let igp = format!("10.255.{}.0/24", random.gen_range(0..4));
            let prefix = format!("20.0.{}.0/24", random.gen_range(0..12));
            let kind = random.gen_range(0..10);
            let nhs: BTreeMap<NextHop, Weight> = (0..random.gen_range(1..3))
                .map(|_| {
                    let nh = match random.gen_range(0..4) {
                        0 => format!("192.0.2.{}", random.gen_range(1..5)),
                        _ => format!("10.255.{}.1", random.gen_range(0..4)),
                    };
                    let weight = Weight::new(random.gen_range(1..3)).unwrap();
                    (NextHop::Recursive(nh.parse().unwrap()), weight)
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

    #[tokio::test]
    async fn test_refused_nh_group() {
        let prefix = net("10.0.0.0/24");
        let refused = InstallState::Failed(KernelError::Unreachable);
        let kernel = connect(MemoryKernel::with_nh_groups());
        kernel.add_other_route(other_route("10.255.0.0/16", 0, "192.0.2.1"), false);
        let (mut task, _client) = new_task_with_client(&kernel).await;
        let change = KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix,
            nhs: BTreeMap::from([(
                NextHop::Recursive("10.255.0.1".parse().unwrap()),
                Weight::ONE,
            )]),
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
        assert_eq!(task.rib.install_state(&prefix), &refused);

        // Not a failure while the prefix is a connected subnet.
        let connected = connected_route("10.0.0.0/24", 2);
        kernel.add_other_route(connected.clone(), true);
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        assert_eq!(task.rib.install_state(&prefix), &InstallState::NotInstalled);
        kernel.delete_other_route(connected.prefix, connected.metric, true);
        handle_waiting(&mut task).await;
        write_all(&mut task).await;
        assert_eq!(task.rib.install_state(&prefix), &refused);

        // An interface event tries again, even if the interfaces look the same.
        let event = || KernelEvent::IfaceChanged(iface_index(2), Link(LinkChange::Other));
        task.handle_kernel_events(vec![event()]).await;
        write_all(&mut task).await;
        assert_eq!(task.rib.install_state(&prefix), &refused);
        assert!(!task.rib.has_work());

        kernel.set_nh_group_error(None);
        task.handle_kernel_events(vec![event()]).await;
        write_all(&mut task).await;
        assert_eq!(kernel_gateways(&kernel)["10.0.0.0/24"], ["192.0.2.2"]);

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
            task.rib.install_state(&prefix),
            &InstallState::Failed(KernelError::Unreachable)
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
            nhs: BTreeMap::from([(NextHop::Recursive(ROUTER1.parse().unwrap()), Weight::ONE)]),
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
            assert!(task.install_failures.is_empty());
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
            nhs: BTreeMap::from([(NextHop::Recursive(ROUTER1.parse().unwrap()), Weight::ONE)]),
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
                    (task, client) = new_task_with_client(&kernel).await;
                }
                handle_waiting(&mut task).await;
                task.handle_op(KribOp::BestRouteChange(changes.clone()))
                    .await;
                write_all(&mut task).await;
                let expected = BTreeMap::from([(LEAF.to_string(), vec![ROUTER1.to_string()])]);
                assert_eq!(route_gateways(&kernel), expected, "{}", name);
                assert!(task.install_failures.is_empty(), "{}", name);
                drop(client);
            }
        }
    }

    /// Linux refuses an IPv6 gateway behind another gateway. A route refused for
    /// that is written again when the route that covers its gateway changes or
    /// goes away.
    #[tokio::test]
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
        // installs without and with next hop groups). The routes of a group
        // that is refused again don't fail again.
        let cases = [
            (
                "ours is withdrawn",
                vec![
                    (Step::Bgp(vec![set(COVER, ROUTER2)]), vec![(COVER, ROUTER2)]),
                    (Step::Bgp(vec![set(LEAF, ROUTER1)]), vec![(COVER, ROUTER2)]),
                    (Step::Bgp(vec![remove(COVER)]), vec![(LEAF, ROUTER1)]),
                ],
                [1, 1],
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
                [2, 1],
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
                [1, 1],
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
                [1, 1],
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
                [6, 5],
            ),
        ];
        let kernels = [MemoryKernel::new, MemoryKernel::with_nh_groups];
        for (name, steps, failed_installs) in cases {
            for (new_kernel, expected_failures) in kernels.into_iter().zip(failed_installs) {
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
                    let expected = one_gateway_each(&gateways);
                    assert_eq!(route_gateways(&kernel), expected, "{} step {}", name, idx);
                }
                let failures: u64 = task.install_failures.values().sum();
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
                nhs: BTreeMap::from([(NextHop::Recursive(nh.parse().unwrap()), Weight::ONE)]),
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
            assert_eq!(task.rib.route_infos(&net("203.0.113.0/24")).len(), 2);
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
            assert_eq!(task.rib.installed_count(), 0);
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
        let krib = start(kernel.clone(), INSTALL, Telemetry::default())
            .await
            .unwrap();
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
            task.rib.install_state(&net("10.0.0.0/24")),
            &InstallState::Failed(KernelError::Io(libc::EIO))
        );
        assert!(!task.rib.needs_writing());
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
            assert_eq!(task.rib.installed_count(), 4, "{}", name);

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
        let nh = NextHop::Recursive("10.255.0.5".parse().unwrap());
        let via_nh = |prefix: &str| {
            KribChange::Set(ProtocolRoute {
                protocol: RouteProtocol::Bgp,
                prefix: net(prefix),
                nhs: BTreeMap::from([(nh, Weight::ONE)]),
            })
        };
        let is_reachable = |task: &mut KribTask<MemoryKernel>| {
            task.rib.track_nhs(&[nh]);
            let updates = task.rib.take_changed_nhs();
            matches!(updates[0].state, NextHopState::Reachable { .. })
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
                let up_ifaces = up_ifaces(&task.ifaces);
                task.rib.replace_up_ifaces(HashSet::new());
                assert!(!is_reachable(&mut task), "{}: interface down", name);
                task.rib.replace_up_ifaces(up_ifaces);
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
                nhs: BTreeMap::from([(
                    NextHop::Recursive("10.255.0.1".parse().unwrap()),
                    Weight::ONE,
                )]),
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
        assert_eq!(task.rib.installed_count(), 1);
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
        let changed = IntendedRoute { prefix, nhs };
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
        let nh = NextHop::Recursive("10.255.0.1".parse().unwrap());
        let update = |state| KribEvent::NextHopUpdates(vec![NextHopUpdate { nh, state }]);
        let igp_route = other_route("10.255.0.0/16", 5, "192.0.2.9");
        let reachable = NextHopState::Reachable {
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
            assert_eq!(
                events_rx.recv().await,
                Some(update(NextHopState::Unreachable))
            );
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
}
