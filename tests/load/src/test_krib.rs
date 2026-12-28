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

//! krib with a full table: load it, then change the kernel's route to its
//! next hops, and the router's addresses.

use ggrt::krib::{
    self, FibSnapshot, Gateway, IfaceChange, IfaceIndex, IfaceInfo, IntendedRoute, Kernel,
    KernelError, KernelEvent, KribChange, Nh, NhGroupId, NhId, NhObject, NhObjectId, ObservedNh,
    ObservedRoute, ObservedRouteKind, ProtocolRoute, RouteInstall, RouteOutcome, RouteProtocol,
    SourceAddrs, Via, Weight,
};
use ggrt::net::{IpNetwork, Ipv4Net};
use ggrt::telemetry::Telemetry;
use std::collections::BTreeMap;
use std::fs;
use std::future::pending;
use std::mem;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::time::{sleep, timeout};

const PREFIXES: usize = 1_000_000;
/// Changes given to krib at once.
const BATCH: usize = 1000;
/// Most changes not written yet while loading.
const MAX_BACKLOG: usize = 10 * BATCH;

/// Accepts every route and keeps none, so memory is krib's own.
struct CountingKernel {
    /// Of routes and next hop groups.
    writes: Arc<AtomicUsize>,
    /// Whether it has next hop groups.
    nh_groups: bool,
    kernel_event_rx: UnboundedReceiver<KernelEvent>,
    /// Received, but not taken yet.
    kernel_events: Vec<KernelEvent>,
}

impl Kernel for CountingKernel {
    fn acquire_install_lock(&mut self) -> Result<(), KernelError> {
        Ok(())
    }

    fn release_install_lock(&mut self) {}

    async fn add_routes(
        &mut self,
        _metric: u32,
        routes: &[IntendedRoute],
    ) -> Vec<Result<(), KernelError>> {
        self.writes.fetch_add(routes.len(), Ordering::Relaxed);
        vec![Ok(()); routes.len()]
    }

    async fn delete_routes(
        &mut self,
        _metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        vec![Ok(()); prefixes.len()]
    }

    async fn nh_objects(&mut self) -> Result<Vec<NhObject>, KernelError> {
        if self.nh_groups {
            Ok(Vec::new())
        } else {
            Err(KernelError::Unsupported)
        }
    }

    async fn create_nh(&mut self, _id: NhId, _gateway: &Gateway) -> Result<(), KernelError> {
        Ok(())
    }

    async fn create_nh_group(
        &mut self,
        _id: NhGroupId,
        _members: &[(NhId, Weight)],
    ) -> Result<(), KernelError> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn replace_nh_group(
        &mut self,
        _id: NhGroupId,
        _members: &[(NhId, Weight)],
    ) -> Result<(), KernelError> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn delete_nh(&mut self, _id: NhId) -> Result<(), KernelError> {
        Ok(())
    }

    async fn delete_nh_group(&mut self, _id: NhGroupId) -> Result<(), KernelError> {
        Ok(())
    }

    async fn fib_snapshot(&mut self) -> Result<FibSnapshot, KernelError> {
        Ok(FibSnapshot {
            routes: vec![
                kernel_route("192.0.2.0/24", None),
                kernel_route("10.255.0.0/16", Some("192.0.2.1")),
            ],
            complete: true,
        })
    }

    /// Its interface never changes.
    fn route_outcome(
        _iface_change: IfaceChange,
        _prefix: &IpNetwork,
        _nh_id: Option<NhObjectId>,
    ) -> RouteOutcome {
        RouteOutcome::None
    }

    async fn ifaces(&mut self) -> Result<Vec<IfaceInfo>, KernelError> {
        Ok(vec![IfaceInfo {
            index: eth0_index(),
            name: "eth0".to_string(),
            addrs: vec!["192.0.2.10".parse().unwrap()],
            up: true,
        }])
    }

    async fn wait_for_events(&mut self) {
        if self.kernel_events.is_empty() {
            match self.kernel_event_rx.recv().await {
                Some(event) => self.kernel_events.push(event),
                None => pending().await,
            }
        }
    }

    async fn take_events(&mut self) -> Vec<KernelEvent> {
        while let Ok(event) = self.kernel_event_rx.try_recv() {
            self.kernel_events.push(event);
        }
        mem::take(&mut self.kernel_events)
    }
}

fn eth0_index() -> IfaceIndex {
    IfaceIndex::new(1).unwrap()
}

fn kernel_route(prefix: &str, gateway: Option<&str>) -> ObservedRoute {
    ObservedRoute {
        prefix: prefix.parse().unwrap(),
        metric: 0,
        ours: false,
        connected: gateway.is_none(),
        kind: ObservedRouteKind::Unicast,
        nhs: vec![ObservedNh::new(
            gateway.map_or(Via::Iface(eth0_index()), |gateway| {
                Via::Gateway(Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex: eth0_index(),
                    onlink: false,
                })
            }),
            Weight::ONE,
        )],
        nh_id: None,
        source: None,
        other_attrs: Box::default(),
    }
}

/// The `index`th /24, through one of `next_hops` next hops in 10.255.0.0/16.
fn route(index: usize, nhs: usize) -> KribChange {
    let nh = Ipv4Addr::from(0x0aff_0000 + (index % nhs) as u32);
    KribChange::Set(ProtocolRoute {
        protocol: RouteProtocol::Bgp,
        prefix: IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::from(0x1400_0000 + ((index as u32) << 8)),
            prefix_length: 24,
        }),
        nhs: BTreeMap::from([(Nh::Recursive(IpAddr::V4(nh)), Weight::ONE)]),
        source: None,
    })
}

/// VmRSS of this process, in MB.
fn rss_mb() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with("VmRSS:"));
    let kb = line.and_then(|line| line.split_whitespace().nth(1));
    kb.unwrap().parse::<u64>().unwrap() / 1024
}

async fn wait_for_writes(writes: &AtomicUsize, expected: usize) {
    let done = async {
        while writes.load(Ordering::Relaxed) < expected {
            sleep(Duration::from_micros(200)).await;
        }
    };
    timeout(Duration::from_secs(120), done)
        .await
        .unwrap_or_else(|_| panic!("{} of {} writes", writes.load(Ordering::Relaxed), expected));
}

async fn run(nhs: usize, nh_groups: bool) {
    let writes = Arc::new(AtomicUsize::new(0));
    let (kernel_event_tx, kernel_event_rx) = mpsc::unbounded_channel();
    let kernel = CountingKernel {
        writes: Arc::clone(&writes),
        nh_groups,
        kernel_event_rx,
        kernel_events: Vec::new(),
    };
    let krib = krib::start(
        kernel,
        RouteInstall::On {
            metric: 20,
            retain_fib: false,
            fib_sync_interval: None,
            source_addrs: SourceAddrs::default(),
        },
        Telemetry::default(),
    )
    .await
    .unwrap();

    let rss_before = rss_mb();
    let started = Instant::now();
    for first in (0..PREFIXES).step_by(BATCH) {
        krib.update(
            (first..first + BATCH)
                .map(|index| route(index, nhs))
                .collect(),
        );
        wait_for_writes(&writes, first.saturating_sub(MAX_BACKLOG)).await;
    }
    // All next hops have one gateway, so they share a group.
    let group_writes = usize::from(nh_groups);
    wait_for_writes(&writes, PREFIXES + group_writes).await;
    println!(
        "RESULT krib next_hops={} nh_groups={} phase=load ms={} rss_mb={}",
        nhs,
        nh_groups,
        started.elapsed().as_millis(),
        rss_mb() - rss_before
    );

    // (name, another's route that changes, how many of ours go through it)
    let flaps = [
        ("all", "10.255.0.0/16", PREFIXES),
        ("one", "10.255.0.1/32", PREFIXES / nhs),
    ];
    for (name, prefix, affected) in flaps {
        let mut times = Vec::new();
        for round in 0..6 {
            let before = writes.load(Ordering::Relaxed);
            // With groups, one write moves the routes. The one next hop has few
            // routes, so they move to a new group, which rewrites them. The last
            // time, they join the others' group, which has that gateway already.
            let expected = match (nh_groups, name, round) {
                (false, ..) | (true, "one", 5) => affected,
                (true, "one", _) => affected + 1,
                (true, ..) => 1,
            };
            let gateway = format!("192.0.2.{}", 100 + round);
            let started = Instant::now();
            let changed = KernelEvent::RouteReplaced(kernel_route(prefix, Some(&gateway)));
            kernel_event_tx.send(changed).unwrap();
            wait_for_writes(&writes, before + expected).await;
            times.push(started.elapsed().as_micros());
            // Answered between writes: any extra ones are counted by now.
            krib.stats().await;
            assert_eq!(
                writes.load(Ordering::Relaxed),
                before + expected,
                "{}",
                name
            );
        }
        times.sort();
        println!(
            "RESULT krib next_hops={} nh_groups={} phase=flap_{} routes={} min_us={} median_us={} max_us={} rss_mb={}",
            nhs,
            nh_groups,
            name,
            affected,
            times[0],
            times[times.len() / 2],
            times[times.len() - 1],
            rss_mb() - rss_before
        );
    }

    // Addresses that no route uses as its source address are deleted.
    for events in [1, 100] {
        let mut times = Vec::new();
        for _ in 0..6 {
            let started = Instant::now();
            for index in 0..events {
                let addr = Ipv4Addr::new(198, 51, 100, index);
                let changed = KernelEvent::AddrDeleted(IpAddr::V4(addr));
                kernel_event_tx.send(changed).unwrap();
            }
            // Answered after the events.
            krib.iface("eth0").await.unwrap();
            times.push(started.elapsed().as_micros());
        }
        times.sort();
        println!(
            "RESULT krib next_hops={} nh_groups={} phase=addrs events={} min_us={} median_us={} max_us={}",
            nhs,
            nh_groups,
            events,
            times[0],
            times[times.len() / 2],
            times[times.len() - 1],
        );
    }
    krib.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_krib_1k_nhs() {
    run(1000, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_krib_1k_nhs_in_groups() {
    run(1000, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_krib_10k_nhs() {
    run(10_000, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_krib_10k_nhs_in_groups() {
    run(10_000, true).await;
}
