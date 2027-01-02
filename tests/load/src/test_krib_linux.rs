// Copyright 2027 ggrt Authors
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

//! krib with a real kernel: how long until every route has its new gateway,
//! after the gateways of all next hops changed.
//!
//! Build it with `cargo test -p loadtests --release --no-run`, then run the binary
//! it prints: `sudo <binary> --ignored --nocapture test_krib_linux`.

use ggrt::krib::{
    self, Kernel, KribChange, KribClient, LinuxKernel, Nh, NhObject, NhObjectId, ProtocolRoute,
    RouteInstall, RouteProtocol, SourceAddrs, Weight,
};
use ggrt::net::IpNetwork;
use ggrt::telemetry::Telemetry;
use std::collections::{BTreeMap, HashMap};
use std::io::{Error, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::time::{sleep, timeout};

const PREFIXES: usize = 200_000;
const MOVES: usize = 3;

#[derive(Clone, Copy, PartialEq)]
enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    /// The `idx`th prefix of ours.
    fn prefix(self, idx: usize) -> IpNetwork {
        let (high, low) = (idx >> 8, idx & 0xff);
        let prefix = match self {
            Family::Ipv4 => format!("{}.{}.{}.0/24", 20 + (high >> 8), high & 0xff, low),
            Family::Ipv6 => format!("3000:0:{:x}:{:x}::/64", high, low),
        };
        prefix.parse().unwrap()
    }

    fn nh(self, idx: usize) -> IpAddr {
        let nh = match self {
            Family::Ipv4 => format!("10.255.{}.{}", idx >> 8, idx & 0xff),
            Family::Ipv6 => format!("fd00::{:x}", idx + 1),
        };
        nh.parse().unwrap()
    }

    fn gateway(self, idx: usize) -> IpAddr {
        let gateway = match self {
            Family::Ipv4 => format!("198.18.{}.{}", idx >> 8, idx & 0xff),
            Family::Ipv6 => format!("2001:db8::{:x}", idx + 1),
        };
        gateway.parse().unwrap()
    }
}

/// Runs these `ip` commands.
fn ip(commands: &[String]) {
    let mut child = Command::new("ip")
        .args(["-batch", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(commands.join("\n").as_bytes()).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

/// Gives every next hop its own gateway, another one in each round.
fn move_nhs(family: Family, nh_count: usize, round: usize) {
    let commands = (0..nh_count).map(|idx| {
        let gateway = family.gateway(round * nh_count + idx);
        format!("route replace {} via {} dev eth0", family.nh(idx), gateway)
    });
    ip(&commands.collect::<Vec<_>>());
}

/// Waits until the kernel has no next hop but those of this round. We delete the
/// others once no route uses them.
async fn wait_for_round(kernel: &mut LinuxKernel, family: Family, nh_count: usize, round: usize) {
    let gateways = (0..nh_count).map(|idx| family.gateway(round * nh_count + idx));
    let mut expected: Vec<IpAddr> = gateways.collect();
    expected.sort();
    let done = async {
        loop {
            let objects = kernel.nh_objects().await.unwrap().into_iter();
            let mut found: Vec<IpAddr> = objects
                .filter_map(|object| match object {
                    NhObject::Nh(_, gateway) => Some(gateway.addr),
                    NhObject::Group(..) => None,
                })
                .collect();
            found.sort();
            if found == expected {
                return;
            }
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_secs(300), done).await.unwrap();
}

/// Checks the gateway of each of our routes in the kernel. Returns how many groups
/// there are.
async fn check_routes(
    kernel: &mut LinuxKernel,
    family: Family,
    nh_count: usize,
    round: usize,
) -> usize {
    let mut gateways = HashMap::new();
    let mut groups = HashMap::new();
    for object in kernel.nh_objects().await.unwrap() {
        match object {
            NhObject::Nh(id, gateway) => {
                gateways.insert(id, gateway.addr);
            }
            NhObject::Group(id, members) => {
                groups.insert(NhObjectId::from(id), members);
            }
        }
    }
    let snapshot = kernel.fib_snapshot().await.unwrap();
    let ours = snapshot.routes.into_iter().filter(|route| route.ours);
    let found: HashMap<IpNetwork, IpAddr> = ours
        .map(|route| {
            let members = &groups[&route.nh_id.unwrap()];
            assert_eq!(members.len(), 1);
            (route.prefix, gateways[&members[0].0])
        })
        .collect();
    assert_eq!(found.len(), PREFIXES);
    for idx in 0..PREFIXES {
        let expected = family.gateway(round * nh_count + idx % nh_count);
        assert_eq!(found[&family.prefix(idx)], expected, "{}", idx);
    }
    groups.len()
}

async fn load(krib: &KribClient, family: Family, nh_count: usize) {
    let changes = (0..PREFIXES).map(|idx| {
        KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: family.prefix(idx),
            nhs: BTreeMap::from([(Nh::Recursive(family.nh(idx % nh_count)), Weight::ONE)]),
            source: None,
        })
    });
    krib.update(changes.collect());
    let done = async {
        while krib.stats().await.unwrap().routes_installed < PREFIXES {
            sleep(Duration::from_millis(50)).await;
        }
    };
    timeout(Duration::from_secs(300), done).await.unwrap();
}

async fn run(family: Family, nh_count: usize) {
    ip(&[
        "link add eth0 type dummy".to_string(),
        "addr add 198.18.255.254/16 dev eth0".to_string(),
        "addr add 2001:db8::ffff/64 dev eth0 nodad".to_string(),
        "link set eth0 up".to_string(),
    ]);
    move_nhs(family, nh_count, 0);
    let krib = krib::start(
        LinuxKernel::new().await.unwrap(),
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
    load(&krib, family, nh_count).await;
    let mut kernel = LinuxKernel::new().await.unwrap();
    check_routes(&mut kernel, family, nh_count, 0).await;

    for round in 1..=MOVES {
        let started = Instant::now();
        move_nhs(family, nh_count, round);
        wait_for_round(&mut kernel, family, nh_count, round).await;
        let elapsed = started.elapsed();
        let group_count = check_routes(&mut kernel, family, nh_count, round).await;
        println!(
            "RESULT krib_linux family={} routes={} next_hops={} move={} ms={} groups={}",
            if family == Family::Ipv4 {
                "ipv4"
            } else {
                "ipv6"
            },
            PREFIXES,
            nh_count,
            round,
            elapsed.as_millis(),
            group_count
        );
    }
}

#[test]
#[ignore = "needs root: it changes routes in a network namespace of its own"]
fn test_krib_linux_all_nhs_move() {
    for family in [Family::Ipv4, Family::Ipv6] {
        for nh_count in [20, 300] {
            let in_own_netns = thread::spawn(move || {
                // SAFETY: takes no pointers.
                let result = unsafe { libc::unshare(libc::CLONE_NEWNET) };
                assert_eq!(result, 0, "{}", Error::last_os_error());
                // Its threads are in the namespace too.
                Runtime::new().unwrap().block_on(run(family, nh_count));
            });
            in_own_netns.join().unwrap();
        }
    }
}
