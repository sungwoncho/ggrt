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

//! Memory with full tables: feeds load the same prefixes with different
//! paths, then eBGP receivers take the table and reconnect.

use crate::sender::{establish_connection, SenderConnection};
use crate::utils::{
    create_load_test_policies, env_usize, establish_upstream_peers, rss_mb, BgpClient, BgpdProcess,
};
use crate::{create_update_message, generate_test_routes};
use ggrt::bgp::grpc::proto::{
    AddPeerRequest, BgpState, GetServerInfoRequest, ListPeersRequest, SessionConfig,
    SetPolicyAssignmentRequest,
};
use ggrt::bgp::wire::msg::{read_bgp_message, AfiSafiMask, BgpMessage, MessageFormat};
use ggrt::bgp::wire::msg_update_types::Origin;
use ggrt::net::IpNetwork;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::time::sleep;

const FEEDS: usize = 2;
const RECEIVERS: usize = 2;
const RECONNECTS: usize = 3;
/// Prefixes that share one attribute set.
const PREFIXES_PER_ATTRS: usize = 3;

/// Print RSS once it stops changing.
async fn report(pid: u32, phase: &str) {
    let mut last = rss_mb(pid).0;
    for _ in 0..40 {
        sleep(Duration::from_millis(500)).await;
        let now = rss_mb(pid).0;
        if now.abs_diff(last) * 100 <= last {
            break;
        }
        last = now;
    }
    let (rss, hwm) = rss_mb(pid);
    println!("RESULT memory phase={phase} rss_mb={rss} hwm_mb={hwm}");
}

/// AS path and communities of attribute set `group` from feed `feed`.
fn feed_attrs(feed: usize, group: usize) -> (Vec<u16>, Vec<u32>) {
    let feed_asn = 65001 + feed as u16;
    let as_path = vec![
        feed_asn,
        100 + (group % 50) as u16,
        1000 + (group % 997) as u16,
        2000 + (group % 499) as u16,
        30000 + (group % 30011) as u16,
    ];
    let communities = vec![
        (u32::from(feed_asn) << 16) | (group % 10) as u32,
        (u32::from(feed_asn) << 16) | (100 + group % 7) as u32,
        (3356 << 16) | (group % 13) as u32,
        (174 << 16) | (group % 101) as u32,
    ];
    (as_path, communities)
}

/// UPDATEs for one feed. `per_update` prefixes of one attribute set go in
/// each UPDATE.
fn feed_updates(
    feed: usize,
    table: &[IpNetwork],
    next_hop: Ipv4Addr,
    per_update: usize,
) -> Vec<Vec<u8>> {
    let mut updates = Vec::new();
    for (group, prefixes) in table.chunks(PREFIXES_PER_ATTRS).enumerate() {
        let (as_path, communities) = feed_attrs(feed, group);
        for chunk in prefixes.chunks(per_update) {
            updates.push(create_update_message(
                chunk.to_vec(),
                next_hop,
                as_path.clone(),
                Origin::IGP,
                None,
                None,
                communities.clone(),
            ));
        }
    }
    updates
}

async fn wait_for_paths(client: &mut BgpClient, count: u64) {
    loop {
        let info = client
            .get_server_info(GetServerInfoRequest {})
            .await
            .unwrap()
            .into_inner();
        if info.num_paths == count {
            return;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_state(client: &mut BgpClient, addr: &str, established: bool) {
    loop {
        let peers = client
            .list_peers(ListPeersRequest {})
            .await
            .unwrap()
            .into_inner()
            .peers;
        let up = peers
            .iter()
            .any(|peer| peer.addr == addr && peer.state == BgpState::Established as i32);
        if up == established {
            return;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

fn receiver_addr(index: usize) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, 20 + index as u8)
}

async fn add_receiver(client: &mut BgpClient, index: usize) {
    let addr = receiver_addr(index).to_string();
    client
        .add_peer(AddPeerRequest {
            addr: addr.clone(),
            config: Some(SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    for (direction, policy) in [("import", "reject-all"), ("export", "accept-all")] {
        client
            .set_policy_assignment(SetPolicyAssignmentRequest {
                peer_addr: addr.clone(),
                afi: 1,
                safi: 1,
                direction: direction.to_string(),
                policy_names: vec![policy.to_string()],
            })
            .await
            .unwrap();
    }
}

/// Connect receiver `index` and read until it has `routes` prefixes.
async fn receive_table(target: SocketAddr, index: usize, routes: usize) -> SenderConnection {
    let addr = receiver_addr(index);
    let mut conn = establish_connection(
        target,
        65100 + index as u16,
        addr,
        65000,
        addr,
        Some(SocketAddr::new(addr.into(), 0)),
    )
    .await
    .unwrap();
    let format = MessageFormat {
        use_4byte_asn: true,
        add_path: AfiSafiMask::NONE,
        afi_safis: AfiSafiMask::ALL,
        is_ebgp: true,
        enhanced_rr: false,
        extended_next_hop: AfiSafiMask::NONE,
    };
    let mut received = 0;
    while received < routes {
        if let BgpMessage::Update(update) =
            read_bgp_message(&mut conn.stream, format).await.unwrap()
        {
            received += update.nlri_prefixes().len();
        }
    }
    conn
}

/// RSS after FEEDS full tables load, after RECEIVERS take the table, and
/// after each time they reconnect. MEMTEST_ROUTES sets the table size,
/// MEMTEST_PER_UPDATE the prefixes per UPDATE (1 sends each prefix alone).
#[tokio::test]
async fn test_memory_full_tables() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();
    let routes = env_usize("MEMTEST_ROUTES", 1_000_000);
    let per_update = env_usize("MEMTEST_PER_UPDATE", PREFIXES_PER_ATTRS);

    // No address space limit: jemalloc reserves address space it never
    // touches, so only RSS is a fair measure.
    let mut bgpd = BgpdProcess::spawn_with_limit(65000, Ipv4Addr::new(1, 1, 1, 1), None)
        .await
        .unwrap();
    let mut client = bgpd.connect_grpc().await.unwrap();
    let pid = bgpd.pid();
    create_load_test_policies(&mut client).await;
    report(pid, "start").await;

    let target: SocketAddr = format!("127.0.0.1:{}", bgpd.bgp_port).parse().unwrap();
    let mut feeds = establish_upstream_peers(&target.to_string(), &mut client, FEEDS).await;
    let table = generate_test_routes(Ipv4Addr::new(10, 0, 0, 0), routes, 24);
    let start = Instant::now();
    for (index, feed) in feeds.iter_mut().enumerate() {
        for update in feed_updates(index, &table, feed.next_hop, per_update) {
            feed.stream.write_all(&update).await.unwrap();
        }
    }
    wait_for_paths(&mut client, (routes * FEEDS) as u64).await;
    println!("RESULT memory load={:?}", start.elapsed());
    report(pid, "feeds").await;

    for index in 0..RECEIVERS {
        add_receiver(&mut client, index).await;
    }
    for round in 0..=RECONNECTS {
        let receivers: Vec<_> = (0..RECEIVERS)
            .map(|index| tokio::spawn(receive_table(target, index, routes)))
            .collect();
        let mut conns = Vec::new();
        for receiver in receivers {
            conns.push(receiver.await.unwrap());
        }
        let phase = if round == 0 {
            "receivers".to_string()
        } else {
            format!("reconnect{round}")
        };
        report(pid, &phase).await;
        drop(conns);
        for index in 0..RECEIVERS {
            wait_for_state(&mut client, &receiver_addr(index).to_string(), false).await;
        }
    }
    report(pid, "receivers-down").await;
    drop(feeds);
    bgpd.kill();
}
