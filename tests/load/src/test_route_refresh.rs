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

//! Load tests for ROUTE-REFRESH and BoRR/EoRR floods.

use crate::utils::{
    announce, create_load_test_policies, establish_upstream_peers, wait_for_routes, BgpClient,
    BgpdProcess,
};
use crate::{create_update_message, generate_test_routes};
use ggrt::bgp::grpc::proto::{AddPeerRequest, SessionConfig, SetPolicyAssignmentRequest};
use ggrt::bgp::wire::msg::{
    read_bgp_message, read_bgp_message_bytes, AfiSafiMask, BgpMessage, Message, MessageFormat,
};
use ggrt::bgp::wire::msg_keepalive::KeepaliveMessage;
use ggrt::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use ggrt::bgp::wire::msg_update_types::Origin;
use ggrt::net::IpNetwork;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpSocket;
use tokio::sync::mpsc;

const TABLE_ROUTES: usize = 200_000;
const REQUESTS: usize = 10;
const MARKER_PAIRS: usize = 1000;
const FLOODER_ADDRS: [&str; 4] = ["127.0.0.31", "127.0.0.32", "127.0.0.33", "127.0.0.34"];

/// OPEN from AS 65200 with 4-byte ASN, route refresh and enhanced route
/// refresh capabilities.
const FLOODER_OPEN: [u8; 41] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0, 41, 1, // length, OPEN
    4, 0xfe, 0xb0, // version, AS 65200
    0x0e, 0x10, // hold time 3600
    4, 0, 0, 1, // BGP ID
    12, 2, 10, // optional params, capabilities
    65, 4, 0, 0, 0xfe, 0xb0, // 4-byte ASN
    2, 0, // route refresh
    70, 0, // enhanced route refresh
];

/// ROUTE-REFRESH for IPv4 unicast.
const ROUTE_REFRESH: [u8; 23] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0, 23, 5, // length, ROUTE-REFRESH
    0, 1, 0, 1, // AFI 1, normal request, SAFI 1
];

/// BoRR for IPv4 unicast.
const BORR: [u8; 23] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0, 23, 5, // length, ROUTE-REFRESH
    0, 1, 1, 1, // AFI 1, BoRR, SAFI 1
];

/// EoRR for IPv4 unicast.
const EORR: [u8; 23] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0, 23, 5, // length, ROUTE-REFRESH
    0, 1, 2, 1, // AFI 1, EoRR, SAFI 1
];

/// UPDATE from the flooder at `addr` for `prefix`.
fn flooder_update(addr: &str, prefix: IpNetwork) -> Vec<u8> {
    let nh: Ipv4Addr = addr.parse().unwrap();
    create_update_message(
        vec![prefix],
        nh,
        vec![65200],
        Origin::IGP,
        None,
        None,
        vec![],
    )
}

/// Add a peer that is exported the full table and can send route refresh.
/// Returns its write half and a channel of the BoRR/EoRR it receives, once it
/// has the initial table.
async fn connect_flooder(
    client: &mut BgpClient,
    addr: &str,
    target: SocketAddr,
) -> (OwnedWriteHalf, mpsc::UnboundedReceiver<RouteRefreshSubtype>) {
    client
        .add_peer(AddPeerRequest {
            addr: addr.to_string(),
            config: Some(SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    for direction in ["import", "export"] {
        client
            .set_policy_assignment(SetPolicyAssignmentRequest {
                peer_addr: addr.to_string(),
                afi: 1,
                safi: 1,
                direction: direction.to_string(),
                policy_names: vec!["accept-all".to_string()],
            })
            .await
            .unwrap();
    }

    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(format!("{addr}:0").parse().unwrap()).unwrap();
    let mut stream = socket.connect(target).await.unwrap();
    stream.write_all(&FLOODER_OPEN).await.unwrap();
    read_bgp_message_bytes(&mut stream).await.unwrap(); // OPEN
    stream
        .write_all(&KeepaliveMessage {}.serialize())
        .await
        .unwrap();

    let (mut read, mut write) = stream.into_split();
    let (rr_tx, mut rr_rx) = mpsc::unbounded_channel();
    let format = MessageFormat {
        use_4byte_asn: true,
        add_path: AfiSafiMask::NONE,
        afi_safis: AfiSafiMask::ALL,
        is_ebgp: true,
        enhanced_rr: true,
        extended_next_hop: AfiSafiMask::NONE,
    };
    tokio::spawn(async move {
        while let Ok(msg) = read_bgp_message(&mut read, format).await {
            if let BgpMessage::RouteRefresh(rr) = msg {
                let _ = rr_tx.send(rr.subtype);
            }
        }
    });

    // A refresh is answered after the initial table
    request_refresh(&mut write, &mut rr_rx).await;
    (write, rr_rx)
}

/// Request one resend and wait until it is received.
async fn request_refresh(
    flooder: &mut OwnedWriteHalf,
    rr_rx: &mut mpsc::UnboundedReceiver<RouteRefreshSubtype>,
) {
    flooder.write_all(&ROUTE_REFRESH).await.unwrap();
    assert_eq!(rr_rx.recv().await, Some(RouteRefreshSubtype::BoRR));
    assert_eq!(rr_rx.recv().await, Some(RouteRefreshSubtype::EoRR));
}

/// Resends to one peer must not hold up another peer's UPDATEs.
#[tokio::test]
async fn test_route_refresh_flood_latency() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();

    let mut bgpd = BgpdProcess::spawn(65000, Ipv4Addr::new(1, 1, 1, 1))
        .await
        .unwrap();
    let mut client = bgpd.connect_grpc().await.unwrap();
    let target: SocketAddr = format!("127.0.0.1:{}", bgpd.bgp_port).parse().unwrap();
    create_load_test_policies(&mut client).await;

    let mut upstream = establish_upstream_peers(&target.to_string(), &mut client, 1)
        .await
        .pop()
        .unwrap();
    let table = generate_test_routes(Ipv4Addr::new(10, 0, 0, 0), TABLE_ROUTES, 24);
    announce(&mut upstream, &table).await;
    wait_for_routes(&mut client, TABLE_ROUTES).await;

    let mut flooders = Vec::new();
    for addr in FLOODER_ADDRS {
        flooders.push(connect_flooder(&mut client, addr, target).await);
    }

    // Time one resend
    let (flooder, rr_rx) = &mut flooders[0];
    let start = Instant::now();
    request_refresh(flooder, rr_rx).await;
    let one_resend = start.elapsed();

    // Every flooder sends a burst. Once the first resend starts, the bursts are
    // queued ahead of anything the upstream peer sends next.
    for (flooder, _) in &mut flooders {
        flooder
            .write_all(&ROUTE_REFRESH.repeat(REQUESTS))
            .await
            .unwrap();
    }
    let (_, rr_rx) = &mut flooders[0];
    assert_eq!(rr_rx.recv().await, Some(RouteRefreshSubtype::BoRR));

    // Time a new upstream route
    let start = Instant::now();
    let new_route = generate_test_routes(Ipv4Addr::new(200, 0, 0, 0), 1, 24);
    announce(&mut upstream, &new_route).await;
    wait_for_routes(&mut client, TABLE_ROUTES + 1).await;
    let delay = start.elapsed();

    tracing::info!("one resend: {one_resend:?}, new route during the bursts: {delay:?}");
    // Waiting for a resend to every flooder would take about four times
    // one_resend
    assert!(
        delay < one_resend,
        "new route took {delay:?}, one resend takes {one_resend:?}"
    );

    bgpd.kill();
}

/// BoRR/EoRR from a peer without routes must not scan the whole Loc-RIB.
#[tokio::test]
async fn test_borr_eorr_flood_latency() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();

    let mut bgpd = BgpdProcess::spawn(65000, Ipv4Addr::new(1, 1, 1, 1))
        .await
        .unwrap();
    let mut client = bgpd.connect_grpc().await.unwrap();
    let target: SocketAddr = format!("127.0.0.1:{}", bgpd.bgp_port).parse().unwrap();
    create_load_test_policies(&mut client).await;

    let mut upstream = establish_upstream_peers(&target.to_string(), &mut client, 1)
        .await
        .pop()
        .unwrap();
    let table = generate_test_routes(Ipv4Addr::new(10, 0, 0, 0), TABLE_ROUTES, 24);
    let start = Instant::now();
    announce(&mut upstream, &table).await;
    wait_for_routes(&mut client, TABLE_ROUTES).await;
    let table_load_time = start.elapsed();

    let addr = FLOODER_ADDRS[0];
    let (mut flooder, _rr_rx) = connect_flooder(&mut client, addr, target).await;

    // The flooder's route after the markers lands once all of them are
    // processed.
    let own = generate_test_routes(Ipv4Addr::new(201, 0, 0, 0), 1, 24);
    let mut burst = [BORR, EORR].concat().repeat(MARKER_PAIRS);
    burst.extend(flooder_update(addr, own[0]));
    let start = Instant::now();
    flooder.write_all(&burst).await.unwrap();
    let new_route = generate_test_routes(Ipv4Addr::new(200, 0, 0, 0), 1, 24);
    announce(&mut upstream, &new_route).await;
    wait_for_routes(&mut client, TABLE_ROUTES + 2).await;
    let elapsed = start.elapsed();

    tracing::info!("table load: {table_load_time:?}, {MARKER_PAIRS} BoRR/EoRR pairs: {elapsed:?}");
    // A Loc-RIB scan per marker makes the flood take about 30 table loads
    assert!(
        elapsed < table_load_time * 3,
        "{MARKER_PAIRS} pairs took {elapsed:?}, table load took {table_load_time:?}"
    );

    bgpd.kill();
}
