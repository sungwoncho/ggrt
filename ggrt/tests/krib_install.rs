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

//! Tests for BGP best routes installed in the kernel through krib.

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::SessionConfig;
use ggrt::krib::{
    FibNextHop, FibRoute, FibRouteKind, InterfaceInfo, KernelNextHop, KernelRoute, MemoryKernel,
};
use ggrt::net::IpNetwork;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

async fn setup() -> (TestServer, FakePeer, MemoryKernel) {
    let kernel = MemoryKernel::new();
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    add_passive_peer(&mut config, "127.0.0.2");
    add_passive_peer(&mut config, "127.0.0.3");
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    let peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        None,
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;
    (server, peer, kernel)
}

fn installed(prefixes: &[&str], gateway: &str) -> HashMap<IpNetwork, KernelRoute> {
    prefixes
        .iter()
        .map(|prefix| {
            let prefix: IpNetwork = prefix.parse().unwrap();
            let route = KernelRoute {
                prefix,
                next_hops: vec![KernelNextHop {
                    gateway: gateway.parse().unwrap(),
                    ifindex: None,
                    weight: 1,
                }],
            };
            (prefix, route)
        })
        .collect()
}

async fn poll_kernel(kernel: &MemoryKernel, expected: HashMap<IpNetwork, KernelRoute>) {
    poll_until(
        || async { kernel.routes() == expected },
        &format!("kernel routes {:?}, want {:?}", kernel.routes(), expected),
    )
    .await;
}

#[tokio::test]
async fn test_best_routes_installed_and_removed() {
    let (server, mut peer, kernel) = setup().await;
    let next_hop = peer.addr.clone();

    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 0], "10.0.0.0/24").await;
    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 1], "10.0.1.0/24").await;
    poll_kernel(
        &kernel,
        installed(&["10.0.0.0/24", "10.0.1.0/24"], &next_hop),
    )
    .await;

    peer.send_raw(&build_raw_update(&[24, 10, 0, 0], &[], &[], None))
        .await;
    poll_kernel(&kernel, installed(&["10.0.1.0/24"], &next_hop)).await;

    // Peer down withdraws its routes.
    drop(peer);
    poll_kernel(&kernel, HashMap::new()).await;
}

#[tokio::test]
async fn test_bgp_shutdown_removes_routes() {
    let (server, mut peer, kernel) = setup().await;
    let next_hop = peer.addr.clone();

    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 0], "10.0.0.0/24").await;
    poll_kernel(&kernel, installed(&["10.0.0.0/24"], &next_hop)).await;

    server.bgp.shutdown().await.unwrap();
    poll_kernel(&kernel, HashMap::new()).await;
}

#[tokio::test]
async fn test_link_local_next_hop_goes_through_session_interface() {
    let kernel = MemoryKernel::new();
    kernel.set_interfaces(vec![InterfaceInfo {
        index: 1,
        name: "lo".to_string(),
        addrs: vec!["127.0.0.1".parse().unwrap()],
        up: true,
    }]);
    let config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    apply_permit_all(&server, "127.0.0.2").await;
    let mut peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![
            build_multiprotocol_capability_ipv6_unicast(),
            build_capability_4byte_asn(65002),
        ]),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;

    // Only a link-local next hop: the session's local address 127.0.0.1 is on lo.
    let link_local: Ipv6Addr = "fe80::2".parse().unwrap();
    let mp_reach = attr_mp_reach_ipv6(link_local, &[32, 0x20, 0x01, 0x0d, 0xb9]);
    peer.send_raw(&build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_4byte(vec![65002]),
            &mp_reach,
        ],
        &[],
        None,
    ))
    .await;

    let prefix: IpNetwork = "2001:db9::/32".parse().unwrap();
    let route = KernelRoute {
        prefix,
        next_hops: vec![KernelNextHop {
            gateway: IpAddr::V6(link_local),
            ifindex: Some(1),
            weight: 1,
        }],
    };
    poll_kernel(&kernel, HashMap::from([(prefix, route)])).await;
}

/// Another program's route.
fn other_route(prefix: &str) -> FibRoute {
    FibRoute {
        prefix: prefix.parse().unwrap(),
        metric: 0,
        ours: false,
        kind: FibRouteKind::Unicast,
        next_hops: vec![FibNextHop {
            gateway: None,
            ifindex: Some(1),
            weight: 1,
        }],
    }
}

#[tokio::test]
async fn test_route_to_own_next_hop() {
    // Two sessions announce 10.77.2.1/32: one with next hop 10.0.0.2, the
    // other with next hop 10.77.2.1 and a shorter AS path.
    // (other program's route, installed next hop)
    let cases = [
        (None, "10.0.0.2"),
        (Some("0.0.0.0/0"), "10.0.0.2"),
        (Some("10.77.2.0/24"), "10.77.2.1"),
    ];
    for (other, expected) in cases {
        let (server, mut link, kernel) = setup().await;
        if let Some(prefix) = other {
            kernel.add_other_route(other_route(prefix), true);
        }
        let mut loopback = FakePeer::connect_and_handshake(
            Some("127.0.0.3"),
            &server,
            65002,
            Ipv4Addr::new(3, 3, 3, 3),
            None,
        )
        .await;
        poll_peer_established(&server, "127.0.0.3").await;
        apply_import_accept_all(&server, "127.0.0.3").await;

        let announce = |asns: Vec<u16>, next_hop: Ipv4Addr, nlri: &[u8]| {
            build_raw_update(
                &[],
                &[
                    &attr_origin_igp(),
                    &attr_as_path_2byte(asns),
                    &attr_next_hop(next_hop),
                ],
                nlri,
                None,
            )
        };
        let host = [32, 10, 77, 2, 1];
        let link_next_hop = Ipv4Addr::new(10, 0, 0, 2);
        link.send_raw(&announce(vec![65002, 65009], link_next_hop, &host))
            .await;
        poll_kernel(&kernel, installed(&["10.77.2.1/32"], "10.0.0.2")).await;

        // The /24 shows that the host route before it was handled.
        let loopback_next_hop = Ipv4Addr::new(10, 77, 2, 1);
        for nlri in [&host[..], &[24, 10, 102, 0]] {
            loopback
                .send_raw(&announce(vec![65002], loopback_next_hop, nlri))
                .await;
        }
        let mut want = installed(&["10.77.2.1/32"], expected);
        want.extend(installed(&["10.102.0.0/24"], "10.77.2.1"));
        poll_kernel(&kernel, want).await;

        // With no other path left, it is used after all.
        link.send_raw(&build_raw_update(&host, &[], &[], None))
            .await;
        poll_kernel(
            &kernel,
            installed(&["10.77.2.1/32", "10.102.0.0/24"], "10.77.2.1"),
        )
        .await;
    }
}
