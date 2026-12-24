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
use ggrt::krib::{InterfaceInfo, KernelNextHop, KernelRoute, MemoryKernel};
use ggrt::net::IpNetwork;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

async fn setup() -> (TestServer, FakePeer, MemoryKernel) {
    let kernel = MemoryKernel::new();
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    add_passive_peer(&mut config, "127.0.0.2");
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

fn interface(index: u32, name: &str, addrs: &[&str]) -> InterfaceInfo {
    InterfaceInfo {
        index,
        name: name.to_string(),
        addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
        up: true,
    }
}

#[tokio::test]
async fn test_link_local_next_hop_goes_through_session_interface() {
    let kernel = MemoryKernel::new();
    kernel.set_interfaces(vec![interface(1, "lo", &["127.0.0.1"])]);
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

/// Establishes a session with IPv6 unicast and graceful restart, and
/// announces 2001:db9::/32 with only a link-local next hop.
async fn announce_link_local_route(server: &TestServer) -> FakePeer {
    let mut graceful_restart = build_gr_capability(120, false);
    graceful_restart[5] = 2; // AFI IPv6
    let mut peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![
            build_multiprotocol_capability_ipv6_unicast(),
            build_capability_4byte_asn(65002),
            graceful_restart,
        ]),
    )
    .await;
    poll_peer_established(server, "127.0.0.2").await;
    let mp_reach = attr_mp_reach_ipv6("fe80::2".parse().unwrap(), &[32, 0x20, 0x01, 0x0d, 0xb9]);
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
    peer
}

#[tokio::test]
async fn test_link_local_route_follows_session_interface() {
    let kernel = MemoryKernel::new();
    kernel.set_interfaces(vec![interface(1, "wg0", &["127.0.0.1"])]);
    let config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                afi_safis: vec![afi_safi_ipv6_unicast()],
                passive_mode: Some(true),
                ..session_config_with_gr_timer(120)
            }),
        )
        .await
        .unwrap();
    apply_permit_all(&server, "127.0.0.2").await;

    let prefix: IpNetwork = "2001:db9::/32".parse().unwrap();
    let route_on = |ifindex: u32| {
        let route = KernelRoute {
            prefix,
            next_hops: vec![KernelNextHop {
                gateway: "fe80::2".parse().unwrap(),
                ifindex: Some(ifindex),
                weight: 1,
            }],
        };
        HashMap::from([(prefix, route)])
    };
    let mut peer = announce_link_local_route(&server).await;
    poll_kernel(&kernel, route_on(1)).await;

    // (name, whether the session restarts, interfaces after it, the
    // route's interface)
    let cases = [
        (
            "created again under the session",
            false,
            vec![interface(2, "wg0", &["127.0.0.1"])],
            2,
        ),
        (
            "created again while the peer restarts",
            true,
            vec![interface(3, "wg0", &["127.0.0.1"])],
            3,
        ),
        (
            "peer returns on another interface",
            true,
            vec![
                interface(3, "wg0", &[]),
                interface(4, "wg1", &["127.0.0.1"]),
            ],
            4,
        ),
    ];
    for (name, restarts, interfaces, ifindex) in cases {
        println!("{}", name);
        if restarts {
            drop(peer);
            poll_peer_not_established(&server, "127.0.0.2").await;
            kernel.set_interfaces(interfaces);
            peer = announce_link_local_route(&server).await;
        } else {
            kernel.set_interfaces(vec![]);
            poll_kernel(&kernel, HashMap::new()).await;
            kernel.set_interfaces(interfaces);
        }
        poll_kernel(&kernel, route_on(ifindex)).await;
    }
}
