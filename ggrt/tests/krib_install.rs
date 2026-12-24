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
    self, FibNextHop, FibRoute, FibRouteKind, InterfaceInfo, KernelError, KernelNextHop,
    KernelRoute, KribChange, MemoryKernel, ProtocolNextHop, ProtocolRoute, RouteProtocol, RunMode,
    WeightedNextHop,
};
use ggrt::net::IpNetwork;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const OUT_OF_FILES: KernelError = KernelError::Io(libc::EMFILE);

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

#[tokio::test]
async fn test_failed_read_is_retried() {
    struct Case {
        name: &'static str,
        /// Fail reads of the interfaces, and of the routes.
        fails: (bool, bool),
        /// The interfaces after the change. None: only route events are lost.
        interfaces: Option<Vec<InterfaceInfo>>,
    }
    let interface = |index, name: &str| InterfaceInfo {
        index,
        name: name.to_string(),
        addrs: vec![],
        up: true,
    };
    let eth0 = interface(2, "eth0");
    let cases = [
        Case {
            name: "interfaces, link down and up again",
            fails: (true, false),
            interfaces: Some(vec![eth0.clone()]),
        },
        Case {
            name: "interfaces, link created again",
            fails: (true, false),
            interfaces: Some(vec![interface(3, "eth0")]),
        },
        Case {
            name: "routes, link created again",
            fails: (false, true),
            interfaces: Some(vec![interface(3, "eth0")]),
        },
        Case {
            name: "routes, route events lost",
            fails: (false, true),
            interfaces: None,
        },
        Case {
            name: "both, link created again",
            fails: (true, true),
            interfaces: Some(vec![interface(3, "eth0")]),
        },
    ];
    let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
    let expected = installed(&["10.0.0.0/24"], "192.0.2.1");
    for case in cases {
        let kernel = MemoryKernel::new();
        kernel.set_interfaces(vec![eth0.clone()]);
        let krib = krib::start(kernel.clone(), RunMode::InstallRoutes { metric: 20 })
            .await
            .unwrap();
        krib.update(vec![KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix,
            next_hops: vec![WeightedNextHop::new(ProtocolNextHop::Global(
                "192.0.2.1".parse().unwrap(),
            ))],
        })]);
        poll_kernel(&kernel, expected.clone()).await;

        let (interfaces_fail, routes_fail) = case.fails;
        kernel.set_interfaces_error(interfaces_fail.then_some(OUT_OF_FILES));
        kernel.set_routes_error(routes_fail.then_some(OUT_OF_FILES));
        kernel.remove_route(&prefix);
        let current = match case.interfaces {
            Some(interfaces) => {
                kernel.set_interfaces(interfaces.clone());
                interfaces
            }
            None => {
                kernel.lose_route_events();
                vec![eth0.clone()]
            }
        };
        // The lookup is answered after the failed read.
        let _ = krib.interface("eth0").await;
        assert!(kernel.routes().is_empty(), "{}", case.name);

        kernel.set_interfaces_error(None);
        kernel.set_routes_error(None);
        poll_until(
            || async {
                kernel.routes() == expected
                    && krib.interface("eth0").await.as_ref() == current.first()
            },
            case.name,
        )
        .await;
    }
}

#[tokio::test]
async fn test_failed_first_route_read_is_retried() {
    let kernel = MemoryKernel::new();
    let connected = FibRoute {
        prefix: "192.0.2.0/24".parse().unwrap(),
        metric: 0,
        ours: false,
        kind: FibRouteKind::Unicast,
        next_hops: vec![FibNextHop {
            gateway: None,
            ifindex: Some(2),
            weight: 1,
        }],
    };
    kernel.add_other_route(connected.clone(), false);
    kernel.set_routes_error(Some(OUT_OF_FILES));
    let krib = krib::start(kernel.clone(), RunMode::InterfacesOnly)
        .await
        .unwrap();
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    assert_eq!(krib.fib_lookup(addr).await, None);

    kernel.set_routes_error(None);
    poll_until(
        || async { krib.fib_lookup(addr).await.as_ref() == Some(&connected) },
        "the kernel's routes read again",
    )
    .await;
}
