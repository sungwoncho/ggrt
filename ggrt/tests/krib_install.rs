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

use ggrt::bgp::grpc::proto::{ListRoutesRequest, RibType, Route, SessionConfig};
use ggrt::krib::{
    self, FibNextHop, FibRoute, FibRouteKind, InterfaceIndex, InterfaceInfo, KernelNextHop,
    KernelRoute, KribChange, MemoryKernel, Neighbor, NextHop, ProtocolRoute, RouteInstall,
    RouteProtocol, Via, Weight,
};
use ggrt::net::IpNetwork;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn lo_index() -> InterfaceIndex {
    InterfaceIndex::new(1).unwrap()
}

/// A kernel with lo up, on 127.0.0.0/8.
fn kernel_with_lo() -> MemoryKernel {
    let kernel = MemoryKernel::new();
    kernel.set_ifaces(vec![InterfaceInfo {
        index: lo_index(),
        name: "lo".to_string(),
        addrs: vec!["127.0.0.1".parse().unwrap()],
        up: true,
    }]);
    kernel.add_other_route(other_route("127.0.0.0/8", None), false);
    kernel
}

async fn setup() -> (TestServer, FakePeer, MemoryKernel) {
    let kernel = kernel_with_lo();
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
                nhs: vec![KernelNextHop {
                    neighbor: Neighbor {
                        addr: gateway.parse().unwrap(),
                        ifindex: lo_index(),
                        onlink: false,
                    },
                    weight: Weight::ONE,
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
async fn test_routes_deleted_once_every_client_is_gone() {
    let kernel = kernel_with_lo();
    let krib = krib::start(kernel.clone(), RouteInstall::On { metric: 20 })
        .await
        .unwrap();
    krib.update(vec![KribChange::Set(ProtocolRoute {
        protocol: RouteProtocol::Bgp,
        prefix: "10.0.0.0/24".parse().unwrap(),
        nhs: BTreeMap::from([(NextHop::Direct("127.0.0.2".parse().unwrap()), Weight::ONE)]),
    })]);
    poll_kernel(&kernel, installed(&["10.0.0.0/24"], "127.0.0.2")).await;

    // The kernel still has its event sender.
    drop(krib);
    poll_kernel(&kernel, HashMap::new()).await;
}

fn iface(idx: u32, name: &str, addrs: &[&str]) -> InterfaceInfo {
    InterfaceInfo {
        index: InterfaceIndex::new(idx).unwrap(),
        name: name.to_string(),
        addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
        up: true,
    }
}

#[tokio::test]
async fn test_link_local_nh_follows_session_iface() {
    let kernel = kernel_with_lo();
    let config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..session_config_with_gr_timer(120)
            }),
        )
        .await
        .unwrap();
    apply_permit_all(&server, "127.0.0.2").await;
    let connect = || async {
        let mut graceful_restart = build_gr_capability(120, false);
        graceful_restart[5] = 2; // AFI = IPv6
        let peer = FakePeer::connect_and_handshake(
            Some("127.0.0.2"),
            &server,
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            Some(vec![
                build_multiprotocol_capability_ipv6_unicast(),
                build_capability_4byte_asn(65002),
                graceful_restart,
            ]),
        )
        .await;
        poll_peer_established(&server, "127.0.0.2").await;
        peer
    };
    let mut peer = connect().await;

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

    let installed_on = |idx| {
        let prefix: IpNetwork = "2001:db9::/32".parse().unwrap();
        let route = KernelRoute {
            prefix,
            nhs: vec![KernelNextHop {
                neighbor: Neighbor {
                    addr: IpAddr::V6(link_local),
                    ifindex: InterfaceIndex::new(idx).unwrap(),
                    onlink: false,
                },
                weight: Weight::ONE,
            }],
        };
        HashMap::from([(prefix, route)])
    };
    poll_kernel(&kernel, installed_on(1)).await;

    let addr = "127.0.0.1";
    // (name, interfaces, index of the one the route goes through)
    let steps = [
        (
            "address moved to eth1",
            vec![iface(1, "lo", &[]), iface(2, "eth1", &[addr])],
            Some(2),
        ),
        ("eth1 deleted", vec![iface(1, "lo", &[])], None),
        (
            "eth1 created again",
            vec![iface(1, "lo", &[]), iface(3, "eth1", &[addr])],
            Some(3),
        ),
    ];
    for (name, ifaces, idx) in steps {
        kernel.set_ifaces(ifaces);
        let expected = idx.map(installed_on).unwrap_or_default();
        poll_until(
            || async {
                kernel.routes() == expected
                    && has_route(&server, "2001:db9::/32").await == idx.is_some()
            },
            name,
        )
        .await;
    }

    // The address moves while the session is down. The stale route goes
    // through the new interface once the peer is back, without a new UPDATE.
    drop(peer);
    poll_peer_not_established(&server, "127.0.0.2").await;
    kernel.set_ifaces(vec![iface(3, "eth1", &[]), iface(4, "eth2", &[addr])]);
    poll_while(
        || async { kernel.routes() == installed_on(3) },
        Duration::from_secs(1),
        "stale route moved without a session",
    )
    .await;
    let _peer = connect().await;
    poll_kernel(&kernel, installed_on(4)).await;
}

/// Another program's route out of interface 1, through `gateway` if any.
fn other_route(prefix: &str, gateway: Option<&str>) -> FibRoute {
    FibRoute {
        prefix: prefix.parse().unwrap(),
        metric: 0,
        ours: false,
        kind: FibRouteKind::Unicast,
        nhs: vec![FibNextHop {
            via: gateway.map_or(Via::Interface(lo_index()), |gateway| {
                Via::Gateway(Neighbor {
                    addr: gateway.parse().unwrap(),
                    ifindex: lo_index(),
                    onlink: false,
                })
            }),
            weight: Weight::ONE,
        }],
    }
}

#[tokio::test]
async fn test_ibgp_next_hop_resolves_through_kernel_routes() {
    let kernel = kernel_with_lo();
    kernel.add_other_route(other_route("0.0.0.0/0", Some("127.0.0.9")), false);
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    add_passive_peer(&mut config, "127.0.0.2");
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    let mut peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65001,
        Ipv4Addr::new(2, 2, 2, 2),
        None,
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;

    // Next hop 10.255.0.1, a loopback reached through the IGP.
    peer.send_raw(&build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(10, 255, 0, 1)),
            &attr_local_pref(100),
        ],
        &[24, 10, 0, 0],
        None,
    ))
    .await;
    poll_until(
        || async {
            !routes_of(&server, RibType::AdjIn, "127.0.0.2")
                .await
                .is_empty()
        },
        "route 10.0.0.0/24 in the Adj-RIB-In",
    )
    .await;
    poll_while(
        || async { kernel.routes().is_empty() && !has_route(&server, "10.0.0.0/24").await },
        Duration::from_secs(1),
        "used through the default route",
    )
    .await;

    let installed_via = |gateway: &str| {
        let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let route = KernelRoute {
            prefix,
            nhs: vec![KernelNextHop {
                neighbor: Neighbor {
                    addr: gateway.parse().unwrap(),
                    ifindex: lo_index(),
                    onlink: false,
                },
                weight: Weight::ONE,
            }],
        };
        HashMap::from([(prefix, route)])
    };
    kernel.add_other_route(other_route("10.255.0.0/16", Some("127.0.0.3")), true);
    poll_kernel(&kernel, installed_via("127.0.0.3")).await;

    // The IGP moves the next hop: our route follows.
    kernel.add_other_route(other_route("10.255.0.1/32", Some("127.0.0.4")), true);
    poll_kernel(&kernel, installed_via("127.0.0.4")).await;

    kernel.delete_other_route("10.255.0.1/32".parse().unwrap(), 0, true);
    kernel.delete_other_route("10.255.0.0/16".parse().unwrap(), 0, true);
    poll_kernel(&kernel, HashMap::new()).await;
}

async fn routes_of(server: &TestServer, rib_type: RibType, peer_addr: &str) -> Vec<Route> {
    server
        .client
        .list_routes(ListRoutesRequest {
            rib_type: Some(rib_type as i32),
            peer_addr: Some(peer_addr.to_string()),
            ..Default::default()
        })
        .await
        .unwrap_or_default()
}

/// A server with a session to each peer (address, ASN), accepting and sending
/// every route.
async fn setup_peers(kernel: &MemoryKernel, peers: &[(&str, u32)]) -> (TestServer, Vec<FakePeer>) {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    for (addr, _) in peers {
        add_passive_peer(&mut config, addr);
    }
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    let mut sessions = Vec::new();
    for (addr, asn) in peers {
        let router_id = addr.parse().unwrap();
        let peer =
            FakePeer::connect_and_handshake(Some(addr), &server, *asn, router_id, None).await;
        poll_peer_established(&server, addr).await;
        apply_import_accept_all(&server, addr).await;
        apply_export_accept_all(&server, addr).await;
        sessions.push(peer);
    }
    (server, sessions)
}

async fn announce(
    peer: &mut FakePeer,
    nlri: &[u8],
    nh: &str,
    as_path: Vec<u16>,
    local_pref: Option<u32>,
) {
    let mut attrs = vec![
        attr_origin_igp(),
        attr_as_path_2byte(as_path),
        attr_next_hop(nh.parse().unwrap()),
    ];
    attrs.extend(local_pref.map(attr_local_pref));
    let attrs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
    peer.send_raw(&build_raw_update(&[], &attrs, nlri, None))
        .await;
}

/// The last AS in the AS_PATH of the first path for `prefix`.
fn origin_as(routes: &[Route], prefix: &str) -> Option<u32> {
    let route = routes
        .iter()
        .find(|route| route_has_prefix(route, prefix))?;
    let segment = route.paths.first()?.as_path.last()?;
    segment.asns.last().copied()
}

/// Polls until the best path for `prefix` is the one from `expected`, in the
/// Loc-RIB and as sent to `downstream`.
async fn poll_best(
    server: &TestServer,
    downstream: &str,
    prefix: &str,
    expected: Option<u32>,
    name: &str,
) {
    poll_until(
        || async {
            let loc = server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap_or_default();
            let sent = routes_of(server, RibType::AdjOut, downstream).await;
            origin_as(&loc, prefix) == expected && origin_as(&sent, prefix) == expected
        },
        &format!(
            "{}: best path for {} is not from {:?}",
            name, prefix, expected
        ),
    )
    .await;
}

#[tokio::test]
async fn test_best_path_follows_nh_state() {
    let first = |metric| FibRoute {
        metric,
        ..other_route("10.255.0.1/32", Some("127.0.0.8"))
    };
    let second = |metric| FibRoute {
        metric,
        ..other_route("10.255.0.2/32", Some("127.0.0.9"))
    };
    let kernel = kernel_with_lo();
    kernel.add_other_route(first(10), false);
    kernel.add_other_route(second(20), false);
    let peers = [
        ("127.0.0.2", 65001),
        ("127.0.0.3", 65001),
        ("127.0.0.4", 65004),
    ];
    let (server, mut sessions) = setup_peers(&kernel, &peers).await;
    let nlri = [24, 10, 0, 0];
    announce(
        &mut sessions[0],
        &nlri,
        "10.255.0.1",
        vec![65010],
        Some(100),
    )
    .await;
    announce(
        &mut sessions[1],
        &nlri,
        "10.255.0.2",
        vec![65011],
        Some(100),
    )
    .await;

    let delete = |route: FibRoute| kernel.delete_other_route(route.prefix, route.metric, true);
    type Change<'a> = Box<dyn Fn() + 'a>;
    // (name, change in the kernel, origin AS of the best path)
    let steps: Vec<(&str, Change, Option<u32>)> = vec![
        ("lower IGP metric", Box::new(|| {}), Some(65010)),
        (
            "the IGP metric is higher now",
            Box::new(|| {
                kernel.add_other_route(first(30), true);
                delete(first(10));
            }),
            Some(65011),
        ),
        (
            "its next hop is unreachable",
            Box::new(|| delete(second(20))),
            Some(65010),
        ),
        (
            "both next hops are unreachable",
            Box::new(|| delete(first(30))),
            None,
        ),
        (
            "a blackhole next hop is still advertised",
            Box::new(|| {
                let blackhole = FibRoute {
                    kind: FibRouteKind::Blackhole,
                    nhs: Vec::new(),
                    ..second(0)
                };
                kernel.add_other_route(blackhole, true);
            }),
            Some(65011),
        ),
    ];
    for (name, change, expected) in steps {
        change();
        poll_best(&server, "127.0.0.4", "10.0.0.0/24", expected, name).await;
    }
    assert!(kernel.routes().is_empty(), "blackhole next hop installed");
}

/// A peer moves a route to a next hop we haven't seen: other peers get the new
/// path, without a withdrawal first.
#[tokio::test]
async fn test_new_nh_does_not_withdraw_route() {
    let kernel = kernel_with_lo();
    kernel.add_other_route(other_route("10.255.0.0/16", Some("127.0.0.9")), false);
    let peers = [("127.0.0.2", 65001), ("127.0.0.4", 65004)];
    let (server, mut sessions) = setup_peers(&kernel, &peers).await;
    for (nh, origin) in [
        ("10.255.0.1", 65010),
        ("10.255.0.2", 65011),
        ("10.255.0.3", 65012),
    ] {
        let as_path = vec![origin];
        announce(&mut sessions[0], &[24, 10, 0, 0], nh, as_path, Some(100)).await;
        // An End-of-RIB has no routes.
        let update = loop {
            let update = sessions[1].read_update().await;
            if !update.nlri_list().is_empty() || !update.withdrawn_routes().is_empty() {
                break update;
            }
        };
        assert!(update.withdrawn_routes().is_empty(), "{}", nh);
        let expected = Some(u32::from(origin));
        poll_best(&server, "127.0.0.4", "10.0.0.0/24", expected, nh).await;
    }
}

/// Announces 10.0.0.0/24 and 2001:db9::/32 with these next hops.
async fn announce_both(peer: &mut FakePeer, ipv4_nh: &str, ipv6_nh: &str) {
    let ipv4 = attr_next_hop(ipv4_nh.parse().unwrap());
    let ipv6 = attr_mp_reach_ipv6(ipv6_nh.parse().unwrap(), &[32, 0x20, 0x01, 0x0d, 0xb9]);
    let ipv4_nlri: &[u8] = &[24, 10, 0, 0];
    for (nh, nlri) in [(ipv4, ipv4_nlri), (ipv6, &[])] {
        let attrs: [&[u8]; 3] = [&attr_origin_igp(), &peer.as_path(), &nh];
        peer.send_raw(&build_raw_update(&[], &attrs, nlri, None))
            .await;
    }
}

#[tokio::test]
async fn test_best_path_follows_direct_nh() {
    let eth1 = InterfaceIndex::new(2).unwrap();
    let kernel = kernel_with_lo();
    let set_eth1 = |up| {
        kernel.set_ifaces(vec![
            iface(1, "lo", &["127.0.0.1", "2001:db8:9::1"]),
            InterfaceInfo {
                up,
                ..iface(2, "eth1", &["10.1.0.1", "2001:db8:1::1"])
            },
        ]);
    };
    set_eth1(true);
    kernel.add_other_route(other_route("2001:db8:9::/64", None), false);
    let subnets = ["10.1.0.0/24", "2001:db8:1::/64"].map(|prefix| {
        let mut connected = other_route(prefix, None);
        connected.nhs[0].via = Via::Interface(eth1);
        connected
    });
    for subnet in &subnets {
        kernel.add_other_route(subnet.clone(), false);
    }
    // An address behind a gateway isn't connected.
    kernel.add_other_route(other_route("10.255.0.0/16", Some("127.0.0.9")), false);
    kernel.add_other_route(
        other_route("2001:db8:ff::/48", Some("2001:db8:9::9")),
        false,
    );

    let config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    let mut sessions = Vec::new();
    for (addr, asn) in [
        ("127.0.0.2", 65002),
        ("127.0.0.3", 65003),
        ("127.0.0.4", 65004),
    ] {
        sessions.push(connect_fake_peer(&server, addr, asn).await);
        apply_permit_all(&server, addr).await;
    }
    let prefixes = ["10.0.0.0/24", "2001:db9::/32"];
    let poll_both = |expected, name| {
        let server = &server;
        async move {
            for prefix in prefixes {
                poll_best(server, "127.0.0.4", prefix, Some(expected), name).await;
            }
        }
    };

    announce_both(&mut sessions[0], "10.1.0.2", "2001:db8:1::2").await;
    announce_both(&mut sessions[1], "127.0.0.3", "2001:db8:9::3").await;
    poll_both(65002, "both links up").await;
    set_eth1(false);
    poll_both(65003, "link down").await;
    set_eth1(true);
    poll_both(65002, "link up").await;

    // The link stays up, e.g. the subnet moved to another routing table.
    for subnet in &subnets {
        kernel.delete_other_route(subnet.prefix, subnet.metric, true);
    }
    poll_both(65003, "no route to the subnet").await;
    for subnet in &subnets {
        kernel.add_other_route(subnet.clone(), true);
    }
    poll_both(65002, "route to the subnet is back").await;

    announce_both(&mut sessions[0], "10.255.0.1", "2001:db8:ff::1").await;
    poll_both(65003, "not connected").await;
    let received = routes_of(&server, RibType::AdjIn, "127.0.0.2").await;
    for prefix in prefixes {
        assert_eq!(origin_as(&received, prefix), Some(65002), "{}", prefix);
    }
}

#[tokio::test]
async fn test_routes_that_need_each_other_settle() {
    let kernel = kernel_with_lo();
    let peers = [("127.0.0.2", 65001), ("127.0.0.3", 65003)];
    let (server, mut sessions) = setup_peers(&kernel, &peers).await;

    // Alone, each is reachable through 10.0.0.0/8. Together they loop.
    for (nlri, nh) in [([16, 10, 2], "10.1.0.1"), ([16, 10, 1], "10.2.0.1")] {
        announce(&mut sessions[0], &nlri, nh, vec![65010], Some(100)).await;
    }
    poll_until(
        || async { routes_of(&server, RibType::AdjIn, "127.0.0.2").await.len() == 2 },
        "both routes received",
    )
    .await;
    // Both next hops become reachable at once. The routes of the lowest,
    // 10.1.0.1, are dropped.
    kernel.add_other_route(other_route("10.0.0.0/8", Some("127.0.0.9")), true);
    let highest_is_used = || async {
        has_route(&server, "10.1.0.0/16").await
            && !has_route(&server, "10.2.0.0/16").await
            && kernel.routes() == installed(&["10.1.0.0/16"], "127.0.0.9")
    };
    poll_until_stable(
        highest_is_used,
        Duration::from_secs(1),
        "only 10.1.0.0/16 is used",
    )
    .await;

    // A loopback announced with itself as next hop, preferred over the route
    // that makes it reachable.
    let loopback = [32, 172, 16, 0, 1];
    announce(&mut sessions[1], &loopback, "127.0.0.3", vec![65003], None).await;
    announce(
        &mut sessions[0],
        &loopback,
        "172.16.0.1",
        vec![65010],
        Some(200),
    )
    .await;
    let working_route_is_used = || async {
        let received = routes_of(&server, RibType::AdjIn, "127.0.0.2").await;
        let loc = server
            .client
            .list_routes(ListRoutesRequest::default())
            .await
            .unwrap_or_default();
        origin_as(&received, "172.16.0.1/32") == Some(65010)
            && origin_as(&loc, "172.16.0.1/32") == Some(65003)
    };
    poll_until_stable(
        working_route_is_used,
        Duration::from_secs(1),
        "the working route is used",
    )
    .await;
}

/// Reads UPDATEs until one announces `last`. Returns the withdrawn and the
/// announced prefixes, without `last`.
async fn read_changes_until(peer: &mut FakePeer, last: &str) -> (Vec<String>, Vec<String>) {
    let mut withdrawn = Vec::new();
    let mut announced = Vec::new();
    loop {
        let update = peer.read_update().await;
        withdrawn.extend(
            update
                .withdrawn_routes()
                .iter()
                .map(|nlri| nlri.prefix.to_string()),
        );
        announced.extend(
            update
                .nlri_list()
                .iter()
                .map(|nlri| nlri.prefix.to_string()),
        );
        if let Some(index) = announced.iter().position(|prefix| prefix == last) {
            announced.remove(index);
            withdrawn.sort();
            return (withdrawn, announced);
        }
    }
}

/// Two pairs of routes come to need each other. Of each pair, one route is
/// withdrawn. The routes reached through them stay.
#[tokio::test]
async fn test_routes_behind_a_loop_are_not_withdrawn() {
    let kernel = kernel_with_lo();
    kernel.add_other_route(other_route("10.0.0.0/8", Some("127.0.0.8")), false);
    for prefix in ["10.2.0.0/16", "10.4.0.0/16"] {
        kernel.add_other_route(other_route(prefix, Some("127.0.0.9")), false);
    }
    let peers = [("127.0.0.2", 65001), ("127.0.0.4", 65004)];
    let (server, mut sessions) = setup_peers(&kernel, &peers).await;

    // The routes of the pairs, then those behind them. Their next hops are
    // lower than those of the pairs.
    let routes: [(&[u8], &str); 9] = [
        (&[16, 10, 1], "10.2.0.1"),
        (&[16, 10, 2], "10.1.255.1"),
        (&[16, 10, 3], "10.4.0.1"),
        (&[16, 10, 4], "10.3.255.1"),
        (&[24, 20, 0, 1], "10.1.0.1"),
        (&[24, 20, 0, 2], "10.1.0.2"),
        (&[24, 20, 0, 3], "10.1.0.3"),
        (&[24, 20, 0, 4], "10.3.0.1"),
        (&[24, 20, 0, 5], "10.3.0.2"),
    ];
    for (nlri, nh) in routes {
        announce(&mut sessions[0], nlri, nh, vec![65010], Some(100)).await;
    }
    let behind = [
        "20.0.1.0/24",
        "20.0.2.0/24",
        "20.0.3.0/24",
        "20.0.4.0/24",
        "20.0.5.0/24",
    ];
    let mut all = vec!["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16", "10.4.0.0/16"];
    all.extend(behind);
    poll_kernel(&kernel, installed(&all, "127.0.0.9")).await;

    let marker = |host| [32, 30, 0, 0, host];
    announce(
        &mut sessions[0],
        &marker(1),
        "127.0.0.2",
        vec![65010],
        Some(100),
    )
    .await;
    read_changes_until(&mut sessions[1], "30.0.0.1/32").await;

    for prefix in ["10.2.0.0/16", "10.4.0.0/16"] {
        kernel.delete_other_route(prefix.parse().unwrap(), 0, true);
    }
    let mut kept = vec!["10.1.0.0/16", "10.3.0.0/16"];
    kept.extend(behind);
    let mut expected = installed(&kept, "127.0.0.8");
    expected.extend(installed(&["30.0.0.1/32"], "127.0.0.2"));
    poll_kernel(&kernel, expected).await;

    announce(
        &mut sessions[0],
        &marker(2),
        "127.0.0.2",
        vec![65010],
        Some(100),
    )
    .await;
    let (withdrawn, announced) = read_changes_until(&mut sessions[1], "30.0.0.2/32").await;
    assert_eq!(withdrawn, ["10.2.0.0/16", "10.4.0.0/16"]);
    assert!(announced.is_empty(), "{:?}", announced);
    assert!(!has_route(&server, "10.2.0.0/16").await);
}
