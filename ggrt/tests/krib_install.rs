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

use ggrt::bgp::grpc::proto::{BgpState, ListRoutesRequest, RibType, Route, SessionConfig};
use ggrt::bgp::wire::msg::{read_bgp_message_bytes, MessageType};
use ggrt::bgp::wire::msg_notification::{BgpError, CeaseSubcode};
use ggrt::bgp::wire::msg_update::UpdateMessage;
use ggrt::conf::bgp::{
    ActionsConfig, BgpConfig, PeerConfig as ConfPeerConfig, PolicyDefinitionConfig,
};
use ggrt::krib::{
    self, Gateway, IfaceIndex, IfaceInfo, IntendedNh, IntendedNhs, IntendedRoute, Kernel,
    KribChange, MemoryKernel, Nh, ObservedNh, ObservedRoute, ObservedRouteKind, ProtocolRoute,
    RouteInstall, RouteProtocol, SourceAddrs, Via, Weight,
};
use ggrt::net::IpNetwork;
use ggrt::telemetry::Telemetry;
use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

fn lo_index() -> IfaceIndex {
    IfaceIndex::new(1).unwrap()
}

/// A kernel with lo up, on 127.0.0.0/8.
fn kernel_with_lo() -> MemoryKernel {
    let kernel = MemoryKernel::new();
    kernel.set_ifaces(vec![IfaceInfo {
        index: lo_index(),
        name: "lo".to_string(),
        addrs: vec!["127.0.0.1".parse().unwrap()],
        up: true,
    }]);
    kernel.add_other_route(other_route("127.0.0.0/8", None), false);
    kernel
}

async fn setup() -> (TestServer, FakePeer, MemoryKernel) {
    setup_with(kernel_with_lo(), None, false).await
}

async fn setup_with(
    kernel: MemoryKernel,
    capabilities: Option<Vec<Vec<u8>>>,
    retain_fib: bool,
) -> (TestServer, FakePeer, MemoryKernel) {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    add_passive_peer(&mut config, "127.0.0.2");
    let server = start_test_server_with_installs(config, kernel.clone(), retain_fib).await;
    let peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        capabilities,
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;
    (server, peer, kernel)
}

fn installed(prefixes: &[&str], gateway: &str) -> HashMap<IpNetwork, IntendedRoute> {
    prefixes
        .iter()
        .map(|prefix| {
            let prefix: IpNetwork = prefix.parse().unwrap();
            let route = IntendedRoute {
                prefix,
                nhs: IntendedNhs::Inline(vec![IntendedNh {
                    gateway: Gateway {
                        addr: gateway.parse().unwrap(),
                        ifindex: lo_index(),
                        onlink: false,
                    },
                    weight: Weight::ONE,
                }]),
                source: None,
            };
            (prefix, route)
        })
        .collect()
}

async fn poll_kernel(kernel: &MemoryKernel, expected: HashMap<IpNetwork, IntendedRoute>) {
    poll_until(
        || async { kernel.routes() == expected },
        &format!("kernel routes {:?}, want {:?}", kernel.routes(), expected),
    )
    .await;
}

#[tokio::test]
async fn test_best_routes_installed_and_removed() {
    let (server, mut peer, kernel) = setup().await;
    let nh = peer.addr.clone();

    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 0], "10.0.0.0/24").await;
    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 1], "10.0.1.0/24").await;
    poll_kernel(&kernel, installed(&["10.0.0.0/24", "10.0.1.0/24"], &nh)).await;

    peer.send_raw(&build_raw_update(&[24, 10, 0, 0], &[], &[], None))
        .await;
    poll_kernel(&kernel, installed(&["10.0.1.0/24"], &nh)).await;

    // Peer down withdraws its routes.
    drop(peer);
    poll_kernel(&kernel, HashMap::new()).await;
}

#[tokio::test]
async fn test_bgp_shutdown_removes_routes() {
    let (server, mut peer, kernel) = setup().await;
    let nh = peer.addr.clone();

    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 0], "10.0.0.0/24").await;
    poll_kernel(&kernel, installed(&["10.0.0.0/24"], &nh)).await;

    server.bgp.shutdown().await.unwrap();
    poll_kernel(&kernel, HashMap::new()).await;
}

/// Everything the server sends until it closes the session. Returns whether
/// there was a NOTIFICATION.
async fn read_until_closed(peer: &mut FakePeer) -> bool {
    let mut bytes = Vec::new();
    let stream = peer.stream.as_mut().unwrap();
    // An error is also a close. What came before it is in `bytes`.
    let _ = timeout(Duration::from_secs(10), stream.read_to_end(&mut bytes))
        .await
        .expect("session not closed");
    let mut rest = bytes.as_slice();
    let mut notified = false;
    while rest.len() >= 19 {
        notified |= rest[18] == MessageType::Notification.as_u8();
        let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        rest = &rest[len..];
    }
    notified
}

/// A stop with `retain-fib` leaves our routes in the kernel. A peer with
/// graceful restart gets no NOTIFICATION, so that it keeps using them.
#[tokio::test]
async fn test_shutdown_retains_fib() {
    let cases = [
        (
            "graceful restart",
            Some(vec![build_gr_capability(120, false)]),
            false,
        ),
        ("no graceful restart", None, true),
    ];
    for (name, capabilities, expected) in cases {
        let (server, mut peer, kernel) = setup_with(kernel_with_lo(), capabilities, true).await;
        fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 0], "10.0.0.0/24").await;
        let routes = installed(&["10.0.0.0/24"], "127.0.0.2");
        poll_kernel(&kernel, routes.clone()).await;

        server.bgp.shutdown().await.unwrap();
        assert_eq!(read_until_closed(&mut peer).await, expected, "{}", name);
        poll_while(
            || async { kernel.routes() == routes },
            Duration::from_millis(500),
            name,
        )
        .await;
    }
}

/// RFC 4724 Section 4.1: nothing changes in the kernel until the peer has sent
/// End-of-RIB.
#[tokio::test]
async fn test_routes_are_kept_after_a_crash() {
    let mut kernel = kernel_with_lo();
    let mut leftover = installed(&["10.0.0.0/24"], "127.0.0.2");
    leftover.extend(installed(&["10.0.1.0/24", "10.0.2.0/24"], "127.0.0.9"));
    let routes: Vec<IntendedRoute> = leftover.values().cloned().collect();
    assert_eq!(kernel.add_routes(20, &routes).await, vec![Ok(()); 3]);
    let writes = kernel.route_writes();

    let capabilities = vec![build_gr_capability(120, false)];
    let (server, mut peer, kernel) = setup_with(kernel, Some(capabilities), false).await;
    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 0], "10.0.0.0/24").await;
    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 1], "10.0.1.0/24").await;
    poll_while(
        || async { kernel.routes() == leftover },
        Duration::from_millis(500),
        "kernel routes changed before End-of-RIB",
    )
    .await;

    // The first route is the same, the second has another gateway, and the peer
    // doesn't have the third anymore.
    peer.send_raw(&build_raw_update(&[], &[], &[], None)).await;
    poll_kernel(
        &kernel,
        installed(&["10.0.0.0/24", "10.0.1.0/24"], "127.0.0.2"),
    )
    .await;
    assert_eq!(kernel.route_writes() - writes, 1);
}

/// RFC 4724 Section 4.1: a peer whose session is reset while we wait has to send
/// End-of-RIB again. Its routes can be gone with the session, so if the old
/// End-of-RIB still counted, we would stop waiting without them and could delete
/// 10.0.0.0/24 from the kernel, though the peer still has it.
#[tokio::test]
async fn test_reset_peer_sends_eor_again() {
    let addrs = ["127.0.0.2", "127.0.0.3"];
    for reset in ["cease", "remove"] {
        let mut kernel = kernel_with_lo();
        // Only the first peer has 10.0.0.0/24, and nobody has 10.0.1.0/24.
        let leftover = installed(&["10.0.0.0/24", "10.0.1.0/24"], addrs[0]);
        let routes: Vec<IntendedRoute> = leftover.values().cloned().collect();
        assert_eq!(kernel.add_routes(20, &routes).await, vec![Ok(()); 2]);

        let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
        for addr in addrs {
            add_passive_peer(&mut config, addr);
        }
        let server = start_test_server_with_krib(config, kernel.clone()).await;
        let connect = |addr: &'static str| {
            let server = &server;
            async move {
                let capabilities = vec![build_gr_capability(120, false)];
                let router_id = addr.parse().unwrap();
                let peer = FakePeer::connect_and_handshake(
                    Some(addr),
                    server,
                    65002,
                    router_id,
                    Some(capabilities),
                )
                .await;
                poll_peer_established(server, addr).await;
                apply_import_accept_all(server, addr).await;
                peer
            }
        };
        let eor = build_raw_update(&[], &[], &[], None);
        let prefix = [24, 10, 0, 0];

        let mut first = connect(addrs[0]).await;
        let mut second = connect(addrs[1]).await;
        // The server has read End-of-RIB once it has the route behind it.
        first.send_raw(&eor).await;
        fake_announce_prefix(&server, &mut first, &prefix, "10.0.0.0/24").await;

        if reset == "cease" {
            let cease = build_raw_notification(6, 4, &[], None);
            first.send_raw(&cease).await;
            poll_peer_not_established(&server, addrs[0]).await;
        } else {
            let addr = addrs[0].to_string();
            let passive = SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            };
            server.client.remove_peer(addr.clone()).await.unwrap();
            server.client.add_peer(addr, Some(passive)).await.unwrap();
        }
        second.send_raw(&eor).await;
        poll_while(
            || async { kernel.routes() == leftover },
            Duration::from_millis(500),
            reset,
        )
        .await;

        let mut first = connect(addrs[0]).await;
        fake_announce_prefix(&server, &mut first, &prefix, "10.0.0.0/24").await;
        first.send_raw(&eor).await;
        poll_kernel(&kernel, installed(&["10.0.0.0/24"], addrs[0])).await;
    }
}

/// After a restart, a route whose next hop is reached through another BGP route
/// stays in the kernel.
#[tokio::test]
async fn test_recursive_route_is_kept_after_a_restart() {
    let mut kernel = kernel_with_lo();
    let leftover = installed(&["10.0.0.0/24", "20.0.0.0/24"], "127.0.0.2");
    let routes: Vec<IntendedRoute> = leftover.values().cloned().collect();
    assert_eq!(kernel.add_routes(20, &routes).await, vec![Ok(()); 2]);
    let writes = kernel.route_writes();

    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    config
        .insert_peer(ConfPeerConfig {
            addr: Some("127.0.0.2".parse().unwrap()),
            passive_mode: true,
            multihop: Some(true),
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    let mut peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![build_gr_capability(120, false)]),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;

    let to_nh = Ipv4Addr::new(127, 0, 0, 2);
    let nh = Ipv4Addr::new(10, 0, 0, 5);
    for (prefix, nh) in [([24, 20, 0, 0], nh), ([24, 10, 0, 0], to_nh)] {
        let attrs = [attr_origin_igp(), peer.as_path(), attr_nh(nh)];
        let attrs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
        peer.send_raw(&build_raw_update(&[], &attrs, &prefix, None))
            .await;
    }
    peer.send_raw(&build_raw_update(&[], &[], &[], None)).await;
    // Both are selected once we stop waiting.
    poll_until(
        || async {
            let routes = server.client.list_routes(ListRoutesRequest::default());
            routes.await.is_ok_and(|routes| routes.len() == 2)
        },
        "routes not selected",
    )
    .await;
    poll_while(
        || async { kernel.routes() == leftover },
        Duration::from_millis(500),
        "kernel routes changed",
    )
    .await;
    assert_eq!(kernel.route_writes(), writes);
}

/// Reads the server's OPEN. Returns its Restart State bit, and its Forwarding
/// State bit for IPv4 unicast.
async fn read_restart_flags(peer: &mut FakePeer) -> (bool, bool) {
    let stream = peer.stream.as_mut().unwrap();
    let open = timeout(Duration::from_secs(5), read_bgp_message_bytes(stream))
        .await
        .expect("no OPEN")
        .unwrap();
    assert_eq!(open[18], MessageType::Open.as_u8());
    let flags = [(false, false), (false, true), (true, false), (true, true)];
    flags
        .into_iter()
        .find(|(restarting, forwarding)| {
            let capability = build_gr_capability_with_fbit(120, *restarting, *forwarding);
            open.windows(capability.len())
                .any(|part| part == capability)
        })
        .expect("no graceful restart capability")
}

/// Answers the server's OPEN from 127.0.0.2, with graceful restart.
async fn finish_handshake(server: &TestServer, peer: &mut FakePeer) {
    let options = RawOpenOptions {
        capabilities: Some(vec![build_gr_capability(120, false)]),
        ..Default::default()
    };
    let router_id = u32::from(Ipv4Addr::new(2, 2, 2, 2));
    peer.send_raw(&build_raw_open(65002, 300, router_id, options))
        .await;
    peer.send_keepalive().await;
    peer.read_keepalive().await;
    poll_peer_established(server, "127.0.0.2").await;
}

/// RFC 4724 Section 4: the Forwarding State bit follows what the kernel kept.
/// The Restart State bit stays set until our routes are selected.
#[tokio::test]
async fn test_restart_flags() {
    // Whether the kernel has a route from before the start.
    for has_leftover in [false, true] {
        let mut kernel = kernel_with_lo();
        if has_leftover {
            let routes: Vec<IntendedRoute> = installed(&["10.0.0.0/24"], "127.0.0.2")
                .into_values()
                .collect();
            assert_eq!(kernel.add_routes(20, &routes).await, vec![Ok(())]);
        }
        let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
        add_passive_peer(&mut config, "127.0.0.2");
        let server = start_test_server_with_installs(config, kernel.clone(), false).await;

        let mut peer = FakePeer::connect(Some("127.0.0.2"), &server).await;
        let first = read_restart_flags(&mut peer).await;
        assert_eq!(first, (has_leftover, has_leftover));
        finish_handshake(&server, &mut peer).await;

        // The session drops while we still wait for End-of-RIB.
        let mut peer = peer.connect_again(&server).await;
        let second = read_restart_flags(&mut peer).await;
        assert_eq!(second, (has_leftover, true));
        finish_handshake(&server, &mut peer).await;

        // The peer has no routes, so the leftover goes once we stop waiting.
        peer.send_raw(&build_raw_update(&[], &[], &[], None)).await;
        poll_kernel(&kernel, HashMap::new()).await;

        // A peer that connects for the first time, after the wait.
        let passive = SessionConfig {
            passive_mode: Some(true),
            ..Default::default()
        };
        server
            .client
            .add_peer("127.0.0.3".to_string(), Some(passive))
            .await
            .unwrap();
        let mut late = FakePeer::connect(Some("127.0.0.3"), &server).await;
        assert_eq!(
            read_restart_flags(&mut late).await,
            (has_leftover, has_leftover)
        );

        // The first peer comes back.
        let mut again = peer.connect_again(&server).await;
        assert_eq!(read_restart_flags(&mut again).await, (false, true));
    }
}

#[tokio::test]
async fn test_routes_deleted_once_every_client_is_gone() {
    let kernel = kernel_with_lo();
    let krib = krib::start(
        kernel.clone(),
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
    krib.update(vec![KribChange::Set(ProtocolRoute {
        protocol: RouteProtocol::Bgp,
        prefix: "10.0.0.0/24".parse().unwrap(),
        nhs: BTreeMap::from([(Nh::Direct("127.0.0.2".parse().unwrap()), Weight::ONE)]),
        source: None,
    })]);
    poll_kernel(&kernel, installed(&["10.0.0.0/24"], "127.0.0.2")).await;

    // The kernel still has its event sender.
    drop(krib);
    poll_kernel(&kernel, HashMap::new()).await;
}

fn iface(idx: u32, name: &str, addrs: &[&str]) -> IfaceInfo {
    IfaceInfo {
        index: IfaceIndex::new(idx).unwrap(),
        name: name.to_string(),
        addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
        up: true,
    }
}

#[tokio::test]
async fn test_session_iface_changes() {
    let addr = "127.0.0.1";
    let lo = || iface(1, "lo", &[]);
    let wg0 = || iface(5, "wg0", &[addr]);
    let wg1 = |idx| iface(idx, "wg1", &[addr]);
    // The peer is on wg1, with index 6. wg0 and wg1 both have our address.
    // (name, interfaces after the change, whether the session is reset)
    let cases = [
        ("wg1 deleted", vec![lo(), wg0()], true),
        (
            "wg1 deleted, only lo has our address",
            vec![iface(1, "lo", &[addr])],
            true,
        ),
        ("wg1 created again", vec![lo(), wg0(), wg1(7)], true),
        (
            "address moved from wg1 to lo",
            vec![iface(1, "lo", &[addr]), wg0(), iface(6, "wg1", &[])],
            true,
        ),
        ("wg0 deleted", vec![lo(), wg1(6)], false),
        (
            "address added to lo",
            vec![iface(1, "lo", &[addr]), wg0(), wg1(6)],
            false,
        ),
    ];
    for (name, ifaces, reset) in cases {
        let kernel = kernel_with_lo();
        kernel.set_ifaces(vec![lo(), wg0(), wg1(6)]);
        kernel.add_other_route(peer_route_on(6), false);
        let (server, mut peer) = start_with_link_local_peer(&kernel).await;
        poll_kernel(&kernel, link_local_route_on(6)).await;

        kernel.set_ifaces(ifaces);
        if !reset {
            poll_while(
                || async {
                    kernel.routes() == link_local_route_on(6)
                        && peer_state(&server).await == Some(BgpState::Established)
                },
                Duration::from_secs(1),
                name,
            )
            .await;
            continue;
        }
        let notif = peer.read_notification().await;
        assert_eq!(
            notif.error(),
            &BgpError::Cease(CeaseSubcode::AdministrativeReset),
            "{}",
            name
        );
        // Also with graceful restart, none of its routes are kept.
        poll_until(
            || async { kernel.routes().is_empty() && !has_route(&server, "2001:db9::/32").await },
            name,
        )
        .await;
    }
}

/// wg0 and wg1 have our address, and the route to the peer uses neither. We
/// must not guess, not even when only wg0 is left.
#[tokio::test]
async fn test_session_iface_unknown() {
    let addr = "127.0.0.1";
    let kernel = kernel_with_lo();
    let wg0 = iface(5, "wg0", &[addr]);
    let wg1 = iface(6, "wg1", &[addr]);
    let both = vec![iface(1, "lo", &[]), wg0.clone(), wg1];
    kernel.set_ifaces(both.clone());
    let (server, peer) = start_with_link_local_peer(&kernel).await;

    for ifaces in [both.clone(), vec![iface(1, "lo", &[]), wg0]] {
        kernel.set_ifaces(ifaces);
        poll_while(
            || async { kernel.routes().is_empty() && !has_route(&server, "2001:db9::/32").await },
            Duration::from_secs(1),
            "route used on a guessed interface",
        )
        .await;
    }

    // The next session finds it, once the kernel has a route to the peer.
    drop(peer);
    poll_peer_not_established(&server, "127.0.0.2").await;
    kernel.add_other_route(peer_route_on(6), true);
    kernel.set_ifaces(both);
    let _peer = connect_link_local_peer(&server).await;
    poll_kernel(&kernel, link_local_route_on(6)).await;
}

/// The routes of a peer that is down stay while its interface exists, and
/// come back on the one of the next session.
#[tokio::test]
async fn test_stale_link_local_routes() {
    let addr = "127.0.0.1";
    let kernel = kernel_with_lo();
    kernel.set_ifaces(vec![iface(6, "wg1", &[addr])]);
    kernel.add_other_route(peer_route_on(6), false);
    let (server, peer) = start_with_link_local_peer(&kernel).await;
    poll_kernel(&kernel, link_local_route_on(6)).await;

    drop(peer);
    poll_peer_not_established(&server, "127.0.0.2").await;
    kernel.set_ifaces(vec![iface(6, "wg1", &[])]);
    poll_while(
        || async { kernel.routes() == link_local_route_on(6) },
        Duration::from_secs(1),
        "stale route not kept",
    )
    .await;

    kernel.set_ifaces(vec![iface(7, "wg1", &[addr])]);
    poll_kernel(&kernel, HashMap::new()).await;
    poll_while(
        || async { kernel.routes().is_empty() },
        Duration::from_secs(1),
        "stale route installed again without a session",
    )
    .await;
    kernel.add_other_route(peer_route_on(7), true);
    let _peer = connect_link_local_peer(&server).await;
    poll_kernel(&kernel, link_local_route_on(7)).await;
}

/// A server on 127.0.0.1 with krib, and its peer 127.0.0.2.
async fn start_with_link_local_peer(kernel: &MemoryKernel) -> (TestServer, FakePeer) {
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
    let peer = connect_link_local_peer(&server).await;
    (server, peer)
}

/// Connects 127.0.0.2 with graceful restart. It sends 2001:db9::/32 with only
/// the link-local next hop fe80::2.
async fn connect_link_local_peer(server: &TestServer) -> FakePeer {
    let mut graceful_restart = build_gr_capability(120, false);
    graceful_restart[5] = 2; // AFI = IPv6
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
    let update = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_4byte(vec![65002]),
            &mp_reach,
        ],
        &[],
        None,
    );
    peer.send_raw(&update).await;
    peer
}

/// 2001:db9::/32 via fe80::2 on interface `idx`.
fn link_local_route_on(idx: u32) -> HashMap<IpNetwork, IntendedRoute> {
    let prefix: IpNetwork = "2001:db9::/32".parse().unwrap();
    let route = IntendedRoute {
        prefix,
        nhs: IntendedNhs::Inline(vec![IntendedNh {
            gateway: Gateway {
                addr: "fe80::2".parse().unwrap(),
                ifindex: IfaceIndex::new(idx).unwrap(),
                onlink: false,
            },
            weight: Weight::ONE,
        }]),
        source: None,
    };
    HashMap::from([(prefix, route)])
}

/// The kernel's route to 127.0.0.2, out of interface `idx`.
fn peer_route_on(idx: u32) -> ObservedRoute {
    ObservedRoute {
        nhs: vec![ObservedNh::new(
            Via::Iface(IfaceIndex::new(idx).unwrap()),
            Weight::ONE,
        )],
        ..other_route("127.0.0.2/32", None)
    }
}

async fn peer_state(server: &TestServer) -> Option<BgpState> {
    let peers = server.client.get_peers().await.ok()?;
    BgpState::try_from(peers.first()?.state).ok()
}

/// Another program's route out of interface 1, through `gateway` if any.
fn other_route(prefix: &str, gateway: Option<&str>) -> ObservedRoute {
    ObservedRoute {
        prefix: prefix.parse().unwrap(),
        metric: 0,
        ours: false,
        connected: gateway.is_none(),
        kind: ObservedRouteKind::Unicast,
        nhs: vec![ObservedNh::new(
            gateway.map_or(Via::Iface(lo_index()), |gateway| {
                Via::Gateway(Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex: lo_index(),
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

#[tokio::test]
async fn test_ibgp_nh_resolves_through_kernel_routes() {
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
            &attr_nh(Ipv4Addr::new(10, 255, 0, 1)),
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
        let route = IntendedRoute {
            prefix,
            nhs: IntendedNhs::Inline(vec![IntendedNh {
                gateway: Gateway {
                    addr: gateway.parse().unwrap(),
                    ifindex: lo_index(),
                    onlink: false,
                },
                weight: Weight::ONE,
            }]),
            source: None,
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

/// Every interface has fe80::/64, so a link-local address in the global next hop
/// field must not be looked up. It is used only on the interface of the session.
#[tokio::test]
async fn test_link_local_in_global_field_not_looked_up() {
    let addr = "127.0.0.1";
    // The peer is on eth1, with index 6. (name, interface with our address, installed on)
    let cases = [
        ("peer on our link", 6, Some(6)),
        ("session between loopbacks", 1, None),
    ];
    for (name, addr_idx, expected) in cases {
        let kernel = kernel_with_lo();
        let addrs = |idx| if idx == addr_idx { vec![addr] } else { vec![] };
        kernel.set_ifaces(vec![
            iface(1, "lo", &addrs(1)),
            iface(5, "eth0", &[]),
            iface(6, "eth1", &addrs(6)),
        ]);
        kernel.add_other_route(peer_route_on(6), false);
        let on_eth0 = ObservedRoute {
            nhs: peer_route_on(5).nhs,
            ..other_route("fe80::/64", None)
        };
        kernel.add_other_route(on_eth0, false);
        kernel.add_other_route(other_route("2001:db8:1::/64", None), false);

        let config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
        let server = start_test_server_with_krib(config, kernel.clone()).await;
        let session = SessionConfig {
            afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
            passive_mode: Some(true),
            ..Default::default()
        };
        server
            .client
            .add_peer("127.0.0.2".to_string(), Some(session))
            .await
            .unwrap();
        apply_permit_all(&server, "127.0.0.2").await;
        // An iBGP peer: its global next hops are looked up.
        let mut peer = FakePeer::connect_and_handshake(
            Some("127.0.0.2"),
            &server,
            65001,
            Ipv4Addr::new(2, 2, 2, 2),
            Some(vec![build_multiprotocol_capability_ipv6_unicast()]),
        )
        .await;
        poll_peer_established(&server, "127.0.0.2").await;

        let link_local: Ipv6Addr = "fe80::2".parse().unwrap();
        let global: Ipv6Addr = "2001:db8:1::2".parse().unwrap();
        for (nh, prefix_bytes) in [
            (link_local, &[0x20, 0x01, 0x0d, 0xb9]),
            (global, &[0x20, 0x01, 0x0d, 0xba]),
        ] {
            let mp_reach = attr_mp_reach_ipv6_with_link_local(nh, link_local, 32, prefix_bytes);
            let attrs: [&[u8]; 4] = [
                &attr_origin_igp(),
                &attr_as_path_empty(),
                &attr_local_pref(100),
                &mp_reach,
            ];
            peer.send_raw(&build_raw_update(&[], &attrs, &[], None))
                .await;
        }

        // krib answers in order: the first route would be installed by now.
        let mut routes = installed(&["2001:dba::/32"], "2001:db8:1::2");
        routes.extend(expected.map(link_local_route_on).unwrap_or_default());
        poll_kernel(&kernel, routes.clone()).await;
        poll_while(
            || async {
                kernel.routes() == routes
                    && has_route(&server, "2001:db9::/32").await == expected.is_some()
            },
            Duration::from_secs(1),
            name,
        )
        .await;
        let received = routes_of(&server, RibType::AdjIn, "127.0.0.2").await;
        assert_eq!(received.len(), 2, "{}", name);
    }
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
        attr_nh(nh.parse().unwrap()),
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
    let first = |metric| ObservedRoute {
        metric,
        ..other_route("10.255.0.1/32", Some("127.0.0.8"))
    };
    let second = |metric| ObservedRoute {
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

    let delete = |route: ObservedRoute| kernel.delete_other_route(route.prefix, route.metric, true);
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
                let blackhole = ObservedRoute {
                    kind: ObservedRouteKind::Blackhole,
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
    let ipv4 = attr_nh(ipv4_nh.parse().unwrap());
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
    let eth1 = IfaceIndex::new(2).unwrap();
    let kernel = kernel_with_lo();
    let set_eth1 = |up| {
        kernel.set_ifaces(vec![
            iface(1, "lo", &["127.0.0.1", "2001:db8:9::1"]),
            IfaceInfo {
                up,
                ..iface(2, "eth1", &["10.1.0.1", "2001:db8:1::1"])
            },
        ]);
    };
    set_eth1(true);
    kernel.add_other_route(other_route("2001:db8:9::/64", None), false);
    let subnets = ["10.1.0.0/24", "2001:db8:1::/64"].map(|prefix| {
        let mut connected = other_route(prefix, None);
        connected.nhs[0].via = Via::Iface(eth1);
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

    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    // 65002 has the lowest BGP ID, so it wins again when its next hop is back.
    config.prefer_current_path.ebgp = false;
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
        if let Some(idx) = announced.iter().position(|prefix| prefix == last) {
            announced.remove(idx);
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

/// Commits an import policy for `peer_addr` that accepts every route and sets
/// `source_addr`.
async fn commit_source_address(server: &TestServer, peer_addr: &str, source_addr: &str) {
    let text = server.client.get_config().await.unwrap().text;
    let mut candidate = BgpConfig::from_conf_str(&text).unwrap();
    let name = "set-source";
    candidate
        .policy_definitions
        .retain(|policy| policy.name != name);
    candidate.policy_definitions.push(PolicyDefinitionConfig {
        name: name.to_string(),
        statements: Vec::new(),
        default_action: Some(ActionsConfig {
            accept: Some(true),
            source_address: Some(source_addr.parse().unwrap()),
            ..Default::default()
        }),
    });
    let peer = candidate.find_peer_mut(peer_addr.parse().unwrap()).unwrap();
    peer.afi_safis[0].import_policy = vec![name.to_string()];
    server
        .apply_config(candidate.to_conf_str().unwrap())
        .await
        .expect("commit");
}

/// A policy change gives the route in the kernel another source address. Other
/// peers don't get the route again.
#[tokio::test]
async fn test_policy_source_address() {
    let kernel = kernel_with_lo();
    let addrs = ["127.0.0.1", "192.0.2.10", "192.0.2.11"];
    kernel.set_ifaces(vec![iface(1, "lo", &addrs)]);
    let peers = [("127.0.0.2", 65002), ("127.0.0.3", 65003)];
    let (server, mut sessions) = setup_peers(&kernel, &peers).await;
    let expected = |source: Option<&str>| {
        let mut routes = installed(&["10.0.0.0/24"], "127.0.0.2");
        for route in routes.values_mut() {
            route.source = source.map(|addr| addr.parse().unwrap());
        }
        routes
    };

    announce(
        &mut sessions[0],
        &[24, 10, 0, 0],
        "127.0.0.2",
        vec![65002],
        None,
    )
    .await;
    poll_kernel(&kernel, expected(None)).await;
    let nlri = |update: UpdateMessage| update.nlri_prefixes();
    assert_eq!(
        nlri(sessions[1].read_update().await),
        ["10.0.0.0/24".parse().unwrap()]
    );
    for source in ["192.0.2.10", "192.0.2.11"] {
        commit_source_address(&server, "127.0.0.2", source).await;
        poll_kernel(&kernel, expected(Some(source))).await;
    }

    // The next UPDATE is for a new route.
    announce(
        &mut sessions[0],
        &[24, 10, 0, 1],
        "127.0.0.2",
        vec![65002],
        None,
    )
    .await;
    assert_eq!(
        nlri(sessions[1].read_update().await),
        ["10.0.1.0/24".parse().unwrap()]
    );
}
