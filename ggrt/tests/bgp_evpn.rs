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

//! EVPN integration tests (RFC 7432, RFC 9136)

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::{AfiSafiConfig, SessionConfig};
use ggrt::bgp::wire::evpn_nlri::{
    write_evpn_nlri_list, Esi, EvpnNlri, EvpnRoute, LabelField, MacAddr,
};
use ggrt::bgp::wire::msg_update::NextHopAddr;
use ggrt::bgp::wire::route_distinguisher::RouteDistinguisher;
use ggrt::net::IpNetwork;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

const AFI_L2VPN: [u8; 2] = [0, 25];
const SAFI_EVPN: u8 = 70;

fn evpn_session_config() -> SessionConfig {
    SessionConfig {
        passive_mode: Some(true),
        rr_client: Some(true),
        afi_safis: vec![AfiSafiConfig {
            afi: 25,
            safi: 70,
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// A route reflector at 127.0.0.1 with EVPN clients 127.0.0.2 and
/// 127.0.0.3, both connected.
async fn setup_reflector() -> (TestServer, FakePeer, FakePeer) {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        300,
    ))
    .await;
    let mut clients = Vec::new();
    for last_octet in [2u8, 3] {
        let addr = format!("127.0.0.{last_octet}");
        server
            .client
            .add_peer(addr.clone(), Some(evpn_session_config()))
            .await
            .unwrap();
        let mp_evpn = vec![1, 4, AFI_L2VPN[0], AFI_L2VPN[1], 0, SAFI_EVPN];
        let client = FakePeer::connect_and_handshake(
            Some(&addr),
            &server,
            65001,
            Ipv4Addr::new(last_octet, last_octet, last_octet, last_octet),
            Some(vec![mp_evpn, build_capability_4byte_asn(65001)]),
        )
        .await;
        clients.push(client);
    }
    let client_b = clients.pop().unwrap();
    let client_a = clients.pop().unwrap();
    (server, client_a, client_b)
}

fn rd(value: u16) -> RouteDistinguisher {
    let mut bytes = [0u8; 8];
    bytes[2..4].copy_from_slice(&65001u16.to_be_bytes());
    bytes[6..8].copy_from_slice(&value.to_be_bytes());
    RouteDistinguisher(bytes)
}

fn mac_ip_route(vni: u32) -> EvpnNlri {
    EvpnNlri {
        rd: rd(100),
        route: EvpnRoute::MacIp {
            esi: Esi::default(),
            ethernet_tag: 0,
            mac: MacAddr([0x02, 0, 0, 0, 0, 0x01]),
            ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            label1: LabelField(vni),
            label2: None,
        },
    }
}

fn evpn_routes() -> Vec<EvpnNlri> {
    vec![
        mac_ip_route(100),
        EvpnNlri {
            rd: rd(100),
            route: EvpnRoute::InclusiveMulticast {
                ethernet_tag: 0,
                originator: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            },
        },
        EvpnNlri {
            rd: rd(200),
            route: EvpnRoute::IpPrefix {
                esi: Esi::default(),
                ethernet_tag: 0,
                prefix: "10.1.0.0/16".parse::<IpNetwork>().unwrap(),
                gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                label: LabelField(5000),
            },
        },
    ]
}

/// MP_REACH_NLRI with next hop 10.0.0.2.
fn attr_mp_reach_evpn(routes: &[EvpnNlri]) -> Vec<u8> {
    let mut value = vec![AFI_L2VPN[0], AFI_L2VPN[1], SAFI_EVPN, 4, 10, 0, 0, 2, 0];
    value.extend_from_slice(&write_evpn_nlri_list(routes));
    build_attr_bytes(0x80, 14, value.len() as u8, &value)
}

fn attr_mp_unreach_evpn(routes: &[EvpnNlri]) -> Vec<u8> {
    let mut value = vec![AFI_L2VPN[0], AFI_L2VPN[1], SAFI_EVPN];
    value.extend_from_slice(&write_evpn_nlri_list(routes));
    build_attr_bytes(0x80, 15, value.len() as u8, &value)
}

fn announce(routes: &[EvpnNlri]) -> Vec<u8> {
    build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_mp_reach_evpn(routes),
        ],
        &[],
        None,
    )
}

/// Read UPDATEs until `count` EVPN routes have arrived.
async fn read_evpn_routes(client: &mut FakePeer, count: usize) -> HashSet<EvpnNlri> {
    let mut routes = HashSet::new();
    while routes.len() < count {
        let update = client.read_update().await;
        assert_eq!(
            update.next_hop(),
            Some(NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 2)))
        );
        routes.extend(update.evpn_nlri_list());
    }
    routes
}

/// EVPN routes are reflected unchanged with their next hop (RFC 7432
/// Section 7, RFC 4456). A route is replaced and withdrawn by its key: the
/// label and ESI of a MAC/IP route aren't part of it (RFC 7432 Section 7.2).
#[tokio::test]
async fn test_evpn_reflect_replace_withdraw() {
    let (_server, mut client_a, mut client_b) = setup_reflector().await;

    let routes = evpn_routes();
    client_a.send_raw(&announce(&routes)).await;
    assert_eq!(
        read_evpn_routes(&mut client_b, routes.len()).await,
        routes.iter().cloned().collect::<HashSet<_>>()
    );

    // A new VNI replaces the route.
    client_a.send_raw(&announce(&[mac_ip_route(200)])).await;
    assert_eq!(
        read_evpn_routes(&mut client_b, 1).await,
        HashSet::from([mac_ip_route(200)])
    );

    // A withdrawal with the label cleared still matches it.
    let withdraw = build_raw_update(&[], &[&attr_mp_unreach_evpn(&[mac_ip_route(0)])], &[], None);
    client_a.send_raw(&withdraw).await;
    let update = client_b.read_update().await;
    assert_eq!(update.evpn_withdrawn_list(), vec![mac_ip_route(0)]);
}
