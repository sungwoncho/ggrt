// Copyright 2026 bgpgg Authors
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

//! BGP-LS integration tests (RFC 9552)

mod utils;
pub use utils::*;

use std::net::Ipv4Addr;

use ggrt::bgp::grpc::proto::{
    add_route_request, remove_route_request, AddLsRouteRequest, AddRouteRequest, AfiSafiConfig,
    BgpState, ListRoutesRequest, LsAttribute, LsLinkAttribute, LsLinkDescriptor, LsNlri,
    LsNlriType, LsNodeAttribute, LsNodeDescriptor, LsPrefixAttribute, LsPrefixDescriptor,
    LsProtocolId, LsTlv, RemoveRouteRequest, Route, SessionConfig,
};

fn ls_peer_config() -> PeerConfig {
    PeerConfig {
        afi_safis: vec![AfiSafiConfig {
            afi: 16388,
            safi: 71,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn ls_session_config() -> SessionConfig {
    SessionConfig {
        afi_safis: vec![AfiSafiConfig {
            afi: 16388,
            safi: 71,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn make_ls_node_nlri(as_number: u32, router_id: &[u8]) -> LsNlri {
    LsNlri {
        nlri_type: LsNlriType::LsNode as i32,
        protocol_id: LsProtocolId::LsDirect as i32,
        local_node: Some(LsNodeDescriptor {
            as_number: Some(as_number),
            igp_router_id: router_id.to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn make_ls_link_nlri(
    local_as: u32,
    local_rid: &[u8],
    remote_as: u32,
    remote_rid: &[u8],
    interface_addr: &str,
    neighbor_addr: &str,
) -> LsNlri {
    LsNlri {
        nlri_type: LsNlriType::LsLink as i32,
        protocol_id: LsProtocolId::LsDirect as i32,
        local_node: Some(LsNodeDescriptor {
            as_number: Some(local_as),
            igp_router_id: local_rid.to_vec(),
            ..Default::default()
        }),
        remote_node: Some(LsNodeDescriptor {
            as_number: Some(remote_as),
            igp_router_id: remote_rid.to_vec(),
            ..Default::default()
        }),
        link_descriptors: Some(LsLinkDescriptor {
            ipv4_interface_addr: Some(interface_addr.to_string()),
            ipv4_neighbor_addr: Some(neighbor_addr.to_string()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn make_ls_prefix_v4_nlri(as_number: u32, router_id: &[u8], prefix_bytes: &[u8]) -> LsNlri {
    LsNlri {
        nlri_type: LsNlriType::LsPrefixV4 as i32,
        protocol_id: LsProtocolId::LsDirect as i32,
        local_node: Some(LsNodeDescriptor {
            as_number: Some(as_number),
            igp_router_id: router_id.to_vec(),
            ..Default::default()
        }),
        prefix_descriptors: Some(LsPrefixDescriptor {
            ip_reachability: prefix_bytes.to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn make_ls_node_attr(name: &str) -> LsAttribute {
    LsAttribute {
        node: Some(LsNodeAttribute {
            name: Some(name.to_string()),
            ipv4_router_id: Some("10.0.0.1".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn make_ls_link_attr(igp_metric: u32) -> LsAttribute {
    LsAttribute {
        link: Some(LsLinkAttribute {
            igp_metric: Some(igp_metric),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn make_ls_prefix_attr(metric: u32) -> LsAttribute {
    LsAttribute {
        prefix: Some(LsPrefixAttribute {
            metric: Some(metric),
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn get_ls_routes(server: &TestServer) -> Vec<Route> {
    server
        .client
        .list_routes(ListRoutesRequest {
            afi: Some(16388),
            safi: Some(71),
            ..Default::default()
        })
        .await
        .unwrap()
}

/// Build PathParams for an LS route received from `source` peer with given ls_attribute.
fn ls_path_params(source: &TestServer, ls_attribute: LsAttribute) -> PathParams {
    PathParams {
        ls_attribute: Some(ls_attribute),
        ..PathParams::from_peer(source)
    }
}

/// LS routes propagate only to peers with LS capability negotiated.
/// Hub peers with spoke_a (LS enabled) and spoke_b (no LS).
/// LS route injected on hub should reach spoke_a but not spoke_b.
#[tokio::test]
async fn test_ls_capability_negotiation_and_filtering() {
    let hub = start_test_server(test_config(65001, 1)).await;
    let spoke_a = start_test_server(test_config(65002, 2)).await;
    let spoke_b = start_test_server(test_config(65003, 3)).await;

    // Hub -> spoke_a: LS enabled
    hub.add_peer_with_config(&spoke_a, ls_session_config())
        .await;
    spoke_a
        .add_peer_with_config(&hub, ls_session_config())
        .await;

    // Hub -> spoke_b: default (no LS)
    hub.add_peer(&spoke_b).await;
    spoke_b.add_peer(&hub).await;

    // RFC 8212: eBGP peers need explicit accept-all policies
    apply_permit_all_routes(&hub, &spoke_a).await;
    apply_permit_all_routes(&hub, &spoke_b).await;

    poll_peers(&spoke_a, vec![hub.to_peer(BgpState::Established)]).await;
    poll_peers(&spoke_b, vec![hub.to_peer(BgpState::Established)]).await;

    let nlri = make_ls_node_nlri(65001, &[10, 0, 0, 1]);
    announce_route(
        &hub,
        RouteParams::Ls(Box::new(LsRouteParams {
            nlri: Some(nlri.clone()),
            attribute: Some(make_ls_node_attr("hub-router")),
            next_hop: Some(hub.addr.to_string()),
        })),
    )
    .await;

    // spoke_a should receive the LS route with correct attributes
    poll_route_exists(
        &spoke_a,
        expected_route(nlri, ls_path_params(&hub, make_ls_node_attr("hub-router"))),
    )
    .await;

    // spoke_b should NOT receive LS routes (no LS capability)
    poll_while(
        || async { get_ls_routes(&spoke_b).await.is_empty() },
        Duration::from_secs(2),
        "spoke_b should not receive LS routes",
    )
    .await;
}

/// Inject LS route, verify propagated, withdraw, verify removed.
#[tokio::test]
async fn test_ls_route_withdrawal() {
    let (server1, server2) = setup_two_peered_servers(ls_peer_config()).await;

    let mut prefix_with_unknown = make_ls_prefix_v4_nlri(65002, &[10, 0, 0, 2], &[24, 10, 99, 1]);
    if let Some(desc) = prefix_with_unknown.prefix_descriptors.as_mut() {
        desc.unknown = vec![
            LsTlv {
                r#type: 1540,
                value: vec![],
            },
            LsTlv {
                r#type: 28161,
                value: vec![0x00, 0x2a],
            },
        ];
    }

    let cases = [
        ("node", make_ls_node_nlri(65002, &[10, 0, 0, 2])),
        ("prefix with unknown TLVs", prefix_with_unknown),
    ];
    for (name, nlri) in cases {
        announce_route(
            &server2,
            RouteParams::Ls(Box::new(LsRouteParams {
                nlri: Some(nlri.clone()),
                attribute: Some(make_ls_node_attr("router2")),
                next_hop: Some(server2.addr.to_string()),
            })),
        )
        .await;

        poll_route_exists(
            &server1,
            expected_route(
                nlri.clone(),
                ls_path_params(&server2, make_ls_node_attr("router2")),
            ),
        )
        .await;

        server2
            .client
            .remove_route(RemoveRouteRequest {
                key: Some(remove_route_request::Key::LsNlri(Box::new(nlri))),
            })
            .await
            .unwrap();

        poll_until(
            || async { get_ls_routes(&server1).await.is_empty() },
            &format!("{name}: LS route not withdrawn"),
        )
        .await;
    }
}

/// Inject Node, Link, and PrefixV4 NLRIs. All three should propagate.
#[tokio::test]
async fn test_ls_multiple_nlri_types() {
    let (server1, server2) = setup_two_peered_servers(ls_peer_config()).await;
    let next_hop = Some(server2.addr.to_string());

    let node_nlri = make_ls_node_nlri(65002, &[10, 0, 0, 2]);
    let link_nlri = make_ls_link_nlri(
        65002,
        &[10, 0, 0, 2],
        65001,
        &[10, 0, 0, 1],
        "192.168.1.2",
        "192.168.1.1",
    );
    // ip_reachability: prefix length (24) + 3 bytes for 10.10.10.0/24
    let prefix_nlri = make_ls_prefix_v4_nlri(65002, &[10, 0, 0, 2], &[24, 10, 10, 10]);

    announce_route(
        &server2,
        RouteParams::Ls(Box::new(LsRouteParams {
            nlri: Some(node_nlri.clone()),
            attribute: Some(make_ls_node_attr("router2")),
            next_hop: next_hop.clone(),
        })),
    )
    .await;

    announce_route(
        &server2,
        RouteParams::Ls(Box::new(LsRouteParams {
            nlri: Some(link_nlri.clone()),
            attribute: Some(make_ls_link_attr(10)),
            next_hop: next_hop.clone(),
        })),
    )
    .await;

    announce_route(
        &server2,
        RouteParams::Ls(Box::new(LsRouteParams {
            nlri: Some(prefix_nlri.clone()),
            attribute: Some(make_ls_prefix_attr(100)),
            next_hop,
        })),
    )
    .await;

    poll_rib(&[(
        &server1,
        vec![
            expected_route(
                node_nlri.clone(),
                ls_path_params(&server2, make_ls_node_attr("router2")),
            ),
            expected_route(link_nlri, ls_path_params(&server2, make_ls_link_attr(10))),
            expected_route(
                prefix_nlri,
                ls_path_params(&server2, make_ls_prefix_attr(100)),
            ),
        ],
    )])
    .await;

    // Withdraw one NLRI, verify the other two remain
    server2
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::LsNlri(Box::new(node_nlri))),
        })
        .await
        .unwrap();

    poll_until(
        || async { get_ls_routes(&server1).await.len() == 2 },
        "Timeout waiting for partial LS withdrawal",
    )
    .await;
}

/// Same NLRI with updated attribute should replace, not duplicate.
#[tokio::test]
async fn test_ls_route_replace() {
    let (server1, server2) = setup_two_peered_servers(ls_peer_config()).await;

    let nlri = make_ls_node_nlri(65002, &[10, 0, 0, 2]);
    let next_hop = Some(server2.addr.to_string());

    announce_route(
        &server2,
        RouteParams::Ls(Box::new(LsRouteParams {
            nlri: Some(nlri.clone()),
            attribute: Some(make_ls_node_attr("router2")),
            next_hop: next_hop.clone(),
        })),
    )
    .await;

    poll_route_exists(
        &server1,
        expected_route(
            nlri.clone(),
            ls_path_params(&server2, make_ls_node_attr("router2")),
        ),
    )
    .await;

    // Re-inject same NLRI with different attribute
    announce_route(
        &server2,
        RouteParams::Ls(Box::new(LsRouteParams {
            nlri: Some(nlri.clone()),
            attribute: Some(make_ls_node_attr("router2-updated")),
            next_hop,
        })),
    )
    .await;

    poll_route_exists(
        &server1,
        expected_route(
            nlri,
            ls_path_params(&server2, make_ls_node_attr("router2-updated")),
        ),
    )
    .await;

    // Verify only 1 route (replaced, not duplicated)
    let routes = get_ls_routes(&server1).await;
    assert_eq!(
        routes.len(),
        1,
        "expected 1 LS route after replace, got {}",
        routes.len()
    );
}

/// When peer is removed, its LS routes should be withdrawn.
#[tokio::test]
async fn test_ls_session_down_cleanup() {
    let (server1, server2) = setup_two_peered_servers(ls_peer_config()).await;

    let nlri = make_ls_node_nlri(65002, &[10, 0, 0, 2]);
    announce_route(
        &server2,
        RouteParams::Ls(Box::new(LsRouteParams {
            nlri: Some(nlri.clone()),
            attribute: Some(make_ls_node_attr("router2")),
            next_hop: Some(server2.addr.to_string()),
        })),
    )
    .await;

    poll_route_exists(
        &server1,
        expected_route(nlri, ls_path_params(&server2, make_ls_node_attr("router2"))),
    )
    .await;

    // Remove peer to trigger route cleanup (avoids GR timer delay from kill)
    server1.remove_peer(&server2).await;

    poll_until(
        || async { get_ls_routes(&server1).await.is_empty() },
        "Timeout waiting for LS route cleanup after peer removal",
    )
    .await;
}

/// RFC 9552 Section 8.2.2: LS NLRIs without BGP-LS Attribute (type 29) SHOULD
/// be preserved and propagated so consumers detect loss of link-state info
/// rather than assuming deletion.
#[tokio::test]
async fn test_ls_nlri_without_attribute_propagates() {
    let (server1, server2) = setup_two_peered_servers(ls_peer_config()).await;

    let nlri = make_ls_node_nlri(65002, &[10, 0, 0, 2]);

    // Inject LS route WITHOUT BGP-LS Attribute (type 29)
    announce_route(
        &server2,
        RouteParams::Ls(Box::new(LsRouteParams {
            nlri: Some(nlri.clone()),
            attribute: None,
            next_hop: Some(server2.addr.to_string()),
        })),
    )
    .await;

    // Route should propagate with no ls_attribute
    poll_route_exists(
        &server1,
        expected_route(
            nlri,
            PathParams {
                ls_attribute: None,
                ..PathParams::from_peer(&server2)
            },
        ),
    )
    .await;
}

/// RFC 9552 Section 5.3: the BGP-LS Attribute is optional non-transitive.
#[tokio::test]
async fn test_ls_attribute_non_transitive_accepted() {
    // Node NLRI: AS 65002, IGP router ID 2.2.2.2
    let node_nlri = [
        0, 1, 0, 29, 4, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 16, 2, 0, 0, 4, 0, 0, 0xfd, 0xea, 2, 3, 0,
        4, 2, 2, 2, 2,
    ];
    let mut mp_reach = vec![0x40, 0x04, 71, 4, 127, 0, 0, 2, 0];
    mp_reach.extend_from_slice(&node_nlri);

    // (name, attribute flags, extended length, value)
    let cases: [(&str, u8, bool, &[u8]); 3] = [
        ("empty", 0x80, false, &[]),
        ("node name", 0x80, false, &[4, 2, 0, 2, b'r', b'1']),
        ("extended length", 0x90, true, &[4, 2, 0, 2, b'r', b'1']),
    ];

    for (name, flags, extended, value) in cases {
        let server = start_test_server(bgp_config(
            65001,
            "127.0.0.1:0",
            Ipv4Addr::new(1, 1, 1, 1),
            300,
        ))
        .await;
        let config = SessionConfig {
            passive_mode: Some(true),
            ..ls_session_config()
        };
        server
            .client
            .add_peer("127.0.0.1".to_string(), Some(config))
            .await
            .unwrap();
        let mut peer = FakePeer::connect_and_handshake(
            None,
            &server,
            65001,
            Ipv4Addr::new(2, 2, 2, 2),
            Some(vec![
                vec![1, 4, 0x40, 0x04, 0, 71],
                build_capability_4byte_asn(65001),
            ]),
        )
        .await;

        let mut ls_attr = vec![flags, 29];
        if extended {
            ls_attr.push(0);
        }
        ls_attr.push(value.len() as u8);
        ls_attr.extend_from_slice(value);

        peer.send_raw(&build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_empty(),
                &build_attr_bytes(0x80, 14, mp_reach.len() as u8, &mp_reach),
                &ls_attr,
            ],
            &[],
            None,
        ))
        .await;

        poll_until(
            || async { get_ls_routes(&server).await.len() == 1 },
            &format!("{name}: LS route not installed"),
        )
        .await;
    }
}

fn ls_link_nlri(link_descriptors: LsLinkDescriptor) -> LsNlri {
    LsNlri {
        link_descriptors: Some(link_descriptors),
        ..make_ls_link_nlri(65001, &[1; 4], 65001, &[2; 4], "10.0.0.1", "10.0.0.2")
    }
}

fn ls_prefix_nlri(prefix_descriptors: LsPrefixDescriptor) -> LsNlri {
    LsNlri {
        prefix_descriptors: Some(prefix_descriptors),
        ..make_ls_prefix_v4_nlri(65001, &[1; 4], &[])
    }
}

fn node_attr(node: LsNodeAttribute) -> LsAttribute {
    LsAttribute {
        node: Some(node),
        ..Default::default()
    }
}

fn link_attr(link: LsLinkAttribute) -> LsAttribute {
    LsAttribute {
        link: Some(link),
        ..Default::default()
    }
}

fn prefix_attr(prefix: LsPrefixAttribute) -> LsAttribute {
    LsAttribute {
        prefix: Some(prefix),
        ..Default::default()
    }
}

fn add_ls_request(nlri: LsNlri, attribute: Option<LsAttribute>) -> AddRouteRequest {
    AddRouteRequest {
        route: Some(add_route_request::Route::Ls(Box::new(AddLsRouteRequest {
            nlri: Some(nlri),
            attribute,
            next_hop: None,
        }))),
    }
}

fn assert_field_rejected(result: Result<String, tonic::Status>, call: &str, field: &str) {
    let status = result.expect_err(&format!("{call} with invalid {field} accepted"));
    assert_eq!(
        status.code(),
        tonic::Code::InvalidArgument,
        "{call} {field}"
    );
    let message = status.message();
    assert!(message.contains(field), "{call} {field}: {message}");
}

/// AddRoute and RemoveRoute refuse BGP-LS fields that can't be sent as given
/// and leave the table as it was.
#[tokio::test]
async fn test_ls_invalid_fields_rejected() {
    let server = start_test_server(test_config(65001, 1)).await;

    // The link and prefix that the invalid keys below would be cut down to.
    let bare_link = ls_link_nlri(LsLinkDescriptor::default());
    let bare_prefix = ls_prefix_nlri(LsPrefixDescriptor::default());
    for nlri in [&bare_link, &bare_prefix] {
        server
            .client
            .add_route(add_ls_request(nlri.clone(), None))
            .await
            .unwrap();
    }
    let routes_before = get_ls_routes(&server).await;
    assert_eq!(routes_before.len(), 2);

    let text = |value: &str| Some(value.to_string());
    let wide_tlv = || {
        vec![LsTlv {
            r#type: 66635,
            value: vec![1],
        }]
    };

    let bad_nlris = [
        (
            "ipv4_interface_addr",
            ls_link_nlri(LsLinkDescriptor {
                ipv4_interface_addr: text("10.0.0.256"),
                ..Default::default()
            }),
        ),
        (
            "ipv4_neighbor_addr",
            ls_link_nlri(LsLinkDescriptor {
                ipv4_neighbor_addr: text("fe80::1"),
                ..Default::default()
            }),
        ),
        (
            "ipv6_interface_addr",
            ls_link_nlri(LsLinkDescriptor {
                ipv6_interface_addr: text("10.0.0.1"),
                ..Default::default()
            }),
        ),
        (
            "ipv6_neighbor_addr",
            ls_link_nlri(LsLinkDescriptor {
                ipv6_neighbor_addr: text("fe80::1%eth0"),
                ..Default::default()
            }),
        ),
        (
            "link_remote_id",
            ls_link_nlri(LsLinkDescriptor {
                link_local_id: Some(5),
                ..Default::default()
            }),
        ),
        (
            "link_local_id",
            ls_link_nlri(LsLinkDescriptor {
                link_remote_id: Some(5),
                ..Default::default()
            }),
        ),
        (
            "multi_topology_id",
            ls_link_nlri(LsLinkDescriptor {
                multi_topology_id: vec![2, 65538],
                ..Default::default()
            }),
        ),
        (
            "TLV type",
            ls_link_nlri(LsLinkDescriptor {
                unknown: wide_tlv(),
                ..Default::default()
            }),
        ),
        (
            "multi_topology_id",
            ls_prefix_nlri(LsPrefixDescriptor {
                multi_topology_id: vec![65538],
                ..Default::default()
            }),
        ),
        (
            "ospf_route_type",
            ls_prefix_nlri(LsPrefixDescriptor {
                ospf_route_type: Some(257),
                ..Default::default()
            }),
        ),
        (
            "TLV type",
            ls_prefix_nlri(LsPrefixDescriptor {
                unknown: wide_tlv(),
                ..Default::default()
            }),
        ),
    ];

    let bad_attributes = [
        (
            "flag_bits",
            node_attr(LsNodeAttribute {
                flag_bits: Some(256),
                ..Default::default()
            }),
        ),
        (
            "ipv4_router_id",
            node_attr(LsNodeAttribute {
                ipv4_router_id: text("10.7.0"),
                ..Default::default()
            }),
        ),
        (
            "ipv6_router_id",
            node_attr(LsNodeAttribute {
                ipv6_router_id: text("x"),
                ..Default::default()
            }),
        ),
        (
            "ipv4_router_id_local",
            link_attr(LsLinkAttribute {
                ipv4_router_id_local: text("x"),
                ..Default::default()
            }),
        ),
        (
            "ipv6_router_id_local",
            link_attr(LsLinkAttribute {
                ipv6_router_id_local: text("x"),
                ..Default::default()
            }),
        ),
        (
            "ipv4_router_id_remote",
            link_attr(LsLinkAttribute {
                ipv4_router_id_remote: text("x"),
                ..Default::default()
            }),
        ),
        (
            "ipv6_router_id_remote",
            link_attr(LsLinkAttribute {
                ipv6_router_id_remote: text("x"),
                ..Default::default()
            }),
        ),
        (
            "unreserved_bandwidth",
            link_attr(LsLinkAttribute {
                unreserved_bandwidth: vec![1.0; 7],
                ..Default::default()
            }),
        ),
        (
            "link_protection",
            link_attr(LsLinkAttribute {
                link_protection: Some(65537),
                ..Default::default()
            }),
        ),
        (
            "mpls_protocol_mask",
            link_attr(LsLinkAttribute {
                mpls_protocol_mask: Some(448),
                ..Default::default()
            }),
        ),
        (
            "igp_flags",
            prefix_attr(LsPrefixAttribute {
                igp_flags: Some(384),
                ..Default::default()
            }),
        ),
        (
            "ospf_forwarding_addr",
            prefix_attr(LsPrefixAttribute {
                ospf_forwarding_addr: text("x"),
                ..Default::default()
            }),
        ),
        (
            "TLV type",
            LsAttribute {
                tlvs: wide_tlv(),
                ..Default::default()
            },
        ),
    ];

    for (field, nlri) in bad_nlris {
        let added = server
            .client
            .add_route(add_ls_request(nlri.clone(), None))
            .await;
        assert_field_rejected(added, "AddRoute", field);
        let removed = server
            .client
            .remove_route(RemoveRouteRequest {
                key: Some(remove_route_request::Key::LsNlri(Box::new(nlri))),
            })
            .await;
        assert_field_rejected(removed, "RemoveRoute", field);
    }
    for (field, attribute) in bad_attributes {
        let added = server
            .client
            .add_route(add_ls_request(bare_link.clone(), Some(attribute)))
            .await;
        assert_field_rejected(added, "AddRoute", field);
    }
    assert_eq!(get_ls_routes(&server).await, routes_before);
}
