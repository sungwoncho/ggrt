// Copyright 2025 bgpgg Authors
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

//! Tests for RFC 4271 Section 5: Path Attributes
//!
//! This module tests path attribute handling:
//!
//! ORIGIN preservation:
//! - ORIGIN attribute (IGP, EGP, INCOMPLETE) MUST NOT be changed by intermediate speakers
//!
//! AS_PATH manipulation:
//! - Originating routes: empty AS_PATH to iBGP peers, [local_AS] to eBGP peers
//! - eBGP: prepend local AS to AS_PATH when advertising to external peers
//! - iBGP: do NOT modify AS_PATH when advertising to internal peers
//!
//! NEXT_HOP handling:
//! - iBGP: Locally-originated routes with unspecified NEXT_HOP (0.0.0.0) are rewritten to router ID
//!
//! Extended Communities (RFC 4360):
//! - Transitive extended communities (bit 6 = 0) propagate across eBGP
//! - Non-transitive extended communities (bit 6 = 1) filtered on eBGP, propagate over iBGP

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::{
    self, add_route_request,
    extended_community::{Community as ProtoExtCommunity, TwoOctetAsSpecific},
    tunnel_encap_sub_tlv::SubTlv,
    AddIpRouteRequest, AddRouteRequest, AsPathSegment, BgpState, ExtendedCommunity,
    ListRoutesRequest, Origin, SessionConfig, UnknownAttribute,
};
use ggrt::bgp::wire::comm::{self, Community};
use ggrt::bgp::wire::comm_ext::*;
use ggrt::bgp::wire::msg_update::{attr_flags, attr_type_code};
use ggrt::bgp::wire::msg_update_types::AsPathSegmentType::{self, AsSequence, AsSet};
use ggrt::bgp::wire::msg_update_types::LargeCommunity;
use ggrt::bgp::wire::msg_update_types::AS_TRANS;
use ggrt::conf::bgp::{Afi, AfiSafiConfig, Asn, PreferCurrentPathConfig, Safi};
use ggrt::net::IpNetwork;
use std::net::Ipv4Addr;

#[tokio::test]
async fn test_origin_preservation() {
    // RFC 4271 Section 5.1.1: ORIGIN attribute
    // "Its value SHOULD NOT be changed by any other speaker."
    //
    // Topology: S1(AS65001) -> S2(AS65002) -> S3(AS65003)
    //                          eBGP           eBGP
    let [server1, server2, server3] = &mut create_asn_chain([65001, 65002, 65003], None).await;

    // S1 originates routes with different ORIGIN values
    let test_routes = [
        ("10.1.0.0/24", "192.168.1.1", Origin::Igp),
        ("10.2.0.0/24", "192.168.2.1", Origin::Egp),
        ("10.3.0.0/24", "192.168.3.1", Origin::Incomplete),
    ];

    for (prefix, nh, origin) in test_routes {
        announce_route(
            server1,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: prefix.to_string(),
                next_hop: nh.to_string(),
                origin: Some(origin),
                ..Default::default()
            })),
        )
        .await;
    }

    // Helper to build expected routes with different AS_PATH, next_hop, and peer_addr
    let build_expected_routes = |as_path: Vec<AsPathSegment>, nh: &str, peer_addr: String| {
        test_routes
            .iter()
            .map(|(prefix, _, origin)| {
                expected_route(
                    prefix,
                    PathParams {
                        as_path: as_path.clone(),
                        next_hop: nh.to_string(),
                        peer_addr: peer_addr.clone(),
                        origin: Some(*origin),
                        local_pref: Some(100),
                        ..Default::default()
                    },
                )
            })
            .collect()
    };

    // Verify ORIGIN is preserved at each hop
    // eBGP rewrites NEXT_HOP to local address of the sending speaker
    poll_rib(&[
        (
            server2,
            build_expected_routes(
                vec![as_sequence(vec![65001])],
                &server1.addr.to_string(),
                server1.addr.to_string(),
            ),
        ),
        (
            server3,
            build_expected_routes(
                vec![as_sequence(vec![65002, 65001])],
                &server2.addr.to_string(),
                server2.addr.to_string(),
            ),
        ),
    ])
    .await;
}

#[tokio::test]
async fn test_as_path_prepending_ebgp_vs_ibgp() {
    // RFC 4271 Section 5.1.2: AS_PATH handling
    //
    // eBGP: When advertising to external peer, prepend local AS to AS_PATH
    // iBGP: When advertising to internal peer, AS_PATH MUST NOT be modified
    //
    // Topology: S1(AS65001) -> S2(AS65002) -> S3(AS65002) -> S4(AS65003)
    //                          eBGP           iBGP           eBGP
    let [server1, server2, server3, server4] =
        &mut create_asn_chain([65001, 65002, 65002, 65003], None).await;

    // S1 originates a route (starts with empty AS_PATH)
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Verify AS_PATH and NEXT_HOP at each hop:
    //
    // S1 -> S2 (eBGP): S1 creates AS_PATH=[65001], NEXT_HOP=1.1.1.1
    // S2 -> S3 (iBGP): S2 preserves AS_PATH=[65001] (does NOT prepend), NEXT_HOP=1.1.1.1 (preserved)
    // S3 -> S4 (eBGP): S3 prepends AS_PATH=[65002, 65001], NEXT_HOP=3.3.3.3 (rewritten to S3's router ID)
    poll_rib(&[
        (
            server2,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    ..PathParams::from_peer(server1) // eBGP: S1 created AS_SEQUENCE with its AS
                },
            )],
        ),
        (
            server3,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    as_path: vec![as_sequence(vec![65001])], // iBGP: S2 did NOT modify AS_PATH
                    next_hop: server1.addr.to_string(),      // iBGP: NEXT_HOP preserved from S2
                    peer_addr: server2.addr.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                },
            )],
        ),
        (
            server4,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    as_path: vec![as_sequence(vec![65002, 65001])], // eBGP: S3 prepended its AS
                    ..PathParams::from_peer(server3) // eBGP: NEXT_HOP rewritten to S3's local address
                },
            )],
        ),
    ])
    .await;
}

#[tokio::test]
async fn test_originating_speaker_as_path() {
    // RFC 4271 Section 5.1.2: When a BGP speaker originates a route:
    //
    // (a) To external peer: includes its own AS in AS_SEQUENCE (single segment, single AS)
    // (b) To internal peer: includes empty AS_PATH
    //
    // Topology: S1(AS65001) -> S2(AS65001) -> S3(AS65002)
    //                          iBGP           eBGP
    let [server1, server2, server3] = &mut create_asn_chain([65001, 65001, 65002], None).await;

    // S1 originates a route
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Verify AS_PATH and NEXT_HOP at each hop:
    //
    // S1 -> S2 (iBGP): S1 sends empty AS_PATH (case b), NEXT_HOP=192.168.1.1 (preserved explicit value)
    // S2 -> S3 (eBGP): S2 creates AS_PATH=[65001] (prepends its AS), NEXT_HOP=2.2.2.2 (rewritten to S2's router ID)
    poll_rib(&[
        (
            server2,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    as_path: vec![],                     // iBGP: originating speaker sends empty AS_PATH
                    next_hop: "192.168.1.1".to_string(), // iBGP: NEXT_HOP preserved (explicit value, not 0.0.0.0)
                    peer_addr: server1.addr.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                },
            )],
        ),
        (
            server3,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    ..PathParams::from_peer(server2) // eBGP: S2 prepended AS65001, NEXT_HOP rewritten
                },
            )],
        ),
    ])
    .await;
}

#[tokio::test]
async fn test_ebgp_prepend_as_before_as_set() {
    // RFC 4271 Section 5.1.2: AS_PATH handling with AS_SET
    //
    // Topology: S1(AS65001) -> S2(AS65002)
    //                          eBGP
    //
    // S1 injects a route with AS_SET[65003, 65004] as the first segment.
    // S2 should receive it with AS_SEQUENCE[65001] prepended by S1.

    let [server1, server2] = &mut create_asn_chain([65001, 65002], None).await;

    // S1 adds a route with AS_SET as the first segment
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            as_path: vec![
                as_set(vec![65003, 65004]), // AS_SET as first segment
                as_sequence(vec![65005]),   // AS_SEQUENCE after
            ],
            ..Default::default()
        })),
    )
    .await;

    // Verify S2 receives the route with AS_SEQUENCE[65001] prepended
    // Result: AS_SEQUENCE[65001], AS_SET[65003, 65004], AS_SEQUENCE[65005]
    // eBGP: NEXT_HOP rewritten to S1's router ID
    poll_rib(&[(
        server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![
                    as_sequence(vec![65001]),   // Prepended by S1 (eBGP)
                    as_set(vec![65003, 65004]), // Original AS_SET
                    as_sequence(vec![65005]),   // Original AS_SEQUENCE
                ],
                ..PathParams::from_peer(server1) // eBGP: NEXT_HOP rewritten to S1's local address
            },
        )],
    )])
    .await;
}

/// RFC 4271 Section 5.1.2: a prepend that makes an AS_SEQUENCE longer than
/// 255 ASNs, the most one segment can hold, is sent as two segments.
#[tokio::test]
async fn test_ebgp_prepend_overflows_segment() {
    let [server1, server2] = &mut create_asn_chain([65001, 65002], None).await;

    let path: Vec<u32> = (100_001..=100_255).collect();
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            as_path: vec![as_sequence(path.clone())],
            ..Default::default()
        })),
    )
    .await;

    // 65001 + 255 ASNs: 255 in the first segment, the last ASN in a second one
    let mut asns = vec![65001];
    asns.extend(&path);
    let last = asns.split_off(255);
    poll_rib(&[(
        server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(asns), as_sequence(last)],
                ..PathParams::from_peer(server1)
            },
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_nh_locally_originated_to_ibgp() {
    // RFC 4271 Section 5.1.3: NEXT_HOP for locally-originated routes
    //
    // "When announcing a locally-originated route to an internal peer, the BGP speaker
    // SHOULD use the interface address of the router through which the announced network
    // is reachable for the speaker as the NEXT_HOP."
    //
    // Topology: S1(AS65001, router_id=1.1.1.1) -> S2(AS65001, router_id=2.2.2.2)
    //                                    iBGP
    //
    // When S1 originates a route with NEXT_HOP unspecified (0.0.0.0),
    // the BGP speaker SHOULD set it to S1's local address (1.1.1.1)
    // when sending to iBGP peer S2.
    //
    // Note: NEXT_HOP is only auto-set when it's unspecified.
    // If explicitly set to a non-zero value, it's preserved.
    let [server1, server2] = &mut create_asn_chain([65001, 65001], None).await;

    // S1 originates a route with NEXT_HOP unspecified (0.0.0.0)
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "0.0.0.0".to_string(), // Unspecified NEXT_HOP,
            ..Default::default()
        })),
    )
    .await;

    // RFC expectation: S2 should receive the route with NEXT_HOP set to S1's local address
    // (the interface address used for the peering session)
    poll_rib(&[(
        server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![], // iBGP: empty AS_PATH for locally-originated route
                next_hop: server1.addr.to_string(), // NEXT_HOP should be set to S1's local address
                peer_addr: server1.addr.to_string(),
                origin: Some(Origin::Igp),
                local_pref: Some(100),
                ..Default::default()
            },
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_nh_rewrite_to_ebgp() {
    // RFC 4271 Section 5.1.3: NEXT_HOP handling when advertising to eBGP
    //
    // "By default, the BGP speaker SHOULD use the IP address of the interface
    // that the speaker uses to establish the BGP connection to peer X in the
    // NEXT_HOP attribute."
    //
    // Topology: S1(AS65001) -> S2(AS65001) -> S3(AS65002)
    //                          iBGP           eBGP
    //
    // When S1 sends a route to S2 via iBGP, S2 preserves NEXT_HOP.
    // When S2 advertises to S3 via eBGP, S2 SHOULD rewrite NEXT_HOP to self.
    let [server1, server2, server3] = &mut create_asn_chain([65001, 65001, 65002], None).await;

    // S1 originates a route with explicit NEXT_HOP
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.100".to_string(), // Arbitrary NEXT_HOP,
            ..Default::default()
        })),
    )
    .await;

    // Verify NEXT_HOP handling:
    // S1 -> S2 (iBGP): NEXT_HOP preserved as 192.168.1.100
    // S2 -> S3 (eBGP): NEXT_HOP rewritten to S2's local address (2.2.2.2)
    poll_rib(&[
        (
            server2,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    as_path: vec![],                       // iBGP: empty AS_PATH
                    next_hop: "192.168.1.100".to_string(), // iBGP: NEXT_HOP preserved
                    peer_addr: server1.addr.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                },
            )],
        ),
        (
            server3,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    ..PathParams::from_peer(server2) // eBGP: AS prepended, NEXT_HOP rewritten
                },
            )],
        ),
    ])
    .await;
}

#[tokio::test]
async fn test_ebgp_filters_cross_family_nh() {
    // RFC 4271 Section 5.1.3: S2 has no IPv6 address for its IPv4 session with
    // S3, so it sends S3 neither the IPv6 route it originates nor the one it
    // learned.
    //
    // Topology: S1(AS65001) -> S2(AS65001) -> S3(AS65002), IPv4 sessions
    //                          iBGP           eBGP
    let [server1, server2, server3] = chain_servers(
        [
            start_test_server(test_config(65001, 1)).await,
            start_test_server(test_config(65001, 2)).await,
            start_test_server(test_config(65002, 3)).await,
        ],
        PeerConfig {
            afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
            ..PeerConfig::default()
        },
    )
    .await;

    let announce = |server, prefix: &str, nh: &str| {
        announce_route(
            server,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: prefix.to_string(),
                next_hop: nh.to_string(),
                ..Default::default()
            })),
        )
    };
    announce(&server1, "2001:db8:1::/48", "2001:db8:ffff::1").await;
    announce(&server2, "2001:db8:2::/48", "2001:db8:ffff::2").await;
    poll_until(
        || async {
            let routes = server2
                .client
                .list_routes(ListRoutesRequest::default())
                .await;
            routes.is_ok_and(|routes| routes.len() == 2)
        },
        "S2 should have its own route and the one from S1",
    )
    .await;

    // Announced last, so S3 would have the IPv6 routes before this one.
    announce(&server2, "10.0.0.0/24", "192.168.1.1").await;
    poll_rib(&[(
        &server3,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams::from_peer(&server2),
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_local_pref_send_to_ibgp() {
    // RFC 4271 Section 5.1.5: LOCAL_PREF handling
    //
    // "LOCAL_PREF is a well-known attribute that SHALL be included in all
    //  UPDATE messages that a given BGP speaker sends to other internal peers."
    //
    // Topology: S1(AS65000) -> S2(AS65001) -> S3(AS65001)
    //                          eBGP           iBGP
    //
    // Verify LOCAL_PREF is propagated through iBGP:
    // - S1 originates route (external AS)
    // - S2 receives via eBGP, DefaultLocalPref policy sets to 100
    // - S3 receives via iBGP with LOCAL_PREF=100 (proves it was in UPDATE)
    let [server1, server2, server3] = &mut create_asn_chain([65000, 65001, 65001], None).await;

    // S1 originates a route
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Verify:
    // S2 (eBGP): receives route with LOCAL_PREF=100 (set by DefaultLocalPref policy)
    // S3 (iBGP): receives route with LOCAL_PREF=100 (proves LOCAL_PREF was in UPDATE from S2)
    poll_rib(&[
        (
            server2,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    ..PathParams::from_peer(server1) // LOCAL_PREF set by DefaultLocalPref policy
                },
            )],
        ),
        (
            server3,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    as_path: vec![as_sequence(vec![65000])], // iBGP preserves AS_PATH
                    next_hop: server1.addr.to_string(),      // iBGP preserves NEXT_HOP
                    peer_addr: server2.addr.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100), // LOCAL_PREF preserved from S2's UPDATE (proves it was included)
                    ..Default::default()
                },
            )],
        ),
    ])
    .await;
}

#[tokio::test]
async fn test_local_pref_not_sent_to_ebgp() {
    // RFC 4271 Section 5.1.5: LOCAL_PREF is only for iBGP
    //
    // "A BGP speaker SHALL calculate the degree of preference for each external
    //  route based on the locally-configured policy, and include the degree of
    //  preference when advertising a route to its internal peers."
    //
    // LOCAL_PREF is well-known discretionary, so it's NOT sent to eBGP peers.
    //
    // Topology: S1(AS65001) -> S2(AS65001) -> S3(AS65002)
    //                          iBGP           eBGP
    //
    // Verify LOCAL_PREF is not sent to eBGP peers:
    // - S1 originates route with LOCAL_PREF=200
    // - S2 receives via iBGP with LOCAL_PREF=200
    // - S3 receives via eBGP with LOCAL_PREF=100 (set by policy, NOT from S2)
    let [server1, server2, server3] = &mut create_asn_chain([65001, 65001, 65002], None).await;

    // S1 originates a route with LOCAL_PREF=200
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            local_pref: Some(200), // Explicitly set LOCAL_PREF to 200,
            ..Default::default()
        })),
    )
    .await;

    // Verify S2 first (iBGP): receives route with LOCAL_PREF=200 (preserved from S1)
    poll_rib(&[(
        server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![],                     // iBGP: empty AS_PATH
                next_hop: "192.168.1.1".to_string(), // iBGP: NEXT_HOP preserved
                peer_addr: server1.addr.to_string(),
                origin: Some(Origin::Igp),
                local_pref: Some(200), // LOCAL_PREF=200 preserved via iBGP
                ..Default::default()
            },
        )],
    )])
    .await;

    // Verify S3 (eBGP): receives route with LOCAL_PREF=100 (set by DefaultLocalPref policy, NOT from S2)
    //                   This proves LOCAL_PREF was NOT sent in UPDATE from S2 to S3
    poll_rib(&[(
        server3,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                ..PathParams::from_peer(server2) // eBGP: AS prepended, NEXT_HOP rewritten, LOCAL_PREF=100
            },
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_med_propagation_over_ibgp() {
    // RFC 4271 Section 5.1.4: MULTI_EXIT_DISC handling
    //
    // "If received over EBGP, the MULTI_EXIT_DISC attribute MAY be propagated
    //  over IBGP to other BGP speakers within the same AS."
    //
    // Topology: S1(AS65000) -> S2(AS65001) -> S3(AS65001)
    //                          eBGP           iBGP
    //
    // Verify MED is propagated through iBGP:
    // - S1 originates route with MED=50 (external AS)
    // - S2 receives via eBGP with MED=50
    // - S3 receives via iBGP with MED=50 (proves it was propagated)
    let [server1, server2, server3] = &mut create_asn_chain([65000, 65001, 65001], None).await;

    // S1 originates a route with MED=50
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            med: Some(50), // Set MED=50,
            ..Default::default()
        })),
    )
    .await;

    // Verify:
    // S2 (eBGP): receives route with MED=50
    // S3 (iBGP): receives route with MED=50 (proves MED was propagated over iBGP)
    poll_rib(&[
        (
            server2,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    med: Some(50), // MED=50 received from S1
                    ..PathParams::from_peer(server1)
                },
            )],
        ),
        (
            server3,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    as_path: vec![as_sequence(vec![65000])], // iBGP preserves AS_PATH
                    next_hop: server1.addr.to_string(),      // iBGP preserves NEXT_HOP
                    peer_addr: server2.addr.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100), // LOCAL_PREF preserved from S2
                    med: Some(50),         // MED=50 propagated over iBGP (proves propagation)
                    ..Default::default()
                },
            )],
        ),
    ])
    .await;
}

#[tokio::test]
async fn test_med_not_propagated_to_other_as() {
    // RFC 4271 Section 5.1.4: MULTI_EXIT_DISC must not cross AS boundaries
    //
    // "The MULTI_EXIT_DISC attribute received from a neighboring AS MUST NOT
    //  be propagated to other neighboring ASes."
    //
    // Topology: S1(AS65000) -> S2(AS65001) -> S3(AS65002)
    //                          eBGP           eBGP
    //
    // Verify MED is NOT propagated to other neighboring ASes:
    // - S1 originates route with MED=50
    // - S2 receives via eBGP with MED=50
    // - S3 receives via eBGP with MED=None (MED was NOT propagated to different AS)
    let [server1, server2, server3] = &mut create_asn_chain([65000, 65001, 65002], None).await;

    // S1 originates a route with MED=50
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            med: Some(50), // Set MED=50,
            ..Default::default()
        })),
    )
    .await;

    // Verify S2 first (eBGP): receives route with MED=50
    poll_rib(&[(
        server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                med: Some(50), // MED=50 received from S1
                ..PathParams::from_peer(server1)
            },
        )],
    )])
    .await;

    // Verify S3 (eBGP to different AS): receives route with MED=None
    // This proves MED was NOT propagated to other neighboring AS (AS65002)
    poll_rib(&[(
        server3,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(vec![65001, 65000])], // eBGP: S2 prepended AS65001
                ..PathParams::from_peer(server2)                // eBGP: NEXT_HOP rewritten, MED=None
            },
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_med_not_propagated_via_ibgp_to_other_as() {
    // RFC 4271 Section 5.1.4: MED from one AS must not reach another AS, even via iBGP
    //
    // Topology: S1(AS65000) -> S2(AS65001) -> S3(AS65001)
    //                          eBGP           iBGP      |
    //                                                   eBGP
    //                                                    |
    //                                                 S4(AS65002)
    //
    // Route learned via eBGP, propagated via iBGP, then to different AS:
    // - S1 originates with MED=50
    // - S2 receives via eBGP (source=Ebgp, MED=50)
    // - S3 receives via iBGP (source=Ibgp, MED=50) <- source changed!
    // - S4 must receive with MED=None (route from AS65000 can't have MED in AS65002)
    let [server1, server2, server3, server4] = chain_servers(
        [
            start_test_server(test_config(65000, 1)).await,
            start_test_server(test_config(65001, 2)).await,
            start_test_server(test_config(65001, 3)).await, // Same AS as S2
            start_test_server(test_config(65002, 4)).await,
        ],
        PeerConfig::default(),
    )
    .await;

    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            med: Some(50),
            ..Default::default()
        })),
    )
    .await;

    // S2 (eBGP from S1): MED=50
    poll_rib(&[(
        &server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                med: Some(50),
                ..PathParams::from_peer(&server1)
            },
        )],
    )])
    .await;

    // S3 (iBGP from S2): MED=50 (iBGP preserves)
    poll_rib(&[(
        &server3,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(vec![65000])],
                next_hop: server1.addr.to_string(),
                peer_addr: server2.addr.to_string(),
                origin: Some(Origin::Igp),
                local_pref: Some(100),
                med: Some(50), // Preserved via iBGP
                ..Default::default()
            },
        )],
    )])
    .await;

    // S4 (eBGP from S3): MED MUST be None
    // BUG: Currently sends MED=50 because source changed to Ibgp at S3
    poll_rib(&[(
        &server4,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(vec![65001, 65000])],
                // MED must be None - route originated from AS65000
                ..PathParams::from_peer(&server3)
            },
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_atomic_aggregate_propagation() {
    // RFC 4271 Section 5.1.6: ATOMIC_AGGREGATE propagation
    //
    // "A BGP speaker that receives a route with the ATOMIC_AGGREGATE attribute
    //  SHOULD NOT remove the attribute when propagating the route to other speakers."
    //
    // Topology: S1(AS65001) -> S2(AS65002) -> S3(AS65002)
    //                          eBGP           iBGP
    //
    // Verify ATOMIC_AGGREGATE is propagated in both eBGP and iBGP:
    // - S1 originates route with ATOMIC_AGGREGATE=true
    // - S2 receives via eBGP with ATOMIC_AGGREGATE=true
    // - S3 receives via iBGP with ATOMIC_AGGREGATE=true (proves propagation)
    let [server1, server2, server3] = &mut create_asn_chain([65001, 65002, 65002], None).await;

    // S1 originates a route with ATOMIC_AGGREGATE=true
    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            atomic_aggregate: true, // ATOMIC_AGGREGATE=true,
            ..Default::default()
        })),
    )
    .await;

    // Verify S2 (eBGP): receives route with ATOMIC_AGGREGATE=true
    poll_rib(&[(
        server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                atomic_aggregate: true, // ATOMIC_AGGREGATE=true (received from S1)
                ..PathParams::from_peer(server1)
            },
        )],
    )])
    .await;

    // Verify S3 (iBGP): receives route with ATOMIC_AGGREGATE=true
    // This proves ATOMIC_AGGREGATE was propagated over iBGP
    poll_rib(&[(
        server3,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(vec![65001])], // iBGP: AS_PATH preserved
                next_hop: server1.addr.to_string(),      // iBGP: NEXT_HOP preserved
                peer_addr: server2.addr.to_string(),
                origin: Some(Origin::Igp),
                local_pref: Some(100),  // LOCAL_PREF preserved from S2
                atomic_aggregate: true, // ATOMIC_AGGREGATE=true (propagated from S1 -> S2 -> S3)
                ..Default::default()
            },
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_unknown_optional_attribute_propagation() {
    // RFC 4271 Section 5: unrecognized transitive attributes are passed along
    // with the Partial bit set, non-transitive ones are not, iBGP included.
    //
    // Topology: FakePeer(AS65001) -> S2(AS65002) -> S3(AS65002) -> S4(AS65003)
    //                            eBGP            iBGP            eBGP
    let cases = [
        (
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            vec![UnknownAttribute {
                attr_type: 200,
                flags: (attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL) as u32,
                value: vec![0xde, 0xad, 0xbe, 0xef],
            }],
        ),
        (attr_flags::OPTIONAL, vec![]),
    ];

    for (flags, expected_unknown_attrs) in cases {
        let [server2, server3, server4] =
            &mut create_asn_chain([65002, 65002, 65003], Some(300)).await;

        server2
            .client
            .add_peer(
                "127.0.0.1".to_string(),
                Some(SessionConfig {
                    passive_mode: Some(true),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
        // RFC 8212: eBGP peers need explicit accept-all policies
        apply_permit_all(server2, "127.0.0.1").await;

        let mut server1 = FakePeer::connect(None, server2).await;
        server1
            .handshake_open(65001, Ipv4Addr::new(9, 9, 9, 9), 300)
            .await;
        server1.handshake_keepalive().await;

        let unknown_attr = build_attr_bytes(flags, 200, 4, &[0xde, 0xad, 0xbe, 0xef]);
        let msg = build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_2byte(vec![65001]),
                &attr_nh(Ipv4Addr::new(10, 0, 0, 1)),
                &unknown_attr,
            ],
            &[24, 192, 168, 1],
            None,
        );
        server1.send_raw(&msg).await;

        poll_rib(&[
            (
                &*server3,
                vec![expected_route(
                    "192.168.1.0/24",
                    PathParams {
                        as_path: vec![as_sequence(vec![65001])],
                        next_hop: "10.0.0.1".to_string(),
                        peer_addr: server2.addr.to_string(),
                        origin: Some(Origin::Igp),
                        local_pref: Some(100),
                        unknown_attributes: expected_unknown_attrs.clone(),
                        ..Default::default()
                    },
                )],
            ),
            (
                &*server4,
                vec![expected_route(
                    "192.168.1.0/24",
                    PathParams {
                        as_path: vec![as_sequence(vec![65002, 65001])],
                        origin: Some(Origin::Igp),
                        unknown_attributes: expected_unknown_attrs,
                        ..PathParams::from_peer(server3)
                    },
                )],
            ),
        ])
        .await;
    }
}

/// Tunnels (the Tunnel Encapsulation attribute, Encapsulation and Router's MAC
/// extended communities) on a route from a peer:
/// - with tunnel-encap-accept, are kept. A malformed one drops the route.
/// - without it, are removed unread. A malformed one doesn't drop the route.
///
/// We send tunnels only to peers with tunnel-encap-send.
#[tokio::test]
async fn test_tunnel_encap_scoping() {
    let route_target = from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65001, 100);
    let encapsulation = from_encapsulation(7);
    let router_mac = from_router_mac([0x02, 0, 0, 0, 0, 0x01]);
    let ext_comms = [
        route_target.to_be_bytes(),
        encapsulation.to_be_bytes(),
        router_mac.to_be_bytes(),
    ]
    .concat();
    // IP-in-IP with Tunnel Egress Endpoint 10.0.0.10 (RFC 9012 Section 3.1)
    let valid = vec![0, 7, 0, 12, 6, 10, 0, 0, 0, 0, 0, 1, 10, 0, 0, 10];
    // TLV overruns the attribute (RFC 9012 Section 13)
    let malformed = vec![0, 7, 0, 12, 6, 10];

    // Server is AS 65001.
    // (name, sender ASN, receiver ASN, accept from sender, send to receiver,
    //  tunnel attribute, tunnels received)
    let cases = [
        ("ebgp in filtered", 65002, 65001, false, true, &valid, false),
        ("ibgp in filtered", 65001, 65003, false, true, &valid, false),
        (
            "malformed filtered",
            65002,
            65001,
            false,
            true,
            &malformed,
            false,
        ),
        (
            "ibgp out filtered",
            65002,
            65001,
            true,
            false,
            &valid,
            false,
        ),
        (
            "ebgp out filtered",
            65001,
            65003,
            true,
            false,
            &valid,
            false,
        ),
        ("ebgp in, ibgp out", 65002, 65001, true, true, &valid, true),
        ("ibgp in, ebgp out", 65001, 65003, true, true, &valid, true),
    ];

    for (name, sender_asn, receiver_asn, accept, send, tunnel, received) in cases {
        let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
        add_passive_peer(&mut config, "127.0.0.2");
        add_passive_peer(&mut config, "127.0.0.3");
        config.peers[0].tunnel_encap_accept = accept;
        config.peers[1].tunnel_encap_send = send;
        let server = start_test_server(config).await;
        for addr in ["127.0.0.2", "127.0.0.3"] {
            apply_permit_all(&server, addr).await;
        }
        let mut sender = FakePeer::connect_and_handshake(
            Some("127.0.0.2"),
            &server,
            sender_asn,
            Ipv4Addr::new(2, 2, 2, 2),
            None,
        )
        .await;
        let mut receiver = FakePeer::connect_and_handshake(
            Some("127.0.0.3"),
            &server,
            receiver_asn,
            Ipv4Addr::new(3, 3, 3, 3),
            None,
        )
        .await;

        let as_path = if sender_asn == 65001 {
            attr_as_path_empty()
        } else {
            attr_as_path_2byte(vec![sender_asn as u16])
        };
        let flags = attr_flags::OPTIONAL | attr_flags::TRANSITIVE;
        sender
            .send_raw(&build_raw_update(
                &[],
                &[
                    &attr_origin_igp(),
                    &as_path,
                    &attr_nh(Ipv4Addr::new(10, 0, 0, 2)),
                    &attr_local_pref(100),
                    &build_attr_bytes(
                        flags,
                        attr_type_code::EXTENDED_COMMUNITIES,
                        ext_comms.len() as u8,
                        &ext_comms,
                    ),
                    &build_attr_bytes(
                        flags,
                        attr_type_code::TUNNEL_ENCAPSULATION,
                        tunnel.len() as u8,
                        tunnel,
                    ),
                ],
                &[24, 192, 168, 1],
                None,
            ))
            .await;

        let update = receiver.read_update().await;
        assert_eq!(update.tunnel_encap().is_some(), received, "{name}");
        let expected = if received {
            vec![route_target, encapsulation, router_mac]
        } else {
            vec![route_target]
        };
        assert_eq!(update.ext_comms(), Some(expected), "{name}");
    }
}

#[tokio::test]
async fn test_med_comparison_restricted_to_same_as() {
    // RFC 4271 Section 9.1.2.2(c): MED is only comparable between routes
    // from the same neighboring AS.
    //
    // Topology:  S1(AS65001, MED=100) ---\
    //            S2(AS65001, MED=50)  ----+--- S4(AS65004)
    //            S3(AS65002, MED=10)  ---/
    //
    // S4 receives three routes for 10.0.0.0/24:
    // - From S1 (AS65001): MED=100
    // - From S2 (AS65001): MED=50  <- wins among AS65001 routes
    // - From S3 (AS65002): MED=10  <- lowest MED but different AS
    //
    // Expected winner without prefer-current-path: S2 (AS65001, MED=50)
    // - S1 vs S2: same AS, MED compared -> S2 wins (50 < 100)
    // - S2 vs S3: different AS, MED NOT compared -> falls to peer address -> S2 wins (127.0.0.2 < 127.0.0.3)
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;
    let server2 = start_test_server(bgp_config(
        65001,
        "127.0.0.2:0",
        Ipv4Addr::new(2, 2, 2, 2),
        90,
    ))
    .await;
    let server3 = start_test_server(bgp_config(
        65002,
        "127.0.0.3:0",
        Ipv4Addr::new(3, 3, 3, 3),
        90,
    ))
    .await;
    let mut config = bgp_config(65004, "127.0.0.4:0", Ipv4Addr::new(4, 4, 4, 4), 90);
    config.prefer_current_path.ebgp = false;
    let server4 = start_test_server(config).await;

    // Connect S1, S2, S3 to S4 (star topology)
    // Active-active peering - both sides call add_peer()
    server1.add_peer(&server4).await;
    server4.add_peer(&server1).await;
    server2.add_peer(&server4).await;
    server4.add_peer(&server2).await;
    server3.add_peer(&server4).await;
    server4.add_peer(&server3).await;

    // RFC 8212: eBGP peers need explicit accept-all policies
    apply_permit_all_routes(&server1, &server4).await;
    apply_permit_all_routes(&server2, &server4).await;
    apply_permit_all_routes(&server3, &server4).await;

    // Wait for all peers to establish
    poll_until(
        || async {
            verify_peers(
                &server4,
                vec![
                    server1.to_peer(BgpState::Established),
                    server2.to_peer(BgpState::Established),
                    server3.to_peer(BgpState::Established),
                ],
            )
            .await
        },
        "Timeout waiting for peers to establish",
    )
    .await;

    // All announce same prefix with different MEDs
    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            med: Some(100),
            ..Default::default()
        })),
    )
    .await;

    announce_route(
        &server2,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.2.1".to_string(),
            med: Some(50),
            ..Default::default()
        })),
    )
    .await;

    announce_route(
        &server3,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.3.1".to_string(),
            med: Some(10),
            ..Default::default()
        })),
    )
    .await;

    // S4 should select S2's route (AS65001, MED=50)
    // This proves: MED compared within AS65001 (S2 beat S1)
    //              MED NOT compared across ASes (S2 beat S3 despite higher MED)
    poll_rib(&[(
        &server4,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(vec![65001])],
                med: Some(50),
                ..PathParams::from_peer(&server2)
            },
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_med_best_path_independent_of_arrival_order() {
    // RFC 4271 Section 9.1.2.2(c): S2 loses on MED to S1 (same AS), then S3
    // beats S1 on BGP ID. Without prefer-current-path, S3 must win whatever the
    // arrival order.
    //
    //   S1(AS65001, MED=10, id 3.3.3.3) ---\
    //   S2(AS65001, MED=20, id 1.1.1.1) ----+--- S4(AS65004)
    //   S3(AS65002, MED=0,  id 2.2.2.2) ---/
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(3, 3, 3, 3),
        90,
    ))
    .await;
    let server2 = start_test_server(bgp_config(
        65001,
        "127.0.0.2:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;
    let server3 = start_test_server(bgp_config(
        65002,
        "127.0.0.3:0",
        Ipv4Addr::new(2, 2, 2, 2),
        90,
    ))
    .await;
    let mut config = bgp_config(65004, "127.0.0.4:0", Ipv4Addr::new(4, 4, 4, 4), 90);
    config.prefer_current_path.ebgp = false;
    let server4 = start_test_server(config).await;

    for server in [&server1, &server2, &server3] {
        server.add_peer(&server4).await;
        server4.add_peer(server).await;
        apply_permit_all_routes(server, &server4).await;
    }
    poll_until(
        || async {
            verify_peers(
                &server4,
                vec![
                    server1.to_peer(BgpState::Established),
                    server2.to_peer(BgpState::Established),
                    server3.to_peer(BgpState::Established),
                ],
            )
            .await
        },
        "Timeout waiting for peers to establish",
    )
    .await;

    let s1_route = expected_route(
        "10.0.0.0/24",
        PathParams {
            as_path: vec![as_sequence(vec![65001])],
            med: Some(10),
            ..PathParams::from_peer(&server1)
        },
    );
    // Announce S1, S2, then S3, waiting for each to reach S4.
    for (server, med) in [(&server1, 10), (&server2, 20)] {
        announce_route(
            server,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.168.1.1".to_string(),
                med: Some(med),
                ..Default::default()
            })),
        )
        .await;
        poll_rib(&[(&server4, vec![s1_route.clone()])]).await;
    }
    announce_route(
        &server3,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.3.1".to_string(),
            med: Some(0),
            ..Default::default()
        })),
    )
    .await;

    poll_rib(&[(
        &server4,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(vec![65002])],
                med: Some(0),
                ..PathParams::from_peer(&server3)
            },
        )],
    )])
    .await;
}

/// Two peers send equally good paths. With `prefer-current-path`, the current
/// best stays best when the one with the lower BGP ID comes back, and other
/// peers get no UPDATE for it. Committing `false` moves it to the lowest BGP ID.
///
///   127.0.0.2 (id 127.0.0.2) ---\
///   127.0.0.3 (id 127.0.0.3) ----+--- server (AS65001) --- observer (AS65009)
#[tokio::test]
async fn test_prefer_current_path() {
    // (peers' ASN, ebgp, ibgp)
    for (asn, ebgp, ibgp) in [(65002, true, false), (65001, false, true)] {
        let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 90);
        config.prefer_current_path = PreferCurrentPathConfig { ebgp, ibgp };
        let server = start_test_server(config).await;

        let mut low = connect_fake_peer(&server, "127.0.0.2", asn).await;
        let mut high = connect_fake_peer(&server, "127.0.0.3", asn).await;
        for addr in ["127.0.0.2", "127.0.0.3"] {
            apply_import_accept_all(&server, addr).await;
        }
        let mut observer = FakePeer::new("127.0.0.9:0", 65009).await;
        server
            .client
            .add_peer(
                "127.0.0.9".to_string(),
                Some(SessionConfig {
                    port: Some(observer.port() as u32),
                    min_route_advertisement_interval_secs: Some(0),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
        apply_export_accept_all(&server, "127.0.0.9").await;
        observer
            .accept_and_handshake(65009, Ipv4Addr::new(9, 9, 9, 9), None)
            .await;

        // The community says which peer a path is from.
        let announce = |fake: &FakePeer, comm: u32, prefix: &[u8]| {
            build_raw_update(
                &[],
                &[
                    &attr_origin_igp(),
                    &attr_as_path_4byte(vec![65002]),
                    &attr_nh(fake.addr.parse().unwrap()),
                    &attr_local_pref(100),
                    &attr_comms(&[comm]),
                ],
                prefix,
                None,
            )
        };
        const PREFIX: &[u8] = &[24, 10, 0, 0];
        const MARKER: &[u8] = &[24, 10, 0, 1];

        low.send_raw(&announce(&low, 2, PREFIX)).await;
        assert_eq!(read_comm(&mut observer).await, 2, "AS {asn}");
        high.send_raw(&announce(&high, 3, PREFIX)).await;
        poll_until(
            || async {
                let routes = server.client.list_routes(ListRoutesRequest::default());
                routes.await.is_ok_and(|routes| routes[0].paths.len() == 2)
            },
            "Timeout waiting for both paths",
        )
        .await;

        server
            .client
            .remove_peer("127.0.0.2".to_string())
            .await
            .unwrap();
        assert_eq!(read_comm(&mut observer).await, 3, "AS {asn}");

        // The lower BGP ID comes back. The next UPDATE is for the marker.
        let mut low = connect_fake_peer(&server, "127.0.0.2", asn).await;
        apply_import_accept_all(&server, "127.0.0.2").await;
        low.send_raw(&announce(&low, 2, PREFIX)).await;
        low.send_raw(&announce(&low, 100, MARKER)).await;
        assert_eq!(read_comm(&mut observer).await, 100, "AS {asn}");

        let mut config = server.read_conf();
        config.prefer_current_path = PreferCurrentPathConfig {
            ebgp: false,
            ibgp: false,
        };
        server
            .apply_config(config.to_conf_str().unwrap())
            .await
            .unwrap();
        assert_eq!(read_comm(&mut observer).await, 2, "AS {asn}: set to false");
    }
}

/// The community of the next UPDATE `fake` gets.
async fn read_comm(fake: &mut FakePeer) -> u32 {
    let update = fake.read_update().await;
    update.comms().unwrap()[0].0
}

#[tokio::test]
async fn test_normal_comm_propagation() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    let comms = vec![
        Community::new(65001, 100).0,
        Community::new(65001, 200).0,
        Community::new(65001, 300).0,
    ];

    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            communities: comms.clone(),
            ..Default::default()
        })),
    )
    .await;

    poll_rib(&[(
        &server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                communities: comms,
                ..PathParams::from_peer(&server1)
            },
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_well_known_comms() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    // Add routes with well-known communities (should be filtered)
    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.1.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            communities: vec![comm::NO_ADVERTISE.0],
            ..Default::default()
        })),
    )
    .await;

    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.2.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            communities: vec![comm::NO_EXPORT.0],
            ..Default::default()
        })),
    )
    .await;

    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.3.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            communities: vec![comm::NO_EXPORT_SUBCONFED.0],
            ..Default::default()
        })),
    )
    .await;

    // Add normal route (should propagate)
    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.4.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Wait for route to propagate, then verify stability
    poll_until_stable(
        || async {
            let Ok(routes) = server2
                .client
                .list_routes(ListRoutesRequest::default())
                .await
            else {
                return false;
            };

            routes_match(
                &routes,
                &[expected_route(
                    "10.4.0.0/24",
                    PathParams::from_peer(&server1),
                )],
                ExpectPathId::Present,
            ) && server1
                .client
                .get_peer(server2.addr.to_string())
                .await
                .ok()
                .and_then(|(_, stats)| stats)
                // The normal route's UPDATE plus End-of-RIB
                .is_some_and(|s| s.update_sent == 2)
        },
        std::time::Duration::from_secs(3),
        "Only normal route should propagate with 1 UPDATE",
    )
    .await;
}

#[tokio::test]
async fn test_ext_comms_filtering() {
    // RFC 4360: Transitive propagate everywhere, non-transitive filtered on eBGP only
    let transitive = from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65001, 100);
    let non_transitive = from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65001, 200)
        | ((TYPE_NON_TRANSITIVE_BIT as u64) << 56);

    let announced_nh = "192.168.1.1".to_string();

    let tests = vec![
        (
            "ebgp",
            65001,
            65002,
            vec![as_sequence(vec![65001])],
            vec![ExtendedCommunity {
                community: Some(ProtoExtCommunity::TwoOctetAs(TwoOctetAsSpecific {
                    is_transitive: true,
                    sub_type: SUBTYPE_ROUTE_TARGET as u32,
                    asn: 65001,
                    local_admin: 100,
                })),
            }],
        ),
        (
            "ibgp",
            65001,
            65001,
            vec![],
            vec![
                ExtendedCommunity {
                    community: Some(ProtoExtCommunity::TwoOctetAs(TwoOctetAsSpecific {
                        is_transitive: true,
                        sub_type: SUBTYPE_ROUTE_TARGET as u32,
                        asn: 65001,
                        local_admin: 100,
                    })),
                },
                ExtendedCommunity {
                    community: Some(ProtoExtCommunity::TwoOctetAs(TwoOctetAsSpecific {
                        is_transitive: false,
                        sub_type: SUBTYPE_ROUTE_TARGET as u32,
                        asn: 65001,
                        local_admin: 200,
                    })),
                },
            ],
        ),
    ];

    for (name, asn1, asn2, expected_as_path, expected_comms) in tests {
        let [server1, server2] = &mut create_asn_chain([asn1, asn2], None).await;

        let expected_nh = if asn1 == asn2 {
            announced_nh.clone()
        } else {
            server1.addr.to_string()
        };

        announce_route(
            server1,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: announced_nh.clone(),
                extended_communities: vec![transitive, non_transitive],
                ..Default::default()
            })),
        )
        .await;

        poll_rib(&[(
            server2,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    as_path: expected_as_path,
                    next_hop: expected_nh,
                    peer_addr: server1.addr.to_string(),
                    local_pref: Some(100),
                    extended_communities: expected_comms,
                    ..Default::default()
                },
            )],
        )])
        .await;

        println!("{} test passed", name);
    }
}

#[tokio::test]
async fn test_large_comm_propagation() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    let large_comms = vec![
        LargeCommunity::new(65536, 100, 200),
        LargeCommunity::new(4200000000, 1, 2),
        LargeCommunity::new(0, 0, 0),
    ];

    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            large_communities: large_comms.clone(),
            ..Default::default()
        })),
    )
    .await;

    // Build expected large communities in proto format
    let expected_large_comms = vec![
        proto::LargeCommunity {
            global_admin: 65536,
            local_data_1: 100,
            local_data_2: 200,
        },
        proto::LargeCommunity {
            global_admin: 4200000000,
            local_data_1: 1,
            local_data_2: 2,
        },
        proto::LargeCommunity {
            global_admin: 0,
            local_data_1: 0,
            local_data_2: 0,
        },
    ];

    poll_rib(&[(
        &server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                large_communities: expected_large_comms,
                ..PathParams::from_peer(&server1)
            },
        )],
    )])
    .await;
}

/// RFC 6793: Test route propagation with large ASNs (4-byte) and boundary conditions
#[tokio::test]
async fn test_asn_route_propagation() {
    let test_cases = [
        ("large_asns", [4200000001, 4200000002]),
        ("boundary", [65535, 65536]),
    ];

    for (name, asns) in test_cases {
        let [s1, s2] = &mut create_asn_chain(asns, None).await;
        verify_peers(s1, vec![s2.to_peer(BgpState::Established)]).await;
        announce_and_verify_route(
            s1,
            &[s2],
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.168.1.1".to_string(),
                ..Default::default()
            })),
            PathParams {
                as_path: vec![as_sequence(vec![asns[0]])],
                next_hop: s1.addr.to_string(),
                peer_addr: s1.addr.to_string(),
                local_pref: Some(100),
                origin: Some(ggrt::bgp::grpc::proto::Origin::Igp),
                ..Default::default()
            },
        )
        .await;

        // Debug info for test failures
        if cfg!(test) {
            println!("✓ {}: route propagated correctly", name);
        }
    }
}

/// RFC 6793: Test routes propagate through mixed AS path with both small and large ASNs
#[tokio::test]
async fn test_mixed_asn_propagation() {
    // Chain: large ASN -> small ASN -> large ASN
    let [s1, s2, s3] = &mut create_asn_chain([4200000001, 65001, 4200000003], None).await;

    // Announce route on s1
    announce_route(
        s1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Verify route reaches s3 with correct AS path and next_hop rewritten to s2
    poll_rib(&[(
        s3,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(vec![65001, 4200000001])],
                ..PathParams::from_peer(s2)
            },
        )],
    )])
    .await;
}

/// RFC 9012 Sections 11 and 13 on an IPv6 Unicast route in MP_REACH_NLRI.
/// The sender announces the route without tunnels, then again with a new
/// next hop and the case's attribute.
#[tokio::test]
async fn test_tunnel_encap_ipv6() {
    let prefix = "2001:db8::/32";
    let nlri = [32, 0x20, 0x01, 0x0d, 0xb8];
    // IP-in-IP to 10.0.0.10, and to a loopback address (invalid)
    let valid = vec![0, 7, 0, 12, 6, 10, 0, 0, 0, 0, 0, 1, 10, 0, 0, 10];
    let martian = vec![0, 7, 0, 12, 6, 10, 0, 0, 0, 0, 0, 1, 127, 0, 0, 1];
    // (name, tunnel-encap-accept, tunnel attribute, tunnels in the RIB;
    //  None = treat-as-withdraw)
    let cases = [
        ("accepted", true, &valid, Some(1)),
        ("no valid tunnel", true, &martian, None),
        ("filtered", false, &martian, Some(0)),
    ];
    for (name, accept, tunnel, want) in cases {
        let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
        add_passive_peer(&mut config, "127.0.0.2");
        config.peers[0].tunnel_encap_accept = accept;
        config.peers[0].afi_safis = vec![
            AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast),
            AfiSafiConfig::new(Afi::Ipv6, Safi::Unicast),
        ];
        let server = start_test_server(config).await;
        apply_permit_all(&server, "127.0.0.2").await;
        let mut sender = FakePeer::connect_and_handshake(
            Some("127.0.0.2"),
            &server,
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            Some(vec![
                build_multiprotocol_capability_ipv4_unicast(),
                build_multiprotocol_capability_ipv6_unicast(),
            ]),
        )
        .await;
        let tunnel_attr = build_attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type_code::TUNNEL_ENCAPSULATION,
            tunnel.len() as u8,
            tunnel,
        );
        for (nh, tunnel_attr) in [("2001:db8::1", None), ("2001:db8::2", Some(&tunnel_attr))] {
            let mut attrs = vec![
                attr_origin_igp(),
                attr_as_path_2byte(vec![65002]),
                attr_mp_reach_ipv6(nh.parse().unwrap(), &nlri),
            ];
            attrs.extend(tunnel_attr.cloned());
            let attr_refs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
            sender
                .send_raw(&build_raw_update(&[], &attr_refs, &[], None))
                .await;
            let want = if tunnel_attr.is_some() { want } else { Some(0) };
            poll_until(
                || async {
                    let Ok(routes) = server
                        .client
                        .list_routes(ListRoutesRequest::default())
                        .await
                    else {
                        return false;
                    };
                    let path = routes
                        .iter()
                        .find(|route| {
                            route.key == Some(proto::route::Key::Prefix(prefix.to_string()))
                        })
                        .and_then(|route| route.paths.first());
                    match (path, want) {
                        (Some(path), Some(count)) => {
                            path.next_hop == nh && path.tunnel_encap.len() == count
                        }
                        (None, None) => true,
                        _ => false,
                    }
                },
                &format!("{name}: {prefix} via {nh}"),
            )
            .await;
        }
    }
}

/// RFC 9012 Sections 2 and 13: the Tunnel Encapsulation attribute is passed on
/// byte for byte, without the tunnels of types we decode whose egress endpoint
/// is malformed or missing.
#[tokio::test]
async fn test_tunnel_encap_propagation() {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    for addr in ["127.0.0.2", "127.0.0.3"] {
        add_passive_peer(&mut config, addr);
    }
    for peer in &mut config.peers {
        peer.tunnel_encap_accept = true;
        peer.tunnel_encap_send = true;
    }
    let server = start_test_server(config).await;
    for addr in ["127.0.0.2", "127.0.0.3"] {
        apply_permit_all(&server, addr).await;
    }
    let mut sender = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        None,
    )
    .await;
    let mut receiver = FakePeer::connect_and_handshake(
        Some("127.0.0.3"),
        &server,
        65003,
        Ipv4Addr::new(3, 3, 3, 3),
        None,
    )
    .await;

    // IP-in-IP to 10.0.0.1: reserved bytes set, Color, an unknown sub-TLV
    let kept_ip_in_ip = [
        &[0, 7, 0, 26][..],
        &[6, 10, 1, 2, 3, 4, 0, 1, 10, 0, 0, 1],
        &[4, 8, 0x03, 0x0b, 0, 0, 0, 0, 0, 10],
        &[99, 2, 0xab, 0xcd],
    ]
    .concat();
    // VXLAN to 10.0.0.2: VN-ID 100, UDP port 4790
    let kept_vxlan = [
        &[0, 8, 0, 30][..],
        &[6, 10, 0, 0, 0, 0, 0, 1, 10, 0, 0, 2],
        &[1, 12, 0x80, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0],
        &[8, 2, 0x12, 0xb6],
    ]
    .concat();
    // Unknown tunnel type 19 without an endpoint
    let kept_other = vec![0, 19, 0, 3, 50, 1, 0xff];
    // IP-in-IP to a loopback address, VXLAN without an endpoint: removed
    let removed = vec![0, 7, 0, 12, 6, 10, 0, 0, 0, 0, 0, 1, 127, 0, 0, 1];
    let removed_vxlan = vec![0, 8, 0, 4, 8, 2, 0x12, 0xb6];
    let value = [
        kept_ip_in_ip.clone(),
        removed,
        kept_vxlan.clone(),
        removed_vxlan,
        kept_other.clone(),
    ]
    .concat();
    let flags = attr_flags::OPTIONAL | attr_flags::TRANSITIVE;

    sender
        .send_raw(&build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_2byte(vec![65002]),
                &attr_nh(Ipv4Addr::new(10, 0, 0, 2)),
                &build_attr_bytes(
                    flags,
                    attr_type_code::TUNNEL_ENCAPSULATION,
                    value.len() as u8,
                    &value,
                ),
            ],
            &[24, 192, 168, 1],
            None,
        ))
        .await;

    let update = receiver.read_update().await;
    let tunnel_encap = update
        .tunnel_encap()
        .expect("Tunnel Encapsulation attribute");
    assert_eq!(
        tunnel_encap.to_bytes(),
        [kept_ip_in_ip, kept_vxlan, kept_other].concat()
    );
    assert!(update.unknown_attrs().is_empty());

    // gRPC shows the kept tunnels
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    let sub_tlv = |decoded| proto::TunnelEncapSubTlv {
        sub_tlv: Some(decoded),
    };
    let unknown = |code, value: &[u8]| {
        sub_tlv(SubTlv::Unknown(proto::tunnel_encap_sub_tlv::Unknown {
            sub_tlv_type: code,
            sub_tlv_value: value.to_vec(),
        }))
    };
    assert_eq!(
        routes[0].paths[0].tunnel_encap,
        vec![
            proto::TunnelEncapTlv {
                tunnel_type: 7,
                sub_tlvs: vec![
                    sub_tlv(SubTlv::TunnelEgressEndpoint(
                        proto::TunnelEgressEndpointSubTlv {
                            address_family: 1,
                            address: "10.0.0.1".to_string(),
                        }
                    )),
                    sub_tlv(SubTlv::Color(proto::ColorSubTlv { color_value: 10 })),
                    unknown(99, &[0xab, 0xcd]),
                ],
            },
            proto::TunnelEncapTlv {
                tunnel_type: 8,
                sub_tlvs: vec![
                    sub_tlv(SubTlv::TunnelEgressEndpoint(
                        proto::TunnelEgressEndpointSubTlv {
                            address_family: 1,
                            address: "10.0.0.2".to_string(),
                        }
                    )),
                    sub_tlv(SubTlv::VirtualNetworkEncap(
                        proto::VirtualNetworkEncapSubTlv {
                            vn_id: Some(100),
                            mac_address: None,
                        }
                    )),
                    sub_tlv(SubTlv::UdpDestinationPort(
                        proto::UdpDestinationPortSubTlv { port: 4790 }
                    )),
                ],
            },
            proto::TunnelEncapTlv {
                tunnel_type: 19,
                sub_tlvs: vec![unknown(50, &[0xff])],
            },
        ]
    );
}

/// RFC 4271 Section 5: Partial set by a previous AS on a recognized optional
/// transitive attribute is passed on.
#[tokio::test]
async fn test_partial_bit_kept() {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    for addr in ["127.0.0.2", "127.0.0.3"] {
        add_passive_peer(&mut config, addr);
    }
    for peer in &mut config.peers {
        peer.tunnel_encap_accept = true;
        peer.tunnel_encap_send = true;
    }
    let server = start_test_server(config).await;
    for addr in ["127.0.0.2", "127.0.0.3"] {
        apply_permit_all(&server, addr).await;
    }
    let mut sender = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        None,
    )
    .await;
    let mut receiver = FakePeer::connect_and_handshake(
        Some("127.0.0.3"),
        &server,
        65003,
        Ipv4Addr::new(3, 3, 3, 3),
        None,
    )
    .await;

    // (type code, value, Partial)
    let cases = [
        (
            attr_type_code::AGGREGATOR,
            vec![0xfd, 0xea, 10, 0, 0, 9],
            true,
        ),
        (attr_type_code::COMMUNITIES, vec![0xfd, 0xea, 0, 1], true),
        (
            attr_type_code::EXTENDED_COMMUNITIES,
            vec![0, 2, 0xfd, 0xea, 0, 0, 0, 1],
            false,
        ),
        (
            attr_type_code::LARGE_COMMUNITIES,
            vec![0, 0, 0xfd, 0xea, 0, 0, 0, 1, 0, 0, 0, 2],
            true,
        ),
        (
            attr_type_code::TUNNEL_ENCAPSULATION,
            vec![0, 7, 0, 12, 6, 10, 0, 0, 0, 0, 0, 1, 10, 0, 0, 1],
            true,
        ),
    ];
    let mut attrs = vec![
        attr_origin_igp(),
        attr_as_path_2byte(vec![65002]),
        attr_nh(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    for (type_code, value, partial) in &cases {
        let partial_flag = if *partial { attr_flags::PARTIAL } else { 0 };
        attrs.push(build_attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE | partial_flag,
            *type_code,
            value.len() as u8,
            value,
        ));
    }
    let attr_refs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
    sender
        .send_raw(&build_raw_update(&[], &attr_refs, &[24, 192, 168, 1], None))
        .await;

    let update = receiver.read_update().await;
    for (type_code, _, partial) in cases {
        let attr = update
            .path_attributes()
            .iter()
            .find(|attr| attr.type_code() == type_code)
            .unwrap_or_else(|| panic!("attribute {type_code} not sent"));
        assert_eq!(
            attr.flags.0 & attr_flags::PARTIAL != 0,
            partial,
            "attribute {type_code}"
        );
    }
}

/// RFC 6793: Test 4-byte ASN route propagation to OLD and NEW speakers
///
/// Topology: originator (NEW) -> server -> old_speaker
///                                       -> new_speaker
///
/// Verifies that server correctly propagates routes with large ASNs:
/// - To OLD speakers: AS_TRANS substitution + AS4_PATH/AS4_AGGREGATOR
/// - To NEW speakers: native 4-byte encoding, no AS4_* attributes
#[tokio::test]
async fn test_four_octet_asn_propagation() {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    // Add passive peers for all FakePeer connections
    for addr in ["127.0.0.1", "127.0.0.2", "127.0.0.3"] {
        add_passive_peer(&mut config, addr);
    }
    let server = start_test_server(config).await;

    // RFC 8212: eBGP peers need explicit accept-all policies
    for addr in ["127.0.0.1", "127.0.0.2", "127.0.0.3"] {
        apply_permit_all(&server, addr).await;
    }

    let mut old_speaker = FakePeer::connect_and_handshake(
        None,
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        None, // No capability 65
    )
    .await;

    let mut originator = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        4200000002,
        Ipv4Addr::new(3, 3, 3, 3),
        Some(vec![build_capability_4byte_asn(4200000002)]),
    )
    .await;

    let mut new_speaker = FakePeer::connect_and_handshake(
        Some("127.0.0.3"),
        &server,
        4200000003,
        Ipv4Addr::new(4, 4, 4, 4),
        Some(vec![build_capability_4byte_asn(4200000003)]),
    )
    .await;

    // Originator sends UPDATE with large ASNs in AS_PATH and AGGREGATOR
    let aggregator_asn = 4200000010u32;
    let aggregator_ip = Ipv4Addr::new(192, 168, 1, 100);

    originator
        .send_raw(&build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_4byte(vec![4200000002]),
                &attr_nh(Ipv4Addr::new(192, 168, 1, 1)),
                &attr_aggregator(aggregator_asn, aggregator_ip),
            ],
            &[24, 10, 0, 0], // 10.0.0.0/24
            None,
        ))
        .await;

    // Verify OLD speaker receives AS_TRANS conversion
    let old_update = old_speaker.read_update().await;

    // AS_PATH: large ASNs substituted with AS_TRANS
    let as_path = old_update.as_path().expect("UPDATE should have AS_PATH");
    assert_eq!(
        as_path[0].asn_list,
        vec![Asn::new(65001).unwrap(), Asn::new(AS_TRANS as u32).unwrap()]
    );

    // AS4_PATH: original large ASNs preserved
    let as4_path = old_update.as4_path().expect("UPDATE should have AS4_PATH");
    assert_eq!(
        as4_path[0].asn_list,
        vec![Asn::new(65001).unwrap(), Asn::new(4200000002).unwrap()]
    );

    // AGGREGATOR: large ASN substituted with AS_TRANS
    let aggregator = old_update
        .aggregator()
        .expect("UPDATE should have AGGREGATOR");
    assert_eq!(aggregator.asn, Asn::new(AS_TRANS as u32).unwrap());
    assert_eq!(aggregator.ip_addr, aggregator_ip);

    // AS4_AGGREGATOR: original large ASN preserved
    let as4_aggregator = old_update
        .as4_aggregator()
        .expect("UPDATE should have AS4_AGGREGATOR");
    assert_eq!(as4_aggregator.asn, Asn::new(aggregator_asn).unwrap());
    assert_eq!(as4_aggregator.ip_addr, aggregator_ip);

    // Verify NEW speaker receives native 4-byte encoding
    let new_update = new_speaker.read_update().await;

    // AS_PATH: native 4-byte encoding (no AS_TRANS)
    let as_path = new_update.as_path().expect("UPDATE should have AS_PATH");
    assert_eq!(
        as_path[0].asn_list,
        vec![Asn::new(65001).unwrap(), Asn::new(4200000002).unwrap()]
    );
    for segment in &as_path {
        for asn in &segment.asn_list {
            assert_ne!(asn.get(), AS_TRANS as u32);
        }
    }

    // AS4_PATH: not present (only used for OLD speakers)
    assert!(new_update.as4_path().is_none());

    // AGGREGATOR: unchanged (no AS_TRANS substitution)
    let aggregator = new_update
        .aggregator()
        .expect("UPDATE should have AGGREGATOR");
    assert_eq!(aggregator.asn, Asn::new(aggregator_asn).unwrap());
    assert_eq!(aggregator.ip_addr, aggregator_ip);

    // AS4_AGGREGATOR: not present (only used for OLD speakers)
    assert!(new_update.as4_aggregator().is_none());
}

/// RFC 6793 Section 4.2.3: when AS4_PATH from an OLD speaker is merged into AS_PATH, and when
/// it is ignored
#[tokio::test]
async fn test_four_octet_asn_received_as4_path() {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    for addr in ["127.0.0.1", "127.0.0.2"] {
        add_passive_peer(&mut config, addr);
    }
    let server = start_test_server(config).await;

    // RFC 8212: eBGP peers need explicit accept-all policies
    for addr in ["127.0.0.1", "127.0.0.2"] {
        apply_permit_all(&server, addr).await;
    }

    let mut old_speaker =
        FakePeer::connect_and_handshake(None, &server, 65002, Ipv4Addr::new(2, 2, 2, 2), None)
            .await;
    let mut receiver = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        4200000003,
        Ipv4Addr::new(3, 3, 3, 3),
        Some(vec![build_capability_4byte_asn(4200000003)]),
    )
    .await;

    let optional_transitive = attr_flags::OPTIONAL | attr_flags::TRANSITIVE;
    let aggregator = |asn: u16| {
        let value = [&asn.to_be_bytes()[..], &[1, 2, 3, 4]].concat();
        build_attr_bytes(optional_transitive, attr_type_code::AGGREGATOR, 6, &value)
    };
    let as4_aggregator = {
        let value = [&4200000011u32.to_be_bytes()[..], &[1, 2, 3, 4]].concat();
        build_attr_bytes(
            optional_transitive,
            attr_type_code::AS4_AGGREGATOR,
            8,
            &value,
        )
    };

    // AS_PATH is always [65002, AS_TRANS, AS_TRANS, 64500].
    let as4_path = vec![4200000010, 4200000011, 64500];
    let merged = vec![65001, 65002, 4200000010, 4200000011, 64500];
    let not_merged = vec![65001, 65002, AS_TRANS as u32, AS_TRANS as u32, 64500];

    // (name, AS4_PATH, aggregator attributes, expected AS_PATH)
    let cases = [
        (
            "AS4_PATH longer than AS_PATH",
            vec![65002, 4200000010, 4200000011, 4200000012, 64500],
            vec![],
            &not_merged,
        ),
        (
            "2-byte AGGREGATOR only",
            as4_path.clone(),
            aggregator(64999),
            &merged,
        ),
        (
            "2-byte AGGREGATOR and AS4_AGGREGATOR",
            as4_path.clone(),
            [aggregator(64999), as4_aggregator.clone()].concat(),
            &not_merged,
        ),
        (
            "AS_TRANS AGGREGATOR and AS4_AGGREGATOR",
            as4_path,
            [aggregator(AS_TRANS), as4_aggregator].concat(),
            &merged,
        ),
    ];

    for (idx, (name, as4_path, aggregator_attrs, expected)) in cases.into_iter().enumerate() {
        let mut as4_path_value = vec![2, as4_path.len() as u8]; // AS_SEQUENCE
        as4_path_value.extend(as4_path.iter().flat_map(|asn: &u32| asn.to_be_bytes()));

        old_speaker
            .send_raw(&build_raw_update(
                &[],
                &[
                    &attr_origin_igp(),
                    &attr_as_path_2byte(vec![65002, AS_TRANS, AS_TRANS, 64500]),
                    &attr_nh(Ipv4Addr::new(192, 168, 1, 1)),
                    &aggregator_attrs,
                    &build_attr_bytes(
                        optional_transitive,
                        attr_type_code::AS4_PATH,
                        as4_path_value.len() as u8,
                        &as4_path_value,
                    ),
                ],
                &[24, 10, 0, idx as u8],
                None,
            ))
            .await;

        let update = receiver.read_update().await;
        let as_path = update.as_path().expect("UPDATE should have AS_PATH");
        let asns: Vec<u32> = as_path
            .iter()
            .flat_map(|segment| segment.asn_list.iter().map(|asn| asn.get()))
            .collect();
        assert_eq!(&asns, expected, "{name}");
    }
}

/// RFC 6793 Section 4.2.3: AS_PATH and AS4_PATH lengths are compared with
/// RFC 4271 Section 9.1.2.2 counting, so an AS_SET counts as one.
#[tokio::test]
async fn test_four_octet_asn_merge_as_set() {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    for addr in ["127.0.0.1", "127.0.0.2"] {
        add_passive_peer(&mut config, addr);
    }
    let server = start_test_server(config).await;
    for addr in ["127.0.0.1", "127.0.0.2"] {
        apply_permit_all(&server, addr).await;
    }

    let mut old_speaker =
        FakePeer::connect_and_handshake(None, &server, 65002, Ipv4Addr::new(2, 2, 2, 2), None)
            .await;
    let mut new_speaker = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        4200000003,
        Ipv4Addr::new(3, 3, 3, 3),
        Some(vec![build_capability_4byte_asn(4200000003)]),
    )
    .await;

    fn encode(segments: &[(AsPathSegmentType, Vec<u32>)], four_byte: bool) -> Vec<u8> {
        let mut value = Vec::new();
        for (segment_type, asns) in segments {
            value.push(*segment_type as u8);
            value.push(asns.len() as u8);
            for asn in asns {
                if four_byte {
                    value.extend_from_slice(&asn.to_be_bytes());
                } else {
                    value.extend_from_slice(&(*asn as u16).to_be_bytes());
                }
            }
        }
        value
    }

    let trans = AS_TRANS as u32;
    let big = [4200000001, 4200000002, 4200000003];
    let tests = [
        (
            "smaller set in AS4_PATH",
            vec![(AsSequence, vec![65002, trans]), (AsSet, vec![trans])],
            vec![(AsSequence, vec![big[0]]), (AsSet, vec![big[1], big[2]])],
            vec![
                (AsSequence, vec![65001, 65002]),
                (AsSequence, vec![big[0]]),
                (AsSet, vec![big[1], big[2]]),
            ],
        ),
        (
            "set with more members than AS_PATH length",
            vec![(AsSequence, vec![65002, trans]), (AsSet, vec![trans])],
            vec![(AsSequence, vec![big[0]]), (AsSet, big.to_vec())],
            vec![
                (AsSequence, vec![65001, 65002]),
                (AsSequence, vec![big[0]]),
                (AsSet, big.to_vec()),
            ],
        ),
        (
            "prepend stops before the set",
            vec![
                (AsSequence, vec![65002, trans, trans]),
                (AsSet, vec![trans]),
            ],
            vec![(AsSequence, vec![big[0]]), (AsSet, vec![big[1], big[2]])],
            vec![
                (AsSequence, vec![65001, 65002, trans]),
                (AsSequence, vec![big[0]]),
                (AsSet, vec![big[1], big[2]]),
            ],
        ),
    ];

    for (name, as_path, as4_path, expected) in tests {
        let as_path_value = encode(&as_path, false);
        let as4_path_value = encode(&as4_path, true);
        old_speaker
            .send_raw(&build_raw_update(
                &[],
                &[
                    &attr_origin_igp(),
                    &build_attr_bytes(
                        attr_flags::TRANSITIVE,
                        attr_type_code::AS_PATH,
                        as_path_value.len() as u8,
                        &as_path_value,
                    ),
                    &attr_nh(Ipv4Addr::new(192, 168, 1, 1)),
                    &build_attr_bytes(
                        attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                        attr_type_code::AS4_PATH,
                        as4_path_value.len() as u8,
                        &as4_path_value,
                    ),
                ],
                &[24, 10, 0, 0],
                None,
            ))
            .await;

        let update = new_speaker.read_update().await;
        let got: Vec<(AsPathSegmentType, Vec<u32>)> = update
            .as_path()
            .expect("UPDATE should have AS_PATH")
            .into_iter()
            .map(|seg| {
                let asns = seg.asn_list.iter().map(|asn| asn.get()).collect();
                (seg.segment_type, asns)
            })
            .collect();
        assert_eq!(got, expected, "{name}");
    }
}

/// RFC 6793: Test server ignores malformed AS4_AGGREGATOR (invalid length)
#[tokio::test]
async fn test_four_octet_asn_malformed_as4_aggregator() {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    for addr in ["127.0.0.1", "127.0.0.2"] {
        add_passive_peer(&mut config, addr);
    }
    let server = start_test_server(config).await;

    // RFC 8212: eBGP peers need explicit accept-all policies
    for addr in ["127.0.0.1", "127.0.0.2"] {
        apply_permit_all(&server, addr).await;
    }

    let mut fake_peer =
        FakePeer::connect_and_handshake(None, &server, 65002, Ipv4Addr::new(2, 2, 2, 2), None)
            .await;

    let mut receiver = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65003,
        Ipv4Addr::new(3, 3, 3, 3),
        None,
    )
    .await;

    // Send UPDATE with malformed AS4_AGGREGATOR (wrong length - 6 bytes instead of 8)
    let mut as4_agg_data = Vec::new();
    as4_agg_data.extend_from_slice(&4200000001u32.to_be_bytes()[0..2]); // Only 2 bytes
    as4_agg_data.extend_from_slice(&Ipv4Addr::new(192, 168, 1, 100).octets());

    fake_peer
        .send_raw(&build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_2byte(vec![65002]),
                &attr_nh(Ipv4Addr::new(192, 168, 1, 1)),
                &build_attr_bytes(
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                    attr_type_code::AS4_AGGREGATOR,
                    as4_agg_data.len() as u8,
                    &as4_agg_data,
                ),
            ],
            &[24, 10, 0, 0],
            None,
        ))
        .await;

    // Verify receiver gets UPDATE with AS4_AGGREGATOR discarded
    let update = receiver.read_update().await;

    // AS_PATH: server AS prepended to original path
    let as_path = update.as_path().expect("UPDATE should have AS_PATH");
    assert_eq!(
        as_path[0].asn_list,
        vec![Asn::new(65001).unwrap(), Asn::new(65002).unwrap()]
    );

    // AS4_AGGREGATOR: discarded (was malformed - wrong length)
    assert!(update.as4_aggregator().is_none());
}

#[tokio::test]
async fn test_best_path_selection() {
    // Table-driven test covering all tiebreaker steps from Path::cmp().
    // 3-server iBGP mesh (all ASN 65001). s1 and s2 announce the same prefix
    // with different attributes. s3 receives both and selects the best.
    // Each case uses a unique prefix so all cases coexist without interference.
    //
    // s1: router_id=1.1.1.1, s2: router_id=2.2.2.2, s3: router_id=3.3.3.3
    // s4: router_id=1.1.1.1, peers only with s3
    let [server1, server2, server3] = mesh_servers(
        [
            start_test_server(test_config(65001, 1)).await,
            start_test_server(test_config(65001, 2)).await,
            start_test_server(test_config(65001, 3)).await,
        ],
        PeerConfig::default(),
    )
    .await;
    let server4 = start_test_server(bgp_config(
        65001,
        "127.0.0.4:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;
    peer_servers(&server4, &server3).await;

    struct Case {
        name: &'static str,
        prefix: &'static str,
        s1_next_hop: &'static str,
        s1_origin: Origin,
        s1_as_path: Vec<AsPathSegment>,
        s1_local_pref: Option<u32>,
        s1_med: Option<u32>,
        s1_communities: Vec<u32>,
        s1_originator_id: Option<&'static str>,
        s1_cluster_list: Vec<&'static str>,
        s2_next_hop: &'static str,
        s2_origin: Origin,
        s2_as_path: Vec<AsPathSegment>,
        s2_local_pref: Option<u32>,
        s2_med: Option<u32>,
        s2_communities: Vec<u32>,
        s2_originator_id: Option<&'static str>,
        s2_cluster_list: Vec<&'static str>,
        /// true = s1 wins, false = s2 wins
        s1_wins: bool,
    }

    let cases = vec![
        // Step 1: Higher LOCAL_PREF wins
        Case {
            name: "local_pref",
            prefix: "10.1.0.0/24",
            s1_next_hop: "192.168.1.1",
            s1_origin: Origin::Igp,
            s1_as_path: vec![],
            s1_local_pref: Some(200),
            s1_med: None,
            s1_communities: vec![],
            s1_originator_id: None,
            s1_cluster_list: vec![],
            s2_next_hop: "192.168.2.1",
            s2_origin: Origin::Igp,
            s2_as_path: vec![],
            s2_local_pref: Some(100),
            s2_med: None,
            s2_communities: vec![],
            s2_originator_id: None,
            s2_cluster_list: vec![],
            s1_wins: true,
        },
        // Step 2: Shorter AS_PATH wins
        Case {
            name: "as_path_length",
            prefix: "10.2.0.0/24",
            s1_next_hop: "192.168.1.2",
            s1_origin: Origin::Igp,
            s1_as_path: vec![as_sequence(vec![65002])],
            s1_local_pref: Some(100),
            s1_med: None,
            s1_communities: vec![],
            s1_originator_id: None,
            s1_cluster_list: vec![],
            s2_next_hop: "192.168.2.2",
            s2_origin: Origin::Igp,
            s2_as_path: vec![as_sequence(vec![65002, 65003])],
            s2_local_pref: Some(100),
            s2_med: None,
            s2_communities: vec![],
            s2_originator_id: None,
            s2_cluster_list: vec![],
            s1_wins: true,
        },
        // Step 3: Lower ORIGIN wins (IGP < INCOMPLETE)
        Case {
            name: "origin",
            prefix: "10.3.0.0/24",
            s1_next_hop: "192.168.1.3",
            s1_origin: Origin::Igp,
            s1_as_path: vec![],
            s1_local_pref: Some(100),
            s1_med: None,
            s1_communities: vec![],
            s1_originator_id: None,
            s1_cluster_list: vec![],
            s2_next_hop: "192.168.2.3",
            s2_origin: Origin::Incomplete,
            s2_as_path: vec![],
            s2_local_pref: Some(100),
            s2_med: None,
            s2_communities: vec![],
            s2_originator_id: None,
            s2_cluster_list: vec![],
            s1_wins: true,
        },
        // Step 4: Lower MED wins (same neighboring AS)
        Case {
            name: "med",
            prefix: "10.4.0.0/24",
            s1_next_hop: "192.168.1.4",
            s1_origin: Origin::Igp,
            s1_as_path: vec![as_sequence(vec![65002])],
            s1_local_pref: Some(100),
            s1_med: Some(50),
            s1_communities: vec![],
            s1_originator_id: None,
            s1_cluster_list: vec![],
            s2_next_hop: "192.168.2.4",
            s2_origin: Origin::Igp,
            s2_as_path: vec![as_sequence(vec![65002])],
            s2_local_pref: Some(100),
            s2_med: Some(100),
            s2_communities: vec![],
            s2_originator_id: None,
            s2_cluster_list: vec![],
            s1_wins: true,
        },
        // Step 6: Shorter CLUSTER_LIST wins
        Case {
            name: "cluster_list",
            prefix: "10.6.0.0/24",
            s1_next_hop: "192.168.1.6",
            s1_origin: Origin::Igp,
            s1_as_path: vec![],
            s1_local_pref: Some(100),
            s1_med: None,
            s1_communities: vec![],
            s1_originator_id: Some("5.5.5.5"),
            s1_cluster_list: vec!["10.10.10.1", "10.10.10.2"],
            s2_next_hop: "192.168.2.6",
            s2_origin: Origin::Igp,
            s2_as_path: vec![],
            s2_local_pref: Some(100),
            s2_med: None,
            s2_communities: vec![],
            s2_originator_id: Some("5.5.5.5"),
            s2_cluster_list: vec!["10.10.10.3"],
            s1_wins: false,
        },
        // Step 7: Lower ORIGINATOR_ID wins (same CLUSTER_LIST length)
        Case {
            name: "originator_id",
            prefix: "10.7.0.0/24",
            s1_next_hop: "192.168.1.7",
            s1_origin: Origin::Igp,
            s1_as_path: vec![],
            s1_local_pref: Some(100),
            s1_med: None,
            s1_communities: vec![],
            s1_originator_id: Some("2.2.2.2"),
            s1_cluster_list: vec!["9.9.9.9"],
            s2_next_hop: "192.168.2.7",
            s2_origin: Origin::Igp,
            s2_as_path: vec![],
            s2_local_pref: Some(100),
            s2_med: None,
            s2_communities: vec![],
            s2_originator_id: Some("1.1.1.1"),
            s2_cluster_list: vec!["9.9.9.9"],
            s1_wins: false,
        },
        // Step 8: Lower BGP ID wins (no ORIGINATOR_ID set)
        Case {
            name: "bgp_id",
            prefix: "10.8.0.0/24",
            s1_next_hop: "192.168.1.8",
            s1_origin: Origin::Igp,
            s1_as_path: vec![],
            s1_local_pref: Some(100),
            s1_med: None,
            s1_communities: vec![],
            s1_originator_id: None,
            s1_cluster_list: vec![],
            s2_next_hop: "192.168.2.8",
            s2_origin: Origin::Igp,
            s2_as_path: vec![],
            s2_local_pref: Some(100),
            s2_med: None,
            s2_communities: vec![],
            s2_originator_id: None,
            s2_cluster_list: vec![],
            s1_wins: true,
        },
        // RFC 9494: LLGR_STALE routes are least preferred
        Case {
            name: "llgr_stale",
            prefix: "10.9.0.0/24",
            s1_next_hop: "192.168.1.9",
            s1_origin: Origin::Igp,
            s1_as_path: vec![],
            s1_local_pref: Some(200),
            s1_med: None,
            s1_communities: vec![comm::LLGR_STALE.0],
            s1_originator_id: None,
            s1_cluster_list: vec![],
            s2_next_hop: "192.168.2.9",
            s2_origin: Origin::Igp,
            s2_as_path: vec![],
            s2_local_pref: Some(100),
            s2_med: None,
            s2_communities: vec![],
            s2_originator_id: None,
            s2_cluster_list: vec![],
            s1_wins: false,
        },
        // Lower peer address wins (s1 and s4 have the same BGP ID)
        Case {
            name: "peer_addr",
            prefix: "10.10.0.0/24",
            s1_next_hop: "192.168.1.10",
            s1_origin: Origin::Igp,
            s1_as_path: vec![],
            s1_local_pref: Some(100),
            s1_med: None,
            s1_communities: vec![],
            s1_originator_id: None,
            s1_cluster_list: vec![],
            s2_next_hop: "192.168.2.10",
            s2_origin: Origin::Igp,
            s2_as_path: vec![],
            s2_local_pref: Some(100),
            s2_med: None,
            s2_communities: vec![],
            s2_originator_id: None,
            s2_cluster_list: vec![],
            s1_wins: true,
        },
    ];

    // Announce from s4 first
    announce_and_verify_route(
        &server4,
        &[&server3],
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.10.0.0/24".to_string(),
            next_hop: "192.168.4.10".to_string(),
            local_pref: Some(100),
            ..Default::default()
        })),
        PathParams {
            as_path: vec![],
            next_hop: "192.168.4.10".to_string(),
            ..PathParams::from_peer(&server4)
        },
    )
    .await;

    // Announce all routes from s1, then all from s2
    for case in &cases {
        server1
            .client
            .add_route(AddRouteRequest {
                route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                    prefix: case.prefix.to_string(),
                    next_hop: case.s1_next_hop.to_string(),
                    origin: case.s1_origin as i32,
                    as_path: case.s1_as_path.clone(),
                    local_pref: case.s1_local_pref,
                    med: case.s1_med,
                    communities: case.s1_communities.clone(),
                    originator_id: case.s1_originator_id.map(str::to_string),
                    cluster_list: case.s1_cluster_list.iter().map(|s| s.to_string()).collect(),
                    ..Default::default()
                }))),
            })
            .await
            .unwrap();
    }
    for case in &cases {
        server2
            .client
            .add_route(AddRouteRequest {
                route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                    prefix: case.prefix.to_string(),
                    next_hop: case.s2_next_hop.to_string(),
                    origin: case.s2_origin as i32,
                    as_path: case.s2_as_path.clone(),
                    local_pref: case.s2_local_pref,
                    med: case.s2_med,
                    communities: case.s2_communities.clone(),
                    originator_id: case.s2_originator_id.map(str::to_string),
                    cluster_list: case.s2_cluster_list.iter().map(|s| s.to_string()).collect(),
                    ..Default::default()
                }))),
            })
            .await
            .unwrap();
    }

    // Verify s3 selected the expected winner for each case
    let s1_addr = server1.addr.to_string();
    let s2_addr = server2.addr.to_string();
    for case in &cases {
        let expected_peer = if case.s1_wins { &s1_addr } else { &s2_addr };
        poll_until(
            || async {
                let Ok(routes) = server3
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                else {
                    return false;
                };
                let Some(route) = routes.iter().find(|r| route_has_prefix(r, case.prefix)) else {
                    return false;
                };
                let Some(best) = route.paths.first() else {
                    return false;
                };
                best.peer_addr == *expected_peer
            },
            &format!(
                "Timeout: {} - expected winner peer {}",
                case.name, expected_peer
            ),
        )
        .await;
    }
}

#[tokio::test]
async fn test_large_community_set_over_255_bytes_readvertises() {
    // 30 large communities = 360 bytes, needs EXTENDED_LENGTH. S2 re-advertises
    // S1's route to S3; without the flag the length truncates and S3 resets.
    let [server1, server2, server3] = &mut create_asn_chain([65001, 65002, 65003], None).await;

    let large_comms: Vec<LargeCommunity> = (0..30)
        .map(|i| LargeCommunity::new(i, i * 2, i * 3))
        .collect();

    announce_route(
        server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            large_communities: large_comms.clone(),
            ..Default::default()
        })),
    )
    .await;

    let expected_large_comms: Vec<proto::LargeCommunity> = large_comms
        .iter()
        .map(|lc| proto::LargeCommunity {
            global_admin: lc.global_admin,
            local_data_1: lc.local_data_1,
            local_data_2: lc.local_data_2,
        })
        .collect();

    // S3 learns the route with the full large-community set intact.
    poll_rib(&[(
        server3,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(vec![65002, 65001])],
                next_hop: server2.addr.to_string(),
                peer_addr: server2.addr.to_string(),
                local_pref: Some(100),
                large_communities: expected_large_comms,
                ..Default::default()
            },
        )],
    )])
    .await;

    // Session survived -- no reset from a misparsed UPDATE.
    assert!(verify_peers(server3, vec![server2.to_peer(BgpState::Established)]).await);
}

/// RFC 4271 Sections 9.2 and 9.1.3: a route too large to send is not
/// advertised, and the version advertised before is withdrawn.
#[tokio::test]
async fn test_route_too_large_to_send_withdraws_previous() {
    let server = setup_server_with_passive_peer().await;
    let mut upstream = FakePeer::connect_and_handshake(
        None,
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![build_capability_4byte_asn(65002)]),
    )
    .await;
    // FakePeer reads reject messages over 4096 octets
    let mut downstream = connect_fake_peer(&server, "127.0.0.3", 65003).await;

    // UPDATE for 10.0.0.0/24 with `count` large communities
    let update = |count: u32| {
        let mut large_comms = vec![
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::EXTENDED_LENGTH,
            attr_type_code::LARGE_COMMUNITIES,
        ];
        large_comms.extend_from_slice(&(count as u16 * 12).to_be_bytes());
        for i in 0..count {
            for value in [65002, i, i] {
                large_comms.extend_from_slice(&value.to_be_bytes());
            }
        }
        let attrs = [
            attr_origin_igp(),
            attr_as_path_4byte(vec![65002]),
            attr_nh(Ipv4Addr::new(192, 168, 1, 1)),
            large_comms,
        ];
        let attrs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
        build_raw_update(&[], &attrs, &[24, 10, 0, 0], None)
    };

    // Measure on the wire how much ggrt's copy grows (AS prepend). 30 large
    // communities (360 octets) need extended length, like the large UPDATE.
    let small = 30;
    upstream.send_raw(&update(small)).await;
    let sent = downstream.read_update_bytes().await.len();
    let growth = sent - update(small).len();

    // Most communities that fit from upstream; ggrt's copy then doesn't fit
    let max_count = (1..)
        .take_while(|&count| update(count).len() <= 4096)
        .last()
        .unwrap();
    assert!(update(max_count).len() + growth > 4096);

    let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
    // (large communities, ggrt announces the route)
    for (count, announced) in [(max_count, false), (small, true)] {
        upstream.send_raw(&update(count)).await;
        let received = downstream.read_update().await;
        if announced {
            assert_eq!(received.nlri_prefixes(), vec![prefix]);
        } else {
            let withdrawn: Vec<IpNetwork> = received
                .withdrawn_routes()
                .iter()
                .map(|nlri| nlri.prefix)
                .collect();
            assert_eq!(withdrawn, vec![prefix]);
        }
    }
}
