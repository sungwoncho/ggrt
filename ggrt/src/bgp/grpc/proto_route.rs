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

//! Conversions between routes and their proto messages.

use super::proto::{self, Path as ProtoPath, Route as ProtoRoute};
use super::proto_comm::{
    internal_to_proto_large_comm, proto_extcomm_to_u64, proto_large_comm_to_internal,
    u64_to_proto_extcomm,
};
use super::proto_evpn::{evpn_attrs_to_proto, evpn_nlri_to_proto};
use super::proto_ls;
use super::proto_tunnel::tunnel_to_proto;
use crate::bgp::rpki::vrp::RpkiValidation;
use crate::bgp::server::parse_prefix_and_nexthop;
use crate::bgp::table::{PathAttrs, Route, RouteKey, RouteSource};
use crate::bgp::wire::comm::Community;
use crate::bgp::wire::msg_update::{
    AsPathSegment, AsPathSegmentType, NextHopAddr, Origin, PathAttrValue,
};
use crate::conf::bgp::Asn;
use crate::net::IpNetwork;
use std::net::{IpAddr, Ipv4Addr};
use thin_vec::ThinVec;

const LOCAL_ROUTE_SOURCE_STR: &str = "127.0.0.1";

/// Convert internal route to proto Route
pub(super) fn route_to_proto(route: Route) -> ProtoRoute {
    let key = match &route.key {
        RouteKey::Prefix(IpNetwork::V4(v4)) => Some(proto::route::Key::Prefix(format!(
            "{}/{}",
            v4.addr, v4.prefix_length
        ))),
        RouteKey::Prefix(IpNetwork::V6(v6)) => Some(proto::route::Key::Prefix(format!(
            "{}/{}",
            v6.addr, v6.prefix_length
        ))),
        RouteKey::LinkState(nlri) => Some(proto::route::Key::LsNlri(Box::new(
            proto_ls::ls_nlri_to_proto(nlri),
        ))),
        RouteKey::Evpn(nlri) => Some(proto::route::Key::EvpnNlri(Box::new(evpn_nlri_to_proto(
            nlri,
        )))),
    };

    let proto_paths: Vec<ProtoPath> = route
        .paths
        .into_iter()
        .map(|path| ProtoPath {
            origin: match path.origin() {
                Origin::IGP => 0,
                Origin::EGP => 1,
                Origin::INCOMPLETE => 2,
            },
            as_path: path
                .as_path()
                .iter()
                .filter_map(|segment| {
                    // Filter out confederation segments per RFC 5065 (not exposed externally)
                    match segment.segment_type {
                        AsPathSegmentType::AsSet => Some(proto::AsPathSegment {
                            segment_type: proto::AsPathSegmentType::AsSet as i32,
                            asns: segment.asn_list.iter().map(|asn| asn.get()).collect(),
                        }),
                        AsPathSegmentType::AsSequence => Some(proto::AsPathSegment {
                            segment_type: proto::AsPathSegmentType::AsSequence as i32,
                            asns: segment.asn_list.iter().map(|asn| asn.get()).collect(),
                        }),
                        AsPathSegmentType::AsConfedSequence | AsPathSegmentType::AsConfedSet => {
                            None
                        }
                    }
                })
                .collect(),
            next_hop: path.nh().global_addr().to_string(),
            link_local_next_hop: path.nh().link_local().map(|addr| addr.to_string()),
            peer_addr: path
                .source()
                .peer_ip()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| LOCAL_ROUTE_SOURCE_STR.to_string()),
            local_pref: path.local_pref(),
            med: path.med(),
            atomic_aggregate: path.atomic_aggregate(),
            unknown_attributes: path
                .unknown_attrs()
                .iter()
                .filter_map(|attr| {
                    if let PathAttrValue::Unknown {
                        type_code,
                        flags,
                        data,
                    } = &attr.value
                    {
                        Some(proto::UnknownAttribute {
                            attr_type: *type_code as u32,
                            flags: *flags as u32,
                            value: data.clone(),
                        })
                    } else {
                        None
                    }
                })
                .collect(),
            communities: path.comms().iter().map(|comm| comm.0).collect(),
            extended_communities: path
                .ext_comms()
                .iter()
                .map(|&ec| u64_to_proto_extcomm(ec))
                .collect(),
            large_communities: path
                .large_comms()
                .iter()
                .map(internal_to_proto_large_comm)
                .collect(),
            originator_id: path.originator_id().map(|id| id.to_string()),
            cluster_list: path
                .cluster_list()
                .iter()
                .map(|id| id.to_string())
                .collect(),
            local_path_id: path.local_path_id.map(u32::from),
            remote_path_id: path.remote_path_id.map(u32::from),
            aggregator: path.aggregator().map(|agg| proto::Aggregator {
                asn: agg.asn.get(),
                ip_addr: agg.ip_addr.to_string(),
            }),
            rpki_validation: match path.rpki_state {
                RpkiValidation::NotFound => proto::RpkiValidation::RpkiNotFound,
                RpkiValidation::Valid => proto::RpkiValidation::RpkiValid,
                RpkiValidation::Invalid => proto::RpkiValidation::RpkiInvalid,
            }
            .into(),
            ls_attribute: path
                .attrs
                .ls_attr
                .as_deref()
                .map(proto_ls::ls_attr_to_proto),
            tunnel_encap: path
                .attrs
                .tunnel_encap
                .as_ref()
                .map(|encap| encap.tunnels.iter().map(tunnel_to_proto).collect())
                .unwrap_or_default(),
            evpn_attributes: path.attrs.evpn_attrs.as_deref().map(evpn_attrs_to_proto),
        })
        .collect();

    ProtoRoute {
        paths: proto_paths,
        key,
    }
}

/// Parse an AddIpRouteRequest into internal types
fn parse_add_ip_route(
    req: &proto::AddIpRouteRequest,
) -> Result<(IpNetwork, NextHopAddr, Origin, Vec<AsPathSegment>), String> {
    let (prefix, nh) = parse_prefix_and_nexthop(&req.prefix, &req.next_hop)?;

    let origin = match req.origin {
        0 => Origin::IGP,
        1 => Origin::EGP,
        2 => Origin::INCOMPLETE,
        _ => return Err("Invalid origin value".to_string()),
    };

    let as_path: Vec<AsPathSegment> = req
        .as_path
        .iter()
        .map(|seg| {
            Ok(AsPathSegment {
                segment_type: match seg.segment_type {
                    0 => AsPathSegmentType::AsSet,
                    1 => AsPathSegmentType::AsSequence,
                    _ => AsPathSegmentType::AsSequence,
                },
                asn_list: seg
                    .asns
                    .iter()
                    .map(|asn| Asn::try_from(*asn))
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect::<Result<_, String>>()?;

    Ok((prefix, nh, origin, as_path))
}

/// Build the route key and attributes for an IP route.
pub(super) fn ip_route_from_proto(
    ip: proto::AddIpRouteRequest,
) -> Result<(RouteKey, PathAttrs), String> {
    let (prefix, nh, origin, as_path) = parse_add_ip_route(&ip)?;
    let ext_comms: Vec<u64> = ip
        .extended_communities
        .iter()
        .map(proto_extcomm_to_u64)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Invalid extended community: {e}"))?;
    let large_comms = ip
        .large_communities
        .iter()
        .map(proto_large_comm_to_internal)
        .collect();
    let originator_id = ip
        .originator_id
        .as_ref()
        .map(|s| s.parse::<Ipv4Addr>())
        .transpose()
        .map_err(|_| "Invalid originator_id".to_string())?;
    let cluster_list: Vec<Ipv4Addr> = ip
        .cluster_list
        .iter()
        .map(|s| s.parse::<Ipv4Addr>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "Invalid cluster_list".to_string())?;
    let attrs = PathAttrs {
        origin,
        as_path: as_path.into(),
        next_hop: nh,
        source: RouteSource::Local,
        local_pref: ip.local_pref,
        med: ip.med,
        atomic_aggregate: ip.atomic_aggregate,
        aggregator: None,
        communities: ip.communities.into_iter().map(Community).collect(),
        extended_communities: ext_comms.into(),
        large_communities: large_comms,
        unknown_attrs: ThinVec::new(),
        originator_id,
        cluster_list: cluster_list.into(),
        ls_attr: None,
        tunnel_encap: None,
        evpn_attrs: None,
        partial_attrs: ThinVec::new(),
        source_addr: None,
    };
    Ok((RouteKey::Prefix(prefix), attrs))
}

/// Build the route key and attributes for a BGP-LS route.
pub(super) fn ls_route_from_proto(
    ls: proto::AddLsRouteRequest,
) -> Result<(RouteKey, PathAttrs), String> {
    let nlri_msg = ls.nlri.ok_or("ls route requires nlri")?;
    let nlri =
        proto_ls::proto_to_ls_nlri(&nlri_msg).map_err(|e| format!("invalid ls_nlri: {e}"))?;
    let ls_attr = ls.attribute.as_ref().map(proto_ls::proto_to_ls_attr);
    let nh = match ls.next_hop {
        Some(addr) => match addr
            .parse::<IpAddr>()
            .map_err(|_| "invalid next_hop".to_string())?
        {
            IpAddr::V4(v4) => NextHopAddr::Ipv4(v4),
            IpAddr::V6(v6) => NextHopAddr::Ipv6(v6),
        },
        None => NextHopAddr::Ipv4(Ipv4Addr::UNSPECIFIED),
    };
    let attrs = PathAttrs {
        origin: Origin::IGP,
        as_path: ThinVec::new(),
        next_hop: nh,
        source: RouteSource::Local,
        local_pref: None,
        med: None,
        atomic_aggregate: false,
        aggregator: None,
        communities: ThinVec::new(),
        extended_communities: ThinVec::new(),
        large_communities: ThinVec::new(),
        unknown_attrs: ThinVec::new(),
        originator_id: None,
        cluster_list: ThinVec::new(),
        ls_attr: ls_attr.map(Box::new),
        tunnel_encap: None,
        evpn_attrs: None,
        partial_attrs: ThinVec::new(),
        source_addr: None,
    };
    Ok((RouteKey::LinkState(Box::new(nlri)), attrs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::table::Path;
    use std::sync::Arc;

    #[test]
    fn test_ip_route_to_and_from_proto() {
        let request = |change: fn(&mut proto::AddIpRouteRequest)| {
            let mut request = proto::AddIpRouteRequest {
                prefix: "10.1.0.0/24".to_string(),
                next_hop: "192.0.2.1".to_string(),
                as_path: vec![proto::AsPathSegment {
                    segment_type: proto::AsPathSegmentType::AsSequence as i32,
                    asns: vec![65001, 65002],
                }],
                med: Some(10),
                communities: vec![100],
                cluster_list: vec!["1.1.1.1".to_string()],
                ..Default::default()
            };
            change(&mut request);
            request
        };
        // (request, the error if it is invalid)
        let cases = [
            (request(|_| {}), None),
            (
                request(|req| req.next_hop = "2001:db8::1".to_string()),
                None,
            ),
            (
                request(|req| {
                    req.prefix = "2001:db8:1::/48".to_string();
                    req.next_hop = "2001:db8::1".to_string();
                }),
                None,
            ),
            (
                request(|req| {
                    req.prefix = "2001:db8:1::/48".to_string();
                    req.next_hop = "0.0.0.0".to_string();
                }),
                None,
            ),
            (
                request(|req| req.prefix = "2001:db8:1::/48".to_string()),
                Some("needs an IPv6 nexthop"),
            ),
            (
                request(|req| req.prefix = "10.1.0.0/33".to_string()),
                Some("invalid prefix"),
            ),
            (
                request(|req| req.next_hop = "bogus".to_string()),
                Some("invalid nexthop"),
            ),
            (request(|req| req.origin = 9), Some("Invalid origin")),
            (
                request(|req| req.as_path[0].asns.push(0)),
                Some("AS 0 is reserved"),
            ),
            (
                request(|req| req.originator_id = Some("bogus".to_string())),
                Some("Invalid originator_id"),
            ),
            (
                request(|req| req.cluster_list = vec!["bogus".to_string()]),
                Some("Invalid cluster_list"),
            ),
        ];
        for (request, expected_err) in cases {
            let (key, attrs) = match (ip_route_from_proto(request.clone()), expected_err) {
                (Ok(route), None) => route,
                (Err(err), Some(expected)) => {
                    assert!(err.contains(expected), "{request:?}: {err}");
                    continue;
                }
                (result, _) => panic!("{request:?}: unexpected {result:?}"),
            };
            let route = route_to_proto(Route {
                key,
                paths: vec![Arc::new(Path::new(attrs))],
            });
            assert_eq!(route.key, Some(proto::route::Key::Prefix(request.prefix)));
            let path = &route.paths[0];
            assert_eq!(path.next_hop, request.next_hop);
            assert_eq!(path.as_path, request.as_path);
            assert_eq!(path.med, request.med);
            assert_eq!(path.communities, request.communities);
            assert_eq!(path.cluster_list, request.cluster_list);
        }
    }
}
