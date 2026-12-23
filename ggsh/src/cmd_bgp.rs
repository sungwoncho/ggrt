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

use crate::util::{parse_afi, parse_safi};
use ggrt::bgp::grpc::proto::tunnel_encap_sub_tlv::SubTlv;
use ggrt::bgp::grpc::proto::{
    extended_community, route, AddPathSendMode, AdminState, AsPathSegment, AsPathSegmentType,
    BgpState, ExtendedCommunity, Hops, LargeCommunity, ListRoutesRequest, LsLinkDescriptor, LsNlri,
    LsNlriType, LsNodeDescriptor, LsPrefixDescriptor, LsProtocolId, LsTlv, Path, RibType, Route,
    TunnelEncapSubTlv, TunnelEncapTlv,
};
use ggrt::bgp::grpc::BgpClient;
use ggrt::bgp::wire::route_distinguisher::RouteDistinguisher;
use ggrt::bgp::wire::tunnel_encap::TunnelType;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The address of the peer named `peer`, or `peer` itself if no peer has
/// that name.
async fn resolve_peer(
    client: &BgpClient,
    peer: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let peers = client.get_peers().await?;
    Ok(peers
        .into_iter()
        .find(|p| p.name == peer)
        .map(|p| p.addr)
        .unwrap_or_else(|| peer.to_string()))
}

pub async fn show_summary(client: &BgpClient) -> Result<(), Box<dyn std::error::Error>> {
    let info = client.get_server_info().await?;
    let peers = client.get_peers().await?;
    let established_peers = peers
        .iter()
        .filter(|p| p.state() == BgpState::Established)
        .count();

    println!(
        "BGP router listening on {}:{}",
        info.listen_addr, info.listen_port
    );
    println!("RIB entries {}, {} paths", info.num_routes, info.num_paths);
    println!("Peers {}, {} established", peers.len(), established_peers);

    if !peers.is_empty() {
        println!();
        println!(
            "{:<20} {:<12} {:>8} {:>8}  {:<15}",
            "Neighbor", "AS", "MsgRcvd", "MsgSent", "State/PfxRcd"
        );
        for peer in &peers {
            let asn_str = if peer.asn == 0 {
                "-".to_string()
            } else {
                peer.asn.to_string()
            };

            let (msg_sent, msg_rcvd) = match client.get_peer(peer.addr.clone()).await {
                Ok((_, Some(stats))) => (
                    stats.open_sent
                        + stats.keepalive_sent
                        + stats.update_sent
                        + stats.notification_sent,
                    stats.open_received
                        + stats.keepalive_received
                        + stats.update_received
                        + stats.notification_received,
                ),
                _ => (0, 0),
            };

            let state_pfx = if peer.state() == BgpState::Established {
                "Established".to_string()
            } else {
                format_state(peer.state()).to_string()
            };

            println!(
                "{:<20} {:<12} {:>8} {:>8}  {}",
                peer.name, asn_str, msg_rcvd, msg_sent, state_pfx,
            );
        }
    }

    Ok(())
}

pub async fn show_info(client: &BgpClient) -> Result<(), Box<dyn std::error::Error>> {
    let info = client.get_server_info().await?;
    let peers = client.get_peers().await?;
    let established = peers
        .iter()
        .filter(|p| p.state() == BgpState::Established)
        .count();

    println!("BGP Daemon:");
    println!("  Listen:       {}:{}", info.listen_addr, info.listen_port);
    println!("  Routes:       {}", info.num_routes);
    println!(
        "  Peers:        {} configured, {} established",
        peers.len(),
        established
    );
    Ok(())
}

pub async fn show_peers(client: &BgpClient) -> Result<(), Box<dyn std::error::Error>> {
    let peers = client.get_peers().await?;

    if peers.is_empty() {
        println!("No peers configured");
    } else {
        println!(
            "{:<20} {:<30} {:<10} {:<15} {:<8}",
            "Name", "Address", "ASN", "State", "Admin"
        );
        println!("{}", "-".repeat(86));
        for peer in &peers {
            let asn_str = if peer.asn == 0 {
                "-".to_string()
            } else {
                peer.asn.to_string()
            };
            println!(
                "{:<20} {:<30} {:<10} {:<15} {:<8}",
                peer.name,
                peer.addr,
                asn_str,
                format_state(peer.state()),
                format_admin_state(peer.admin_state()),
            );
        }
    }

    Ok(())
}

pub async fn show_peer(client: &BgpClient, peer: &str) -> Result<(), Box<dyn std::error::Error>> {
    let addr = resolve_peer(client, peer).await?;
    let (peer_opt, stats_opt) = client.get_peer(addr.clone()).await?;

    match (peer_opt, stats_opt) {
        (Some(peer), Some(stats)) => {
            let interface = peer
                .session_config
                .as_ref()
                .and_then(|config| config.interface.as_ref());
            println!("Peer: {}", peer.name);
            match interface {
                Some(interface) => println!("  Address:        {}%{}", addr, interface),
                None => println!("  Address:        {}", addr),
            }
            println!("  ASN:            {}", peer.asn);
            println!("  State:          {}", format_state(peer.state()));
            println!(
                "  Admin State:    {}",
                format_admin_state(peer.admin_state())
            );
            println!(
                "  Uptime:         {}",
                peer.established_at_ms
                    .map_or("-".to_string(), format_uptime)
            );

            if !peer.import_policies.is_empty() {
                println!("  Import Policy:  {}", peer.import_policies.join(", "));
            }
            if !peer.export_policies.is_empty() {
                println!("  Export Policy:  {}", peer.export_policies.join(", "));
            }

            if let Some(config) = &peer.session_config {
                println!();
                println!("Session Config:");
                if let Some(passive) = config.passive_mode {
                    println!("  Passive:        {}", if passive { "yes" } else { "no" });
                }
                if let Some(port) = config.port {
                    println!("  Remote Port:    {}", port);
                }
                if let Some(rr) = config.rr_client {
                    if rr {
                        println!("  RR Client:      yes");
                    }
                }
                if let Some(rs) = config.rs_client {
                    if rs {
                        println!("  RS Client:      yes");
                    }
                }
                if let Some(nhs) = config.next_hop_self {
                    if nhs {
                        println!("  Next-Hop-Self:  yes");
                    }
                }
                if let Some(mode) = config.add_path_send {
                    let mode = AddPathSendMode::try_from(mode);
                    if matches!(mode, Ok(AddPathSendMode::AddPathSendAll)) {
                        println!("  Add-Path Send:  all");
                    }
                }
                if let Some(true) = config.add_path_receive {
                    println!("  Add-Path Recv:  yes");
                }
                if let Some(true) = config.graceful_shutdown {
                    println!("  Graceful Shutdown: yes");
                }
                if let Some(ttl) = config.ttl_min {
                    println!("  GTSM TTL Min:  {}", ttl);
                }
                match config.hops.map(Hops::try_from) {
                    Some(Ok(Hops::Direct)) => println!("  Hops:           direct"),
                    Some(Ok(Hops::Multiple)) => println!("  Hops:           multiple"),
                    _ => {}
                }
                if let Some(addr) = &config.local_addr {
                    println!("  Local Address:  {}", addr);
                }
                if config.md5_key_file.is_some() {
                    println!("  TCP MD5:        enabled");
                }
                if let Some(true) = config.send_rpki_community {
                    println!("  RPKI Community: yes");
                }
                if let Some(true) = config.extended_next_hop {
                    println!("  Extended Next Hop: yes");
                }
                println!(
                    "  Tunnel Encap:   {}, {}",
                    if config.tunnel_encap_accept == Some(true) {
                        "accept in"
                    } else {
                        "filter in"
                    },
                    if config.tunnel_encap_send == Some(true) {
                        "send out"
                    } else {
                        "filter out"
                    }
                );
                if !config.afi_safis.is_empty() {
                    let families: Vec<String> = config
                        .afi_safis
                        .iter()
                        .map(|af| format!("afi={} safi={}", af.afi, af.safi))
                        .collect();
                    println!("  AFI/SAFI:       {}", families.join(", "));
                }
            }

            println!();
            println!("Message Statistics:");
            println!(
                "  Sent:     OPEN={} KEEPALIVE={} UPDATE={} NOTIFICATION={}",
                stats.open_sent, stats.keepalive_sent, stats.update_sent, stats.notification_sent
            );
            println!(
                "  Received: OPEN={} KEEPALIVE={} UPDATE={} NOTIFICATION={}",
                stats.open_received,
                stats.keepalive_received,
                stats.update_received,
                stats.notification_received
            );
        }
        _ => {
            eprintln!("Peer not found: {}", peer);
        }
    }

    Ok(())
}

pub async fn show_peer_rib(
    client: &BgpClient,
    peer: &str,
    direction: &str,
    afi: Option<u32>,
    safi: Option<u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let rib_type = if direction == "in" {
        RibType::AdjIn
    } else {
        RibType::AdjOut
    };

    let req = ListRoutesRequest {
        rib_type: Some(rib_type.into()),
        peer_addr: Some(resolve_peer(client, peer).await?),
        afi,
        safi,
    };

    let routes = client.list_routes_stream(req).await?;
    print_routes(&routes);
    Ok(())
}

async fn show_route(
    client: &BgpClient,
    prefix: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let routes = client
        .list_routes_stream(ListRoutesRequest::default())
        .await?;

    let filtered: Vec<_> = if let Some(prefix) = prefix {
        routes
            .into_iter()
            .filter(|r| match &r.key {
                Some(route::Key::Prefix(p)) => p == prefix,
                _ => false,
            })
            .collect()
    } else {
        routes
    };

    print_routes(&filtered);
    Ok(())
}

pub async fn show_bgp_route(
    client: &BgpClient,
    args: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    match args.first() {
        None => show_route(client, None).await,
        Some(arg) if arg.contains('/') => show_route(client, Some(arg)).await,
        Some(afi_str) => {
            let afi = parse_afi(Some(afi_str)).ok_or_else(|| {
                format!(
                    "unknown AFI or prefix '{}', expected: ipv4, ipv6, ls, or CIDR prefix",
                    afi_str
                )
            })?;
            let safi = parse_safi(args.get(1));
            show_route_filtered(client, afi, safi).await
        }
    }
}

async fn show_route_filtered(
    client: &BgpClient,
    afi: u32,
    safi: Option<u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let req = ListRoutesRequest {
        afi: Some(afi),
        safi,
        ..Default::default()
    };

    let routes = client.list_routes_stream(req).await?;
    print_routes(&routes);
    Ok(())
}

fn print_routes(routes: &[Route]) {
    if routes.is_empty() {
        println!("No routes");
        return;
    }

    for route in routes {
        let prefix_str = match &route.key {
            Some(route::Key::Prefix(p)) => p.clone(),
            Some(route::Key::LsNlri(nlri)) => format_ls_nlri(nlri),
            None => "unknown".to_string(),
        };

        let marker = if route.paths.len() > 1 { ">" } else { " " };
        println!("{} {}", marker, prefix_str);

        for (idx, path) in route.paths.iter().enumerate() {
            let best = if route.paths.len() > 1 && idx == 0 {
                " [best]"
            } else {
                ""
            };

            // Prefer link-local next-hop when available (IPv6 link-local peering)
            let next_hop_display = path
                .link_local_next_hop
                .as_deref()
                .unwrap_or(&path.next_hop);
            let mut via_parts = vec![format!("via {}", next_hop_display)];

            if let Some(locpref) = path.local_pref {
                via_parts.push(format!("lp {}", locpref));
            }
            if let Some(med) = path.med {
                via_parts.push(format!("med {}", med));
            }

            let as_path_str = format_as_path(&path.as_path);
            if as_path_str != "-" {
                via_parts.push(format!("path {}", as_path_str));
            }

            println!("    {}{}", via_parts.join("  "), best);

            let communities = format_communities(path);
            if !communities.is_empty() {
                println!("        communities: {}", communities);
            }
            for tunnel in &path.tunnel_encap {
                println!("        tunnel: {}", format_tunnel(tunnel));
            }
        }
    }

    println!("\nTotal routes: {}", routes.len());
}

/// Time since `established_at_ms`, as `[Nd ]hh:mm:ss`.
fn format_uptime(established_at_ms: u64) -> String {
    let established = UNIX_EPOCH + Duration::from_millis(established_at_ms);
    let secs = SystemTime::now()
        .duration_since(established)
        .map_or(0, |uptime| uptime.as_secs());
    let (days, hours, mins, secs) = (secs / 86400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    let hms = format!("{:02}:{:02}:{:02}", hours, mins, secs);
    if days > 0 {
        format!("{}d {}", days, hms)
    } else {
        hms
    }
}

fn format_admin_state(state: AdminState) -> &'static str {
    match state {
        AdminState::Up => "Up",
        AdminState::Down => "Down",
        AdminState::PrefixLimitExceeded => "PfxLimit",
    }
}

fn format_state(state: BgpState) -> &'static str {
    match state {
        BgpState::Idle => "Idle",
        BgpState::Connect => "Connect",
        BgpState::Active => "Active",
        BgpState::OpenSent => "OpenSent",
        BgpState::OpenConfirm => "OpenConfirm",
        BgpState::Established => "Established",
    }
}

fn format_as_path(segments: &[AsPathSegment]) -> String {
    if segments.is_empty() {
        return String::from("-");
    }

    segments
        .iter()
        .map(|seg| {
            let seg_type = AsPathSegmentType::try_from(seg.segment_type).unwrap_or_default();
            match seg_type {
                AsPathSegmentType::AsSequence => seg
                    .asns
                    .iter()
                    .map(|asn| asn.to_string())
                    .collect::<Vec<_>>()
                    .join(" "),
                AsPathSegmentType::AsSet => {
                    format!(
                        "{{{}}}",
                        seg.asns
                            .iter()
                            .map(|asn| asn.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `LS/<type>/<protocol>`, then every field that tells two NLRIs apart.
fn format_ls_nlri(nlri: &LsNlri) -> String {
    let nlri_type = match LsNlriType::try_from(nlri.nlri_type) {
        Ok(LsNlriType::LsNode) => "Node".to_string(),
        Ok(LsNlriType::LsLink) => "Link".to_string(),
        Ok(LsNlriType::LsPrefixV4) => "PrefixV4".to_string(),
        Ok(LsNlriType::LsPrefixV6) => "PrefixV6".to_string(),
        Err(_) => format!("Type-{}", format_code(nlri.unknown_nlri_type)),
    };
    let protocol = match LsProtocolId::try_from(nlri.protocol_id) {
        Ok(LsProtocolId::LsIsisL1) => "ISIS-L1".to_string(),
        Ok(LsProtocolId::LsIsisL2) => "ISIS-L2".to_string(),
        Ok(LsProtocolId::LsOspfv2) => "OSPFv2".to_string(),
        Ok(LsProtocolId::LsDirect) => "Direct".to_string(),
        Ok(LsProtocolId::LsStatic) => "Static".to_string(),
        Ok(LsProtocolId::LsOspfv3) => "OSPFv3".to_string(),
        Err(_) => format!("Protocol-{}", format_code(nlri.unknown_protocol_id)),
    };

    let mut parts = vec![if nlri.raw.is_empty() {
        format!("LS/{}/{}", nlri_type, protocol)
    } else {
        format!("LS/{}", nlri_type)
    }];
    if let Some(rd) = &nlri.route_distinguisher {
        parts.push(match <[u8; 8]>::try_from(rd.as_slice()) {
            Ok(bytes) => format!("rd {}", RouteDistinguisher(bytes)),
            Err(_) => format!("rd {}", format_hex(rd)),
        });
    }
    if nlri.identifier != 0 {
        parts.push(format!("instance-id {}", nlri.identifier));
    }
    if let Some(node) = &nlri.local_node {
        parts.extend(format_ls_node(node));
    }
    if let Some(node) = &nlri.remote_node {
        parts.push("->".to_string());
        parts.extend(format_ls_node(node));
    }
    if let Some(link) = &nlri.link_descriptors {
        parts.extend(format_ls_link(link));
    }
    if let Some(prefix) = &nlri.prefix_descriptors {
        let is_ipv6 = nlri.nlri_type == LsNlriType::LsPrefixV6 as i32;
        parts.extend(format_ls_prefix(prefix, is_ipv6));
    }
    if !nlri.raw.is_empty() {
        parts.push(format_hex(&nlri.raw));
    }
    parts.join(" ")
}

fn format_code(code: Option<u32>) -> String {
    code.map_or("?".to_string(), |code| code.to_string())
}

fn format_ls_node(node: &LsNodeDescriptor) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(asn) = node.as_number {
        parts.push(format!("AS{}", asn));
    }
    if let Ok(octets) = <[u8; 4]>::try_from(node.igp_router_id.as_slice()) {
        parts.push(Ipv4Addr::from(octets).to_string());
    } else if !node.igp_router_id.is_empty() {
        parts.push(format_hex(&node.igp_router_id));
    }
    if let Some(area) = node.ospf_area_id {
        parts.push(format!("area {}", area));
    }
    if let Some(id) = node.bgp_ls_id {
        parts.push(format!("bgp-ls-id {}", id));
    }
    parts.extend(format_ls_tlvs(&node.unknown));
    parts
}

fn format_ls_link(link: &LsLinkDescriptor) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(id) = link.link_local_id {
        parts.push(format!("local-id {}", id));
    }
    if let Some(id) = link.link_remote_id {
        parts.push(format!("remote-id {}", id));
    }
    for (name, addr) in [
        ("interface", &link.ipv4_interface_addr),
        ("neighbor", &link.ipv4_neighbor_addr),
        ("interface", &link.ipv6_interface_addr),
        ("neighbor", &link.ipv6_neighbor_addr),
    ] {
        if let Some(addr) = addr {
            parts.push(format!("{} {}", name, addr));
        }
    }
    parts.extend(format_mt_ids(&link.multi_topology_id));
    parts.extend(format_ls_tlvs(&link.unknown));
    parts
}

fn format_ls_prefix(prefix: &LsPrefixDescriptor, is_ipv6: bool) -> Vec<String> {
    let mut parts = Vec::new();
    if !prefix.ip_reachability.is_empty() {
        parts.push(
            format_ip_reachability(&prefix.ip_reachability, is_ipv6)
                .unwrap_or_else(|| format_hex(&prefix.ip_reachability)),
        );
    }
    if let Some(route_type) = prefix.ospf_route_type {
        parts.push(format!("route-type {}", route_type));
    }
    parts.extend(format_mt_ids(&prefix.multi_topology_id));
    parts.extend(format_ls_tlvs(&prefix.unknown));
    parts
}

/// RFC 9552 Section 5.2.3.2: prefix length, then the octets it needs. None if
/// malformed.
fn format_ip_reachability(value: &[u8], is_ipv6: bool) -> Option<String> {
    let (&length, octets) = value.split_first()?;
    let max_length = if is_ipv6 { 128 } else { 32 };
    if length > max_length || octets.len() != usize::from(length).div_ceil(8) {
        return None;
    }
    let mut padded = [0u8; 16];
    padded[..octets.len()].copy_from_slice(octets);
    let addr = if is_ipv6 {
        IpAddr::from(padded)
    } else {
        IpAddr::from([padded[0], padded[1], padded[2], padded[3]])
    };
    Some(format!("{}/{}", addr, length))
}

fn format_mt_ids(ids: &[u32]) -> Option<String> {
    let ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
    (!ids.is_empty()).then(|| format!("mt-id {}", ids.join(",")))
}

fn format_ls_tlvs(tlvs: &[LsTlv]) -> impl Iterator<Item = String> + '_ {
    tlvs.iter()
        .map(|tlv| format!("tlv {} {}", tlv.r#type, format_hex(&tlv.value)))
}

fn format_hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{:02x}", byte)).collect();
    format!("0x{}", digits)
}

fn format_communities(path: &Path) -> String {
    let mut parts = Vec::new();

    for community in &path.communities {
        let formatted = match *community {
            0xFFFFFF01 => String::from("NO_EXPORT"),
            0xFFFFFF02 => String::from("NO_ADVERTISE"),
            0xFFFFFF03 => String::from("NO_EXPORT_SUBCONFED"),
            0xFFFFFF04 => String::from("NOPEER"),
            val => {
                let high = (val >> 16) as u16;
                let low = (val & 0xFFFF) as u16;
                format!("{}:{}", high, low)
            }
        };
        parts.push(formatted);
    }

    for ext in &path.extended_communities {
        parts.push(format_extended_community(ext));
    }

    for large in &path.large_communities {
        parts.push(format_large_community(large));
    }

    parts.join(" ")
}

fn format_extended_community(ext: &ExtendedCommunity) -> String {
    match &ext.community {
        Some(extended_community::Community::TwoOctetAs(ec)) => {
            let label = ext_subtype_label(ec.sub_type);
            format!("{}{}:{}", label, ec.asn, ec.local_admin)
        }
        Some(extended_community::Community::Ipv4Addr(ec)) => {
            let label = ext_subtype_label(ec.sub_type);
            format!("{}{}:{}", label, ec.addr, ec.local_admin)
        }
        Some(extended_community::Community::FourOctetAs(ec)) => {
            let label = ext_subtype_label(ec.sub_type);
            format!("{}{}:{}", label, ec.asn, ec.local_admin)
        }
        Some(extended_community::Community::LinkBandwidth(ec)) => {
            format!("lb:{}:{:.0}", ec.asn, ec.bandwidth)
        }
        Some(extended_community::Community::Color(ec)) => {
            format!("color:{}", ec.color)
        }
        Some(extended_community::Community::Encapsulation(ec)) => {
            match tunnel_type_name(ec.tunnel_type) {
                Some(name) => format!("encap:{}({})", name, ec.tunnel_type),
                None => format!("encap:{}", ec.tunnel_type),
            }
        }
        Some(extended_community::Community::RouterMac(ec)) => {
            let mac = &ec.mac_addr;
            if mac.len() == 6 {
                format!(
                    "mac:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                )
            } else {
                format!("mac:{:?}", mac)
            }
        }
        Some(extended_community::Community::Opaque(ec)) => {
            format!("opaque:{:?}", ec.value)
        }
        Some(extended_community::Community::Unknown(ec)) => {
            format!("ext:0x{:02x}:{:?}", ec.type_code, ec.value)
        }
        None => String::from("ext:?"),
    }
}

/// A Tunnel Encapsulation TLV (RFC 9012 Section 2), sub-TLVs as received.
fn format_tunnel(tunnel: &TunnelEncapTlv) -> String {
    let name = match tunnel_type_name(tunnel.tunnel_type) {
        Some(name) => format!("{}({})", name, tunnel.tunnel_type),
        None => format!("type {}", tunnel.tunnel_type),
    };
    let mut parts = vec![name];
    parts.extend(tunnel.sub_tlvs.iter().map(format_sub_tlv));
    parts.join("  ")
}

fn format_sub_tlv(sub_tlv: &TunnelEncapSubTlv) -> String {
    match &sub_tlv.sub_tlv {
        Some(SubTlv::TunnelEgressEndpoint(endpoint)) => match endpoint.address_family {
            0 => String::from("endpoint next-hop"),
            _ => format!("endpoint {}", endpoint.address),
        },
        Some(SubTlv::ProtocolType(protocol_type)) => {
            format!("protocol {}", format_ethertype(protocol_type.ethertype))
        }
        Some(SubTlv::Color(color)) => format!("color {}", color.color_value),
        Some(SubTlv::DsField(ds_field)) => format!("ds {}", ds_field.ds_value),
        Some(SubTlv::VirtualNetworkEncap(encap)) => {
            let mut parts = Vec::new();
            if let Some(vn_id) = encap.vn_id {
                parts.push(format!("vn-id {}", vn_id));
            }
            if let Some(mac) = &encap.mac_address {
                parts.push(format!("mac {}", format_mac(mac)));
            }
            if parts.is_empty() {
                String::from("encapsulation")
            } else {
                parts.join("  ")
            }
        }
        Some(SubTlv::L2tpv3Encap(encap)) => {
            let mut text = format!("session-id {}", encap.session_id);
            if !encap.cookie.is_empty() {
                let cookie: String = encap
                    .cookie
                    .iter()
                    .map(|byte| format!("{:02x}", byte))
                    .collect();
                text.push_str(&format!("  cookie 0x{}", cookie));
            }
            text
        }
        Some(SubTlv::GreKey(key)) => format!("key {}", key.gre_key),
        Some(SubTlv::UdpDestinationPort(port)) => format!("udp-port {}", port.port),
        Some(SubTlv::EmbeddedLabelHandling(handling)) => match handling.handling {
            1 => String::from("label-handling payload"),
            2 => String::from("label-handling vn-id"),
            other => format!("label-handling {}", other),
        },
        Some(SubTlv::MplsLabelStack(stack)) => {
            let labels: Vec<String> = stack
                .entries
                .iter()
                .map(|entry| entry.label.to_string())
                .collect();
            format!("labels {}", labels.join("/"))
        }
        Some(SubTlv::PrefixSid(prefix_sid)) => {
            let mut parts = vec![String::from("prefix-sid")];
            if let Some(index) = prefix_sid.label_index {
                parts.push(format!("index {}", index));
            }
            for range in &prefix_sid.srgb {
                parts.push(format!(
                    "srgb {}-{}",
                    range.first_label,
                    u64::from(range.first_label) + u64::from(range.count).saturating_sub(1)
                ));
            }
            parts.join(" ")
        }
        Some(SubTlv::Unknown(unknown)) => format!("sub-tlv {}", unknown.sub_tlv_type),
        None => String::from("sub-tlv ?"),
    }
}

/// Name of a tunnel type we decode (RFC 9012 Section 14.4).
fn tunnel_type_name(code: u32) -> Option<TunnelType> {
    u16::try_from(code).ok().and_then(TunnelType::from_code)
}

fn format_mac(mac: &[u8]) -> String {
    let octets: Vec<String> = mac.iter().map(|byte| format!("{:02x}", byte)).collect();
    octets.join(":")
}

fn format_ethertype(ethertype: u32) -> String {
    match ethertype {
        0x0800 => String::from("ipv4"),
        0x86dd => String::from("ipv6"),
        0x8847 => String::from("mpls"),
        other => format!("0x{:04x}", other),
    }
}

fn ext_subtype_label(sub_type: u32) -> &'static str {
    match sub_type {
        0x02 => "rt:",
        0x03 => "ro:",
        _ => "",
    }
}

fn format_large_community(lc: &LargeCommunity) -> String {
    format!(
        "{}:{}:{}",
        lc.global_admin, lc.local_data_1, lc.local_data_2
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ggrt::bgp::grpc::proto::mpls_label_stack_sub_tlv::Entry;
    use ggrt::bgp::grpc::proto::prefix_sid_sub_tlv::SrgbRange;
    use ggrt::bgp::grpc::proto::tunnel_encap_sub_tlv::Unknown;
    use ggrt::bgp::grpc::proto::{
        ColorSubTlv, DsFieldSubTlv, EmbeddedLabelHandlingSubTlv, GreKeySubTlv, L2tpv3EncapSubTlv,
        MplsLabelStackSubTlv, PrefixSidSubTlv, ProtocolTypeSubTlv, TunnelEgressEndpointSubTlv,
        UdpDestinationPortSubTlv, VirtualNetworkEncapSubTlv,
    };

    #[test]
    fn test_format_ls_nlri() {
        let node = |last_octet| {
            Some(LsNodeDescriptor {
                as_number: Some(65010),
                igp_router_id: vec![10, 7, 0, last_octet],
                ..Default::default()
            })
        };
        let base = LsNlri {
            protocol_id: LsProtocolId::LsOspfv2 as i32,
            local_node: node(1),
            ..Default::default()
        };
        let prefix = |nlri_type: LsNlriType, ip_reachability: &[u8]| LsNlri {
            nlri_type: nlri_type as i32,
            prefix_descriptors: Some(LsPrefixDescriptor {
                ip_reachability: ip_reachability.to_vec(),
                ..Default::default()
            }),
            ..base.clone()
        };
        let cases = [
            (base.clone(), "LS/Node/OSPFv2 AS65010 10.7.0.1"),
            (
                LsNlri {
                    protocol_id: -1,
                    unknown_protocol_id: Some(7),
                    ..base.clone()
                },
                "LS/Node/Protocol-7 AS65010 10.7.0.1",
            ),
            (
                LsNlri {
                    route_distinguisher: Some(vec![0, 0, 0xfd, 0xea, 0, 0, 0, 1]),
                    identifier: 5,
                    ..base.clone()
                },
                "LS/Node/OSPFv2 rd 65002:1 instance-id 5 AS65010 10.7.0.1",
            ),
            (
                LsNlri {
                    local_node: Some(LsNodeDescriptor {
                        bgp_ls_id: Some(3),
                        ospf_area_id: Some(0),
                        igp_router_id: vec![0x19, 0x20, 0, 0, 0x20, 1],
                        unknown: vec![LsTlv {
                            r#type: 516,
                            value: vec![10, 7, 0, 1],
                        }],
                        ..Default::default()
                    }),
                    ..base.clone()
                },
                "LS/Node/OSPFv2 0x192000002001 area 0 bgp-ls-id 3 tlv 516 0x0a070001",
            ),
            (
                LsNlri {
                    nlri_type: LsNlriType::LsLink as i32,
                    remote_node: node(2),
                    link_descriptors: Some(LsLinkDescriptor {
                        link_local_id: Some(1),
                        link_remote_id: Some(2),
                        ipv4_interface_addr: Some("10.0.0.1".to_string()),
                        ipv4_neighbor_addr: Some("10.0.0.2".to_string()),
                        multi_topology_id: vec![2, 3],
                        ..Default::default()
                    }),
                    ..base.clone()
                },
                "LS/Link/OSPFv2 AS65010 10.7.0.1 -> AS65010 10.7.0.2 local-id 1 remote-id 2 \
                 interface 10.0.0.1 neighbor 10.0.0.2 mt-id 2,3",
            ),
            (
                prefix(LsNlriType::LsPrefixV4, &[16, 10, 1]),
                "LS/PrefixV4/OSPFv2 AS65010 10.7.0.1 10.1.0.0/16",
            ),
            (
                prefix(LsNlriType::LsPrefixV4, &[0]),
                "LS/PrefixV4/OSPFv2 AS65010 10.7.0.1 0.0.0.0/0",
            ),
            (
                prefix(LsNlriType::LsPrefixV6, &[32, 0x20, 1, 0x0d, 0xb8]),
                "LS/PrefixV6/OSPFv2 AS65010 10.7.0.1 2001:db8::/32",
            ),
            // Longer than an IPv4 prefix can be, and too few octets.
            (
                prefix(LsNlriType::LsPrefixV4, &[33, 10, 1, 0, 0, 0]),
                "LS/PrefixV4/OSPFv2 AS65010 10.7.0.1 0x210a01000000",
            ),
            (
                prefix(LsNlriType::LsPrefixV4, &[24, 10, 1]),
                "LS/PrefixV4/OSPFv2 AS65010 10.7.0.1 0x180a01",
            ),
            (
                LsNlri {
                    nlri_type: -1,
                    protocol_id: -1,
                    unknown_nlri_type: Some(6),
                    raw: vec![2, 0, 1],
                    ..Default::default()
                },
                "LS/Type-6 0x020001",
            ),
        ];
        for (nlri, expected) in cases {
            assert_eq!(format_ls_nlri(&nlri), expected);
        }
    }

    #[test]
    fn test_format_tunnel() {
        let sub_tlv = |decoded| TunnelEncapSubTlv {
            sub_tlv: Some(decoded),
        };
        let endpoint = |address_family, address: &str| {
            sub_tlv(SubTlv::TunnelEgressEndpoint(TunnelEgressEndpointSubTlv {
                address_family,
                address: address.to_string(),
            }))
        };
        let unknown = |code| {
            sub_tlv(SubTlv::Unknown(Unknown {
                sub_tlv_type: code,
                sub_tlv_value: vec![],
            }))
        };
        let cases = vec![
            (
                7,
                vec![
                    endpoint(1, "10.0.0.10"),
                    sub_tlv(SubTlv::Color(ColorSubTlv { color_value: 10 })),
                    sub_tlv(SubTlv::DsField(DsFieldSubTlv { ds_value: 46 })),
                    sub_tlv(SubTlv::DsField(DsFieldSubTlv { ds_value: 10 })),
                    sub_tlv(SubTlv::ProtocolType(ProtocolTypeSubTlv { ethertype: 0x86dd })),
                    sub_tlv(SubTlv::ProtocolType(ProtocolTypeSubTlv { ethertype: 0x8847 })),
                    unknown(99),
                ],
                "ip-in-ip(7)  endpoint 10.0.0.10  color 10  ds 46  ds 10  protocol ipv6  protocol mpls  sub-tlv 99",
            ),
            (
                7,
                vec![endpoint(0, "")],
                "ip-in-ip(7)  endpoint next-hop",
            ),
            (
                8,
                vec![
                    endpoint(1, "10.0.0.10"),
                    sub_tlv(SubTlv::VirtualNetworkEncap(VirtualNetworkEncapSubTlv {
                        vn_id: Some(100),
                        mac_address: Some(vec![0xaa, 0xbb, 0xcc, 0, 0, 1]),
                    })),
                    sub_tlv(SubTlv::UdpDestinationPort(UdpDestinationPortSubTlv {
                        port: 4790,
                    })),
                    sub_tlv(SubTlv::EmbeddedLabelHandling(EmbeddedLabelHandlingSubTlv {
                        handling: 2,
                    })),
                ],
                "vxlan(8)  endpoint 10.0.0.10  vn-id 100  mac aa:bb:cc:00:00:01  udp-port 4790  label-handling vn-id",
            ),
            (
                9,
                vec![sub_tlv(SubTlv::VirtualNetworkEncap(
                    VirtualNetworkEncapSubTlv {
                        vn_id: None,
                        mac_address: None,
                    },
                ))],
                "nvgre(9)  encapsulation",
            ),
            (
                1,
                vec![sub_tlv(SubTlv::L2tpv3Encap(L2tpv3EncapSubTlv {
                    session_id: 7,
                    cookie: vec![0xde, 0xad],
                }))],
                "l2tpv3(1)  session-id 7  cookie 0xdead",
            ),
            (
                11,
                vec![
                    sub_tlv(SubTlv::GreKey(GreKeySubTlv { gre_key: 42 })),
                    sub_tlv(SubTlv::MplsLabelStack(MplsLabelStackSubTlv {
                        entries: vec![
                            Entry {
                                label: 16,
                                traffic_class: 0,
                                ttl: 255,
                            },
                            Entry {
                                label: 17,
                                traffic_class: 0,
                                ttl: 255,
                            },
                        ],
                    })),
                    sub_tlv(SubTlv::PrefixSid(PrefixSidSubTlv {
                        label_index: Some(5),
                        srgb: vec![SrgbRange {
                            first_label: 16000,
                            count: 8000,
                        }],
                    })),
                ],
                "mpls-in-gre(11)  key 42  labels 16/17  prefix-sid index 5 srgb 16000-23999",
            ),
            (19, vec![unknown(50)], "type 19  sub-tlv 50"),
        ];
        for (tunnel_type, sub_tlvs, expected) in cases {
            let tunnel = TunnelEncapTlv {
                tunnel_type,
                sub_tlvs,
            };
            assert_eq!(format_tunnel(&tunnel), expected);
        }
    }

    #[test]
    fn test_format_encapsulation_community() {
        let encap = |tunnel_type| ExtendedCommunity {
            community: Some(extended_community::Community::Encapsulation(
                extended_community::Encapsulation {
                    is_transitive: true,
                    tunnel_type,
                },
            )),
        };
        assert_eq!(format_extended_community(&encap(7)), "encap:ip-in-ip(7)");
        assert_eq!(format_extended_community(&encap(8)), "encap:vxlan(8)");
        assert_eq!(format_extended_community(&encap(19)), "encap:19");
    }

    #[test]
    fn test_format_uptime() {
        let now_ms = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        };
        let cases = [
            (0, "00:00:00"),
            (3_723, "01:02:03"),
            (2 * 86_400 + 5, "2d 00:00:05"),
        ];
        for (ago_secs, expected) in cases {
            assert_eq!(format_uptime(now_ms() - ago_secs * 1000), expected);
        }
        // A time in the future reads as zero.
        assert_eq!(format_uptime(now_ms() + 60_000), "00:00:00");
    }
}
