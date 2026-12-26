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

//! Tunnel-sets: tunnels that policy and origination attach (RFC 9012).

use crate::bgp::table::PathAttrs;
use crate::bgp::wire::ext_community::{from_encapsulation, is_encapsulation};
use crate::bgp::wire::tunnel_encap::{
    Encapsulation, LabelHandling, PrefixSid, Tunnel, TunnelEncap, TunnelEndpoint, TunnelType,
    ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_MPLS,
};
use crate::conf::bgp::{TunnelConfig, TunnelSetConfig};
use crate::conf::lang_bgp::{
    TunnelEndpointConfig, TunnelLabelHandling, TunnelProtocol, TunnelTypeConfig,
};
use crate::net::is_martian;
use std::sync::Arc;

/// Tunnels that policy and origination attach (RFC 9012).
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelSet {
    pub name: String,
    /// Tunnels for the Tunnel Encapsulation attribute.
    pub tunnels: Vec<Tunnel>,
    /// Barebones tunnels, as Encapsulation extended communities (RFC 9012
    /// Section 4.1).
    pub encap_communities: Vec<u64>,
}

impl TunnelSet {
    pub fn new(config: &TunnelSetConfig) -> Result<Self, String> {
        // `set tunnel-encap remove` would name the set
        if matches!(config.name.as_str(), "remove" | "remove-type") {
            return Err(format!("tunnel-set name '{}' is reserved", config.name));
        }
        let mut set = TunnelSet {
            name: config.name.clone(),
            tunnels: Vec::new(),
            encap_communities: Vec::new(),
        };
        let in_set = |err: String| format!("tunnel-set '{}': {}", config.name, err);
        for tunnel in &config.tunnels {
            let tunnel_type = wire_tunnel_type(tunnel.tunnel_type);
            if is_barebones(tunnel) {
                let community = from_encapsulation(tunnel_type.code());
                if !set.encap_communities.contains(&community) {
                    set.encap_communities.push(community);
                }
                continue;
            }
            let built = build_tunnel(tunnel_type, tunnel).map_err(in_set)?;
            set.tunnels.push(built);
        }
        Ok(set)
    }

    /// Replace the tunnels in `attrs`, attribute and Encapsulation extended
    /// communities, with this set's.
    pub fn attach(&self, attrs: &mut PathAttrs) {
        attrs
            .extended_communities
            .retain(|ec| !is_encapsulation(*ec));
        attrs
            .extended_communities
            .extend_from_slice(&self.encap_communities);
        attrs.tunnel_encap = (!self.tunnels.is_empty()).then(|| {
            Arc::new(TunnelEncap {
                tunnels: self.tunnels.clone(),
            })
        });
        attrs.tunnels_attached = attrs.tunnel_encap.is_some();
    }
}

/// A tunnel to the next hop with no other sub-TLV (RFC 9012 Section 4.1).
fn is_barebones(tunnel: &TunnelConfig) -> bool {
    tunnel == &TunnelConfig::new(tunnel.tunnel_type, TunnelEndpointConfig::NextHop)
}

/// The Tunnel TLV of `config`, checked against what its type uses (RFC 9012
/// Sections 3.2-3.7).
fn build_tunnel(tunnel_type: TunnelType, config: &TunnelConfig) -> Result<Tunnel, String> {
    check_used(tunnel_type, config)?;
    let mut tunnel = Tunnel::new(tunnel_type, endpoint(config.endpoint)?);
    if let Some(encapsulation) = encapsulation(tunnel_type, config)? {
        tunnel = tunnel.with_encapsulation(&encapsulation);
    }
    for color in &config.colors {
        tunnel = tunnel.with_color(*color);
    }
    for protocol in &config.protocols {
        let ethertype = ethertype(*protocol);
        // RFC 9012 Section 3.4.1: an X-in-Y tunnel carries only X
        if !tunnel_type.carries(ethertype) {
            return Err(format!("{} tunnels don't carry {}", tunnel_type, protocol));
        }
        tunnel = tunnel.with_protocol(ethertype);
    }
    if let Some(ds) = config.ds {
        tunnel = tunnel.with_ds(ds);
    }
    if let Some(port) = config.udp_port {
        // RFC 9012 Section 3.3.2
        if port == 0 {
            return Err("udp-port must not be 0".to_string());
        }
        tunnel = tunnel.with_udp_port(port);
    }
    if let Some(handling) = config.label_handling {
        tunnel = tunnel.with_label_handling(label_handling(handling));
    }
    if let Some(label) = config.labels.iter().find(|label| **label > 0xf_ffff) {
        return Err(format!("label {} is over 20 bits", label));
    }
    if !config.labels.is_empty() {
        tunnel = tunnel.with_label_stack(&config.labels);
    }
    if let Some(prefix_sid) = prefix_sid(config)? {
        tunnel = tunnel.with_prefix_sid(&prefix_sid);
    }
    Ok(tunnel)
}

/// Fail on a parameter that `tunnel_type` doesn't use.
fn check_used(tunnel_type: TunnelType, config: &TunnelConfig) -> Result<(), String> {
    let vn_id = tunnel_type.uses_vn_id();
    let l2tpv3 = tunnel_type == TunnelType::L2tpv3;
    let params = [
        ("vn-id", config.vn_id.is_some(), vn_id),
        ("mac", config.mac.is_some(), vn_id),
        ("label-handling", config.label_handling.is_some(), vn_id),
        ("session-id", config.session_id.is_some(), l2tpv3),
        ("cookie", !config.cookie.is_empty(), l2tpv3),
        ("key", config.key.is_some(), tunnel_type.uses_gre_key()),
        (
            "udp-port",
            config.udp_port.is_some(),
            tunnel_type.uses_udp(),
        ),
    ];
    match params.iter().find(|(_, set, used)| *set && !used) {
        Some((name, _, _)) => Err(format!("{} tunnels don't use {}", tunnel_type, name)),
        None => Ok(()),
    }
}

/// RFC 9012 Section 3.1: an endpoint that can't be a destination makes the
/// tunnel invalid.
fn endpoint(config: TunnelEndpointConfig) -> Result<TunnelEndpoint, String> {
    match config {
        TunnelEndpointConfig::NextHop => Ok(TunnelEndpoint::NextHop),
        TunnelEndpointConfig::Addr(addr) if is_martian(addr) => {
            Err(format!("endpoint {} is a special-purpose address", addr))
        }
        TunnelEndpointConfig::Addr(addr) => Ok(TunnelEndpoint::Addr(addr)),
    }
}

/// The Encapsulation sub-TLV, if any parameter of it is set (RFC 9012
/// Section 3.2).
fn encapsulation(
    tunnel_type: TunnelType,
    config: &TunnelConfig,
) -> Result<Option<Encapsulation>, String> {
    if tunnel_type.uses_vn_id() {
        if let Some(vn_id) = config.vn_id.filter(|vn_id| *vn_id > 0xff_ffff) {
            return Err(format!("vn-id {} is over 24 bits", vn_id));
        }
        let set = config.vn_id.is_some() || config.mac.is_some();
        return Ok(set.then(|| Encapsulation::VirtualNetwork {
            vn_id: config.vn_id,
            mac: config.mac.map(|mac| mac.0),
        }));
    }
    if tunnel_type == TunnelType::L2tpv3 {
        // RFC 9012 Section 3.2.3
        if config.cookie.len() > 8 {
            return Err("cookie is over 8 bytes".to_string());
        }
        return match config.session_id {
            Some(0) => Err("session-id must not be 0".to_string()),
            Some(session_id) => Ok(Some(Encapsulation::L2tpv3 {
                session_id,
                cookie: config.cookie.clone(),
            })),
            None if !config.cookie.is_empty() => Err("cookie needs a session-id".to_string()),
            None => Ok(None),
        };
    }
    Ok(config.key.map(Encapsulation::GreKey))
}

/// The Prefix-SID sub-TLV, if a label index or SRGB is set (RFC 9012
/// Section 3.7).
fn prefix_sid(config: &TunnelConfig) -> Result<Option<PrefixSid>, String> {
    if config.label_index.is_none() && config.srgb.is_empty() {
        return Ok(None);
    }
    let srgb = config
        .srgb
        .iter()
        .map(|range| match range.last.checked_sub(range.first) {
            Some(span) if range.last <= 0xff_ffff => Ok((range.first, span + 1)),
            _ => Err(format!("invalid srgb {}", range)),
        })
        .collect::<Result<_, _>>()?;
    Ok(Some(PrefixSid {
        label_index: config.label_index,
        srgb,
    }))
}

fn wire_tunnel_type(tunnel_type: TunnelTypeConfig) -> TunnelType {
    match tunnel_type {
        TunnelTypeConfig::L2tpv3 => TunnelType::L2tpv3,
        TunnelTypeConfig::Gre => TunnelType::Gre,
        TunnelTypeConfig::IpInIp => TunnelType::IpInIp,
        TunnelTypeConfig::Vxlan => TunnelType::Vxlan,
        TunnelTypeConfig::Nvgre => TunnelType::Nvgre,
        TunnelTypeConfig::MplsInGre => TunnelType::MplsInGre,
        TunnelTypeConfig::MplsInUdp => TunnelType::MplsInUdp,
    }
}

fn ethertype(protocol: TunnelProtocol) -> u16 {
    match protocol {
        TunnelProtocol::Ipv4 => ETHERTYPE_IPV4,
        TunnelProtocol::Ipv6 => ETHERTYPE_IPV6,
        TunnelProtocol::Mpls => ETHERTYPE_MPLS,
    }
}

fn label_handling(handling: TunnelLabelHandling) -> LabelHandling {
    match handling {
        TunnelLabelHandling::Payload => LabelHandling::Payload,
        TunnelLabelHandling::VnId => LabelHandling::VirtualNetwork,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::tunnel_encap::{IP_IN_IP, VXLAN};
    use crate::conf::lang_bgp::{LabelRange, MacAddr};

    fn addr(text: &str) -> TunnelEndpointConfig {
        TunnelEndpointConfig::Addr(text.parse().unwrap())
    }

    #[test]
    fn test_tunnel_set() {
        let tunnel = |tunnel_type| TunnelConfig::new(tunnel_type, addr("10.0.0.10"));
        let config = TunnelSetConfig {
            name: "edge".to_string(),
            tunnels: vec![
                TunnelConfig {
                    colors: vec![10, 20],
                    protocols: vec![TunnelProtocol::Ipv4, TunnelProtocol::Ipv6],
                    ds: Some(46),
                    ..tunnel(TunnelTypeConfig::IpInIp)
                },
                // Not barebones: it has a color
                TunnelConfig {
                    colors: vec![30],
                    ..TunnelConfig::new(TunnelTypeConfig::IpInIp, TunnelEndpointConfig::NextHop)
                },
                // Barebones, twice: one community
                TunnelConfig::new(TunnelTypeConfig::IpInIp, TunnelEndpointConfig::NextHop),
                TunnelConfig::new(TunnelTypeConfig::IpInIp, TunnelEndpointConfig::NextHop),
                TunnelConfig::new(TunnelTypeConfig::Vxlan, TunnelEndpointConfig::NextHop),
                TunnelConfig {
                    vn_id: Some(100),
                    mac: Some(MacAddr([0xaa, 0xbb, 0xcc, 0, 0, 1])),
                    udp_port: Some(4790),
                    label_handling: Some(TunnelLabelHandling::VnId),
                    ..tunnel(TunnelTypeConfig::Vxlan)
                },
                TunnelConfig {
                    mac: Some(MacAddr([0xaa, 0xbb, 0xcc, 0, 0, 1])),
                    ..tunnel(TunnelTypeConfig::Nvgre)
                },
                TunnelConfig {
                    session_id: Some(9),
                    cookie: vec![0xde, 0xad],
                    ..tunnel(TunnelTypeConfig::L2tpv3)
                },
                TunnelConfig {
                    key: Some(42),
                    labels: vec![16, 17],
                    label_index: Some(5),
                    srgb: vec![LabelRange {
                        first: 16000,
                        last: 23999,
                    }],
                    ..tunnel(TunnelTypeConfig::MplsInGre)
                },
                TunnelConfig {
                    protocols: vec![TunnelProtocol::Mpls],
                    udp_port: Some(6635),
                    ..tunnel(TunnelTypeConfig::MplsInUdp)
                },
                tunnel(TunnelTypeConfig::Gre),
            ],
        };
        let set = TunnelSet::new(&config).unwrap();
        let endpoint = TunnelEndpoint::Addr("10.0.0.10".parse().unwrap());
        assert_eq!(
            set.tunnels,
            vec![
                Tunnel::new_ip_in_ip(endpoint.clone())
                    .with_color(10)
                    .with_color(20)
                    .with_protocol(ETHERTYPE_IPV4)
                    .with_protocol(ETHERTYPE_IPV6)
                    .with_ds(46),
                Tunnel::new_ip_in_ip(TunnelEndpoint::NextHop).with_color(30),
                Tunnel::new(TunnelType::Vxlan, endpoint.clone())
                    .with_encapsulation(&Encapsulation::VirtualNetwork {
                        vn_id: Some(100),
                        mac: Some([0xaa, 0xbb, 0xcc, 0, 0, 1]),
                    })
                    .with_udp_port(4790)
                    .with_label_handling(LabelHandling::VirtualNetwork),
                Tunnel::new(TunnelType::Nvgre, endpoint.clone()).with_encapsulation(
                    &Encapsulation::VirtualNetwork {
                        vn_id: None,
                        mac: Some([0xaa, 0xbb, 0xcc, 0, 0, 1]),
                    }
                ),
                Tunnel::new(TunnelType::L2tpv3, endpoint.clone()).with_encapsulation(
                    &Encapsulation::L2tpv3 {
                        session_id: 9,
                        cookie: vec![0xde, 0xad],
                    }
                ),
                Tunnel::new(TunnelType::MplsInGre, endpoint.clone())
                    .with_encapsulation(&Encapsulation::GreKey(42))
                    .with_label_stack(&[16, 17])
                    .with_prefix_sid(&PrefixSid {
                        label_index: Some(5),
                        srgb: vec![(16000, 8000)],
                    }),
                Tunnel::new(TunnelType::MplsInUdp, endpoint.clone())
                    .with_protocol(ETHERTYPE_MPLS)
                    .with_udp_port(6635),
                Tunnel::new(TunnelType::Gre, endpoint),
            ]
        );
        assert_eq!(
            set.encap_communities,
            vec![from_encapsulation(IP_IN_IP), from_encapsulation(VXLAN)]
        );
    }

    #[test]
    fn test_tunnel_set_errors() {
        let tunnel = |tunnel_type| TunnelConfig::new(tunnel_type, addr("10.0.0.1"));
        let cases = [
            (
                "t",
                TunnelConfig::new(TunnelTypeConfig::IpInIp, addr("127.0.0.1")),
                "tunnel-set 't': endpoint 127.0.0.1 is a special-purpose address",
            ),
            (
                "t",
                TunnelConfig::new(TunnelTypeConfig::Vxlan, addr("192.0.2.1")),
                "tunnel-set 't': endpoint 192.0.2.1 is a special-purpose address",
            ),
            (
                "remove",
                tunnel(TunnelTypeConfig::IpInIp),
                "tunnel-set name 'remove' is reserved",
            ),
            (
                "remove-type",
                tunnel(TunnelTypeConfig::IpInIp),
                "tunnel-set name 'remove-type' is reserved",
            ),
            (
                "t",
                TunnelConfig {
                    vn_id: Some(1),
                    ..tunnel(TunnelTypeConfig::Gre)
                },
                "tunnel-set 't': gre tunnels don't use vn-id",
            ),
            (
                "t",
                TunnelConfig {
                    label_handling: Some(TunnelLabelHandling::Payload),
                    ..tunnel(TunnelTypeConfig::MplsInGre)
                },
                "tunnel-set 't': mpls-in-gre tunnels don't use label-handling",
            ),
            (
                "t",
                TunnelConfig {
                    session_id: Some(1),
                    ..tunnel(TunnelTypeConfig::Vxlan)
                },
                "tunnel-set 't': vxlan tunnels don't use session-id",
            ),
            (
                "t",
                TunnelConfig {
                    key: Some(1),
                    ..tunnel(TunnelTypeConfig::IpInIp)
                },
                "tunnel-set 't': ip-in-ip tunnels don't use key",
            ),
            (
                "t",
                TunnelConfig {
                    udp_port: Some(4789),
                    ..tunnel(TunnelTypeConfig::Nvgre)
                },
                "tunnel-set 't': nvgre tunnels don't use udp-port",
            ),
            (
                "t",
                TunnelConfig {
                    protocols: vec![TunnelProtocol::Mpls],
                    ..tunnel(TunnelTypeConfig::IpInIp)
                },
                "tunnel-set 't': ip-in-ip tunnels don't carry mpls",
            ),
            (
                "t",
                TunnelConfig {
                    protocols: vec![TunnelProtocol::Ipv4],
                    ..tunnel(TunnelTypeConfig::MplsInUdp)
                },
                "tunnel-set 't': mpls-in-udp tunnels don't carry ipv4",
            ),
            (
                "t",
                TunnelConfig {
                    vn_id: Some(0x100_0000),
                    ..tunnel(TunnelTypeConfig::Vxlan)
                },
                "tunnel-set 't': vn-id 16777216 is over 24 bits",
            ),
            (
                "t",
                TunnelConfig {
                    session_id: Some(0),
                    ..tunnel(TunnelTypeConfig::L2tpv3)
                },
                "tunnel-set 't': session-id must not be 0",
            ),
            (
                "t",
                TunnelConfig {
                    session_id: Some(1),
                    cookie: vec![1; 9],
                    ..tunnel(TunnelTypeConfig::L2tpv3)
                },
                "tunnel-set 't': cookie is over 8 bytes",
            ),
            (
                "t",
                TunnelConfig {
                    cookie: vec![1],
                    ..tunnel(TunnelTypeConfig::L2tpv3)
                },
                "tunnel-set 't': cookie needs a session-id",
            ),
            (
                "t",
                TunnelConfig {
                    udp_port: Some(0),
                    ..tunnel(TunnelTypeConfig::Vxlan)
                },
                "tunnel-set 't': udp-port must not be 0",
            ),
            (
                "t",
                TunnelConfig {
                    labels: vec![16, 0x10_0000],
                    ..tunnel(TunnelTypeConfig::Gre)
                },
                "tunnel-set 't': label 1048576 is over 20 bits",
            ),
            (
                "t",
                TunnelConfig {
                    srgb: vec![LabelRange {
                        first: 20,
                        last: 10,
                    }],
                    ..tunnel(TunnelTypeConfig::Gre)
                },
                "tunnel-set 't': invalid srgb 20-10",
            ),
            (
                "t",
                TunnelConfig {
                    srgb: vec![LabelRange {
                        first: 16000,
                        last: 0x100_0000,
                    }],
                    ..tunnel(TunnelTypeConfig::Gre)
                },
                "tunnel-set 't': invalid srgb 16000-16777216",
            ),
        ];
        for (name, tunnel, want) in cases {
            let config = TunnelSetConfig {
                name: name.to_string(),
                tunnels: vec![tunnel],
            };
            let err = TunnelSet::new(&config).unwrap_err();
            assert!(err.starts_with(want), "{want}: {err}");
        }
    }
}
