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

//! Conversions between peers and their proto messages.

use super::proto::{
    self, AdminState as ProtoAdminState, BgpState as ProtoBgpState, Peer as ProtoPeer,
    SessionConfig as ProtoSessionConfig,
};
use crate::bgp::peer::BgpState;
use crate::bgp::server::{AdminState, GetPeersResponse};
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{
    AddPathSend, AfiSafiConfig, Asn, LlgrConfig, MaxPrefixAction, MaxPrefixSetting, PeerConfig,
    TunnelEndpointCheck,
};
use crate::conf::bgp::{RestartTime, StaleTime};
use std::time::{SystemTime, UNIX_EPOCH};

/// Convert internal BgpState to proto BgpState
pub(super) fn to_proto_state(state: BgpState) -> i32 {
    match state {
        BgpState::Idle => ProtoBgpState::Idle as i32,
        BgpState::Connect => ProtoBgpState::Connect as i32,
        BgpState::Active => ProtoBgpState::Active as i32,
        BgpState::OpenSent => ProtoBgpState::OpenSent as i32,
        BgpState::OpenConfirm => ProtoBgpState::OpenConfirm as i32,
        BgpState::Established => ProtoBgpState::Established as i32,
    }
}

/// Convert internal AdminState to proto AdminState
pub(super) fn to_proto_admin_state(state: AdminState) -> i32 {
    match state {
        AdminState::Up => ProtoAdminState::Up as i32,
        AdminState::Down => ProtoAdminState::Down as i32,
        AdminState::PrefixLimitReached => ProtoAdminState::PrefixLimitExceeded as i32,
    }
}

/// Convert proto SessionConfig to internal PeerConfig
pub(super) fn proto_to_peer_config(
    proto: Option<ProtoSessionConfig>,
) -> Result<PeerConfig, String> {
    let defaults = PeerConfig::default();
    let Some(cfg) = proto else {
        return Ok(defaults);
    };

    let max_prefix = cfg.max_prefix.map(|p| MaxPrefixSetting {
        limit: p.limit,
        action: match p.action {
            1 => MaxPrefixAction::Discard,
            _ => MaxPrefixAction::Terminate,
        },
    });

    let graceful_restart = if let Some(gr) = cfg.graceful_restart {
        crate::conf::bgp::GracefulRestartConfig {
            enabled: gr.enabled.unwrap_or(defaults.graceful_restart.enabled),
            restart_time: match gr.restart_time_secs {
                Some(secs) => u16::try_from(secs)
                    .ok()
                    .and_then(RestartTime::new)
                    .ok_or_else(|| format!("graceful restart time {} is too large", secs))?,
                None => defaults.graceful_restart.restart_time,
            },
        }
    } else {
        defaults.graceful_restart
    };

    Ok(PeerConfig {
        name: String::new(),
        addr: None,
        port: cfg.port.map(|p| p as u16).unwrap_or(defaults.port),
        idle_hold_time_secs: cfg.idle_hold_time_secs.or(defaults.idle_hold_time_secs),
        damp_peer_oscillations: cfg
            .damp_peer_oscillations
            .unwrap_or(defaults.damp_peer_oscillations),
        allow_automatic_stop: cfg
            .allow_automatic_stop
            .unwrap_or(defaults.allow_automatic_stop),
        passive_mode: cfg.passive_mode.unwrap_or(defaults.passive_mode),
        delay_open_time_secs: cfg.delay_open_time_secs,
        max_prefix,
        send_notification_without_open: cfg
            .send_notification_without_open
            .unwrap_or(defaults.send_notification_without_open),
        min_route_advertisement_interval_secs: cfg.min_route_advertisement_interval_secs,
        graceful_restart,
        rr_client: cfg.rr_client.unwrap_or(defaults.rr_client),
        rs_client: cfg.rs_client.unwrap_or(defaults.rs_client),
        enforce_first_as: cfg.enforce_first_as.unwrap_or(defaults.enforce_first_as),
        add_path_send: match cfg.add_path_send {
            Some(v) if v == proto::AddPathSendMode::AddPathSendAll as i32 => AddPathSend::All,
            Some(_) => AddPathSend::Disabled,
            None => defaults.add_path_send,
        },
        add_path_receive: cfg.add_path_receive.unwrap_or(defaults.add_path_receive),
        asn: cfg.asn.map(Asn::try_from).transpose()?,
        md5_key_file: cfg.md5_key_file.or(defaults.md5_key_file),
        next_hop_self: cfg.next_hop_self.unwrap_or(defaults.next_hop_self),
        graceful_shutdown: cfg.graceful_shutdown.unwrap_or(defaults.graceful_shutdown),
        ttl_min: cfg.ttl_min.map(|v| v as u8).or(defaults.ttl_min),
        local_addr: match cfg.local_addr {
            Some(addr) => Some(
                addr.parse()
                    .map_err(|_| format!("invalid local_addr: {}", addr))?,
            ),
            None => defaults.local_addr,
        },
        llgr: proto_to_llgr_config(cfg.llgr)?,
        send_rpki_community: cfg
            .send_rpki_community
            .unwrap_or(defaults.send_rpki_community),
        extended_next_hop: cfg.extended_next_hop.unwrap_or(defaults.extended_next_hop),
        tunnel_encap_accept: cfg
            .tunnel_encap_accept
            .unwrap_or(defaults.tunnel_encap_accept),
        tunnel_encap_send: cfg.tunnel_encap_send.unwrap_or(defaults.tunnel_encap_send),
        multihop: cfg.multihop.or(defaults.multihop),
        tunnel_endpoint_check: match cfg.tunnel_endpoint_check {
            Some(check) => proto_to_tunnel_endpoint_check(check)?,
            None => defaults.tunnel_endpoint_check,
        },
        afi_safis: proto_to_afi_safis(&cfg.afi_safis)?,
        admin_down: defaults.admin_down,
    })
}

fn proto_to_tunnel_endpoint_check(
    proto: proto::TunnelEndpointCheck,
) -> Result<TunnelEndpointCheck, String> {
    let mode = proto::TunnelEndpointCheckMode::try_from(proto.mode)
        .map_err(|_| format!("tunnel_endpoint_check: unknown mode {}", proto.mode))?;
    let permitted = proto
        .permitted_asns
        .into_iter()
        .map(Asn::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    match (mode, permitted.is_empty()) {
        (proto::TunnelEndpointCheckMode::TunnelEndpointCheckOff, true) => {
            Ok(TunnelEndpointCheck::Off)
        }
        (proto::TunnelEndpointCheckMode::TunnelEndpointCheckOriginAs, true) => {
            Ok(TunnelEndpointCheck::OriginAs)
        }
        (proto::TunnelEndpointCheckMode::TunnelEndpointCheckPermittedAs, false) => {
            Ok(TunnelEndpointCheck::PermittedAs(permitted))
        }
        (proto::TunnelEndpointCheckMode::TunnelEndpointCheckPermittedAs, true) => {
            Err("tunnel_endpoint_check: permitted_asns is empty".to_string())
        }
        (_, false) => {
            Err("tunnel_endpoint_check: permitted_asns needs the permitted AS mode".to_string())
        }
    }
}

fn tunnel_endpoint_check_to_proto(check: &TunnelEndpointCheck) -> proto::TunnelEndpointCheck {
    let (mode, permitted) = match check {
        TunnelEndpointCheck::Off => (
            proto::TunnelEndpointCheckMode::TunnelEndpointCheckOff,
            &[][..],
        ),
        TunnelEndpointCheck::OriginAs => (
            proto::TunnelEndpointCheckMode::TunnelEndpointCheckOriginAs,
            &[][..],
        ),
        TunnelEndpointCheck::PermittedAs(permitted) => (
            proto::TunnelEndpointCheckMode::TunnelEndpointCheckPermittedAs,
            permitted.as_slice(),
        ),
    };
    proto::TunnelEndpointCheck {
        mode: mode as i32,
        permitted_asns: permitted.iter().map(|asn| asn.get()).collect(),
    }
}

fn proto_to_llgr_config(proto: Option<proto::LlgrConfig>) -> Result<Option<LlgrConfig>, String> {
    let Some(llgr) = proto else {
        return Ok(None);
    };

    let afi_safis = if llgr.afi_safis.is_empty() {
        None
    } else {
        let mut parsed = Vec::new();
        for entry in &llgr.afi_safis {
            let afi = Afi::try_from(entry.afi as u16)
                .map_err(|_| format!("LLGR: unknown AFI {}", entry.afi))?;
            let safi = Safi::try_from(entry.safi as u8)
                .map_err(|_| format!("LLGR: unknown SAFI {}", entry.safi))?;
            parsed.push(AfiSafi::new(afi, safi));
        }
        Some(parsed)
    };

    Ok(Some(LlgrConfig {
        enabled: llgr.enabled.unwrap_or(true),
        stale_time: llgr
            .stale_time_secs
            .map(|secs| {
                StaleTime::new(secs).ok_or_else(|| format!("LLGR stale time {} is too large", secs))
            })
            .transpose()?,
        afi_safis,
    }))
}

fn proto_to_afi_safis(entries: &[proto::AfiSafiConfig]) -> Result<Vec<AfiSafiConfig>, String> {
    let mut result = Vec::new();
    for entry in entries {
        let afi =
            Afi::try_from(entry.afi as u16).map_err(|_| format!("unknown AFI {}", entry.afi))?;
        let safi =
            Safi::try_from(entry.safi as u8).map_err(|_| format!("unknown SAFI {}", entry.safi))?;
        let max_prefix = entry.max_prefix.as_ref().map(|mp| MaxPrefixSetting {
            limit: mp.limit,
            action: match proto::MaxPrefixAction::try_from(mp.action) {
                Ok(proto::MaxPrefixAction::Discard) => MaxPrefixAction::Discard,
                _ => MaxPrefixAction::Terminate,
            },
        });
        let add_path_send = entry.add_path_send.and_then(|v| {
            proto::AddPathSendMode::try_from(v)
                .ok()
                .map(|mode| match mode {
                    proto::AddPathSendMode::AddPathSendDisabled => AddPathSend::Disabled,
                    proto::AddPathSendMode::AddPathSendAll => AddPathSend::All,
                })
        });
        result.push(AfiSafiConfig {
            afi,
            safi,
            max_prefix,
            add_path_send,
            import_policy: entry.import_policy.clone(),
            export_policy: entry.export_policy.clone(),
        });
    }
    Ok(result)
}

/// Convert internal PeerConfig to proto SessionConfig
pub(super) fn peer_config_to_proto(config: &PeerConfig) -> ProtoSessionConfig {
    let max_prefix = config
        .max_prefix
        .as_ref()
        .map(|mp| proto::MaxPrefixSetting {
            limit: mp.limit,
            action: match mp.action {
                MaxPrefixAction::Terminate => 0,
                MaxPrefixAction::Discard => 1,
            },
        });

    let graceful_restart = Some(proto::GracefulRestartConfig {
        enabled: Some(config.graceful_restart.enabled),
        restart_time_secs: Some(config.graceful_restart.restart_time.get().into()),
    });

    let llgr = config.llgr.as_ref().map(|llgr| proto::LlgrConfig {
        enabled: Some(llgr.enabled),
        stale_time_secs: llgr.stale_time.map(StaleTime::get),
        afi_safis: llgr
            .afi_safis
            .as_ref()
            .map(|afis| {
                afis.iter()
                    .map(|afi_safi| proto::AfiSafi {
                        afi: afi_safi.afi as u16 as u32,
                        safi: afi_safi.safi as u8 as u32,
                    })
                    .collect()
            })
            .unwrap_or_default(),
    });

    let add_path_send = match config.add_path_send {
        AddPathSend::All => Some(proto::AddPathSendMode::AddPathSendAll as i32),
        AddPathSend::Disabled => Some(proto::AddPathSendMode::AddPathSendDisabled as i32),
    };

    ProtoSessionConfig {
        idle_hold_time_secs: config.idle_hold_time_secs,
        damp_peer_oscillations: Some(config.damp_peer_oscillations),
        allow_automatic_stop: Some(config.allow_automatic_stop),
        passive_mode: Some(config.passive_mode),
        delay_open_time_secs: config.delay_open_time_secs,
        max_prefix,
        send_notification_without_open: Some(config.send_notification_without_open),
        min_route_advertisement_interval_secs: config.min_route_advertisement_interval_secs,
        graceful_restart,
        port: Some(config.port as u32),
        rr_client: Some(config.rr_client),
        rs_client: Some(config.rs_client),
        add_path_send,
        add_path_receive: Some(config.add_path_receive),
        asn: config.asn.map(Asn::get),
        enforce_first_as: Some(config.enforce_first_as),
        md5_key_file: config.md5_key_file.clone(),
        next_hop_self: Some(config.next_hop_self),
        graceful_shutdown: Some(config.graceful_shutdown),
        ttl_min: config.ttl_min.map(|v| v as u32),
        local_addr: config.local_addr.map(|ip| ip.to_string()),
        llgr,
        send_rpki_community: Some(config.send_rpki_community),
        extended_next_hop: Some(config.extended_next_hop),
        tunnel_encap_accept: Some(config.tunnel_encap_accept),
        tunnel_encap_send: Some(config.tunnel_encap_send),
        multihop: config.multihop,
        tunnel_endpoint_check: Some(tunnel_endpoint_check_to_proto(
            &config.tunnel_endpoint_check,
        )),
        interface: config.interface().map(String::from),
        afi_safis: config
            .afi_safis
            .iter()
            .map(|entry| {
                let max_prefix = entry.max_prefix.as_ref().map(|mp| proto::MaxPrefixSetting {
                    limit: mp.limit,
                    action: match mp.action {
                        MaxPrefixAction::Terminate => 0,
                        MaxPrefixAction::Discard => 1,
                    },
                });
                let add_path_send = entry.add_path_send.map(|aps| match aps {
                    AddPathSend::All => proto::AddPathSendMode::AddPathSendAll as i32,
                    AddPathSend::Disabled => proto::AddPathSendMode::AddPathSendDisabled as i32,
                });
                proto::AfiSafiConfig {
                    afi: entry.afi as u16 as u32,
                    safi: entry.safi as u8 as u32,
                    max_prefix,
                    add_path_send,
                    import_policy: entry.import_policy.clone(),
                    export_policy: entry.export_policy.clone(),
                }
            })
            .collect(),
    }
}

/// Milliseconds since the Unix epoch, 0 for times before it.
pub(super) fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

pub(super) fn peer_to_proto(peer: GetPeersResponse) -> ProtoPeer {
    ProtoPeer {
        name: peer.name,
        addr: peer.addr,
        asn: peer.asn.map_or(0, Asn::get), // 0 for peers still in handshake
        state: to_proto_state(peer.state),
        admin_state: to_proto_admin_state(peer.admin_state),
        import_policies: peer.import_policies,
        export_policies: peer.export_policies,
        session_config: None,
        established_at_ms: peer.established_at.map(unix_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::grpc::proto::SessionConfig;
    use crate::bgp::wire::mp::{Afi, Safi};

    #[test]
    fn test_proto_to_peer_config_ttl_min() {
        let cases: &[(Option<u32>, Option<u8>)] = &[
            (Some(1), Some(1)),
            (Some(254), Some(254)),
            (Some(255), Some(255)),
            (None, None),
        ];
        for (input, expected) in cases {
            let config = proto_to_peer_config(Some(SessionConfig {
                ttl_min: *input,
                ..Default::default()
            }))
            .unwrap();
            assert_eq!(config.ttl_min, *expected);
        }
    }

    #[test]
    fn test_multihop_to_and_from_proto() {
        for multihop in [None, Some(false), Some(true)] {
            let config = proto_to_peer_config(Some(SessionConfig {
                multihop,
                ..Default::default()
            }))
            .unwrap();
            assert_eq!(config.multihop, multihop);
            assert_eq!(peer_config_to_proto(&config).multihop, multihop);
        }
    }

    #[test]
    fn test_tunnel_endpoint_check_to_and_from_proto() {
        let off = proto::TunnelEndpointCheckMode::TunnelEndpointCheckOff as i32;
        let origin_as = proto::TunnelEndpointCheckMode::TunnelEndpointCheckOriginAs as i32;
        let permitted_as = proto::TunnelEndpointCheckMode::TunnelEndpointCheckPermittedAs as i32;
        let asn = |asn| Asn::new(asn).unwrap();
        // (mode, permitted ASes, want). None: refused.
        let cases = [
            (off, vec![], Some(TunnelEndpointCheck::Off)),
            (off, vec![65001], None),
            (origin_as, vec![], Some(TunnelEndpointCheck::OriginAs)),
            (origin_as, vec![65001], None),
            (
                permitted_as,
                vec![65001, 65002],
                Some(TunnelEndpointCheck::PermittedAs(vec![
                    asn(65001),
                    asn(65002),
                ])),
            ),
            (permitted_as, vec![], None),
            (permitted_as, vec![0], None),
            (99, vec![], None),
        ];
        for (mode, permitted_asns, want) in cases {
            let check = proto::TunnelEndpointCheck {
                mode,
                permitted_asns,
            };
            let config = proto_to_peer_config(Some(SessionConfig {
                tunnel_endpoint_check: Some(check.clone()),
                ..Default::default()
            }))
            .ok();
            let got = config.as_ref().map(|config| &config.tunnel_endpoint_check);
            assert_eq!(got, want.as_ref(), "{check:?}");
            if let Some(config) = config {
                let sent_back = peer_config_to_proto(&config).tunnel_endpoint_check;
                assert_eq!(sent_back, Some(check));
            }
        }
    }

    #[test]
    fn test_proto_to_peer_config_ranges() {
        let restart_time = |secs| SessionConfig {
            graceful_restart: Some(proto::GracefulRestartConfig {
                restart_time_secs: Some(secs),
                ..Default::default()
            }),
            ..Default::default()
        };
        let stale_time = |secs| SessionConfig {
            llgr: Some(proto::LlgrConfig {
                stale_time_secs: Some(secs),
                ..Default::default()
            }),
            ..Default::default()
        };
        let asn = |asn| SessionConfig {
            asn: Some(asn),
            ..Default::default()
        };
        let cases = [
            ("AS 0", asn(0), false),
            ("AS 1", asn(1), true),
            ("restart time 4095", restart_time(4095), true),
            ("restart time 4096", restart_time(4096), false),
            ("restart time 65536", restart_time(65536), false),
            ("stale time 0xFFFFFF", stale_time(0xFF_FFFF), true),
            ("stale time 0x1000000", stale_time(0x100_0000), false),
        ];
        for (name, config, ok) in cases {
            assert_eq!(proto_to_peer_config(Some(config)).is_ok(), ok, "{name}");
        }
    }

    #[test]
    fn test_proto_to_peer_config_local_addr() {
        // (input, expected local address, or None for an error)
        let cases = [
            (None, Some(None)),
            (Some("10.0.0.1"), Some(Some("10.0.0.1".parse().unwrap()))),
            (Some("bogus"), None),
        ];
        for (input, expected) in cases {
            let config = proto_to_peer_config(Some(SessionConfig {
                local_addr: input.map(String::from),
                ..Default::default()
            }));
            assert_eq!(config.ok().map(|cfg| cfg.local_addr), expected);
        }
    }

    #[test]
    fn test_proto_to_peer_config_llgr() {
        // Valid config with afi_safis
        let config = proto_to_peer_config(Some(SessionConfig {
            llgr: Some(proto::LlgrConfig {
                enabled: Some(true),
                stale_time_secs: Some(3600),
                afi_safis: vec![proto::AfiSafi { afi: 1, safi: 1 }],
            }),
            ..Default::default()
        }))
        .unwrap();
        let llgr = config.llgr.unwrap();
        assert!(llgr.enabled);
        assert_eq!(llgr.stale_time, StaleTime::new(3600));
        let afi_safis = llgr.afi_safis.unwrap();
        assert_eq!(afi_safis.len(), 1);
        assert_eq!(afi_safis[0], AfiSafi::new(Afi::Ipv4, Safi::Unicast));

        // Invalid AFI is rejected
        let result = proto_to_peer_config(Some(SessionConfig {
            llgr: Some(proto::LlgrConfig {
                enabled: Some(true),
                stale_time_secs: Some(100),
                afi_safis: vec![proto::AfiSafi { afi: 99, safi: 1 }],
            }),
            ..Default::default()
        }));
        assert!(result.is_err());

        // enabled: false
        let config = proto_to_peer_config(Some(SessionConfig {
            llgr: Some(proto::LlgrConfig {
                enabled: Some(false),
                stale_time_secs: None,
                afi_safis: vec![],
            }),
            ..Default::default()
        }))
        .unwrap();
        let llgr = config.llgr.unwrap();
        assert!(!llgr.enabled);

        // No LLGR config -> None
        let config = proto_to_peer_config(Some(SessionConfig::default())).unwrap();
        assert!(config.llgr.is_none());
    }
}
