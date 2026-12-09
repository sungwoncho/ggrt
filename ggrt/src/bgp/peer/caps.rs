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

//! Capabilities of a session, and their negotiation.

use super::SessionType;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg::{AfiSafiMask, MessageFormat};
use crate::bgp::wire::msg_open_types::{
    AddPathCapability, AddPathMode, ExtendedNextHopCapability, GracefulRestartCapability,
    LlgrCapability,
};
use crate::conf::bgp::{Asn, StaleTime};
use std::collections::HashSet;

/// RFC 9494 Section 5: LLGR applies only to families we advertised it for.
/// Stays Some if the peer sent the capability, so it still gets LLGR_STALE routes.
fn negotiate_llgr(
    local: Option<&LlgrCapability>,
    peer: Option<&LlgrCapability>,
) -> Option<LlgrCapability> {
    let mut negotiated = peer?.clone();
    negotiated.entries.retain(|entry| {
        local.is_some_and(|cap| {
            cap.entries
                .iter()
                .any(|ours| ours.afi_safi == entry.afi_safi)
        })
    });
    Some(negotiated)
}

/// RFC 7911 Section 4: per AFI/SAFI, a side sends ADD-PATH if it can send
/// and the other side can receive.
fn negotiate_add_path(
    local: Option<&AddPathCapability>,
    peer: Option<&AddPathCapability>,
) -> Option<AddPathCapability> {
    let (local, peer) = (local?, peer?);
    let entries: Vec<_> = local
        .entries
        .iter()
        .filter_map(|(afi_safi, local_mode)| {
            let (_, peer_mode) = peer
                .entries
                .iter()
                .find(|(peer_afi_safi, _)| peer_afi_safi == afi_safi)?;
            let mode = AddPathMode::from_flags(
                local_mode.can_send() && peer_mode.can_receive(),
                local_mode.can_receive() && peer_mode.can_send(),
            )?;
            Some((*afi_safi, mode))
        })
        .collect();
    (!entries.is_empty()).then_some(AddPathCapability { entries })
}

/// BGP capabilities negotiated between peers
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerCapabilities {
    /// Multiprotocol extensions (RFC 4760)
    pub multiprotocol: HashSet<AfiSafi>,
    /// Route Refresh capability (RFC 2918)
    pub route_refresh: bool,
    /// Enhanced Route Refresh capability (RFC 7313)
    pub enhanced_route_refresh: bool,
    /// Four-Octet ASN capability (RFC 6793)
    /// Contains the peer's 4-byte ASN if advertised
    pub four_octet_asn: Option<Asn>,
    /// Graceful Restart capability (RFC 4724)
    /// Contains what the peer advertised in their OPEN message
    pub graceful_restart: Option<GracefulRestartCapability>,
    /// ADD-PATH capability (RFC 7911)
    /// Contains the negotiated ADD-PATH send/receive per AFI/SAFI
    pub add_path: Option<AddPathCapability>,
    /// Long-Lived Graceful Restart capability (RFC 9494)
    pub llgr: Option<LlgrCapability>,
    /// Extended Next Hop Encoding capability (RFC 8950)
    pub extended_next_hop: ExtendedNextHopCapability,
}

impl PeerCapabilities {
    /// The capabilities in use on a session: those both sides advertised
    /// (RFC 5492). `local` is what our OPEN advertised.
    pub fn negotiate(local: &Self, peer: &Self) -> Self {
        let local_afi_safis: HashSet<AfiSafi> = local.afi_safis().into_iter().collect();
        PeerCapabilities {
            multiprotocol: local_afi_safis
                .intersection(&peer.multiprotocol)
                .copied()
                .collect(),
            route_refresh: local.route_refresh && peer.route_refresh,
            enhanced_route_refresh: local.enhanced_route_refresh && peer.enhanced_route_refresh,
            four_octet_asn: local.four_octet_asn.and(peer.four_octet_asn),
            add_path: negotiate_add_path(local.add_path.as_ref(), peer.add_path.as_ref()),
            // RFC 4724 Section 4.2: helper procedures depend on the peer's capability
            graceful_restart: peer.graceful_restart.clone(),
            llgr: negotiate_llgr(local.llgr.as_ref(), peer.llgr.as_ref()),
            extended_next_hop: local.extended_next_hop.intersect(&peer.extended_next_hop),
        }
    }

    /// Extended next hop (RFC 8950): IPv4 AFI/SAFIs whose routes may carry an
    /// IPv6 next hop.
    pub fn extended_next_hop_mask(&self) -> AfiSafiMask {
        self.extended_next_hop
            .entries
            .iter()
            .filter(|(_, nh_afi)| *nh_afi == Afi::Ipv6)
            .fold(AfiSafiMask::NONE, |mask, (afi_safi, _)| mask.with(afi_safi))
    }

    /// Check if a specific AFI/SAFI is negotiated, including implicit IPv4 Unicast
    pub fn supports_afi_safi(&self, afi_safi: &AfiSafi) -> bool {
        self.afi_safis().contains(afi_safi)
    }

    /// Check if peer supports 4-byte ASNs (RFC 6793)
    pub fn supports_four_octet_asn(&self) -> bool {
        self.four_octet_asn.is_some()
    }

    /// Get Graceful Restart AFI/SAFIs (empty if not advertised)
    pub fn gr_afi_safis(&self) -> Vec<AfiSafi> {
        self.graceful_restart
            .as_ref()
            .map(|gr_cap| gr_cap.afi_safis())
            .unwrap_or_default()
    }

    /// AFI/SAFIs whose routes are kept when the session drops: the GR
    /// families plus the LLGR-only ones.
    pub fn retained_afi_safis(&self) -> Vec<AfiSafi> {
        let mut retained = self.gr_afi_safis();
        retained.extend(
            self.llgr_only_afi_safis()
                .into_iter()
                .map(|(afi_safi, _)| afi_safi),
        );
        retained
    }

    /// LLGR families (LLST > 0) missing from the GR capability, with their
    /// LLST. They skip the GR phase (RFC 9494 Section 4.1).
    pub fn llgr_only_afi_safis(&self) -> Vec<(AfiSafi, StaleTime)> {
        if self.graceful_restart.is_none() {
            return vec![];
        }
        let gr = self.gr_afi_safis();
        self.llgr
            .as_ref()
            .map(|cap| {
                cap.entries
                    .iter()
                    .filter(|entry| !entry.stale_time.is_zero() && !gr.contains(&entry.afi_safi))
                    .map(|entry| (entry.afi_safi, entry.stale_time))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Check if ADD-PATH send is negotiated for a specific AFI/SAFI
    pub fn add_path_send_negotiated(&self, afi_safi: &AfiSafi) -> bool {
        self.add_path
            .as_ref()
            .map(|ap| {
                ap.entries
                    .iter()
                    .any(|(entry_afi_safi, mode)| entry_afi_safi == afi_safi && mode.can_send())
            })
            .unwrap_or(false)
    }

    /// Negotiated AFI/SAFIs. RFC 4760: if multiprotocol is not negotiated,
    /// IPv4 Unicast is assumed.
    pub fn afi_safis(&self) -> Vec<AfiSafi> {
        if self.multiprotocol.is_empty() {
            vec![AfiSafi::new(Afi::Ipv4, Safi::Unicast)]
        } else {
            self.multiprotocol.iter().copied().collect()
        }
    }

    /// Negotiated AFI/SAFIs as a mask.
    fn afi_safi_mask(&self) -> AfiSafiMask {
        self.afi_safis()
            .iter()
            .fold(AfiSafiMask::NONE, |mask, afi_safi| mask.with(afi_safi))
    }

    /// MessageFormat for parsing incoming UPDATEs from this peer.
    /// Includes ADD-PATH for all AFI/SAFIs where receive is negotiated.
    pub fn receive_format(&self, session_type: Option<SessionType>) -> MessageFormat {
        let mut add_path = AfiSafiMask::NONE;
        if let Some(ap) = &self.add_path {
            for (afi_safi, mode) in &ap.entries {
                if mode.can_receive() {
                    add_path = add_path.with(afi_safi);
                }
            }
        }
        MessageFormat {
            use_4byte_asn: self.supports_four_octet_asn(),
            add_path,
            afi_safis: self.afi_safi_mask(),
            is_ebgp: session_type == Some(SessionType::Ebgp),
            enhanced_rr: self.enhanced_route_refresh,
            extended_next_hop: self.extended_next_hop_mask(),
        }
    }

    /// Build MessageFormat for encoding outgoing messages to this peer.
    /// Includes ADD-PATH for all AFI/SAFIs where send is negotiated.
    pub fn send_format(&self, session_type: Option<SessionType>) -> MessageFormat {
        let mut add_path = AfiSafiMask::NONE;
        if let Some(ap) = &self.add_path {
            for (afi_safi, mode) in &ap.entries {
                if mode.can_send() {
                    add_path = add_path.with(afi_safi);
                }
            }
        }
        MessageFormat {
            use_4byte_asn: self.supports_four_octet_asn(),
            add_path,
            afi_safis: self.afi_safi_mask(),
            is_ebgp: session_type == Some(SessionType::Ebgp),
            enhanced_rr: self.enhanced_route_refresh,
            extended_next_hop: self.extended_next_hop_mask(),
        }
    }

    /// Check if ADD-PATH receive is negotiated for a specific AFI/SAFI
    pub fn add_path_receive_negotiated(&self, afi_safi: &AfiSafi) -> bool {
        self.add_path
            .as_ref()
            .map(|ap| {
                ap.entries
                    .iter()
                    .any(|(entry_afi_safi, mode)| entry_afi_safi == afi_safi && mode.can_receive())
            })
            .unwrap_or(false)
    }

    /// Check if ADD-PATH receive is negotiated for any AFI/SAFI
    pub fn add_path_receive(&self) -> bool {
        self.add_path
            .as_ref()
            .map(|ap| ap.entries.iter().any(|(_, mode)| mode.can_receive()))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::mp::{Afi, Safi};
    use crate::bgp::wire::msg_open_types::GracefulRestartFamily;
    use crate::conf::bgp::RestartTime;

    #[test]
    fn test_negotiate_capabilities() {
        let ipv4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv6 = AfiSafi::new(Afi::Ipv6, Safi::Unicast);
        let add_path = |entries: Vec<(AfiSafi, AddPathMode)>| Some(AddPathCapability { entries });
        let graceful_restart = Some(GracefulRestartCapability {
            restart_state: false,
            restart_time: RestartTime::default(),
            families: vec![GracefulRestartFamily {
                afi_safi: ipv4,
                forwarding_preserved: false,
            }],
        });
        let caps = |multiprotocol: Vec<AfiSafi>, add_path| PeerCapabilities {
            multiprotocol: multiprotocol.into_iter().collect(),
            route_refresh: true,
            enhanced_route_refresh: true,
            four_octet_asn: Asn::new(65001),
            add_path,
            ..Default::default()
        };
        let peer = PeerCapabilities {
            graceful_restart: graceful_restart.clone(),
            ..caps(
                vec![ipv4, ipv6],
                add_path(vec![
                    (ipv4, AddPathMode::Receive),
                    (ipv6, AddPathMode::Both),
                ]),
            )
        };

        // (name, local, expected)
        let cases = [
            (
                "bare OPEN: implied IPv4 Unicast and the peer's GR",
                PeerCapabilities::default(),
                PeerCapabilities {
                    multiprotocol: [ipv4].into_iter().collect(),
                    graceful_restart: graceful_restart.clone(),
                    ..Default::default()
                },
            ),
            (
                "both advertise",
                caps(vec![ipv4], add_path(vec![(ipv4, AddPathMode::Both)])),
                PeerCapabilities {
                    graceful_restart: graceful_restart.clone(),
                    // ipv6 ADD-PATH is dropped: we did not advertise it
                    ..caps(vec![ipv4], add_path(vec![(ipv4, AddPathMode::Send)]))
                },
            ),
            (
                "no ADD-PATH on our side",
                caps(vec![ipv4, ipv6], None),
                PeerCapabilities {
                    graceful_restart: graceful_restart.clone(),
                    ..caps(vec![ipv4, ipv6], None)
                },
            ),
        ];
        for (name, local, expected) in cases {
            assert_eq!(
                PeerCapabilities::negotiate(&local, &peer),
                expected,
                "{name}"
            );
        }
    }
}
