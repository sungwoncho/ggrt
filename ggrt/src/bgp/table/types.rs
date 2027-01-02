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

use crate::bgp::table::path::Path;
use crate::bgp::wire::evpn_nlri::EvpnNlri;
use crate::bgp::wire::ls_nlri::LsNlri;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::bgp::wire::msg::MessageFormat;
use crate::bgp::wire::msg_update::UpdateMessage;
use crate::bgp::wire::msg_update_types::Nlri;
use crate::bgp::wire::msg_update_types::PathId;
use crate::bgp::wire::rd::RouteDistinguisher;
use crate::conf::bgp::Asn;
use crate::net::IpNetwork;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

/// Identifies a route across all address families.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RouteKey {
    Prefix(IpNetwork),
    LinkState(Box<LsNlri>),
    /// An EVPN route key: the fields other than those in `EvpnAttrs`
    /// (RFC 7432 Section 7, RFC 9136 Section 3.1).
    Evpn(Box<EvpnNlri>),
}

impl RouteKey {
    pub fn afi_safi(&self) -> AfiSafi {
        match self {
            RouteKey::Prefix(IpNetwork::V4(_)) => AfiSafi::new(Afi::Ipv4, Safi::Unicast),
            RouteKey::Prefix(IpNetwork::V6(_)) => AfiSafi::new(Afi::Ipv6, Safi::Unicast),
            RouteKey::LinkState(nlri) => AfiSafi::new(Afi::LinkState, nlri.safi()),
            RouteKey::Evpn(_) => AfiSafi::new(Afi::L2vpn, Safi::Evpn),
        }
    }

    /// Route Distinguisher of an EVPN or BGP-LS-VPN route.
    pub fn rd(&self) -> Option<RouteDistinguisher> {
        match self {
            RouteKey::Prefix(_) => None,
            RouteKey::LinkState(nlri) => nlri.route_distinguisher,
            RouteKey::Evpn(nlri) => Some(nlri.rd),
        }
    }
}

/// A route key and the path ID on the wire. Without ADD-PATH the path ID is None,
/// and the key stands for every path of the route.
pub type PathKey = (RouteKey, Option<PathId>);

/// A pending route announcement or withdrawal awaiting flush to server.
#[derive(Debug, Clone)]
pub enum PendingRoute {
    Announce(RoutePath),
    Withdraw(PathKey),
}

impl PendingRoute {
    pub fn route_key(&self) -> RouteKey {
        match self {
            PendingRoute::Announce(route_path) => route_path.key.clone(),
            PendingRoute::Withdraw((key, _)) => key.clone(),
        }
    }

    /// Split a slice into separate announced and withdrawn lists.
    pub fn split(routes: &[PendingRoute]) -> (Vec<RoutePath>, Vec<PathKey>) {
        let mut announced = Vec::new();
        let mut withdrawn = Vec::new();
        for route in routes {
            match route {
                PendingRoute::Announce(route_path) => announced.push(route_path.clone()),
                PendingRoute::Withdraw(withdrawal) => withdrawn.push(withdrawal.clone()),
            }
        }
        (announced, withdrawn)
    }
}

/// UPDATEs withdrawing `withdrawn`, one or more per family, each of at
/// most MAX_MESSAGE_SIZE octets.
pub fn withdrawal_updates(withdrawn: &[PathKey], format: MessageFormat) -> Vec<UpdateMessage> {
    let mut ip = Vec::new();
    let mut ls = Vec::new();
    let mut ls_vpn = Vec::new();
    let mut evpn = Vec::new();
    for (key, path_id) in withdrawn {
        match key {
            RouteKey::Prefix(prefix) => ip.push(Nlri {
                prefix: *prefix,
                path_id: *path_id,
            }),
            RouteKey::LinkState(nlri) if nlri.is_vpn() => ls_vpn.push((**nlri).clone()),
            RouteKey::LinkState(nlri) => ls.push((**nlri).clone()),
            RouteKey::Evpn(nlri) => evpn.push((**nlri).clone()),
        }
    }
    let ls_family = AfiSafi::new(Afi::LinkState, Safi::LinkState);
    let ls_vpn_family = AfiSafi::new(Afi::LinkState, Safi::LinkStateVpn);
    let mut updates = UpdateMessage::new_withdraws(ip, format);
    updates.extend(UpdateMessage::new_ls_withdraws(ls, ls_family, format));
    updates.extend(UpdateMessage::new_ls_withdraws(
        ls_vpn,
        ls_vpn_family,
        format,
    ));
    updates.extend(UpdateMessage::new_evpn_withdraws(evpn, format));
    updates
}

/// A single route with a single path, used for propagation and wire encoding.
/// Carries any address family via RouteKey (IP prefix, BGP-LS NLRI, etc.).
#[derive(Debug, Clone)]
pub struct RoutePath {
    pub key: RouteKey,
    pub path: Arc<Path>,
}

impl RoutePath {
    /// Create a new RoutePath, wrapping the path in an Arc
    pub fn new(key: RouteKey, path: Path) -> Self {
        Self {
            key,
            path: Arc::new(path),
        }
    }
}

/// Type of BGP session based on AS relationship
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionType {
    /// External BGP session (different AS)
    Ebgp,
    /// Internal BGP session (same AS)
    Ibgp,
}

impl SessionType {
    /// The session between our AS and the peer's.
    pub fn new(local_asn: Asn, peer_asn: Asn) -> Self {
        if local_asn == peer_asn {
            SessionType::Ibgp
        } else {
            SessionType::Ebgp
        }
    }
}

/// Source of a route
#[derive(Debug, Clone, PartialEq, Eq, Hash, Copy)]
pub enum RouteSource {
    /// Route learned from an EBGP peer (external AS)
    /// Contains peer IP, peer's BGP Router ID, and whether the peer is multihop
    Ebgp {
        peer_ip: IpAddr,
        bgp_id: Ipv4Addr,
        multihop: bool,
    },
    /// Route learned from an IBGP peer (same AS)
    /// Contains peer IP, peer's BGP Router ID, and whether the peer is an RR
    /// client and multihop
    Ibgp {
        peer_ip: IpAddr,
        bgp_id: Ipv4Addr,
        rr_client: bool,
        multihop: bool,
    },
    /// Route originated locally by this router
    Local,
}

impl RouteSource {
    /// Create a RouteSource based on BGP session type
    /// rr_client: For iBGP sessions, whether the peer is configured as an RR client
    /// multihop: Whether the peer may be several hops away
    pub fn from_session(
        session_type: SessionType,
        peer_ip: IpAddr,
        bgp_id: Ipv4Addr,
        rr_client: bool,
        multihop: bool,
    ) -> Self {
        match session_type {
            SessionType::Ebgp => RouteSource::Ebgp {
                peer_ip,
                bgp_id,
                multihop,
            },
            SessionType::Ibgp => RouteSource::Ibgp {
                peer_ip,
                bgp_id,
                rr_client,
                multihop,
            },
        }
    }

    /// Whether the peer may be several hops away. False for local routes.
    pub fn is_multihop(&self) -> bool {
        match self {
            RouteSource::Ebgp { multihop, .. } | RouteSource::Ibgp { multihop, .. } => *multihop,
            RouteSource::Local => false,
        }
    }

    /// Check if route was learned from an RR client (only meaningful for iBGP routes)
    pub fn is_rr_client(&self) -> bool {
        matches!(
            self,
            RouteSource::Ibgp {
                rr_client: true,
                ..
            }
        )
    }

    /// Check if this route was learned via iBGP
    pub fn is_ibgp(&self) -> bool {
        matches!(self, RouteSource::Ibgp { .. })
    }

    /// Check if this route was learned via eBGP
    pub fn is_ebgp(&self) -> bool {
        matches!(self, RouteSource::Ebgp { .. })
    }

    /// Check if this route was originated locally
    pub fn is_local(&self) -> bool {
        matches!(self, RouteSource::Local)
    }

    /// Get the peer's BGP Router ID (for ORIGINATOR_ID)
    pub fn bgp_id(&self) -> Option<Ipv4Addr> {
        match self {
            RouteSource::Ebgp { bgp_id, .. } | RouteSource::Ibgp { bgp_id, .. } => Some(*bgp_id),
            RouteSource::Local => None,
        }
    }

    /// Get the peer IP address
    pub fn peer_ip(&self) -> Option<IpAddr> {
        match self {
            RouteSource::Ebgp { peer_ip, .. } | RouteSource::Ibgp { peer_ip, .. } => Some(*peer_ip),
            RouteSource::Local => None,
        }
    }
}

/// Represents a route with one or more paths
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq))]
pub struct Route {
    pub key: RouteKey,
    pub paths: Vec<Arc<Path>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::{ebgp_source, ibgp_source};

    #[test]
    fn test_route_source_from_session() {
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let bgp_id1 = Ipv4Addr::new(1, 1, 1, 1);
        let bgp_id2 = Ipv4Addr::new(2, 2, 2, 2);
        assert_eq!(
            RouteSource::from_session(SessionType::Ebgp, ip1, bgp_id1, false, false),
            RouteSource::Ebgp {
                peer_ip: ip1,
                bgp_id: bgp_id1,
                multihop: false
            }
        );
        assert_eq!(
            RouteSource::from_session(SessionType::Ibgp, ip2, bgp_id2, true, true),
            RouteSource::Ibgp {
                peer_ip: ip2,
                bgp_id: bgp_id2,
                rr_client: true,
                multihop: true
            }
        );
        assert_eq!(
            RouteSource::from_session(SessionType::Ibgp, ip2, bgp_id2, false, true),
            RouteSource::Ibgp {
                peer_ip: ip2,
                bgp_id: bgp_id2,
                rr_client: false,
                multihop: true
            }
        );
    }

    #[test]
    fn test_is_ibgp() {
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        assert!(ibgp_source(ip1, bgp_id).is_ibgp());
        assert!(!ebgp_source(ip2, bgp_id).is_ibgp());
        assert!(!RouteSource::Local.is_ibgp());
    }

    #[test]
    fn test_is_ebgp() {
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        assert!(ebgp_source(ip1, bgp_id).is_ebgp());
        assert!(!ibgp_source(ip2, bgp_id).is_ebgp());
        assert!(!RouteSource::Local.is_ebgp());
    }

    #[test]
    fn test_is_local() {
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        assert!(RouteSource::Local.is_local());
        assert!(!ebgp_source(ip1, bgp_id).is_local());
        assert!(!ibgp_source(ip2, bgp_id).is_local());
    }

    #[test]
    fn test_bgp_id() {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        assert_eq!(ebgp_source(peer_ip, bgp_id).bgp_id(), Some(bgp_id));
        assert_eq!(ibgp_source(peer_ip, bgp_id).bgp_id(), Some(bgp_id));
        assert_eq!(RouteSource::Local.bgp_id(), None);
    }

    #[test]
    fn test_peer_ip() {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        assert_eq!(ebgp_source(peer_ip, bgp_id).peer_ip(), Some(peer_ip));
        assert_eq!(ibgp_source(peer_ip, bgp_id).peer_ip(), Some(peer_ip));
        assert_eq!(RouteSource::Local.peer_ip(), None);
    }

    #[test]
    fn test_is_multihop() {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        for session_type in [SessionType::Ebgp, SessionType::Ibgp] {
            for multihop in [false, true] {
                let source =
                    RouteSource::from_session(session_type, peer_ip, bgp_id, false, multihop);
                assert_eq!(source.is_multihop(), multihop, "{:?}", source);
            }
        }
        assert!(!RouteSource::Local.is_multihop());
    }

    #[test]
    fn test_is_rr_client() {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        assert!(RouteSource::Ibgp {
            peer_ip,
            bgp_id,
            rr_client: true,
            multihop: true
        }
        .is_rr_client());
        assert!(!ibgp_source(peer_ip, bgp_id).is_rr_client());
        assert!(!ebgp_source(peer_ip, bgp_id).is_rr_client());
        assert!(!RouteSource::Local.is_rr_client());
    }
}
