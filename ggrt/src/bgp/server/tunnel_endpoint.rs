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

//! Tunnel egress endpoint check (RFC 9012 Section 3.1.1).

use super::BgpServer;
use crate::bgp::log::{debug, warn};
use crate::bgp::table::rib_loc::LocRib;
use crate::bgp::table::{Path, RouteDelta, RouteKey, RoutePath};
use crate::bgp::wire::tunnel_encap::{Tunnel, TunnelEncap, TunnelEndpoint};
use crate::conf::bgp::TunnelEndpointCheck;
use crate::net::prefix::PrefixMap;
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

/// Rounds of re-checks one Loc-RIB change may trigger. Tunnels whose
/// endpoints resolve through each other's routes can flip forever.
const MAX_RECHECK_ROUNDS: usize = 8;

/// A peer's endpoint check, with the Egress_AS of each endpoint of the
/// routes being imported.
pub(crate) struct EndpointCheck {
    check: TunnelEndpointCheck,
    local_asn: u32,
    egress_as: HashMap<(RouteKey, IpAddr), u32>,
}

impl EndpointCheck {
    /// Drop the tunnels whose endpoint fails the check. False when the
    /// attribute has no tunnel left: treat-as-withdraw (RFC 9012 Section 13).
    pub(crate) fn apply(&self, key: &RouteKey, path: &mut Path) -> bool {
        let Some(encap) = &path.attrs.tunnel_encap else {
            return true;
        };
        let route_as = path.origin_as().unwrap_or(self.local_asn);
        let kept: Vec<Tunnel> = encap
            .tunnels
            .iter()
            .filter(|tunnel| {
                let Some(endpoint) = endpoint_addr(tunnel) else {
                    return true;
                };
                let egress_as = self
                    .egress_as
                    .get(&(key.clone(), endpoint))
                    .copied()
                    .unwrap_or(self.local_asn);
                let valid = endpoint_valid(&self.check, route_as, egress_as);
                if !valid {
                    debug!(route_key = ?key, %endpoint, route_as, egress_as,
                           "tunnel endpoint not in the route's origin AS, dropping the tunnel per RFC 9012 Section 3.1.1");
                }
                valid
            })
            .cloned()
            .collect();
        if kept.len() == encap.tunnels.len() {
            return true;
        }
        if kept.is_empty() {
            warn!(route_key = ?key, "no tunnel endpoint passed the origin AS check, treat-as-withdraw per RFC 9012 Section 13");
            return false;
        }
        path.update_attrs(|attrs| {
            attrs.tunnel_encap = Some(Arc::new(TunnelEncap { tunnels: kept }));
        });
        true
    }
}

/// RFC 9012 Section 3.1.1: Egress_AS must be Route_AS, or in the permitted
/// set when one is configured. AS 0 (an AS_SET origin) matches nothing.
fn endpoint_valid(check: &TunnelEndpointCheck, route_as: u32, egress_as: u32) -> bool {
    match check {
        TunnelEndpointCheck::Off => true,
        TunnelEndpointCheck::OriginAs => egress_as != 0 && egress_as == route_as,
        TunnelEndpointCheck::PermittedAs(permitted) => {
            egress_as != 0 && permitted.contains(&egress_as)
        }
    }
}

/// The endpoint address of a tunnel of a type we decode.
fn endpoint_addr(tunnel: &Tunnel) -> Option<IpAddr> {
    match tunnel.info()?.endpoint? {
        TunnelEndpoint::Addr(addr) => Some(addr),
        _ => None,
    }
}

/// The endpoint addresses of the path's tunnels.
fn endpoints(path: &Path) -> impl Iterator<Item = IpAddr> + '_ {
    path.attrs
        .tunnel_encap
        .iter()
        .flat_map(|encap| encap.tunnels.iter().filter_map(endpoint_addr))
}

/// Origin AS of the longest-match Loc-RIB route to `endpoint`, other than
/// the route at `key` itself; our own AS when there is none.
fn egress_as(loc_rib: LocRib<'_>, key: &RouteKey, endpoint: IpAddr, local_asn: u32) -> u32 {
    loc_rib
        .covering(endpoint)
        .filter(|dest| dest.key != *key)
        .last()
        .and_then(|dest| dest.best())
        .and_then(|best| best.origin_as())
        .unwrap_or(local_asn)
}

/// Changed prefixes, to find the endpoints they cover.
#[derive(Default)]
struct ChangedPrefixes {
    ipv4: PrefixMap<Ipv4Net, ()>,
    ipv6: PrefixMap<Ipv6Net, ()>,
}

impl ChangedPrefixes {
    fn new(keys: &[RouteKey]) -> Self {
        let mut changed = Self::default();
        for key in keys {
            match key {
                RouteKey::Prefix(IpNetwork::V4(net)) => {
                    changed.ipv4.insert(*net, ());
                }
                RouteKey::Prefix(IpNetwork::V6(net)) => {
                    changed.ipv6.insert(*net, ());
                }
                _ => {}
            }
        }
        changed
    }

    fn covers(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(addr) => !self
                .ipv4
                .covering(&Ipv4Net {
                    addr,
                    prefix_length: 32,
                })
                .is_empty(),
            IpAddr::V6(addr) => !self
                .ipv6
                .covering(&Ipv6Net {
                    addr,
                    prefix_length: 128,
                })
                .is_empty(),
        }
    }
}

impl BgpServer {
    /// Whether the peer checks tunnel endpoints.
    pub(crate) fn checks_tunnel_endpoints(&self, peer_ip: IpAddr) -> bool {
        self.config
            .find_peer(peer_ip)
            .is_some_and(|peer| peer.tunnel_endpoint_check != TunnelEndpointCheck::Off)
    }

    /// The peer's endpoint check for `routes`, None when it is off. Records
    /// the routes' endpoints for re-checks.
    pub(crate) fn endpoint_check<'a>(
        &mut self,
        peer_ip: IpAddr,
        routes: impl Iterator<Item = &'a RoutePath>,
    ) -> Option<EndpointCheck> {
        let check = self
            .config
            .find_peer(peer_ip)?
            .tunnel_endpoint_check
            .clone();
        if check == TunnelEndpointCheck::Off {
            return None;
        }
        let local_asn = self.config.asn;
        let loc_rib = self.rib.loc();
        let mut egress = HashMap::new();
        for route in routes {
            for endpoint in endpoints(&route.path) {
                let origin = egress_as(loc_rib, &route.key, endpoint, local_asn);
                egress.insert((route.key.clone(), endpoint), origin);
                self.tunnel_endpoints
                    .entry(endpoint)
                    .or_default()
                    .insert(route.key.clone());
            }
        }
        Some(EndpointCheck {
            check,
            local_asn,
            egress_as: egress,
        })
    }

    /// Check again the tunnels whose endpoint's longest-match route changed
    /// in `delta` (RFC 9012 Section 3.1.1). Returns the changes that makes.
    pub(crate) fn recheck_tunnel_endpoints(&mut self, delta: &RouteDelta) -> RouteDelta {
        let mut total = RouteDelta::new();
        let mut changed = delta.best_changed.clone();
        for _ in 0..MAX_RECHECK_ROUNDS {
            if self.tunnel_endpoints.is_empty() || changed.is_empty() {
                return total;
            }
            let prefixes = ChangedPrefixes::new(&changed);
            let endpoints: Vec<IpAddr> = self
                .tunnel_endpoints
                .keys()
                .copied()
                .filter(|endpoint| prefixes.covers(*endpoint))
                .collect();
            // Re-importing records the endpoints that are still in use.
            let keys: HashSet<RouteKey> = endpoints
                .iter()
                .filter_map(|endpoint| self.tunnel_endpoints.remove(endpoint))
                .flatten()
                .collect();
            if keys.is_empty() {
                return total;
            }
            let keys: Vec<RouteKey> = keys.into_iter().collect();
            let peer_ips: Vec<IpAddr> = self
                .config
                .peers
                .iter()
                .filter(|peer| peer.tunnel_endpoint_check != TunnelEndpointCheck::Off)
                .filter_map(|peer| peer.ip())
                .collect();
            let mut round = RouteDelta::new();
            for peer_ip in peer_ips {
                round.extend(self.reapply_import_policy(peer_ip, Some(&keys)));
            }
            changed = round.best_changed.clone();
            total.extend(round);
        }
        if !changed.is_empty() {
            warn!(
                rounds = MAX_RECHECK_ROUNDS,
                "tunnel endpoint checks did not settle"
            );
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_endpoint_valid() {
        let cases = [
            ("off", TunnelEndpointCheck::Off, 65001, 65002, true),
            ("same AS", TunnelEndpointCheck::OriginAs, 65001, 65001, true),
            (
                "other AS",
                TunnelEndpointCheck::OriginAs,
                65001,
                65002,
                false,
            ),
            ("AS_SET origin", TunnelEndpointCheck::OriginAs, 0, 0, false),
            (
                "permitted",
                TunnelEndpointCheck::PermittedAs(vec![65002, 65003]),
                65001,
                65003,
                true,
            ),
            (
                "not permitted",
                TunnelEndpointCheck::PermittedAs(vec![65002]),
                65001,
                65001,
                false,
            ),
        ];
        for (name, check, route_as, egress_as, want) in cases {
            assert_eq!(endpoint_valid(&check, route_as, egress_as), want, "{name}");
        }
    }
}
