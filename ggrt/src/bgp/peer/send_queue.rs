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

use crate::bgp::wire::msg::{Message, MessageFormat, BGP_HEADER_SIZE_BYTES};
use crate::bgp::wire::msg_update::UpdateMessage;
use crate::bgp::wire::msg_update_types::Nlri;
use crate::bgp::wire::multiprotocol::AfiSafi;
use std::collections::HashSet;

/// A serialized message in the outbound queue.
#[derive(Debug)]
pub(super) enum QueuedMessage {
    Update(Vec<u8>),
    /// End-of-RIB advertises no destination, so it starts no MRAI window
    /// (RFC 4271 Section 9.2.1.1).
    EndOfRib(Vec<u8>),
    RouteRefresh(Vec<u8>),
}

/// Take each route out of the queued UPDATEs before the last one that
/// carries it, so it is sent once with its latest state
/// (RFC 4271 Section 9.2.1.1). Routes don't move past an End-of-RIB, a
/// ROUTE-REFRESH or an UPDATE that can't be decoded back to the same bytes.
pub(super) fn coalesce(queue: Vec<QueuedMessage>, format: MessageFormat) -> Vec<QueuedMessage> {
    let mut later: HashSet<(AfiSafi, Nlri)> = HashSet::new();
    let mut coalesced = Vec::with_capacity(queue.len());
    for msg in queue.into_iter().rev() {
        let QueuedMessage::Update(bytes) = msg else {
            later.clear();
            coalesced.push(msg);
            continue;
        };
        let Some(mut update) = decode_routes(&bytes, format) else {
            later.clear();
            coalesced.push(QueuedMessage::Update(bytes));
            continue;
        };
        let routes = update.ip_routes();
        if routes.iter().any(|route| later.contains(route)) {
            update.retain_ip_routes(|afi_safi, nlri| !later.contains(&(afi_safi, *nlri)));
            if !update.ip_routes().is_empty() {
                coalesced.push(QueuedMessage::Update(update.serialize()));
            }
        } else {
            coalesced.push(QueuedMessage::Update(bytes));
        }
        later.extend(routes);
    }
    coalesced.reverse();
    coalesced
}

/// Decode an UPDATE we built, if it has IP routes only and encodes back to
/// the same bytes.
fn decode_routes(bytes: &[u8], format: MessageFormat) -> Option<UpdateMessage> {
    let body = bytes.get(BGP_HEADER_SIZE_BYTES..)?;
    let update = UpdateMessage::from_bytes(body.to_vec(), format, &[]).ok()?;
    if update.ip_routes().is_empty() || update.has_ls_routes() || update.serialize() != bytes {
        return None;
    }
    Some(update)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::policy::test_helpers::create_path;
    use crate::bgp::table::{PathAttrs, RouteSource};
    use crate::bgp::wire::msg_route_refresh::RouteRefreshMessage;
    use crate::bgp::wire::msg_update::{AsPathSegment, AsPathSegmentType, NextHopAddr};
    use crate::bgp::wire::msg_update_types::make_nlri_list;
    use crate::bgp::wire::multiprotocol::{Afi, Safi};
    use crate::bgp::wire::DEFAULT_FORMAT;
    use crate::net::IpNetwork;
    use std::sync::Arc;

    #[derive(Clone, Copy)]
    enum Step {
        Announce(&'static [&'static str], u32),
        Withdraw(&'static [&'static str]),
        Eor,
        Refresh,
    }

    fn prefixes(list: &[&str]) -> Vec<IpNetwork> {
        list.iter().map(|prefix| prefix.parse().unwrap()).collect()
    }

    fn encode(step: Step, format: MessageFormat) -> Vec<u8> {
        match step {
            Step::Announce(list, asn) => {
                let mut path = create_path(RouteSource::Local);
                path.attrs = Arc::new(PathAttrs {
                    as_path: vec![AsPathSegment {
                        segment_type: AsPathSegmentType::AsSequence,
                        asn_list: vec![asn],
                    }],
                    next_hop: if list[0].contains(':') {
                        NextHopAddr::Ipv6("2001:db8::1".parse().unwrap())
                    } else {
                        NextHopAddr::Ipv4("10.0.0.1".parse().unwrap())
                    },
                    ..(*path.attrs).clone()
                });
                UpdateMessage::new(&path, prefixes(list), format).serialize()
            }
            Step::Withdraw(list) => {
                UpdateMessage::new_withdraw(make_nlri_list(&prefixes(list), None), format)
                    .serialize()
            }
            Step::Eor => UpdateMessage::new_eor(Afi::Ipv4, Safi::Unicast, format).serialize(),
            Step::Refresh => RouteRefreshMessage::new_eorr(Afi::Ipv4, Safi::Unicast).serialize(),
        }
    }

    fn to_queued(step: Step, format: MessageFormat) -> QueuedMessage {
        match step {
            Step::Refresh => QueuedMessage::RouteRefresh(encode(step, format)),
            Step::Eor => QueuedMessage::EndOfRib(encode(step, format)),
            _ => QueuedMessage::Update(encode(step, format)),
        }
    }

    #[test]
    fn test_coalesce_sends_latest_state() {
        use Step::*;
        let two_byte = MessageFormat {
            use_4byte_asn: false,
            ..DEFAULT_FORMAT
        };
        // (name, format, queued, sent)
        let tests: Vec<(&str, MessageFormat, Vec<Step>, Vec<Step>)> = vec![
            (
                "flap sends last state once",
                DEFAULT_FORMAT,
                vec![
                    Announce(&["10.0.0.0/24"], 1),
                    Withdraw(&["10.0.0.0/24"]),
                    Announce(&["10.0.0.0/24"], 2),
                ],
                vec![Announce(&["10.0.0.0/24"], 2)],
            ),
            (
                "only superseded routes taken out",
                DEFAULT_FORMAT,
                vec![
                    Announce(&["10.0.0.0/24", "10.0.1.0/24"], 1),
                    Withdraw(&["10.0.0.0/24", "2001:db8::/32"]),
                ],
                vec![
                    Announce(&["10.0.1.0/24"], 1),
                    Withdraw(&["10.0.0.0/24", "2001:db8::/32"]),
                ],
            ),
            (
                "IPv6 in MP_REACH and MP_UNREACH",
                DEFAULT_FORMAT,
                vec![
                    Withdraw(&["2001:db8::/32"]),
                    Announce(&["2001:db8::/32", "2001:db9::/32"], 1),
                    Withdraw(&["2001:db9::/32"]),
                ],
                vec![
                    Announce(&["2001:db8::/32"], 1),
                    Withdraw(&["2001:db9::/32"]),
                ],
            ),
            (
                "End-of-RIB not overtaken",
                DEFAULT_FORMAT,
                vec![
                    Announce(&["10.0.0.0/24"], 1),
                    Eor,
                    Withdraw(&["10.0.0.0/24"]),
                ],
                vec![
                    Announce(&["10.0.0.0/24"], 1),
                    Eor,
                    Withdraw(&["10.0.0.0/24"]),
                ],
            ),
            (
                "ROUTE-REFRESH not overtaken",
                DEFAULT_FORMAT,
                vec![
                    Withdraw(&["10.0.0.0/24"]),
                    Refresh,
                    Announce(&["10.0.0.0/24"], 1),
                    Withdraw(&["10.0.0.0/24"]),
                ],
                vec![
                    Withdraw(&["10.0.0.0/24"]),
                    Refresh,
                    Withdraw(&["10.0.0.0/24"]),
                ],
            ),
            (
                "2-byte peer with a 4-byte AS",
                two_byte,
                vec![
                    Announce(&["10.0.0.0/24"], 4_200_000_000),
                    Announce(&["10.0.0.0/24"], 4_200_000_001),
                ],
                vec![Announce(&["10.0.0.0/24"], 4_200_000_001)],
            ),
        ];

        for (name, format, queued, sent) in tests {
            let queue = queued
                .into_iter()
                .map(|step| to_queued(step, format))
                .collect();
            let actual: Vec<Vec<u8>> = coalesce(queue, format)
                .into_iter()
                .map(|msg| match msg {
                    QueuedMessage::Update(bytes)
                    | QueuedMessage::EndOfRib(bytes)
                    | QueuedMessage::RouteRefresh(bytes) => bytes,
                })
                .collect();
            let expected: Vec<Vec<u8>> =
                sent.into_iter().map(|step| encode(step, format)).collect();
            assert_eq!(actual, expected, "{name}");
        }
    }
}
