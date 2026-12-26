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

//! Messages waiting for a peer's socket. Routes are kept as routes and encoded
//! when written, so a newer change to a queued route replaces it.

use super::outgoing::AnnouncementBatch;
use crate::bgp::table::{split_withdrawals, Path, RouteKey, Withdrawal};
use crate::bgp::wire::msg::{Message, MessageFormat, MessageType, BGP_HEADER_SIZE_BYTES};
use crate::bgp::wire::msg_update::UpdateMessage;
use crate::bgp::wire::msg_update_types::PathId;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// A route as sent to the peer: family, key and path ID on the wire.
type OutKey = (AfiSafi, RouteKey, Option<PathId>);

#[derive(Debug)]
enum RouteChange {
    Announce { afi_safi: AfiSafi, path: Arc<Path> },
    Withdraw,
}

/// Announcements sharing one path, or withdrawals, for one peer session.
#[derive(Debug)]
pub struct QueuedRoutes {
    change: RouteChange,
    format: MessageFormat,
    keys: Vec<OutKey>,
    /// Keys replaced by a newer change.
    removed: HashSet<OutKey>,
}

impl QueuedRoutes {
    pub fn announce(batch: AnnouncementBatch, format: MessageFormat) -> Self {
        let path_id = batch.path.path_id_for(&format.add_path, &batch.afi_safi);
        let afi_safi = batch.afi_safi;
        QueuedRoutes {
            keys: batch
                .keys
                .into_iter()
                .map(|key| (afi_safi, key, path_id))
                .collect(),
            change: RouteChange::Announce {
                afi_safi,
                path: batch.path,
            },
            format,
            removed: HashSet::new(),
        }
    }

    pub fn withdraw(withdrawn: Vec<Withdrawal>, format: MessageFormat) -> Self {
        QueuedRoutes {
            keys: withdrawn
                .into_iter()
                .map(|(key, path_id)| (key.afi_safi(), key, path_id))
                .collect(),
            change: RouteChange::Withdraw,
            format,
            removed: HashSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.keys.len() - self.removed.len()
    }

    fn live_keys(&self) -> impl Iterator<Item = &OutKey> {
        self.keys.iter().filter(|key| !self.removed.contains(*key))
    }

    fn remove(&mut self, key: OutKey) {
        self.removed.insert(key);
        if self.removed.len() * 2 > self.keys.len() {
            let removed = mem::take(&mut self.removed);
            self.keys.retain(|key| !removed.contains(key));
        }
    }

    /// The UPDATEs for the routes left, each at most MAX_MESSAGE_SIZE.
    pub fn encode(self) -> Vec<Vec<u8>> {
        let format = self.format;
        let live: Vec<OutKey> = self.live_keys().cloned().collect();
        let updates = match self.change {
            RouteChange::Announce { afi_safi, path } => AnnouncementBatch {
                afi_safi,
                path,
                keys: live.into_iter().map(|(_, key, _)| key).collect(),
            }
            .to_updates(format),
            RouteChange::Withdraw => {
                let withdrawn: Vec<Withdrawal> = live
                    .into_iter()
                    .map(|(_, key, path_id)| (key, path_id))
                    .collect();
                let (ip, ls, ls_vpn) = split_withdrawals(&withdrawn);
                UpdateMessage::new_withdraws(ip, format)
                    .into_iter()
                    .chain(UpdateMessage::new_ls_withdraws(
                        ls,
                        AfiSafi::new(Afi::LinkState, Safi::LinkState),
                        format,
                    ))
                    .chain(UpdateMessage::new_ls_withdraws(
                        ls_vpn,
                        AfiSafi::new(Afi::LinkState, Safi::LinkStateVpn),
                        format,
                    ))
                    .collect()
            }
        };
        updates.iter().map(UpdateMessage::serialize).collect()
    }
}

enum Entry {
    Message(Vec<u8>),
    /// Routes, and the peer's count of UPDATEs written.
    Routes(QueuedRoutes, Arc<AtomicU64>),
}

/// Messages in the order queued. A route queued again replaces its earlier
/// change, unless a message other than KEEPALIVE was queued in between.
#[derive(Default)]
pub(super) struct OutQueue {
    entries: BTreeMap<u64, Entry>,
    next_seq: u64,
    /// Routes that can still be replaced, by the entry holding them.
    replaceable: HashMap<OutKey, u64>,
}

impl OutQueue {
    pub fn push_message(&mut self, bytes: Vec<u8>) {
        // End-of-RIB and BoRR/EoRR mark which routes came before them.
        let msg_type = bytes.get(BGP_HEADER_SIZE_BYTES - 1).copied();
        if msg_type != Some(MessageType::Keepalive.as_u8()) {
            self.replaceable.clear();
        }
        self.push(Entry::Message(bytes));
    }

    pub fn push_routes(&mut self, routes: QueuedRoutes, written: Arc<AtomicU64>) {
        let seq = self.next_seq;
        for key in routes.live_keys() {
            let Some(older) = self.replaceable.insert(key.clone(), seq) else {
                continue;
            };
            if let Some(Entry::Routes(queued, _)) = self.entries.get_mut(&older) {
                queued.remove(key.clone());
                if queued.keys.is_empty() {
                    self.entries.remove(&older);
                }
            }
        }
        self.push(Entry::Routes(routes, written));
    }

    fn push(&mut self, entry: Entry) {
        self.entries.insert(self.next_seq, entry);
        self.next_seq += 1;
    }

    /// The next entry's messages.
    pub fn pop(&mut self) -> Option<Vec<Vec<u8>>> {
        let (seq, entry) = self.entries.pop_first()?;
        match entry {
            Entry::Message(bytes) => Some(vec![bytes]),
            Entry::Routes(routes, written) => {
                for key in routes.live_keys() {
                    if self.replaceable.get(key) == Some(&seq) {
                        self.replaceable.remove(key);
                    }
                }
                let updates = routes.encode();
                written.fetch_add(updates.len() as u64, Ordering::Relaxed);
                Some(updates)
            }
        }
    }

    #[cfg(test)]
    fn routes_queued(&self) -> usize {
        self.entries
            .values()
            .map(|entry| match entry {
                Entry::Routes(routes, _) => routes.len(),
                Entry::Message(_) => 0,
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::table::{PathAttrs, RouteSource};
    use crate::bgp::wire::msg_keepalive::KeepaliveMessage;
    use crate::bgp::wire::msg_update::{AsPathSegment, AsPathSegmentType, NextHopAddr, Origin};
    use crate::bgp::wire::DEFAULT_FORMAT;
    use crate::net::{IpNetwork, Ipv4Net};
    use std::net::Ipv4Addr;
    use std::ops::Range;
    use thin_vec::{thin_vec, ThinVec};

    /// The `idx`th /24 from 10.0.0.0.
    fn network(idx: u32) -> IpNetwork {
        IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::from(0x0a00_0000 + (idx << 8)),
            prefix_length: 24,
        })
    }

    fn prefix(idx: u32) -> RouteKey {
        RouteKey::Prefix(network(idx))
    }

    fn path(as_path_len: usize) -> Arc<Path> {
        Arc::new(Path::new(PathAttrs {
            origin: Origin::IGP,
            as_path: thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![65001; as_path_len],
            }],
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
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
            ls_attr: None,
            tunnel_encap: None,
            partial_attrs: ThinVec::new(),
        }))
    }

    fn announce(as_path_len: usize, prefixes: Range<u32>) -> QueuedRoutes {
        QueuedRoutes::announce(
            AnnouncementBatch {
                afi_safi: AfiSafi::new(Afi::Ipv4, Safi::Unicast),
                path: path(as_path_len),
                keys: prefixes.map(prefix).collect(),
            },
            DEFAULT_FORMAT,
        )
    }

    fn withdraw(prefixes: Range<u32>) -> QueuedRoutes {
        QueuedRoutes::withdraw(
            prefixes.map(|idx| (prefix(idx), None)).collect(),
            DEFAULT_FORMAT,
        )
    }

    /// Each prefix written, with its AS_PATH length or 0 for a withdrawal, in
    /// the order written. An UPDATE without routes is "End-of-RIB".
    fn drain(queue: &mut OutQueue) -> Vec<Written> {
        let mut written = Vec::new();
        while let Some(messages) = queue.pop() {
            for bytes in messages {
                if bytes[BGP_HEADER_SIZE_BYTES - 1] == MessageType::Keepalive.as_u8() {
                    written.push(("KEEPALIVE".to_string(), 0));
                    continue;
                }
                let update = UpdateMessage::from_bytes(
                    bytes[BGP_HEADER_SIZE_BYTES..].to_vec(),
                    DEFAULT_FORMAT,
                    &[],
                )
                .unwrap();
                if update.is_eor() {
                    written.push(("End-of-RIB".to_string(), 0));
                }
                for nlri in update.withdrawn_routes() {
                    written.push((nlri.prefix.to_string(), 0));
                }
                let as_path_len = update
                    .as_path()
                    .map_or(0, |segments| segments[0].asn_list.len());
                for nlri in update.nlri_list() {
                    written.push((nlri.prefix.to_string(), as_path_len));
                }
            }
        }
        written
    }

    /// A prefix and its AS_PATH length (0 for a withdrawal), or a message name.
    type Written = (String, usize);

    enum Push {
        Routes(QueuedRoutes),
        EndOfRib,
        Keepalive,
    }

    #[test]
    fn test_out_queue_replaces_queued_routes() {
        use Push::{EndOfRib, Keepalive, Routes};
        let route = |idx: u32, as_path_len| (network(idx).to_string(), as_path_len);
        let message = |name: &str| (name.to_string(), 0);
        let tests: Vec<(&str, Vec<Push>, Vec<Written>, usize)> = vec![
            (
                "a newer announcement replaces the queued one",
                vec![Routes(announce(1, 0..3)), Routes(announce(2, 1..2))],
                vec![route(0, 1), route(2, 1), route(1, 2)],
                3,
            ),
            (
                "a withdrawal replaces the queued announcement",
                vec![Routes(announce(1, 0..2)), Routes(withdraw(0..1))],
                vec![route(1, 1), route(0, 0)],
                2,
            ),
            (
                "an announcement replaces the queued withdrawal",
                vec![Routes(withdraw(0..2)), Routes(announce(3, 1..2))],
                vec![route(0, 0), route(1, 3)],
                2,
            ),
            (
                "a fully replaced entry is dropped",
                vec![
                    Routes(announce(1, 0..2)),
                    Routes(announce(2, 0..2)),
                    Routes(announce(3, 0..2)),
                ],
                vec![route(0, 3), route(1, 3)],
                2,
            ),
            (
                "a KEEPALIVE in between doesn't keep the older change",
                vec![
                    Routes(announce(1, 0..1)),
                    Keepalive,
                    Routes(announce(2, 0..1)),
                ],
                vec![message("KEEPALIVE"), route(0, 2)],
                1,
            ),
            (
                "routes before End-of-RIB stay before it",
                vec![
                    Routes(announce(1, 0..2)),
                    EndOfRib,
                    Routes(announce(2, 0..1)),
                ],
                vec![route(0, 1), route(1, 1), message("End-of-RIB"), route(0, 2)],
                3,
            ),
        ];

        for (name, pushes, expected, queued) in tests {
            let mut queue = OutQueue::default();
            let written = Arc::new(AtomicU64::new(0));
            for push in pushes {
                match push {
                    Routes(routes) => queue.push_routes(routes, written.clone()),
                    EndOfRib => queue.push_message(
                        UpdateMessage::new_eor(Afi::Ipv4, Safi::Unicast, DEFAULT_FORMAT)
                            .serialize(),
                    ),
                    Keepalive => queue.push_message(KeepaliveMessage {}.serialize()),
                }
            }
            assert_eq!(queue.routes_queued(), queued, "{name}: queued");
            assert_eq!(drain(&mut queue), expected, "{name}");
            assert!(queue.replaceable.is_empty(), "{name}: index left");
        }
    }

    #[test]
    fn test_out_queue_bounded_by_routes() {
        let mut queue = OutQueue::default();
        let written = Arc::new(AtomicU64::new(0));
        for round in 0..100 {
            queue.push_routes(announce(1 + round % 2, 0..1000), written.clone());
        }
        assert_eq!(queue.entries.len(), 1);
        assert_eq!(queue.routes_queued(), 1000);
        assert_eq!(queue.replaceable.len(), 1000);
        let updates = queue.pop().unwrap();
        assert_eq!(written.load(Ordering::Relaxed), updates.len() as u64);
        assert!(queue.pop().is_none());
    }
}
