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

//! Best routes on their way to the kernel. Peers get them once they are
//! written (RFC 4271 Section 9.1.3).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::mem;

use tokio::sync::mpsc;

use crate::bgp::peer::{PeerOp, SessionNum};
use crate::bgp::table::RouteKey;
use crate::bgp::wire::mp::AfiSafi;
use crate::krib::{KribChange, KribClient, UpdateId, WrittenRoute};
use crate::net::IpNetwork;

/// A route not written yet.
struct PendingInstall {
    /// The last update that set the route.
    update_id: UpdateId,
    /// The update it has waited since.
    since: UpdateId,
}

/// A peer whose End-of-RIB waits for the routes pending when it established.
struct EorWait {
    /// The last update before it established.
    update_id: UpdateId,
    peer_op_tx: mpsc::UnboundedSender<PeerOp>,
    session_num: SessionNum,
    afi_safis: Vec<AfiSafi>,
}

#[derive(Default)]
pub(crate) struct PendingInstalls {
    last_update_id: UpdateId,
    routes: HashMap<IpNetwork, PendingInstall>,
    /// How many pending routes have waited since each update.
    waiting_since: BTreeMap<UpdateId, usize>,
    eor_waits: Vec<EorWait>,
}

impl PendingInstalls {
    /// Whether the route waits for its write.
    pub(super) fn contains(&self, key: &RouteKey) -> bool {
        match key {
            RouteKey::Prefix(prefix) => self.routes.contains_key(prefix),
            _ => false,
        }
    }

    /// Sends changes to krib. Routes they set wait for their write, if krib
    /// installs routes.
    pub(super) fn send(&mut self, krib: &KribClient, changes: Vec<KribChange>) {
        self.last_update_id = self.last_update_id.next();
        if krib.installs_routes() && krib.is_connected() {
            for change in &changes {
                match change {
                    KribChange::Set(route) => self.insert(route.prefix),
                    KribChange::Remove(_, prefix) => self.remove(prefix),
                }
            }
        }
        krib.update(self.last_update_id, changes);
    }

    fn insert(&mut self, prefix: IpNetwork) {
        let update_id = self.last_update_id;
        let install = self.routes.entry(prefix).or_insert_with(|| {
            *self.waiting_since.entry(update_id).or_default() += 1;
            PendingInstall {
                update_id,
                since: update_id,
            }
        });
        install.update_id = update_id;
    }

    fn remove(&mut self, prefix: &IpNetwork) {
        let Some(install) = self.routes.remove(prefix) else {
            return;
        };
        if let Entry::Occupied(mut count) = self.waiting_since.entry(install.since) {
            *count.get_mut() -= 1;
            if *count.get() == 0 {
                count.remove();
            }
        }
    }

    /// Queues End-of-RIB for a peer that was just sent the Loc-RIB. It goes
    /// out once the routes pending now were sent too (RFC 4724 Section 4).
    pub(super) fn queue_eor(
        &mut self,
        peer_op_tx: mpsc::UnboundedSender<PeerOp>,
        session_num: SessionNum,
        afi_safis: Vec<AfiSafi>,
    ) {
        self.eor_waits.push(EorWait {
            update_id: self.last_update_id,
            peer_op_tx,
            session_num,
            afi_safis,
        });
        self.send_due_eors();
    }

    /// Tells peers whose routes were all sent to send End-of-RIB.
    pub(super) fn send_due_eors(&mut self) {
        let oldest = self.waiting_since.keys().next().copied();
        self.eor_waits.retain(|wait| {
            if oldest.is_some_and(|since| since <= wait.update_id) {
                return true;
            }
            for afi_safi in &wait.afi_safis {
                let _ = wait.peer_op_tx.send(PeerOp::SendEndOfRib {
                    session_num: wait.session_num,
                    afi_safi: *afi_safi,
                });
            }
            false
        });
    }

    /// Ends the wait of written routes, and returns them. One set again since
    /// keeps waiting.
    pub(super) fn finish(&mut self, written: Vec<WrittenRoute>) -> Vec<RouteKey> {
        let mut finished = Vec::new();
        for WrittenRoute { prefix, update_id } in written {
            let install = self.routes.get(&prefix);
            if install.is_some_and(|install| install.update_id == update_id) {
                self.remove(&prefix);
                finished.push(RouteKey::Prefix(prefix));
            }
        }
        finished
    }

    /// Ends the wait of every route, and returns them.
    pub(super) fn finish_all(&mut self) -> Vec<RouteKey> {
        self.waiting_since.clear();
        let routes = mem::take(&mut self.routes);
        routes.into_keys().map(RouteKey::Prefix).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::mp::{Afi, Safi};
    use crate::krib::{self, MemoryKernel, ProtocolRoute, RouteInstall, RouteProtocol};
    use crate::telemetry::Telemetry;

    fn net(prefix: &str) -> IpNetwork {
        prefix.parse().unwrap()
    }

    fn set(prefix: &str) -> KribChange {
        KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: net(prefix),
            nhs: BTreeMap::new(),
        })
    }

    fn written(prefix: &str, update_id: u64) -> WrittenRoute {
        WrittenRoute {
            prefix: net(prefix),
            update_id: UpdateId(update_id),
        }
    }

    /// A krib that installs routes.
    async fn start_krib() -> KribClient {
        let route_install = RouteInstall::On {
            metric: 20,
            retain_fib: false,
            fib_sync_interval: None,
        };
        krib::start(MemoryKernel::new(), route_install, Telemetry::default())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_pending_installs() {
        let (first, second) = ("10.0.0.0/24", "10.0.1.0/24");
        let key = |prefix| RouteKey::Prefix(net(prefix));
        let krib = start_krib().await;
        let mut installs = PendingInstalls::default();

        installs.send(&krib, vec![set(first), set(second)]);
        installs.send(&krib, vec![set(first)]);
        // The first route was set again, so its earlier write doesn't count.
        let done = installs.finish(vec![written(first, 1), written(second, 1)]);
        assert_eq!(done, vec![key(second)]);
        assert!(installs.contains(&key(first)));
        assert_eq!(installs.finish(vec![written(first, 2)]), vec![key(first)]);

        // A removed route doesn't wait.
        installs.send(&krib, vec![set(first), set(second)]);
        installs.send(
            &krib,
            vec![KribChange::Remove(RouteProtocol::Bgp, net(first))],
        );
        assert!(!installs.contains(&key(first)));

        // Nothing waits once krib has stopped, which ends its events.
        let mut krib_event_rx = krib.watch();
        krib.shutdown().await;
        while krib_event_rx.recv().await.is_some() {}
        assert_eq!(installs.finish_all(), vec![key(second)]);
        installs.send(&krib, vec![set(first)]);
        assert!(!installs.contains(&key(first)));
    }

    #[tokio::test]
    async fn test_eor_waits_for_pending_routes() {
        let (first, second) = ("10.0.0.0/24", "10.0.1.0/24");
        let remove = |prefix| vec![KribChange::Remove(RouteProtocol::Bgp, net(prefix))];
        let krib = start_krib().await;
        let mut installs = PendingInstalls::default();
        let (peer_op_tx, mut peer_op_rx) = mpsc::unbounded_channel();
        let ipv4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let mut eor_sent = |installs: &mut PendingInstalls| {
            installs.send_due_eors();
            matches!(
                peer_op_rx.try_recv(),
                Ok(PeerOp::SendEndOfRib {
                    session_num: SessionNum(1),
                    ..
                })
            )
        };

        // Nothing pending: at once.
        installs.queue_eor(peer_op_tx.clone(), SessionNum(1), vec![ipv4]);
        assert!(eor_sent(&mut installs));

        // Setting the route again doesn't end its wait. A route that came
        // later doesn't count.
        installs.send(&krib, vec![set(first)]);
        installs.queue_eor(peer_op_tx.clone(), SessionNum(1), vec![ipv4]);
        installs.send(&krib, vec![set(first), set(second)]);
        installs.finish(vec![written(first, 1)]);
        assert!(!eor_sent(&mut installs));
        installs.finish(vec![written(first, 2)]);
        assert!(eor_sent(&mut installs));

        // A removed route doesn't count either.
        installs.queue_eor(peer_op_tx.clone(), SessionNum(1), vec![ipv4]);
        assert!(!eor_sent(&mut installs));
        installs.send(&krib, remove(second));
        assert!(eor_sent(&mut installs));

        // Nor does any once krib has stopped.
        installs.send(&krib, vec![set(first)]);
        installs.queue_eor(peer_op_tx, SessionNum(1), vec![ipv4]);
        assert!(!eor_sent(&mut installs));
        installs.finish_all();
        assert!(eor_sent(&mut installs));
    }
}
