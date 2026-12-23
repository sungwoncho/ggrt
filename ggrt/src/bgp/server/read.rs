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

//! Route listings. The client lists a table's keys, then reads the routes in
//! steps, so a large table or a slow client doesn't hold up peers' routes.

use super::handle::Error;
use super::peer_info::SessionId;
use super::{BgpServer, PeerInfo, Table};
use crate::bgp::table::{Destination, Route, RouteKey};
use crate::bgp::wire::mp::AfiSafi;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// Most routes read in one step.
const STEP_ROUTES: usize = 1000;

type Reply<T> = oneshot::Sender<Result<T, Error>>;

/// The keys in a table.
pub(crate) struct TableKeys {
    keys: Vec<RouteKey>,
    /// The session the table is of. None for the Loc-RIB, or if the peer
    /// isn't established.
    session_id: Option<SessionId>,
}

/// One step of a route listing.
pub(crate) enum ReadOp {
    /// The keys in `table`.
    ListKeys {
        table: Table,
        afi_safi: Option<AfiSafi>,
        response: Reply<TableKeys>,
    },
    /// The routes at `keys`. Leaves out keys no longer in the table. Fails if
    /// `session_id` is no longer the peer's session.
    ListRoutes {
        table: Table,
        session_id: Option<SessionId>,
        keys: Vec<RouteKey>,
        response: Reply<Vec<Route>>,
    },
}

/// Limits reads to half of the server's time while peers or other tasks wait
/// for the server.
#[derive(Default)]
pub(crate) struct ReadPacer {
    next: Option<Instant>,
}

impl ReadPacer {
    pub(super) fn is_due(&self) -> bool {
        self.next.is_none_or(|next| Instant::now() >= next)
    }

    fn record(&mut self, took: Duration) {
        self.next = Some(Instant::now() + took);
    }
}

/// A client's place in a route listing.
pub(super) struct RouteReader {
    read_op_tx: mpsc::Sender<ReadOp>,
    table: Table,
    session_id: Option<SessionId>,
    /// Keys left to read.
    keys: Vec<RouteKey>,
}

impl RouteReader {
    pub(super) async fn open(
        read_op_tx: mpsc::Sender<ReadOp>,
        table: Table,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Self, Error> {
        let TableKeys { keys, session_id } = read(&read_op_tx, |response| ReadOp::ListKeys {
            table,
            afi_safi,
            response,
        })
        .await?;
        Ok(Self {
            read_op_tx,
            table,
            session_id,
            keys,
        })
    }

    /// The next routes. None at the end of the table.
    pub(super) async fn next_step(&mut self) -> Result<Option<Vec<Route>>, Error> {
        if self.keys.is_empty() {
            return Ok(None);
        }
        let rest = self.keys.len().saturating_sub(STEP_ROUTES);
        let keys = self.keys.split_off(rest);
        let (table, session_id) = (self.table, self.session_id);
        read(&self.read_op_tx, |response| ReadOp::ListRoutes {
            table,
            session_id,
            keys,
            response,
        })
        .await
        .map(Some)
    }
}

async fn read<T>(
    read_op_tx: &mpsc::Sender<ReadOp>,
    op: impl FnOnce(Reply<T>) -> ReadOp,
) -> Result<T, Error> {
    let (tx, rx) = oneshot::channel();
    read_op_tx.send(op(tx)).await.map_err(|_| Error::Stopped)?;
    rx.await.map_err(|_| Error::Stopped)?
}

impl BgpServer {
    pub(super) fn handle_read_op(&mut self, op: ReadOp) {
        let started = Instant::now();
        match op {
            // The client is gone
            ReadOp::ListKeys { response, .. } if response.is_closed() => return,
            ReadOp::ListRoutes { response, .. } if response.is_closed() => return,
            ReadOp::ListKeys {
                table,
                afi_safi,
                response,
            } => {
                let _ = response.send(self.list_keys(table, afi_safi));
            }
            ReadOp::ListRoutes {
                table,
                session_id,
                keys,
                response,
            } => {
                let _ = response.send(self.list_routes(table, session_id, &keys));
            }
        }
        self.read_pacer.record(started.elapsed());
    }

    /// Whether the server may take a read op now.
    pub(super) fn can_read(&self) -> bool {
        !self.has_events_waiting() || self.read_pacer.is_due()
    }

    /// The peer's current session, for a table of a peer.
    fn table_session_id(&self, table: Table) -> Result<Option<SessionId>, Error> {
        match table {
            Table::Loc => Ok(None),
            Table::AdjIn(peer_ip) | Table::AdjOut(peer_ip) => self
                .peers
                .get(&peer_ip)
                .map(PeerInfo::session_id)
                .ok_or(Error::PeerNotFound(peer_ip)),
        }
    }

    fn list_keys(&self, table: Table, afi_safi: Option<AfiSafi>) -> Result<TableKeys, Error> {
        let session_id = self.table_session_id(table)?;
        let keys = match table {
            Table::Loc => self.rib.loc().keys(afi_safi),
            Table::AdjIn(peer_ip) if session_id.is_none() => {
                return Err(Error::PeerNotEstablished(peer_ip));
            }
            Table::AdjIn(peer_ip) => self.rib.adj_in(peer_ip).keys(afi_safi),
            Table::AdjOut(peer_ip) => match self.rib.adj_out(peer_ip) {
                Some(sent) => sent.keys(afi_safi),
                None => vec![],
            },
        };
        Ok(TableKeys { keys, session_id })
    }

    fn list_routes(
        &self,
        table: Table,
        session_id: Option<SessionId>,
        keys: &[RouteKey],
    ) -> Result<Vec<Route>, Error> {
        let same_session = self.table_session_id(table)? == session_id;
        Ok(match table {
            Table::AdjIn(peer_ip) | Table::AdjOut(peer_ip) if !same_session => {
                return Err(Error::PeerNotEstablished(peer_ip));
            }
            Table::Loc => {
                let loc_rib = self.rib.loc();
                keys.iter()
                    .filter_map(|key| loc_rib.get(key))
                    .map(Destination::to_route)
                    .collect()
            }
            Table::AdjIn(peer_ip) => {
                let adj_in = self.rib.adj_in(peer_ip);
                keys.iter().filter_map(|key| adj_in.get(key)).collect()
            }
            Table::AdjOut(peer_ip) => match self.rib.adj_out(peer_ip) {
                Some(sent) => keys.iter().filter_map(|key| sent.get(key)).collect(),
                None => vec![],
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::BgpState;
    use crate::bgp::rpki::manager::RpkiEvent;
    use crate::bgp::rpki::vrp::RpkiValidation;
    use crate::bgp::server::ops::ServerOp;
    use crate::bgp::server::ops_peer::{PeerEventBody, PeerEventSender};
    use crate::bgp::server::test_helpers::{announce, make_established, peer_ip, peer_task_id};
    use crate::bgp::table::PathAttrs;
    use crate::bgp::test_helpers::create_test_path;
    use crate::bgp::wire::msg_update::NextHopAddr;
    use crate::conf::bgp::{Asn, BgpConfig};
    use crate::krib::KribEvent;
    use crate::net::{IpNetwork, Ipv4Net};
    use std::collections::HashSet;
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::join;
    use tokio::task::yield_now;
    use tokio_stream::StreamExt;

    type ServerChange = fn(&mut BgpServer);

    fn route_key(index: usize) -> RouteKey {
        RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::from(0x1400_0000 + ((index as u32) << 8)),
            prefix_length: 24,
        }))
    }

    fn add_route(server: &mut BgpServer, index: usize) {
        let attrs = PathAttrs::local(NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        server
            .rib
            .add_local_route(route_key(index), attrs, |_, _| RpkiValidation::NotFound)
            .unwrap();
    }

    fn server_with_routes(routes: usize) -> BgpServer {
        let config = BgpConfig::new(Asn::new(65000).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        let mut server = BgpServer::from_config(config).unwrap();
        for index in 0..routes {
            add_route(&mut server, index);
        }
        server
    }

    /// Run `call` while the server handles one read op.
    async fn with_one_op<T>(server: &mut BgpServer, call: impl Future<Output = T>) -> T {
        let serve_one = async {
            let op = server.read_ops.rx.recv().await.unwrap();
            server.handle_read_op(op);
        };
        join!(call, serve_one).0
    }

    #[tokio::test]
    async fn test_listing_steps() {
        let mut server = server_with_routes(2 * STEP_ROUTES + 500);
        let open = RouteReader::open(server.read_ops.tx.clone(), Table::Loc, None);
        let mut reader = with_one_op(&mut server, open).await.unwrap();

        let first = with_one_op(&mut server, reader.next_step()).await;
        let mut listed: Vec<RouteKey> = first
            .unwrap()
            .unwrap()
            .into_iter()
            .map(|route| route.key)
            .collect();
        assert_eq!(listed.len(), STEP_ROUTES);

        // A route removed between steps is left out, and so is a new one
        let removed = reader.keys[0].clone();
        server.rib.remove_local_route(&removed);
        add_route(&mut server, 9999);

        for want in [STEP_ROUTES, 499] {
            let step = with_one_op(&mut server, reader.next_step()).await;
            let step = step.unwrap().unwrap();
            assert_eq!(step.len(), want);
            listed.extend(step.into_iter().map(|route| route.key));
        }
        assert!(reader.next_step().await.unwrap().is_none());

        let want: HashSet<RouteKey> = (0..2 * STEP_ROUTES + 500)
            .map(route_key)
            .filter(|key| *key != removed)
            .collect();
        assert_eq!(listed.len(), want.len());
        assert_eq!(listed.into_iter().collect::<HashSet<_>>(), want);
    }

    #[tokio::test]
    async fn test_stream_reads_as_client_takes() {
        let mut server = server_with_routes(3 * STEP_ROUTES);
        let bgp = server.handle();
        let open = bgp.routes_stream(Table::Loc, None);
        let mut stream = with_one_op(&mut server, open).await.unwrap();

        // The second step is read only once the client takes the first
        let op = server.read_ops.rx.recv().await.unwrap();
        server.handle_read_op(op);
        stream.next().await.unwrap().unwrap();
        for _ in 0..100 {
            yield_now().await;
        }
        assert!(server.read_ops.rx.try_recv().is_err());
        for _ in 1..STEP_ROUTES {
            stream.next().await.unwrap().unwrap();
        }
        let op = server.read_ops.rx.recv().await.unwrap();

        // The rest isn't read once the client is gone
        drop(stream);
        server.handle_read_op(op);
        for _ in 0..100 {
            yield_now().await;
        }
        assert!(server.read_ops.rx.try_recv().is_err());
    }

    /// A listing fails once the session it started on is over.
    #[tokio::test]
    async fn test_listing_loses_peer() {
        let not_established = Error::PeerNotEstablished(peer_ip());
        let cases: [(&str, ServerChange, Error); 4] = [
            (
                "session down",
                |server| server.peers.get_mut(&peer_ip()).unwrap().conn.reset(),
                not_established.clone(),
            ),
            (
                "next session",
                |server| {
                    let conn = &mut server.peers.get_mut(&peer_ip()).unwrap().conn;
                    conn.session_num = conn.session_num.next();
                },
                not_established.clone(),
            ),
            (
                "peer removed",
                |server| drop(server.peers.remove(&peer_ip())),
                Error::PeerNotFound(peer_ip()),
            ),
            (
                "peer removed and added again",
                |server| server.peers.get_mut(&peer_ip()).unwrap().task_id.num += 1,
                not_established,
            ),
        ];
        for (name, lose_peer, expected) in cases {
            for table in [Table::AdjIn(peer_ip()), Table::AdjOut(peer_ip())] {
                let (mut server, _dir, _peer_op_rx) = make_established();
                server
                    .handle_peer_update(peer_ip(), vec![announce("10.1.0.0/24")])
                    .await;
                let (_, sent) = server.rib.export_tables(peer_ip());
                let path = create_test_path(peer_ip(), Ipv4Addr::new(10, 0, 0, 1));
                sent.insert_path(route_key(0), &path);
                let bgp = server.handle();
                let open = bgp.routes_stream(table, None);
                let mut stream = with_one_op(&mut server, open).await.unwrap();

                lose_peer(&mut server);
                let listed = with_one_op(&mut server, stream.next()).await.unwrap();
                assert_eq!(listed.unwrap_err(), expected, "{name}, {table:?}");
                assert!(stream.next().await.is_none(), "{name}, {table:?}");
            }
        }
    }

    #[tokio::test]
    async fn test_can_read() {
        let an_hour = Duration::from_secs(3600);
        let mut server = server_with_routes(0);
        server.read_pacer.record(an_hour);
        assert!(server.can_read(), "nothing else waits");

        let waiting: [(&str, ServerChange); 4] = [
            ("peer event", |server| {
                let (task_id, peer_event_tx) = (peer_task_id(), server.peer_events.tx.clone());
                PeerEventSender::new(task_id, peer_event_tx).send(PeerEventBody::SessionStopped);
            }),
            ("RPKI event", |server| {
                let (added, removed) = (vec![], vec![]);
                let event = RpkiEvent::VrpUpdate { added, removed };
                server.rpki_events.tx.send(event).unwrap();
            }),
            ("server op", |server| {
                let (response, _) = oneshot::channel();
                let op = ServerOp::GetBmpStatistics { response };
                server.server_ops.tx.send(op).unwrap();
            }),
            ("krib event", |server| {
                let (krib_event_tx, krib_event_rx) = mpsc::unbounded_channel();
                server.krib.krib_event_rx = krib_event_rx;
                let event = KribEvent::IfacesChanged(vec![]);
                krib_event_tx.send(event).unwrap();
            }),
        ];
        for (name, send) in waiting {
            let mut server = server_with_routes(0);
            send(&mut server);
            assert!(server.can_read(), "{name}: first read");
            server.read_pacer.record(an_hour);
            assert!(!server.can_read(), "{name}: right after a read");
            server.read_pacer.record(Duration::ZERO);
            assert!(server.can_read(), "{name}: once due");
        }
    }

    #[tokio::test]
    async fn test_list_keys() {
        let (mut server, _dir, _peer_op_rx) = make_established();
        server
            .handle_peer_update(peer_ip(), vec![announce("10.1.0.0/24")])
            .await;
        let unknown: IpAddr = "10.0.0.9".parse().unwrap();

        // (session state, table, number of keys)
        let cases = [
            (BgpState::Established, Table::AdjIn(peer_ip()), Ok(1)),
            (BgpState::Established, Table::AdjOut(peer_ip()), Ok(0)),
            (
                BgpState::Established,
                Table::AdjIn(unknown),
                Err(Error::PeerNotFound(unknown)),
            ),
            (
                BgpState::Established,
                Table::AdjOut(unknown),
                Err(Error::PeerNotFound(unknown)),
            ),
            (
                BgpState::Idle,
                Table::AdjIn(peer_ip()),
                Err(Error::PeerNotEstablished(peer_ip())),
            ),
            (BgpState::Idle, Table::AdjOut(peer_ip()), Ok(0)),
        ];
        for (state, table, expected) in cases {
            server.peers.get_mut(&peer_ip()).unwrap().conn.state = state;
            let count = server
                .list_keys(table, None)
                .map(|listed| listed.keys.len());
            assert_eq!(count, expected, "{state:?} {table:?}");
        }
    }
}
