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
use super::{BgpServer, Table};
use crate::bgp::table::{Route, RouteKey};
use crate::bgp::wire::multiprotocol::AfiSafi;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// Most routes read in one step.
const STEP_ROUTES: usize = 1000;

type Reply<T> = oneshot::Sender<Result<T, Error>>;

/// One step of a route listing.
pub(crate) enum ReadOp {
    /// The keys in a table.
    Keys {
        table: Table,
        afi_safi: Option<AfiSafi>,
        response: Reply<Vec<RouteKey>>,
    },
    /// The routes at `keys`. Leaves out keys no longer in the table.
    Routes {
        table: Table,
        keys: Vec<RouteKey>,
        response: Reply<Vec<Route>>,
    },
}

/// Limits reads to half of the server's time while peers have work waiting.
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
    read_tx: mpsc::Sender<ReadOp>,
    table: Table,
    /// Keys left to read.
    keys: Vec<RouteKey>,
}

impl RouteReader {
    pub(super) async fn open(
        read_tx: mpsc::Sender<ReadOp>,
        table: Table,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Self, Error> {
        let keys = read(&read_tx, |response| ReadOp::Keys {
            table,
            afi_safi,
            response,
        })
        .await?;
        Ok(Self {
            read_tx,
            table,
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
        let table = self.table;
        read(&self.read_tx, |response| ReadOp::Routes {
            table,
            keys,
            response,
        })
        .await
        .map(Some)
    }
}

async fn read<T>(
    read_tx: &mpsc::Sender<ReadOp>,
    op: impl FnOnce(Reply<T>) -> ReadOp,
) -> Result<T, Error> {
    let (tx, rx) = oneshot::channel();
    read_tx.send(op(tx)).await.map_err(|_| Error::Stopped)?;
    rx.await.map_err(|_| Error::Stopped)?
}

impl BgpServer {
    pub(super) fn handle_read_op(&mut self, op: ReadOp) {
        let started = Instant::now();
        match op {
            // The client is gone
            ReadOp::Keys { response, .. } if response.is_closed() => return,
            ReadOp::Routes { response, .. } if response.is_closed() => return,
            ReadOp::Keys {
                table,
                afi_safi,
                response,
            } => {
                let _ = response.send(self.route_keys(table, afi_safi));
            }
            ReadOp::Routes {
                table,
                keys,
                response,
            } => {
                let _ = response.send(Ok(self.routes_at(table, &keys)));
            }
        }
        self.read_pacer.record(started.elapsed());
    }

    fn route_keys(&self, table: Table, afi_safi: Option<AfiSafi>) -> Result<Vec<RouteKey>, Error> {
        match table {
            Table::Loc => Ok(self.rib.loc().keys(afi_safi)),
            Table::AdjIn(peer_ip) => {
                let peer = self
                    .peers
                    .get(&peer_ip)
                    .ok_or(Error::PeerNotFound(peer_ip))?;
                if peer.established_conn().is_none() {
                    return Err(Error::PeerNotEstablished(peer_ip));
                }
                Ok(self.rib.adj_in(peer_ip).keys(afi_safi))
            }
            Table::AdjOut(peer_ip) => {
                if !self.peers.contains_key(&peer_ip) {
                    return Err(Error::PeerNotFound(peer_ip));
                }
                let adj_out = self.rib.adj_out(peer_ip);
                Ok(adj_out.map(|sent| sent.keys(afi_safi)).unwrap_or_default())
            }
        }
    }

    fn routes_at(&self, table: Table, keys: &[RouteKey]) -> Vec<Route> {
        match table {
            Table::Loc => {
                let loc_rib = self.rib.loc();
                keys.iter()
                    .filter_map(|key| loc_rib.get(key))
                    .map(|dest| Route {
                        key: dest.key.clone(),
                        paths: dest.accepted.clone(),
                    })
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::table::PathAttrs;
    use crate::bgp::wire::msg_update::NextHopAddr;
    use crate::conf::bgp::BgpConfig;
    use crate::net::{IpNetwork, Ipv4Net};
    use std::collections::HashSet;
    use std::future::Future;
    use std::net::Ipv4Addr;
    use tokio::join;
    use tokio::task::yield_now;
    use tokio_stream::StreamExt;

    fn route_key(index: usize) -> RouteKey {
        RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::from(0x1400_0000 + ((index as u32) << 8)),
            prefix_length: 24,
        }))
    }

    fn add_route(server: &mut BgpServer, index: usize) {
        let attrs = PathAttrs::local(NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        server.rib.add_local_route(route_key(index), attrs).unwrap();
    }

    fn server_with_routes(routes: usize) -> BgpServer {
        let config = BgpConfig::new(65000, Ipv4Addr::new(1, 1, 1, 1))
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
            let op = server.read_rx.recv().await.unwrap();
            server.handle_read_op(op);
        };
        join!(call, serve_one).0
    }

    #[tokio::test]
    async fn test_listing_steps() {
        let mut server = server_with_routes(2 * STEP_ROUTES + 500);
        let open = RouteReader::open(server.read_tx.clone(), Table::Loc, None);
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
        let op = server.read_rx.recv().await.unwrap();
        server.handle_read_op(op);
        stream.next().await.unwrap();
        for _ in 0..100 {
            yield_now().await;
        }
        assert!(server.read_rx.try_recv().is_err());
        for _ in 1..STEP_ROUTES {
            stream.next().await.unwrap();
        }
        let op = server.read_rx.recv().await.unwrap();

        // The rest isn't read once the client is gone
        drop(stream);
        server.handle_read_op(op);
        for _ in 0..100 {
            yield_now().await;
        }
        assert!(server.read_rx.try_recv().is_err());
    }

    #[test]
    fn test_read_pacer() {
        let mut pacer = ReadPacer::default();
        assert!(pacer.is_due());
        pacer.record(Duration::from_secs(3600));
        assert!(!pacer.is_due());
        pacer.record(Duration::ZERO);
        assert!(pacer.is_due());
    }
}
