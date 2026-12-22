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

//! Large route work done a batch per server step, so peer updates and
//! management requests are served in between.

use super::BgpServer;
use crate::bgp::peer::PeerOp;
use crate::bgp::table::RouteKey;
use crate::bgp::wire::multiprotocol::AfiSafi;
use std::net::IpAddr;

/// Routes handled in one server step.
const JOB_BATCH: usize = 10_000;

pub(crate) enum ServerJob {
    /// Re-run import policy on the peer's Adj-RIB-In.
    Reimport {
        peer_ip: IpAddr,
        keys: Vec<RouteKey>,
        next: usize,
    },
    /// Send `start`, the Loc-RIB, then `done` to the peer's session.
    Resend {
        peer_ip: IpAddr,
        session: u64,
        afi_safi: AfiSafi,
        keys: Vec<RouteKey>,
        next: usize,
        start: Vec<PeerOp>,
        done: Vec<PeerOp>,
    },
}

impl BgpServer {
    /// Queue a re-import of every route the peer sent us.
    pub(crate) fn queue_reimport(&mut self, peer_ip: IpAddr) {
        let keys = self.rib.peer_keys(peer_ip, None);
        if !keys.is_empty() {
            self.jobs.push_back(ServerJob::Reimport {
                peer_ip,
                keys,
                next: 0,
            });
        }
    }

    /// Queue a resend of the family's Loc-RIB to the peer's current session,
    /// with `start` before it and `done` after it.
    pub(crate) fn queue_resend(
        &mut self,
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
        start: Vec<PeerOp>,
        done: Vec<PeerOp>,
    ) {
        let Some(session) = self
            .peers
            .get(&peer_ip)
            .and_then(|peer| peer.established_conn())
            .map(|conn| conn.session)
        else {
            return;
        };
        let keys = self
            .rib
            .loc()
            .routes(Some(afi_safi))
            .map(|dest| dest.key.clone())
            .collect();
        self.jobs.push_back(ServerJob::Resend {
            peer_ip,
            session,
            afi_safi,
            keys,
            next: 0,
            start,
            done,
        });
    }

    /// Run one batch of the first job.
    pub(crate) async fn run_job_step(&mut self) {
        let Some(mut job) = self.jobs.pop_front() else {
            return;
        };
        let finished = match &mut job {
            ServerJob::Reimport {
                peer_ip,
                keys,
                next,
            } => {
                let end = (*next + JOB_BATCH).min(keys.len());
                let delta = self.reapply_import_policy(*peer_ip, Some(&keys[*next..end]));
                if delta.has_changes() {
                    self.apply_delta(delta).await;
                }
                *next = end;
                end == keys.len()
            }
            ServerJob::Resend {
                peer_ip,
                session,
                afi_safi,
                keys,
                next,
                start,
                done,
            } => {
                let current = self
                    .peers
                    .get(peer_ip)
                    .and_then(|peer| peer.established_conn())
                    .map(|conn| conn.session);
                // A new session gets its own initial send.
                if current != Some(*session) {
                    return;
                }
                self.send_to_peer(*peer_ip, start);
                let end = (*next + JOB_BATCH).min(keys.len());
                self.resend_keys_to_peer(*peer_ip, *afi_safi, keys[*next..end].to_vec());
                *next = end;
                if end == keys.len() {
                    self.send_to_peer(*peer_ip, done);
                    true
                } else {
                    false
                }
            }
        };
        if !finished {
            self.jobs.push_front(job);
        }
    }

    /// Send and drain `ops` to the peer if its session is Established.
    fn send_to_peer(&self, peer_ip: IpAddr, ops: &mut Vec<PeerOp>) {
        if let Some(peer_tx) = self
            .peers
            .get(&peer_ip)
            .and_then(|peer| peer.established_peer_tx())
        {
            for op in ops.drain(..) {
                let _ = peer_tx.send(op);
            }
        }
    }
}
