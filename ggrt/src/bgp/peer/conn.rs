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

//! A TCP connection to the peer, with its read and write tasks.

use super::out_queue::{msg_type, OutEntry, OutQueue, QueuedRoutes};
use crate::bgp::log::warn;
use crate::bgp::wire::msg::MessageType;
use crate::bgp::wire::msg_open::OpenMessage;
use crate::bgp::wire::utils::ParserError;
use std::collections::VecDeque;
use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// How long a NOTIFICATION waits for a peer that isn't reading.
const NOTIFICATION_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// A message for the write task.
enum Outgoing {
    Queued(OutEntry),
    /// Drops the messages still queued and is written last.
    Notification(Vec<u8>),
}

/// What the write task did.
pub(super) enum WriteEvent {
    /// An UPDATE was written to the socket, End-of-RIB included.
    UpdateWritten,
}

/// A TCP connection to the peer. Its own tasks read and write the socket, so
/// the peer task never waits on it.
pub(super) struct PeerConn {
    /// Messages from the peer.
    pub(super) msg_rx: mpsc::Receiver<Result<Vec<u8>, ParserError>>,
    /// Messages to the peer.
    msg_tx: mpsc::UnboundedSender<Outgoing>,
    pub(super) write_event_rx: mpsc::UnboundedReceiver<WriteEvent>,
    pub(super) local_addr: Option<SocketAddr>,
    pub(super) remote_addr: Option<SocketAddr>,
    /// OPEN we sent on this connection.
    pub(super) sent_open: Option<OpenMessage>,
    read_task: JoinHandle<()>,
    /// Ends once the last message is written.
    pub(super) write_task: Option<JoinHandle<()>>,
}

/// The write task ends with the connection, unless it is writing a
/// NOTIFICATION.
impl Drop for PeerConn {
    fn drop(&mut self) {
        self.read_task.abort();
    }
}

impl PeerConn {
    /// Creates a new PeerConn and spawns its read and write tasks
    ///
    /// The read task runs `read_bgp_message_bytes` in a loop, sending raw bytes to a channel.
    /// This ensures the read operation cannot be cancelled mid-execution by tokio::select!,
    /// preventing TCP stream desynchronization.
    /// The Peer task will parse these bytes using negotiated capabilities.
    pub(super) fn new(tx: OwnedWriteHalf, mut rx: OwnedReadHalf) -> Self {
        use crate::bgp::wire::msg::read_bgp_message_bytes;

        let (read_tx, msg_rx) = mpsc::channel(16);

        let read_task = tokio::spawn(async move {
            loop {
                match read_bgp_message_bytes(&mut rx).await {
                    Ok(bytes) => {
                        if read_tx.send(Ok(bytes)).await.is_err() {
                            // Receiver dropped, exit cleanly
                            break;
                        }
                    }
                    Err(e) => {
                        // Send error and exit - connection will be torn down
                        let _ = read_tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });

        let local_addr = tx.local_addr().ok();
        let remote_addr = tx.peer_addr().ok();
        let (msg_tx, outgoing) = mpsc::unbounded_channel();
        let (write_event_tx, write_event_rx) = mpsc::unbounded_channel();
        let write_task = tokio::spawn(write_messages(tx, remote_addr, outgoing, write_event_tx));

        PeerConn {
            msg_rx,
            msg_tx,
            write_event_rx,
            local_addr,
            remote_addr,
            sent_open: None,
            read_task,
            write_task: Some(write_task),
        }
    }

    /// Queue a message for the write task.
    pub(super) fn write(&self, bytes: Vec<u8>) -> Result<(), Error> {
        self.msg_tx
            .send(Outgoing::Queued(OutEntry::Message(bytes)))
            .map_err(|_| Error::new(ErrorKind::BrokenPipe, "write task ended"))
    }

    /// Queue routes for the write task. A newer change to a queued route
    /// replaces it.
    pub(super) fn write_routes(&self, routes: QueuedRoutes) -> Result<(), Error> {
        self.msg_tx
            .send(Outgoing::Queued(OutEntry::Routes(routes)))
            .map_err(|_| Error::new(ErrorKind::BrokenPipe, "write task ended"))
    }

    /// Send a NOTIFICATION. The messages still queued are dropped, and it is
    /// written even after the connection is dropped.
    pub(super) fn write_notification(&self, bytes: Vec<u8>) -> Result<(), Error> {
        self.msg_tx
            .send(Outgoing::Notification(bytes))
            .map_err(|_| Error::new(ErrorKind::BrokenPipe, "write task ended"))
    }
}

/// Write `outgoing` to the socket in order until the connection is dropped. A
/// NOTIFICATION replaces the messages still queued and is written last.
async fn write_messages(
    mut tx: OwnedWriteHalf,
    remote_addr: Option<SocketAddr>,
    mut outgoing: mpsc::UnboundedReceiver<Outgoing>,
    write_event_tx: mpsc::UnboundedSender<WriteEvent>,
) {
    let mut queue = OutQueue::default();
    // Messages of the queue entry being written.
    let mut encoded = VecDeque::new();
    loop {
        let bytes = match encoded.pop_front() {
            Some(bytes) => bytes,
            None => match queue.pop() {
                Some(messages) => {
                    encoded = messages.into();
                    continue;
                }
                None => match outgoing.recv().await {
                    Some(Outgoing::Queued(entry)) => {
                        queue.push(entry);
                        continue;
                    }
                    Some(Outgoing::Notification(bytes)) => {
                        let _ = timeout(NOTIFICATION_WRITE_TIMEOUT, tx.write_all(&bytes)).await;
                        return;
                    }
                    None => return,
                },
            },
        };

        // Keep taking messages while this one is written.
        let write = tx.write_all(&bytes);
        tokio::pin!(write);
        let notification = loop {
            tokio::select! {
                written = &mut write => {
                    if let Err(e) = written {
                        warn!(?remote_addr, error = %e, "failed to write to peer");
                        return;
                    }
                    if msg_type(&bytes) == Some(MessageType::Update.as_u8()) {
                        let _ = write_event_tx.send(WriteEvent::UpdateWritten);
                    }
                    break None;
                }
                msg = outgoing.recv() => match msg {
                    Some(Outgoing::Queued(entry)) => queue.push(entry),
                    Some(Outgoing::Notification(bytes)) => break Some(bytes),
                    None => return,
                },
            }
        };

        // Finish this message, then the NOTIFICATION.
        if let Some(notification) = notification {
            let start = Instant::now();
            if let Ok(Ok(())) = timeout(NOTIFICATION_WRITE_TIMEOUT, &mut write).await {
                let left = NOTIFICATION_WRITE_TIMEOUT.saturating_sub(start.elapsed());
                let _ = timeout(left, tx.write_all(&notification)).await;
            }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn test_drop_after_write() {
        // (name, message, NOTIFICATION, which the remote must read last)
        let cases = [
            ("notification", None, b"bye"),
            ("message, then notification", Some(b"hello"), b"bye"),
        ];
        for (name, msg, notification) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stream = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut remote, _) = listener.accept().await.unwrap();
            let (rx, tx) = stream.into_split();
            let conn = PeerConn::new(tx, rx);

            if let Some(msg) = msg {
                conn.write(msg.to_vec()).unwrap();
            }
            conn.write_notification(notification.to_vec()).unwrap();
            drop(conn);

            let mut received = Vec::new();
            remote.read_to_end(&mut received).await.unwrap();
            assert!(received.ends_with(notification), "{name}: {received:?}");
        }
    }
}
