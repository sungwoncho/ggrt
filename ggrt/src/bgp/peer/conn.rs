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

use crate::bgp::log::warn;
use crate::bgp::wire::msg::read_bgp_message_bytes;
use crate::bgp::wire::msg_open::OpenMessage;
use crate::bgp::wire::utils::ParserError;
use std::collections::VecDeque;
use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// How long a NOTIFICATION waits for a peer that isn't reading.
const NOTIFICATION_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bytes of messages that wait for the peer task before we stop reading the
/// socket. A full Internet table fits.
const UNREAD_BYTES_MAX: usize = 64 * 1024 * 1024;

/// Messages the read task got from the socket.
pub(super) struct MessageReceiver {
    rx: mpsc::UnboundedReceiver<Result<Vec<u8>, ParserError>>,
    /// One permit per byte that may still be queued.
    free_bytes: Arc<Semaphore>,
}

impl MessageReceiver {
    /// The next message, or None once the read task has ended.
    pub(super) async fn recv(&mut self) -> Option<Result<Vec<u8>, ParserError>> {
        let msg = self.rx.recv().await?;
        if let Ok(bytes) = &msg {
            self.free_bytes.add_permits(bytes.len());
        }
        Some(msg)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rx.is_empty()
    }
}

/// A message for the write task.
enum Outgoing {
    Message(Vec<u8>),
    /// Drops the messages still queued and is written last.
    Notification(Vec<u8>),
}

/// A TCP connection to the peer. Its own tasks read and write the socket, so
/// the peer task never waits on it.
pub(super) struct PeerConn {
    /// Messages from the peer.
    pub(super) msg_rx: MessageReceiver,
    /// Messages to the peer.
    msg_tx: mpsc::UnboundedSender<Outgoing>,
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
    /// Creates a new PeerConn and spawns its read and write tasks. The peer
    /// task parses the messages, with the negotiated capabilities.
    pub(super) fn new(tx: OwnedWriteHalf, rx: OwnedReadHalf) -> Self {
        let (read_tx, msg_rx) = mpsc::unbounded_channel();
        let free_bytes = Arc::new(Semaphore::new(UNREAD_BYTES_MAX));
        let read_task = tokio::spawn(read_messages(rx, read_tx, free_bytes.clone()));

        let local_addr = tx.local_addr().ok();
        let remote_addr = tx.peer_addr().ok();
        let (msg_tx, outgoing) = mpsc::unbounded_channel();
        let write_task = tokio::spawn(write_messages(tx, remote_addr, outgoing));

        PeerConn {
            msg_rx: MessageReceiver {
                rx: msg_rx,
                free_bytes,
            },
            msg_tx,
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
            .send(Outgoing::Message(bytes))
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

/// Read messages from the socket until it fails or the connection is dropped.
/// Waits while `free_bytes` has no room for the message just read.
async fn read_messages(
    mut rx: OwnedReadHalf,
    read_tx: mpsc::UnboundedSender<Result<Vec<u8>, ParserError>>,
    free_bytes: Arc<Semaphore>,
) {
    loop {
        let msg = read_bgp_message_bytes(&mut rx).await;
        let failed = msg.is_err();
        if let Ok(bytes) = &msg {
            let Ok(permits) = free_bytes.acquire_many(bytes.len() as u32).await else {
                return;
            };
            // `MessageReceiver` gives them back.
            permits.forget();
        }
        if read_tx.send(msg).is_err() || failed {
            return;
        }
    }
}

/// Write `outgoing` to the socket in order until the connection is dropped. A
/// NOTIFICATION replaces the messages still queued and is written last.
async fn write_messages(
    mut tx: OwnedWriteHalf,
    remote_addr: Option<SocketAddr>,
    mut outgoing: mpsc::UnboundedReceiver<Outgoing>,
) {
    let mut queue = VecDeque::new();
    loop {
        let bytes = match queue.pop_front() {
            Some(bytes) => bytes,
            None => match outgoing.recv().await {
                Some(Outgoing::Message(bytes)) => bytes,
                Some(Outgoing::Notification(bytes)) => {
                    let _ = timeout(NOTIFICATION_WRITE_TIMEOUT, tx.write_all(&bytes)).await;
                    return;
                }
                None => return,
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
                    break None;
                }
                msg = outgoing.recv() => match msg {
                    Some(Outgoing::Message(bytes)) => queue.push_back(bytes),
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
    use crate::bgp::wire::msg::BGP_HEADER_SIZE_BYTES;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::yield_now;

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

    #[tokio::test]
    async fn test_stops_reading_when_queue_full() {
        const MESSAGE_BYTES: usize = 4096;
        const FIT: usize = UNREAD_BYTES_MAX / MESSAGE_BYTES;
        const SENT: usize = FIT + 10;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut remote, _) = listener.accept().await.unwrap();
        let (rx, tx) = stream.into_split();
        let mut conn = PeerConn::new(tx, rx);

        // The read task checks only the header.
        let mut update = vec![0; MESSAGE_BYTES];
        update[..BGP_HEADER_SIZE_BYTES - 3].fill(0xff);
        update[16..18].copy_from_slice(&(MESSAGE_BYTES as u16).to_be_bytes());
        update[18] = 2;
        let writer = tokio::spawn(async move {
            for _ in 0..SENT {
                remote.write_all(&update).await.unwrap();
            }
            remote
        });

        timeout(Duration::from_secs(60), async {
            while conn.msg_rx.free_bytes.available_permits() > 0 {
                yield_now().await;
            }
        })
        .await
        .expect("queue did not fill up");
        assert_eq!(conn.msg_rx.rx.len(), FIT);

        // Taking messages makes room for the rest.
        for idx in 0..SENT {
            let msg = timeout(Duration::from_secs(60), conn.msg_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("message {idx} not read"));
            assert_eq!(msg.unwrap().unwrap().len(), MESSAGE_BYTES);
        }
        let _remote = writer.await.unwrap();
        assert!(conn.msg_rx.is_empty());
    }
}
