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

use super::msg::BmpMessage;
use crate::bgp::log::{error, info};
use std::cmp::min;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

/// Time allowed to open a connection to a collector.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Time a write may make no progress before we drop the connection.
const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_RECONNECT_DELAY: Duration = Duration::from_secs(1);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(30);

/// TCP client for sending BMP messages to external collectors
pub struct BmpTcpClient {
    addr: SocketAddr,
    conn: Option<TcpStream>,
    connect_timeout: Duration,
    write_stall_timeout: Duration,
    reconnect_delay: Duration,
    /// No connect attempt before this; messages are dropped meanwhile.
    retry_at: Option<Instant>,
    /// A write is in progress, or was cancelled partway through a message.
    writing: bool,
}

impl BmpTcpClient {
    pub fn new(addr: SocketAddr) -> Self {
        Self::with_timeouts(addr, CONNECT_TIMEOUT, WRITE_STALL_TIMEOUT)
    }

    fn with_timeouts(
        addr: SocketAddr,
        connect_timeout: Duration,
        write_stall_timeout: Duration,
    ) -> Self {
        Self {
            addr,
            conn: None,
            connect_timeout,
            write_stall_timeout,
            reconnect_delay: MIN_RECONNECT_DELAY,
            retry_at: None,
            writing: false,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[cfg(test)]
    pub(super) fn connected(stream: TcpStream, write_stall_timeout: Duration) -> Self {
        let addr = stream.peer_addr().unwrap();
        let mut client = Self::with_timeouts(addr, CONNECT_TIMEOUT, write_stall_timeout);
        client.conn = Some(stream);
        client
    }

    /// Connected, with no message partly written.
    fn is_ready(&self) -> bool {
        self.conn.is_some() && !self.writing
    }

    /// Drop the connection and wait before the next attempt, so queued
    /// messages are dropped instead of piling up behind retries.
    /// Backoff: 1s, 2s, 4s, 8s, 16s, 30s (max).
    fn back_off(&mut self) {
        self.reset();
        self.retry_at = Some(Instant::now() + self.reconnect_delay);
        self.reconnect_delay = min(self.reconnect_delay * 2, MAX_RECONNECT_DELAY);
    }

    /// Close the connection with a RST, discarding what the kernel still
    /// holds for the collector.
    fn reset(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _ = conn.set_zero_linger();
        }
        self.writing = false;
    }

    async fn ensure_connected(&mut self) -> bool {
        if self.conn.is_some() {
            return true;
        }
        if self.retry_at.is_some_and(|at| Instant::now() < at) {
            return false;
        }

        match timeout(self.connect_timeout, TcpStream::connect(self.addr)).await {
            Ok(Ok(stream)) => {
                info!(addr = %self.addr, "BMP: Connected to collector");
                self.conn = Some(stream);
                self.retry_at = None;
                self.reconnect_delay = MIN_RECONNECT_DELAY;
                true
            }
            Ok(Err(e)) => {
                error!(addr = %self.addr, error = %e, "BMP: Failed to connect to collector");
                self.back_off();
                false
            }
            Err(_) => {
                error!(addr = %self.addr, "BMP: Timed out connecting to collector");
                self.back_off();
                false
            }
        }
    }

    async fn send_raw(&mut self, data: &[u8]) -> SendOutcome {
        if self.writing {
            // A cancelled write left part of a message on this connection.
            self.reset();
        }
        if !self.ensure_connected().await {
            return SendOutcome::NotConnected;
        }
        let Some(conn) = &mut self.conn else {
            return SendOutcome::NotConnected;
        };

        self.writing = true;
        let mut written = 0;
        let failure = loop {
            if written == data.len() {
                break None;
            }
            match timeout(self.write_stall_timeout, conn.write(&data[written..])).await {
                Ok(Ok(0)) => break Some("connection closed".to_string()),
                Ok(Ok(n)) => written += n,
                Ok(Err(e)) => break Some(e.to_string()),
                Err(_) => break Some("collector stopped reading".to_string()),
            }
        };
        self.writing = false;

        let Some(reason) = failure else {
            return SendOutcome::Sent;
        };
        error!(addr = %self.addr, error = %reason, "BMP: Write failed");
        self.back_off();
        SendOutcome::WriteFailed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    Sent,
    NotConnected,
    /// A write failed and the connection was dropped.
    WriteFailed,
}

/// BMP message destinations (TCP collectors, SQLite, etc.)
pub enum BmpDestination {
    TcpClient(BmpTcpClient),
}

impl BmpDestination {
    /// Connected, with no message partly written.
    pub fn is_ready(&self) -> bool {
        match self {
            Self::TcpClient(client) => client.is_ready(),
        }
    }

    /// Close the connection at once, discarding unsent data.
    pub fn reset(&mut self) {
        match self {
            Self::TcpClient(client) => client.reset(),
        }
    }

    /// Send a single BMP message to the destination
    pub async fn send(&mut self, msg: &BmpMessage) -> SendOutcome {
        match self {
            Self::TcpClient(client) => {
                let data = msg.serialize();
                client.send_raw(&data).await
            }
        }
    }

    /// Send a batch of BMP messages to the destination
    pub async fn send_batch(&mut self, msgs: &[BmpMessage]) -> SendOutcome {
        // Serialize all messages into one buffer
        let mut buffer = Vec::new();
        for msg in msgs {
            buffer.extend_from_slice(&msg.serialize());
        }

        // Single write_all() syscall
        match self {
            Self::TcpClient(client) => client.send_raw(&buffer).await,
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use tokio::net::TcpSocket;

    /// A connected pair with small socket buffers. The second stream is the
    /// collector's end; it fills up as soon as the collector stops reading.
    pub(in crate::bgp::bmp) async fn small_buffer_pair() -> (TcpStream, TcpStream) {
        let listen = TcpSocket::new_v4().unwrap();
        listen.set_recv_buffer_size(4096).unwrap();
        listen.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listen.local_addr().unwrap();
        let listener = listen.listen(1).unwrap();
        let connect = TcpSocket::new_v4().unwrap();
        connect.set_send_buffer_size(4096).unwrap();
        let (ours, theirs) = tokio::join!(connect.connect(addr), listener.accept());
        (ours.unwrap(), theirs.unwrap().0)
    }

    #[tokio::test]
    async fn test_stalled_collector_dropped_then_backoff() {
        let (ours, _collector) = small_buffer_pair().await;
        let mut client = BmpTcpClient::connected(ours, Duration::from_millis(200));

        let outcome = timeout(Duration::from_secs(10), client.send_raw(&[0u8; 8 << 20]))
            .await
            .expect("stalled write must give up");
        assert_eq!(outcome, SendOutcome::WriteFailed);
        assert!(client.conn.is_none());

        // Within the backoff, messages are dropped without a connect attempt.
        let outcome = timeout(Duration::from_millis(100), client.send_raw(&[0u8; 16]))
            .await
            .expect("no connect attempt during backoff");
        assert_eq!(outcome, SendOutcome::NotConnected);
    }
}
