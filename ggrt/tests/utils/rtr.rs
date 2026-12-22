// Copyright 2026 bgpgg Authors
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

use ggrt::bgp::rpki::rtr::{
    CacheReset, CacheResponse, EndOfData, ErrorCode, ErrorReport, Ipv4Prefix, Ipv6Prefix, Message,
    ParseError, Serial, SerialNotify,
};
use ggrt::bgp::rpki::vrp::Vrp;
use ggrt::net::IpNetwork;
use russh::keys::ssh_key::{self, rand_core::OsRng};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, Msg, Session};
use russh::{Channel, ChannelId, ChannelStream};
use std::collections::HashMap;
use std::future::pending;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

/// Core RTR cache protocol logic, generic over the stream type.
/// Both TCP and SSH fake caches wrap this to avoid duplicating RTR protocol code.
pub struct FakeCache<S> {
    stream: Option<S>,
    session_id: u16,
    serial: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FakeCache<S> {
    fn new() -> Self {
        FakeCache {
            stream: None,
            session_id: 1,
            serial: 0,
        }
    }

    fn set_stream(&mut self, stream: S) {
        self.stream = Some(stream);
    }

    /// Read the next RTR message from the connected CacheSession.
    pub async fn read_message(&mut self) -> Message {
        let stream = self.stream.as_mut().expect("not connected");
        let mut buf = vec![0u8; 4096];
        let mut filled = 0;
        loop {
            let n = stream.read(&mut buf[filled..]).await.unwrap();
            assert!(n > 0, "FakeCache: connection closed while reading");
            filled += n;
            match Message::from_bytes(&buf[..filled]) {
                Ok((msg, _)) => return msg,
                Err(ParseError::TooShort { .. }) => continue,
                Err(err) => panic!("FakeCache: parse error: {err:?}"),
            }
        }
    }

    /// Read and expect a Reset Query from the CacheSession.
    pub async fn read_reset_query(&mut self) {
        let msg = self.read_message().await;
        assert!(
            matches!(msg, Message::ResetQuery(_)),
            "expected ResetQuery, got {:?}",
            msg
        );
    }

    /// Read and expect a Serial Query from the CacheSession.
    pub async fn read_serial_query(&mut self) -> Serial {
        let msg = self.read_message().await;
        match msg {
            Message::SerialQuery(sq) => sq.serial,
            other => panic!("expected SerialQuery, got {:?}", other),
        }
    }

    /// Send VRPs as a complete sync: Cache Response + prefix PDUs + End of Data.
    pub async fn send_vrps(&mut self, vrps: &[Vrp]) {
        self.send_sync(self.session_id, vrps, 1).await;
    }

    /// Send VRP withdrawals: Cache Response + prefix PDUs (flags=0) + End of Data.
    pub async fn send_vrp_withdrawals(&mut self, vrps: &[Vrp]) {
        self.send_sync(self.session_id, vrps, 0).await;
    }

    /// Send a CacheResponse with the given session_id. Used to trigger a
    /// session ID mismatch — the session will disconnect after reading this
    /// PDU, so no VRPs or EndOfData are sent.
    pub async fn send_cache_response(&mut self, session_id: u16) {
        let stream = self.stream.as_mut().expect("not connected");
        let msg = Message::CacheResponse(CacheResponse { session_id });
        stream.write_all(&msg.serialize()).await.unwrap();
    }

    async fn send_sync(&mut self, session_id: u16, vrps: &[Vrp], flags: u8) {
        let stream = self.stream.as_mut().expect("not connected");

        let cache_response = Message::CacheResponse(CacheResponse { session_id });
        stream.write_all(&cache_response.serialize()).await.unwrap();

        for vrp in vrps {
            let msg = match vrp.prefix {
                IpNetwork::V4(v4) => Message::Ipv4Prefix(Ipv4Prefix {
                    flags,
                    prefix_length: v4.prefix_length,
                    max_length: vrp.max_length,
                    prefix: v4.addr,
                    asn: vrp.origin_as,
                }),
                IpNetwork::V6(v6) => Message::Ipv6Prefix(Ipv6Prefix {
                    flags,
                    prefix_length: v6.prefix_length,
                    max_length: vrp.max_length,
                    prefix: v6.addr,
                    asn: vrp.origin_as,
                }),
            };
            stream.write_all(&msg.serialize()).await.unwrap();
        }

        self.serial += 1;
        let end_of_data = Message::EndOfData(EndOfData {
            session_id,
            serial: Serial(self.serial),
            refresh_interval: 3600,
            retry_interval: 600,
            expire_interval: 7200,
        });
        stream.write_all(&end_of_data.serialize()).await.unwrap();
    }

    /// Send a Cache Reset PDU to force the client to do a full re-sync.
    pub async fn send_cache_reset(&mut self) {
        let stream = self.stream.as_mut().expect("not connected");
        let msg = Message::CacheReset(CacheReset);
        stream.write_all(&msg.serialize()).await.unwrap();
    }

    /// Send a Serial Notify PDU to trigger an immediate client query.
    pub async fn send_notify(&mut self) {
        let stream = self.stream.as_mut().expect("not connected");
        let msg = Message::SerialNotify(SerialNotify {
            session_id: self.session_id,
            serial: Serial(self.serial + 1),
        });
        stream.write_all(&msg.serialize()).await.unwrap();
    }

    /// Send an Error Report PDU.
    pub async fn send_error(&mut self, code: ErrorCode) {
        let stream = self.stream.as_mut().expect("not connected");
        let msg = Message::ErrorReport(ErrorReport {
            error_code: code,
            erroneous_pdu: None,
            error_text: String::new(),
        });
        stream.write_all(&msg.serialize()).await.unwrap();
    }

    /// Send raw bytes, e.g. a malformed PDU.
    pub async fn send_raw(&mut self, bytes: &[u8]) {
        let stream = self.stream.as_mut().expect("not connected");
        stream.write_all(bytes).await.unwrap();
    }

    /// Drop the TCP connection.
    pub fn disconnect(&mut self) {
        self.stream = None;
    }
}

/// FakeTcpCache: speaks RTR over a plain TCP connection.
pub struct FakeTcpCache {
    listener: TcpListener,
    pub cache: FakeCache<TcpStream>,
}

impl FakeTcpCache {
    pub async fn listen() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        FakeTcpCache {
            listener,
            cache: FakeCache::new(),
        }
    }

    pub fn addr(&self) -> String {
        self.listener.local_addr().unwrap().to_string()
    }

    pub async fn accept(&mut self) {
        let (stream, _) = self.listener.accept().await.unwrap();
        self.cache.set_stream(stream);
    }

    /// Answer the Reset Query of every connection with `vrps` and keep it
    /// open. A connection the client closes early only ends its own task.
    pub async fn serve_vrps(self, vrps: Vec<Vrp>) {
        loop {
            let (stream, _) = self.listener.accept().await.unwrap();
            let vrps = vrps.clone();
            tokio::spawn(async move {
                let mut cache = FakeCache::new();
                cache.set_stream(stream);
                cache.read_reset_query().await;
                cache.send_vrps(&vrps).await;
                pending::<()>().await;
            });
        }
    }

    pub async fn read_message(&mut self) -> Message {
        self.cache.read_message().await
    }

    pub async fn read_reset_query(&mut self) {
        self.cache.read_reset_query().await;
    }

    pub async fn read_serial_query(&mut self) -> Serial {
        self.cache.read_serial_query().await
    }

    pub async fn send_vrps(&mut self, vrps: &[Vrp]) {
        self.cache.send_vrps(vrps).await;
    }

    pub async fn send_vrp_withdrawals(&mut self, vrps: &[Vrp]) {
        self.cache.send_vrp_withdrawals(vrps).await;
    }

    pub async fn send_cache_reset(&mut self) {
        self.cache.send_cache_reset().await;
    }

    pub async fn send_notify(&mut self) {
        self.cache.send_notify().await;
    }

    pub async fn send_error(&mut self, code: ErrorCode) {
        self.cache.send_error(code).await;
    }

    pub async fn send_cache_response(&mut self, session_id: u16) {
        self.cache.send_cache_response(session_id).await;
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.cache.send_raw(bytes).await;
    }

    pub fn disconnect(&mut self) {
        self.cache.disconnect();
    }
}

/// FakeSshCache: speaks RTR over SSH using the rpki-rtr subsystem.
pub struct FakeSshCache {
    addr: String,
    client_key_path: String,
    pub cache: FakeCache<ChannelStream<Msg>>,
    channel_rx: tokio::sync::mpsc::Receiver<Channel<Msg>>,
}

impl FakeSshCache {
    pub async fn listen() -> Self {
        Self::listen_stalling(0).await
    }

    /// Like `listen`, but the first `stalled` connections are accepted and
    /// then held open without a word of SSH, like a server that hangs after
    /// accepting.
    pub async fn listen_stalling(stalled: usize) -> Self {
        Self::listen_with(stalled, &random_client_key(Algorithm::Ed25519)).await
    }

    /// Like `listen`, with the given client key in OpenSSH format.
    pub async fn listen_with_client_key(client_key: &str) -> Self {
        Self::listen_with(0, client_key).await
    }

    async fn listen_with(stalled: usize, client_key: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let server_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();

        let client_key_path = format!(
            "/tmp/bgpgg_test_ssh_key_{}_{}",
            std::process::id(),
            listener.local_addr().unwrap().port()
        );
        std::fs::write(&client_key_path, client_key).unwrap();

        let mut config = russh::server::Config::default();
        config.keys.push(server_key);
        config.auth_rejection_time = std::time::Duration::ZERO;
        config.inactivity_timeout = None;
        let config = Arc::new(config);

        let (channel_tx, channel_rx) = tokio::sync::mpsc::channel(1);

        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (socket, _) = match listener.accept().await {
                    Ok(conn) => conn,
                    Err(_) => break,
                };
                if held.len() < stalled {
                    held.push(socket);
                    continue;
                }
                let config = config.clone();
                let channel_tx = channel_tx.clone();
                tokio::spawn(async move {
                    let handler = FakeSshHandler {
                        channels: Arc::new(Mutex::new(HashMap::new())),
                        channel_tx,
                    };
                    let _ = russh::server::run_stream(config, socket, handler).await;
                });
            }
        });

        FakeSshCache {
            addr,
            client_key_path,
            cache: FakeCache::new(),
            channel_rx,
        }
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    pub fn client_key_path(&self) -> &str {
        &self.client_key_path
    }

    pub async fn accept(&mut self) {
        let channel = self.channel_rx.recv().await.unwrap();
        self.cache.set_stream(channel.into_stream());
    }

    pub async fn read_message(&mut self) -> Message {
        self.cache.read_message().await
    }

    pub async fn read_reset_query(&mut self) {
        self.cache.read_reset_query().await;
    }

    pub async fn send_vrps(&mut self, vrps: &[Vrp]) {
        self.cache.send_vrps(vrps).await;
    }
}

/// A new client key of the given type, in OpenSSH format.
pub fn random_client_key(algorithm: Algorithm) -> String {
    let key = PrivateKey::random(&mut OsRng, algorithm).unwrap();
    key.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string()
}

/// A P-521 client key from ssh-keygen whose private scalar is 65 bytes long
/// (its top byte is zero), so the file stores it in fewer than 66 bytes.
pub const P521_SHORT_SCALAR_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAArAAAABNlY2RzYS
1zaGEyLW5pc3RwNTIxAAAACG5pc3RwNTIxAAAAhQQB8tMG7xtD/6p47+xpVBA7KFEfquEg
j3PfhPaRRSOd7+xGlQGX0gLRCYtrbn+d72a+2IyJeHQw6d2nZvcMCKXW2MUBLiofJwCIcT
F20l5Pz8MVHcrlgaxu2C4I94J3Gd9xJmDPYXVe8dq+JkcgFdbp23rgtulh6o2FvUEiXDLU
5sYXgPQAAAEAI/ckVCP3JFQAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQ
AAAIUEAfLTBu8bQ/+qeO/saVQQOyhRH6rhII9z34T2kUUjne/sRpUBl9IC0QmLa25/ne9m
vtiMiXh0MOndp2b3DAil1tjFAS4qHycAiHExdtJeT8/DFR3K5YGsbtguCPeCdxnfcSZgz2
F1XvHaviZHIBXW6dt64LbpYeqNhb1BIlwy1ObGF4D0AAAAQRC/fBmNbU38u7PZ/+v6QqT2
J2adUnD0L2J6p3VjUw4LJkPLigK5/EQU6W3yBwJfMD20zpRibdgXpeCiTW4lx7psAAAAAA
ECAw==
-----END OPENSSH PRIVATE KEY-----
";

impl Drop for FakeSshCache {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.client_key_path);
    }
}

/// SSH server handler for FakeSshCache tests.
struct FakeSshHandler {
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    channel_tx: tokio::sync::mpsc::Sender<Channel<Msg>>,
}

impl russh::server::Server for FakeSshHandler {
    type Handler = Self;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        FakeSshHandler {
            channels: self.channels.clone(),
            channel_tx: self.channel_tx.clone(),
        }
    }
}

impl russh::server::Handler for FakeSshHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _public_key: &russh::keys::ssh_key::PublicKey,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let mut channels = self.channels.lock().await;
        channels.insert(channel.id(), channel);
        Ok(true)
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "rpki-rtr" {
            let mut channels = self.channels.lock().await;
            if let Some(channel) = channels.remove(&channel_id) {
                session.channel_success(channel_id)?;
                let _ = self.channel_tx.send(channel).await;
            }
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }
}
