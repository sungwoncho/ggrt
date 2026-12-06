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

//! `FakePeer`: a peer that sends exactly what the test tells it to.

use super::common::{
    afi_safi_ipv4_unicast, afi_safi_ipv6_unicast, apply_export_accept_all, apply_permit_all,
    bgp_config, poll_until, route_has_prefix, setup_server_with_passive_peer, start_test_server,
    TestServer,
};
use super::raw_msg::{
    attr_as_path_2byte, attr_as_path_4byte, attr_local_pref, attr_nh, attr_origin_igp,
    build_capability_4byte_asn, build_enhanced_route_refresh_capability, build_gr_capability,
    build_gr_capability_with_fbit, build_llgr_capability,
    build_multiprotocol_capability_ipv4_unicast, build_multiprotocol_capability_ipv6_unicast,
    build_raw_keepalive, build_raw_open, build_raw_update, RawOpenOptions,
};
use ggrt::bgp::grpc::proto::{AdminState, BgpState, ListRoutesRequest, Peer, SessionConfig};
use ggrt::bgp::wire::mp::{Afi, AfiSafi, Safi};
use ggrt::bgp::wire::msg::{
    read_bgp_message, read_bgp_message_bytes, AfiSafiMask, BgpMessage, Message, MessageFormat,
    MessageType, PRE_OPEN_FORMAT,
};
use ggrt::bgp::wire::msg_keepalive::KeepaliveMessage;
use ggrt::bgp::wire::msg_notification::NotificationMessage;
use ggrt::bgp::wire::msg_open::OpenMessage;
use ggrt::bgp::wire::msg_update::UpdateMessage;
use ggrt::bgp::wire::msg_update_types::AS_TRANS;
use ggrt::conf::bgp::{Asn, HoldTime};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use ggrt::net::apply_gtsm;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::os::unix::io::AsRawFd;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{timeout, Duration};

/// Setup a test server with a FakePeer already connected and in Established state.
///
/// Returns (TestServer, FakePeer) with default settings:
/// - Server: ASN 65001, router_id 1.1.1.1, hold_time 300
/// - FakePeer: ASN 65002, router_id 2.2.2.2
pub async fn setup_server_and_fake_peer() -> (TestServer, FakePeer) {
    let server = setup_server_with_passive_peer().await;
    let peer =
        FakePeer::connect_and_handshake(None, &server, 65002, Ipv4Addr::new(2, 2, 2, 2), None)
            .await;
    (server, peer)
}

/// Server with an eBGP FakePeer at 127.0.0.2 that negotiated IPv4 and IPv6
/// unicast.
pub async fn setup_dual_stack_fake_peer() -> (TestServer, FakePeer) {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    apply_permit_all(&server, "127.0.0.2").await;
    let peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![
            build_multiprotocol_capability_ipv4_unicast(),
            build_multiprotocol_capability_ipv6_unicast(),
            build_capability_4byte_asn(65002),
        ]),
    )
    .await;
    (server, peer)
}

/// Server address to connect to and local address to bind. The local address
/// defaults to the unspecified address of the server's family.
fn fake_peer_addrs(local_ip: Option<&str>, peer: &TestServer) -> (SocketAddr, SocketAddr) {
    let local_ip: Option<IpAddr> = local_ip.map(|ip| ip.parse().unwrap());
    // An IPv4 socket can't dial a v4-mapped server address, so use plain IPv4.
    let peer_ip = match local_ip {
        Some(IpAddr::V4(_)) => peer.addr.to_canonical(),
        _ => peer.addr,
    };
    let peer_addr = SocketAddr::new(peer_ip, peer.bgp_port);
    let local_ip = match local_ip {
        Some(ip) => ip,
        None if peer_addr.is_ipv6() => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    (peer_addr, SocketAddr::new(local_ip, 0))
}

/// Fake BGP peer for testing error handling
///
/// This allows sending raw/malformed BGP messages to test error handling.
/// Use a long hold timer (e.g., 300s) to avoid needing KEEPALIVE management.
pub struct FakePeer {
    pub stream: Option<TcpStream>,
    pub addr: String,
    pub asn: u32,
    pub listener: Option<TcpListener>,
    /// Whether this peer advertised 4-byte ASN capability
    pub supports_4byte_asn: bool,
    /// ADD-PATH mask for parsing incoming UPDATEs from the remote peer.
    pub add_path: AfiSafiMask,
    /// Extended next hop (RFC 8950): IPv4 families whose incoming routes may
    /// carry an IPv6 next hop.
    pub extended_next_hop: AfiSafiMask,
}

impl FakePeer {
    /// AS_PATH attribute holding only this peer's ASN, encoded for the
    /// negotiated ASN size. Valid for eBGP announcements (enforce-first-as).
    pub fn as_path(&self) -> Vec<u8> {
        if self.supports_4byte_asn {
            attr_as_path_4byte(vec![self.asn])
        } else {
            attr_as_path_2byte(vec![self.asn as u16])
        }
    }

    /// Connect TCP only. Use local_ip to bind to specific address.
    pub async fn connect(local_ip: Option<&str>, peer: &TestServer) -> Self {
        use tokio::net::TcpSocket;

        let (peer_addr, local_addr) = fake_peer_addrs(local_ip, peer);
        let socket = if local_addr.is_ipv6() {
            TcpSocket::new_v6().unwrap()
        } else {
            TcpSocket::new_v4().unwrap()
        };
        socket.set_reuseaddr(true).unwrap();
        socket.bind(local_addr).unwrap();
        let stream = socket.connect(peer_addr).await.unwrap();

        let addr = stream.local_addr().unwrap().ip().to_string();
        FakePeer {
            stream: Some(stream),
            addr,
            asn: 0,
            listener: None,
            supports_4byte_asn: false,
            add_path: AfiSafiMask::NONE,
            extended_next_hop: AfiSafiMask::NONE,
        }
    }

    /// Connect with GTSM: sets IP_MINTTL before connect() to simulate peers that
    /// enforce TTL security from the outset. The TCP handshake will fail if the
    /// listener sends SYN-ACKs with TTL below min_ttl.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pub async fn connect_with_min_ttl(
        local_ip: Option<&str>,
        peer: &TestServer,
        min_ttl: u8,
    ) -> Self {
        use tokio::net::TcpSocket;

        let (peer_addr, local_addr) = fake_peer_addrs(local_ip, peer);
        let socket = if local_addr.is_ipv6() {
            TcpSocket::new_v6().unwrap()
        } else {
            TcpSocket::new_v4().unwrap()
        };
        socket.set_reuseaddr(true).unwrap();
        socket.bind(local_addr).unwrap();

        // Set IP_MINTTL before connect() — connect() fails if the listener
        // does not send SYN-ACK with TTL >= min_ttl.
        apply_gtsm(socket.as_raw_fd(), peer_addr.ip(), min_ttl).expect("apply_gtsm failed");

        let stream = socket.connect(peer_addr).await.unwrap();
        let addr = stream.local_addr().unwrap().ip().to_string();
        FakePeer {
            stream: Some(stream),
            addr,
            asn: 0,
            listener: None,
            supports_4byte_asn: false,
            add_path: AfiSafiMask::NONE,
            extended_next_hop: AfiSafiMask::NONE,
        }
    }

    /// Connect and complete handshake with custom OPEN message
    pub async fn connect_with_open(
        local_ip: Option<&str>,
        peer: &TestServer,
        asn: u16,
        router_id: u32,
        open_options: RawOpenOptions,
    ) -> Self {
        // TCP connect
        let mut fake_peer = Self::connect(local_ip, peer).await;

        // Read server's OPEN
        let _server_open = fake_peer.read_open().await;

        // Send our custom OPEN
        let custom_open = build_raw_open(asn, 180, router_id, open_options);
        fake_peer.send_raw(&custom_open).await;

        // Complete handshake
        let _keepalive = fake_peer.read_keepalive().await;
        fake_peer.send_keepalive().await;

        fake_peer.asn = asn as u32;
        fake_peer
    }

    /// Create a FakePeer. Call accept() to accept the connection.
    pub async fn new(bind_addr: &str, local_asn: u32) -> Self {
        let listener = TcpListener::bind(bind_addr).await.unwrap();
        let addr = listener.local_addr().unwrap().ip().to_string();
        FakePeer {
            stream: None,
            addr,
            asn: local_asn,
            listener: Some(listener),
            supports_4byte_asn: false,
            add_path: AfiSafiMask::NONE,
            extended_next_hop: AfiSafiMask::NONE,
        }
    }

    /// Like `new`, but accepted connections get a receive buffer of
    /// `recv_buffer` bytes, so a peer that doesn't read stalls the sender soon.
    pub async fn new_with_recv_buffer(bind_addr: &str, local_asn: u32, recv_buffer: u32) -> Self {
        let addr: SocketAddr = bind_addr.parse().unwrap();
        let socket = if addr.is_ipv6() {
            TcpSocket::new_v6().unwrap()
        } else {
            TcpSocket::new_v4().unwrap()
        };
        socket.set_recv_buffer_size(recv_buffer).unwrap();
        socket.bind(addr).unwrap();
        let listener = socket.listen(16).unwrap();
        FakePeer {
            stream: None,
            addr: addr.ip().to_string(),
            asn: local_asn,
            listener: Some(listener),
            supports_4byte_asn: false,
            add_path: AfiSafiMask::NONE,
            extended_next_hop: AfiSafiMask::NONE,
        }
    }

    /// Get the port this FakePeer is listening on.
    pub fn port(&self) -> u16 {
        self.listener.as_ref().unwrap().local_addr().unwrap().port()
    }

    /// Accept a TCP connection on the listener (no BGP handshake).
    pub async fn accept(&mut self) {
        let listener = self.listener.as_ref().unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        self.stream = Some(stream);
    }

    /// Scan raw capabilities for ADD-PATH (code 69) entries where we advertised
    /// receive (mode bit 0). Returns an AfiSafiMask for those AFI/SAFIs.
    fn parse_addpath_receive(caps: &[Vec<u8>]) -> AfiSafiMask {
        let mut mask = AfiSafiMask::NONE;
        for cap in caps {
            if cap.len() >= 6 && cap[0] == 69 {
                let data = &cap[2..];
                for chunk in data.as_chunks::<4>().0 {
                    let afi = u16::from_be_bytes([chunk[0], chunk[1]]);
                    let safi = chunk[2];
                    let mode = chunk[3];
                    // Bit 0 = receive: we told the peer we can receive ADD-PATH
                    if mode & 1 != 0 {
                        if let (Ok(afi), Ok(safi)) = (Afi::try_from(afi), Safi::try_from(safi)) {
                            mask = mask.with(&AfiSafi::new(afi, safi));
                        }
                    }
                }
            }
        }
        mask
    }

    /// Returns the MessageFormat based on negotiated capabilities.
    fn message_format(&self) -> MessageFormat {
        MessageFormat {
            use_4byte_asn: self.supports_4byte_asn,
            add_path: self.add_path,
            afi_safis: AfiSafiMask::ALL,
            is_ebgp: false,
            enhanced_rr: false,
            extended_next_hop: self.extended_next_hop,
        }
    }

    /// Exchange OPEN messages with peer (ends up in OpenConfirm state).
    /// For outgoing connections: sends OPEN then reads OPEN.
    pub async fn handshake_open(&mut self, asn: u32, router_id: Ipv4Addr, hold_time: u16) {
        self.asn = asn;

        // Send our OPEN
        let open = OpenMessage::new(
            Asn::new(asn).unwrap(),
            HoldTime::new(hold_time).unwrap(),
            u32::from(router_id),
        );
        self.stream
            .as_mut()
            .unwrap()
            .write_all(&open.serialize())
            .await
            .expect("Failed to send OPEN");

        // Read their OPEN
        let msg = read_bgp_message(self.stream.as_mut().unwrap(), PRE_OPEN_FORMAT)
            .await
            .expect("Failed to read OPEN");
        match msg {
            BgpMessage::Open(_) => {}
            _ => panic!("Expected OPEN message"),
        }
    }

    /// Exchange OPEN messages for accepted connections (ends up in OpenConfirm state).
    /// For incoming connections: reads OPEN then sends OPEN.
    pub async fn accept_handshake_open(&mut self, asn: u32, router_id: Ipv4Addr, hold_time: u16) {
        self.asn = asn;

        // Read their OPEN (they connected, they send first)
        let msg = read_bgp_message(self.stream.as_mut().unwrap(), PRE_OPEN_FORMAT)
            .await
            .expect("Failed to read OPEN");
        match msg {
            BgpMessage::Open(_) => {}
            _ => panic!("Expected OPEN message"),
        }

        // Send our OPEN
        let open = OpenMessage::new(
            Asn::new(asn).unwrap(),
            HoldTime::new(hold_time).unwrap(),
            u32::from(router_id),
        );
        self.stream
            .as_mut()
            .unwrap()
            .write_all(&open.serialize())
            .await
            .expect("Failed to send OPEN");
    }

    /// Exchange KEEPALIVE messages to complete handshake (reaches Established state).
    pub async fn handshake_keepalive(&mut self) {
        let keepalive = KeepaliveMessage {};
        self.stream
            .as_mut()
            .unwrap()
            .write_all(&keepalive.serialize())
            .await
            .expect("Failed to send KEEPALIVE");

        let format = self.message_format();
        let msg = read_bgp_message(self.stream.as_mut().unwrap(), format)
            .await
            .expect("Failed to read KEEPALIVE");
        match msg {
            BgpMessage::Keepalive(_) => {}
            _ => panic!("Expected KEEPALIVE message during handshake"),
        }
    }

    /// Accept incoming connection and complete full BGP handshake.
    /// Mirrors connect_and_handshake but for incoming connections (FakePeer listens).
    /// Without capabilities: uses OpenMessage::new (plain OPEN).
    /// With capabilities: uses build_raw_open (custom OPEN with capabilities).
    pub async fn accept_and_handshake(
        &mut self,
        asn: u32,
        router_id: Ipv4Addr,
        capabilities: Option<Vec<Vec<u8>>>,
    ) {
        self.accept().await;
        self.asn = asn;

        // Read their OPEN
        let _server_open = self.read_open().await;

        // Send our OPEN
        if let Some(caps) = &capabilities {
            let asn_2byte = if asn > 65535 { AS_TRANS } else { asn as u16 };
            self.supports_4byte_asn = true;
            self.add_path = Self::parse_addpath_receive(caps);
            let open = build_raw_open(
                asn_2byte,
                300,
                u32::from(router_id),
                RawOpenOptions {
                    capabilities: Some(caps.clone()),
                    ..Default::default()
                },
            );
            self.send_raw(&open).await;
        } else {
            let open = OpenMessage::new(
                Asn::new(asn).unwrap(),
                HoldTime::default(),
                u32::from(router_id),
            );
            self.stream
                .as_mut()
                .unwrap()
                .write_all(&open.serialize())
                .await
                .expect("Failed to send OPEN");
        }

        // Exchange KEEPALIVEs
        self.send_keepalive().await;
        self.read_keepalive().await;
    }

    pub fn to_peer(&self, state: BgpState) -> Peer {
        Peer {
            name: self.addr.clone(),
            addr: self.addr.clone(),
            asn: self.asn,
            state: state.into(),
            admin_state: AdminState::Up.into(),
            import_policies: vec![],
            export_policies: vec![],
            session_config: None,
            established_at_ms: None,
        }
    }

    /// Send raw bytes to the peer
    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.stream
            .as_mut()
            .unwrap()
            .write_all(bytes)
            .await
            .expect("Failed to send raw bytes");
    }

    /// Send a KEEPALIVE message
    pub async fn send_keepalive(&mut self) {
        let keepalive = KeepaliveMessage {};
        self.stream
            .as_mut()
            .unwrap()
            .write_all(&keepalive.serialize())
            .await
            .expect("Failed to send KEEPALIVE");
    }

    /// Send an OPEN message
    pub async fn send_open(&mut self, asn: u32, router_id: Ipv4Addr, hold_time: u16) {
        let open = OpenMessage::new(
            Asn::new(asn).unwrap(),
            HoldTime::new(hold_time).unwrap(),
            u32::from(router_id),
        );
        self.stream
            .as_mut()
            .unwrap()
            .write_all(&open.serialize())
            .await
            .unwrap();
    }

    /// Send an OPEN message with Graceful Restart capability
    pub async fn send_open_with_gr(
        &mut self,
        asn: u32,
        router_id: Ipv4Addr,
        hold_time: u16,
        gr_time: u16,
        restart_flag: bool,
    ) {
        self.send_open_with_gr_fbit(asn, router_id, hold_time, gr_time, restart_flag, true)
            .await;
    }

    /// Send an OPEN message with Graceful Restart capability and configurable F-bit
    pub async fn send_open_with_gr_fbit(
        &mut self,
        asn: u32,
        router_id: Ipv4Addr,
        hold_time: u16,
        gr_time: u16,
        restart_flag: bool,
        forwarding_flag: bool,
    ) {
        let gr_cap = build_gr_capability_with_fbit(gr_time, restart_flag, forwarding_flag);
        let mp_cap = build_multiprotocol_capability_ipv4_unicast();
        let open = build_raw_open(
            asn as u16,
            hold_time,
            u32::from(router_id),
            RawOpenOptions {
                capabilities: Some(vec![mp_cap, gr_cap]),
                ..Default::default()
            },
        );
        self.send_raw(&open).await;
    }

    /// Send an OPEN message with GR + LLGR capabilities for IPv4 Unicast
    pub async fn send_open_with_llgr(
        &mut self,
        asn: u32,
        router_id: Ipv4Addr,
        hold_time: u16,
        gr_time: u16,
        llst_secs: u32,
    ) {
        let gr_cap = build_gr_capability(gr_time, false);
        let llgr_cap = build_llgr_capability(false, llst_secs);
        let mp_cap = build_multiprotocol_capability_ipv4_unicast();
        let open = build_raw_open(
            asn as u16,
            hold_time,
            u32::from(router_id),
            RawOpenOptions {
                capabilities: Some(vec![mp_cap, gr_cap, llgr_cap]),
                ..Default::default()
            },
        );
        self.send_raw(&open).await;
    }

    /// Send an OPEN message with Route Refresh + Enhanced Route Refresh capabilities (RFC 7313)
    pub async fn send_open_with_enhanced_rr(
        &mut self,
        asn: u32,
        router_id: Ipv4Addr,
        hold_time: u16,
    ) {
        let mp_cap = build_multiprotocol_capability_ipv4_unicast();
        let rr_cap = vec![2, 0]; // Route Refresh capability (code 2, length 0)
        let err_cap = build_enhanced_route_refresh_capability();
        let asn_cap = build_capability_4byte_asn(asn);
        let open = build_raw_open(
            if asn > 65535 { AS_TRANS } else { asn as u16 },
            hold_time,
            u32::from(router_id),
            RawOpenOptions {
                capabilities: Some(vec![mp_cap, rr_cap, err_cap, asn_cap]),
                ..Default::default()
            },
        );
        self.send_raw(&open).await;
    }

    /// Read an OPEN message. Panics if the peer closes first; use
    /// `try_read_open` where the server may legitimately drop the connection.
    pub async fn read_open(&mut self) -> OpenMessage {
        self.try_read_open()
            .await
            .expect("connection closed before OPEN")
    }

    /// Read an OPEN message, or None if the server closed the connection
    /// first (e.g. it lost collision resolution before sending its OPEN).
    pub async fn try_read_open(&mut self) -> Option<OpenMessage> {
        match read_bgp_message(self.stream.as_mut().unwrap(), PRE_OPEN_FORMAT).await {
            Ok(BgpMessage::Open(open)) => Some(open),
            Ok(_) => panic!("Expected OPEN message"),
            Err(_) => None,
        }
    }

    /// Read and discard a KEEPALIVE message
    pub async fn read_keepalive(&mut self) {
        let format = self.message_format();
        let msg = read_bgp_message(self.stream.as_mut().unwrap(), format)
            .await
            .expect("connection closed before KEEPALIVE");
        assert!(matches!(msg, BgpMessage::Keepalive(_)));
    }

    /// Read a NOTIFICATION message with 5s timeout. Skips KEEPALIVEs and
    /// End-of-RIB markers.
    pub async fn read_notification(&mut self) -> NotificationMessage {
        let format = self.message_format();
        let result = timeout(Duration::from_secs(5), async {
            loop {
                let msg = read_bgp_message(self.stream.as_mut().unwrap(), format)
                    .await
                    .expect("Failed to read message");

                match msg {
                    BgpMessage::Notification(notif) => return notif,
                    BgpMessage::Keepalive(_) => continue, // Skip KEEPALIVEs sent by peer
                    BgpMessage::Update(update) if update.is_eor() => continue,
                    _ => panic!("Expected NOTIFICATION, got unexpected message type"),
                }
            }
        })
        .await;

        match result {
            Ok(notif) => notif,
            Err(_) => panic!("Timeout waiting for NOTIFICATION message"),
        }
    }

    /// Read an UPDATE message with 5s timeout. Skips KEEPALIVEs and End-of-RIB
    /// markers; use `read_message` to see those.
    pub async fn read_update(&mut self) -> UpdateMessage {
        let format = self.message_format();
        let result = timeout(Duration::from_secs(5), async {
            loop {
                let msg = read_bgp_message(self.stream.as_mut().unwrap(), format)
                    .await
                    .expect("Failed to read UPDATE");

                match msg {
                    BgpMessage::Update(update) if update.is_eor() => continue,
                    BgpMessage::Update(update) => return update,
                    BgpMessage::Keepalive(_) => continue, // Skip KEEPALIVEs sent by peer
                    _ => panic!("Expected UPDATE, got {:?}", msg),
                }
            }
        })
        .await;

        match result {
            Ok(update) => update,
            Err(_) => panic!("Timeout waiting for UPDATE message"),
        }
    }

    /// Read the raw bytes of an UPDATE message with 5s timeout. Skips
    /// KEEPALIVEs and End-of-RIB markers (23 octets for IPv4, 29 for other
    /// families).
    pub async fn read_update_bytes(&mut self) -> Vec<u8> {
        let result = timeout(Duration::from_secs(5), async {
            loop {
                let bytes = read_bgp_message_bytes(self.stream.as_mut().unwrap())
                    .await
                    .expect("Failed to read UPDATE");
                match bytes[18] {
                    msg_type
                        if msg_type == MessageType::Update.as_u8()
                            && matches!(bytes.len(), 23 | 29) =>
                    {
                        continue
                    }
                    msg_type if msg_type == MessageType::Update.as_u8() => return bytes,
                    msg_type if msg_type == MessageType::Keepalive.as_u8() => continue,
                    msg_type => panic!("Expected UPDATE, got message type {msg_type}"),
                }
            }
        })
        .await;
        result.expect("Timeout waiting for UPDATE message")
    }

    /// Read the next non-KEEPALIVE BGP message from the stream.
    pub async fn read_message(&mut self) -> BgpMessage {
        let format = self.message_format();
        let result = timeout(Duration::from_secs(5), async {
            loop {
                let msg = read_bgp_message(self.stream.as_mut().unwrap(), format)
                    .await
                    .expect("Failed to read message");
                match msg {
                    BgpMessage::Keepalive(_) => continue,
                    other => return other,
                }
            }
        })
        .await;
        match result {
            Ok(msg) => msg,
            Err(_) => panic!("Timeout waiting for BGP message"),
        }
    }

    /// Connect and complete BGP handshake with custom capabilities
    ///
    /// # Arguments
    /// * `local_ip` - Optional local IP to bind to
    /// * `server` - Server to connect to
    /// * `asn` - AS number (use value > 65535 to require capability 65)
    /// * `router_id` - BGP router ID
    /// * `capabilities` - Optional BGP capabilities (e.g., Some(vec![build_capability_4byte_asn(asn)]))
    ///
    /// # Examples
    /// ```
    /// // RFC 6793 OLD speaker (no capability 65)
    /// FakePeer::connect_and_handshake(None, &server, 65002, router_id, None).await;
    ///
    /// // RFC 6793 NEW speaker (with capability 65)
    /// FakePeer::connect_and_handshake(
    ///     None, &server, 4200000002, router_id,
    ///     Some(vec![build_capability_4byte_asn(4200000002)])
    /// ).await;
    /// ```
    pub async fn connect_and_handshake(
        local_ip: Option<&str>,
        server: &TestServer,
        asn: u32,
        router_id: Ipv4Addr,
        capabilities: Option<Vec<Vec<u8>>>,
    ) -> Self {
        let mut peer = Self::connect(local_ip, server).await;

        // Read server's OPEN
        let _server_open = peer.read_open().await;

        // Determine 2-byte ASN field value
        // RFC 6793: Use AS_TRANS if ASN > 65535 and using capability 65
        let asn_2byte = if asn > 65535 && capabilities.is_some() {
            AS_TRANS
        } else if asn > 65535 {
            panic!("ASN {} requires capability 65 (4-byte ASN support)", asn)
        } else {
            asn as u16
        };

        // Check if we're advertising 4-byte ASN capability (code 65)
        let supports_4byte_asn = capabilities
            .as_ref()
            .is_some_and(|caps| caps.iter().any(|cap| cap.first() == Some(&65)));

        // Send OPEN
        let open = build_raw_open(
            asn_2byte,
            300,
            u32::from(router_id),
            RawOpenOptions {
                capabilities,
                ..Default::default()
            },
        );
        peer.send_raw(&open).await;

        // Exchange KEEPALIVEs
        peer.send_raw(&build_raw_keepalive(None)).await;
        peer.read_keepalive().await;

        peer.asn = asn;
        peer.supports_4byte_asn = supports_4byte_asn;
        peer
    }

    /// Connect and complete GR+LLGR handshake for IPv4 Unicast.
    pub async fn connect_and_handshake_llgr(
        local_ip: Option<&str>,
        server: &TestServer,
        asn: u32,
        router_id: Ipv4Addr,
        gr_time: u16,
        llst: u32,
    ) -> Self {
        let mut peer = Self::connect(local_ip, server).await;
        peer.read_open().await;
        peer.send_open_with_llgr(asn, router_id, 90, gr_time, llst)
            .await;
        peer.asn = asn;
        peer.send_keepalive().await;
        peer.read_keepalive().await;
        peer
    }

    /// Connect and complete Enhanced Route Refresh handshake for IPv4 Unicast.
    pub async fn connect_and_handshake_enhanced_rr(
        local_ip: Option<&str>,
        server: &TestServer,
        asn: u32,
        router_id: Ipv4Addr,
    ) -> Self {
        let mut peer = Self::connect(local_ip, server).await;
        peer.read_open().await;
        peer.send_open_with_enhanced_rr(asn, router_id, 90).await;
        peer.asn = asn;
        peer.supports_4byte_asn = true;
        peer.send_keepalive().await;
        peer.read_keepalive().await;
        peer
    }

    /// Initiate new connection to server from same IP as this peer.
    /// Returns raw TcpStream (no OPEN sent).
    pub async fn connect_to(&self, server: &TestServer) -> TcpStream {
        use std::net::SocketAddr;
        use tokio::net::TcpSocket;

        let local_addr: SocketAddr = format!("{}:0", self.addr).parse().unwrap();
        let server_addr: SocketAddr = format!("{}:{}", server.addr, server.bgp_port)
            .parse()
            .unwrap();

        let socket = TcpSocket::new_v4().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.bind(local_addr).unwrap();
        socket.connect(server_addr).await.unwrap()
    }

    /// Second FakePeer connection from the same IP (collision candidate).
    pub async fn connect_again(&self, server: &TestServer) -> FakePeer {
        FakePeer {
            stream: Some(self.connect_to(server).await),
            addr: self.addr.clone(),
            asn: self.asn,
            listener: None,
            supports_4byte_asn: self.supports_4byte_asn,
            add_path: self.add_path,
            extended_next_hop: self.extended_next_hop,
        }
    }
}

/// Assert the stream is closed (EOF or reset) without sending any data.
pub async fn assert_conn_closed(stream: &mut TcpStream) {
    use tokio::io::AsyncReadExt;

    let mut buf = [0u8; 64];
    match timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("unexpected data on connection expected to close"),
        Err(_) => panic!("connection was not closed"),
    }
}

/// Send a raw UPDATE via FakePeer announcing a prefix and wait for it in the RIB.
pub async fn fake_announce_prefix(
    server: &TestServer,
    fake: &mut FakePeer,
    prefix_nlri: &[u8],
    prefix_str: &str,
) {
    let nh: Ipv4Addr = fake.addr.parse().unwrap();
    let update = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &fake.as_path(),
            &attr_nh(nh),
            &attr_local_pref(100),
        ],
        prefix_nlri,
        None,
    );
    fake.send_raw(&update).await;

    let prefix_owned = prefix_str.to_string();
    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .is_ok_and(|routes| routes.iter().any(|r| route_has_prefix(r, &prefix_owned)))
        },
        &format!("Timeout waiting for route {prefix_str}"),
    )
    .await;
}

/// Add a FakePeer at `address` to `hub` (IPv4 and IPv6 unicast, 4-octet ASN,
/// export accept-all) and complete the handshake.
pub async fn connect_fake_peer(hub: &TestServer, addr: &str, asn: u32) -> FakePeer {
    let fake = FakePeer::new(&format!("{addr}:0"), asn).await;
    handshake_fake_peer(hub, fake).await
}

/// Add an unconnected listening `fake` to `hub` and complete the handshake,
/// as `connect_fake_peer` does.
pub async fn handshake_fake_peer(hub: &TestServer, mut fake: FakePeer) -> FakePeer {
    let (addr, asn) = (fake.addr.clone(), fake.asn);
    let addr = addr.as_str();
    hub.client
        .add_peer(
            addr.to_string(),
            Some(SessionConfig {
                port: Some(fake.port() as u32),
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    apply_export_accept_all(hub, addr).await;
    fake.accept_and_handshake(
        asn,
        addr.parse().unwrap(),
        Some(vec![
            build_multiprotocol_capability_ipv4_unicast(),
            build_multiprotocol_capability_ipv6_unicast(),
            build_capability_4byte_asn(asn),
        ]),
    )
    .await;
    fake
}
