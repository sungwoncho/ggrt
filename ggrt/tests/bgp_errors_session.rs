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

//! Tests for BGP session and timer errors per RFC 4271 Sections 6.5, 6.6

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::{BgpState, SessionConfig};
use ggrt::bgp::wire::msg_notification::{
    BgpError, MessageHeaderError, OpenMessageError, UpdateMessageError,
};
use std::net::Ipv4Addr;

#[tokio::test]
async fn test_hold_timer_expiry() {
    let hold_timer_secs: u16 = 3;
    let mut config = bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        hold_timer_secs,
    );
    add_passive_peer(&mut config, "127.0.0.1");
    let server = start_test_server(config).await;

    // FakePeer connects with same hold time but won't send keepalives
    let mut fake_peer = FakePeer::connect(None, &server).await;
    fake_peer
        .handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), hold_timer_secs)
        .await;
    fake_peer.handshake_keepalive().await;

    // Verify peer is established
    poll_until(
        || async {
            let peers = server.client.get_peers().await.unwrap_or_default();
            peers
                .iter()
                .any(|p| p.state == BgpState::Established as i32)
        },
        "Timeout waiting for peer to establish",
    )
    .await;

    // FakePeer does nothing - server should detect hold timer expiry and send NOTIFICATION
    let notif = fake_peer.read_notification().await;
    assert_eq!(*notif.error(), BgpError::HoldTimerExpired);

    let peer_ip = fake_peer.addr.clone();
    assert_metric(&server, "HoldTimerExpiredCount", &[("Peer", &peer_ip)], &[]).await;
    // HoldTimerExpired = code 4
    assert_metric(
        &server,
        "NotificationSentCount",
        &[("Peer", &peer_ip), ("Code", "4")],
        &[],
    )
    .await;
    assert_metric(
        &server,
        "SessionDownCount",
        &[("Peer", &peer_ip)],
        &[("Reason", "local-notification")],
    )
    .await;

    // Peer is configured, so it stays in the list but goes back to non-Established state
    poll_until(
        || async {
            let peers = server.client.get_peers().await.unwrap_or_default();
            peers
                .iter()
                .any(|p| p.state != BgpState::Established as i32)
        },
        "Timeout waiting for peer to leave Established after hold timer expiry",
    )
    .await;
}

/// RFC 4271 Section 4.2: a negotiated hold time of 0 means no hold timer.
#[tokio::test]
async fn test_hold_time_zero_session_stays_up() {
    // (server hold time, peer hold time)
    let test_cases = [(180, 0), (0, 180), (0, 0)];

    for (server_hold, peer_hold) in test_cases {
        let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), server_hold);
        add_passive_peer(&mut config, "127.0.0.1");
        let server = start_test_server(config).await;

        let mut fake_peer = FakePeer::connect(None, &server).await;
        fake_peer
            .handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), peer_hold)
            .await;
        fake_peer.handshake_keepalive().await;

        let established = || async {
            server.client.get_peers().await.is_ok_and(|peers| {
                peers
                    .iter()
                    .any(|p| p.state == BgpState::Established as i32)
            })
        };
        poll_until(established, "Timeout waiting for peer to establish").await;
        poll_while(
            established,
            Duration::from_secs(2),
            &format!("Session dropped with hold times {server_hold}/{peer_hold}"),
        )
        .await;
    }
}

#[tokio::test]
async fn test_fsm_error_update_in_openconfirm() {
    let server = setup_server_with_passive_peer().await;

    // Connect and exchange OPEN only - server ends up in OpenConfirm
    let mut peer = FakePeer::connect(None, &server).await;
    peer.handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 300)
        .await;

    // Send UPDATE while server is in OpenConfirm (should trigger FSM Error)
    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_nh(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        &[24, 10, 11, 12], // 10.11.12.0/24
        None,
    );
    peer.send_raw(&msg).await;

    let notif = peer.read_notification().await;
    assert_eq!(notif.error(), &BgpError::FiniteStateMachineError);
}

/// A message we can't decode ends the session attempt in Idle, not Active
/// (RFC 4271 Section 8.2.2), so the next dial waits for the idle hold time.
#[tokio::test]
async fn test_undecodable_message_goes_idle() {
    let open = |hold_time, options| build_raw_open(65002, hold_time, 0x02020202, options);
    let bad_update = build_raw_update(&[], &[], &[], Some(100));
    let malformed_attrs = BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList);
    let cases = [
        // (name, delay_open_time_secs, message, expected NOTIFICATION)
        (
            "OPEN version 3",
            None,
            open(
                90,
                RawOpenOptions {
                    version_override: Some(3),
                    ..Default::default()
                },
            ),
            Some(BgpError::OpenMessageError(
                OpenMessageError::UnsupportedVersionNumber,
            )),
        ),
        (
            "OPEN hold time 2",
            None,
            open(2, RawOpenOptions::default()),
            Some(BgpError::OpenMessageError(
                OpenMessageError::UnacceptedHoldTime,
            )),
        ),
        (
            "header length 18",
            None,
            build_raw_keepalive(Some(18)),
            Some(BgpError::MessageHeaderError(
                MessageHeaderError::BadMessageLength,
            )),
        ),
        (
            "UPDATE in OpenSent",
            None,
            bad_update.clone(),
            Some(malformed_attrs),
        ),
        (
            "UPDATE in OpenConfirm",
            None,
            [open(90, RawOpenOptions::default()), bad_update.clone()].concat(),
            Some(BgpError::FiniteStateMachineError),
        ),
        ("UPDATE during DelayOpen", Some(60), bad_update, None),
    ];

    for (name, delay_open_time_secs, msg, expected) in cases {
        let server = start_test_server(bgp_config(
            65001,
            "127.0.0.1:0",
            Ipv4Addr::new(1, 1, 1, 1),
            90,
        ))
        .await;
        let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
        server
            .client
            .add_peer(
                "127.0.0.2".to_string(),
                Some(SessionConfig {
                    port: Some(peer.port() as u32),
                    delay_open_time_secs,
                    idle_hold_time_secs: Some(60),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();

        peer.accept().await;
        if delay_open_time_secs.is_none() {
            peer.read_open().await;
        }
        peer.send_raw(&msg).await;
        if let Some(expected) = expected {
            assert_eq!(peer.read_notification().await.error(), &expected, "{name}");
        }
        assert_conn_closed(peer.stream.as_mut().unwrap()).await;

        poll_until_with_timeout(
            || async {
                let peers = server.client.get_peers().await.unwrap();
                peers.len() == 1 && peers[0].state == BgpState::Idle as i32
            },
            &format!("{name}: peer did not go Idle"),
            Duration::from_secs(20),
        )
        .await;
    }
}
