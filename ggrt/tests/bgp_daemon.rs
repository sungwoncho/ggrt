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

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::BgpState;
use ggrt::bgp::grpc::BgpClient;
use ggrt::bgp::wire::msg::AfiSafiMask;
use ggrt::conf::testutil::TempDir;
use std::fs::{self, File};
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use tokio::net::TcpStream;

// ggbgpd reports its own name.
#[test]
fn test_daemon_name() {
    let output = Command::new(env!("CARGO_BIN_EXE_ggbgpd"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("ggbgpd "), "{stdout}");
}

/// A daemon child, killed when dropped.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

/// ggbgpd with a `service bgp` config holding `peers`, and its gRPC URL.
fn daemon_command(dir: &Path, peers: &str) -> (Command, String) {
    let config = dir.join("ggrt.conf");
    fs::write(
        &config,
        format!("service bgp {{\n  asn 65000\n  router-id 5.5.5.5\n  listen-addr 127.0.0.1:0\n{peers}}}\n"),
    )
    .unwrap();
    let socket = dir.join("ggbgpd.sock");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ggbgpd"));
    cmd.arg("--config")
        .arg(&config)
        .arg("--grpc-socket")
        .arg(&socket);
    (cmd, format!("unix:{}", socket.display()))
}

async fn serves(url: &str) -> bool {
    match BgpClient::connect(url).await {
        Ok(client) => client.get_server_info().await.is_ok(),
        Err(_) => false,
    }
}

// Running out of file descriptors while accepting a gRPC client is
// logged and retried: the daemon keeps running and serves new clients
// once descriptors are free.
#[tokio::test]
async fn test_daemon_survives_fd_exhaustion() {
    const FD_LIMIT: libc::rlim_t = 64;

    let dir = TempDir::new().unwrap();
    let (mut cmd, url) = daemon_command(dir.path(), "");
    let socket = dir.path().join("ggbgpd.sock");
    let log = dir.path().join("ggbgpd.log");

    cmd.stdout(File::create(&log).unwrap())
        .stderr(Stdio::null());
    // SAFETY: setrlimit is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: FD_LIMIT,
                rlim_max: FD_LIMIT,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut daemon = Daemon(cmd.spawn().unwrap());
    poll_until(|| serves(&url), "gRPC never came up").await;

    // More idle clients than the daemon has descriptors.
    let clients: Vec<UnixStream> = (0..FD_LIMIT + 16)
        .map(|_| UnixStream::connect(&socket).unwrap())
        .collect();
    poll_until(
        || async {
            fs::read_to_string(&log)
                .unwrap()
                .contains("failed to accept gRPC client")
        },
        "accept error never logged",
    )
    .await;

    drop(clients);
    poll_until(|| serves(&url), "gRPC never recovered").await;
    assert!(daemon.0.try_wait().unwrap().is_none());
}

/// Connect to the daemon as its passive peer 127.0.0.1 and wait for Established.
async fn establish(client: &BgpClient, port: u16) -> FakePeer {
    poll_until(
        || async { peer_state(client).await == BgpState::Active as i32 },
        "peer never reached Active",
    )
    .await;
    let mut peer = FakePeer {
        stream: Some(TcpStream::connect(("127.0.0.1", port)).await.unwrap()),
        addr: "127.0.0.1".to_string(),
        asn: 65001,
        listener: None,
        supports_4byte_asn: false,
        add_path: AfiSafiMask::NONE,
        extended_next_hop: AfiSafiMask::NONE,
    };
    peer.read_open().await;
    peer.send_open(65001, Ipv4Addr::new(1, 1, 1, 1), 300).await;
    peer.read_keepalive().await;
    peer.send_keepalive().await;
    poll_until(
        || async { peer_state(client).await == BgpState::Established as i32 },
        "peer never reached Established",
    )
    .await;
    peer
}

async fn peer_state(client: &BgpClient) -> i32 {
    client.get_peers().await.unwrap()[0].state
}

// When nothing reads stdout and stderr anymore, log lines are lost but
// routing goes on, also for input from a peer that we warn about.
#[tokio::test]
async fn test_daemon_survives_failed_log_writes() {
    let dir = TempDir::new().unwrap();
    let peer = "  peer edge {
    addr 127.0.0.1
    remote-as 65001
    passive true
    idle-hold-time-secs 0
    damp-peer-oscillations false
  }
";
    let (mut cmd, url) = daemon_command(dir.path(), peer);
    let (reader, writer) = io::pipe().unwrap();
    drop(reader);
    cmd.stdout(writer.try_clone().unwrap()).stderr(writer);
    let mut daemon = Daemon(cmd.spawn().unwrap());
    poll_until(|| serves(&url), "gRPC never came up").await;

    let client = BgpClient::connect(url).await.unwrap();
    let port = client.get_server_info().await.unwrap().listen_port as u16;

    let multicast_nlri = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_2byte(vec![65001]),
            &attr_next_hop(Ipv4Addr::new(127, 0, 0, 1)),
        ],
        &[24, 224, 1, 0],
        None,
    );
    let tests = [
        ("multicast NLRI", Some(multicast_nlri), (6, 4)),
        ("unknown error code", None, (99, 0)),
        ("unknown header subcode", None, (1, 99)),
        ("unknown OPEN subcode", None, (2, 99)),
        ("unknown UPDATE subcode", None, (3, 99)),
    ];
    for (name, update, (code, subcode)) in tests {
        let mut peer = establish(&client, port).await;
        if let Some(update) = update {
            peer.send_raw(&update).await;
        }
        peer.send_raw(&build_raw_notification(code, subcode, &[], None))
            .await;
        poll_until(
            || async { peer_state(&client).await == BgpState::Active as i32 },
            &format!("{name}: peer not ready for a new session"),
        )
        .await;
    }
    establish(&client, port).await;
    assert!(daemon.0.try_wait().unwrap().is_none());
}
