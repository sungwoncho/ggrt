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

#[cfg(target_os = "linux")]
use ggrt::bgp::grpc::channel;
use ggrt::bgp::grpc::BgpClient;
use ggrt::conf::testutil::TempDir;
#[cfg(target_os = "linux")]
use ggrt::krib::grpc::proto::{krib_service_client::KribServiceClient, ListNextHopsRequest};
use std::fs::{self, File};
use std::io;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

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

// Running out of file descriptors while accepting a gRPC client or a BGP
// connection is logged and retried: the daemon keeps running and serves
// both once descriptors are free.
#[tokio::test]
async fn test_daemon_survives_fd_exhaustion() {
    const FD_LIMIT: libc::rlim_t = 64;

    let dir = TempDir::new().unwrap();
    let config = dir.path().join("ggrt.conf");
    fs::write(
        &config,
        "service bgp {\n  asn 65000\n  router-id 5.5.5.5\n  listen-addr 127.0.0.1:0\n}\n",
    )
    .unwrap();
    let socket = dir.path().join("ggbgpd.sock");
    let log = dir.path().join("ggbgpd.log");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ggbgpd"));
    cmd.arg("--config")
        .arg(&config)
        .arg("--grpc-socket")
        .arg(&socket)
        .stdout(File::create(&log).unwrap())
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
    let url = format!("unix:{}", socket.display());
    let serves = || async {
        match BgpClient::connect(url.clone()).await {
            Ok(client) => client.get_server_info().await.is_ok(),
            Err(_) => false,
        }
    };
    poll_until(serves, "gRPC never came up").await;
    let client = BgpClient::connect(url.clone()).await.unwrap();
    let bgp_port = client.get_server_info().await.unwrap().listen_port;
    drop(client);
    let logged = |text: &'static str| {
        let log = &log;
        move || async move { fs::read_to_string(log).unwrap().contains(text) }
    };

    // More idle clients than the daemon has descriptors.
    let clients: Vec<UnixStream> = (0..FD_LIMIT + 16)
        .map(|_| UnixStream::connect(&socket).unwrap())
        .collect();
    poll_until(
        logged("failed to accept gRPC client"),
        "gRPC accept error never logged",
    )
    .await;
    let mut bgp_conn = TcpStream::connect(("127.0.0.1", bgp_port)).await.unwrap();
    poll_until(
        logged("failed to accept BGP connection"),
        "BGP accept error never logged",
    )
    .await;

    // No gRPC request here: one would wake the server loop.
    drop(clients);
    let mut header = [0; 19];
    timeout(Duration::from_secs(20), bgp_conn.read_exact(&mut header))
        .await
        .expect("BGP connection not accepted once descriptors were free")
        .unwrap();
    poll_until(serves, "gRPC never recovered").await;
    assert!(daemon.0.try_wait().unwrap().is_none());
}

// With only `service krib`, ggrtd serves krib's gRPC service, and removes
// the socket on SIGTERM.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_grpc_without_bgp() {
    let dir = TempDir::new().unwrap();
    let config = dir.path().join("ggrt.conf");
    fs::write(&config, "service krib {}\n").unwrap();
    let socket = dir.path().join("ggrtd.sock");
    let child = Command::new(env!("CARGO_BIN_EXE_ggrtd"))
        .arg("--config")
        .arg(&config)
        .arg("--grpc-socket")
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);

    let url = format!("unix:{}", socket.display());
    let serves_krib = || async {
        match channel(url.clone()).await {
            Ok(channel) => KribServiceClient::new(channel)
                .list_next_hops(ListNextHopsRequest {})
                .await
                .is_ok(),
            Err(_) => false,
        }
    };
    poll_until(serves_krib, "krib's gRPC never came up").await;

    // SAFETY: kill(2) on our own child's pid.
    let rc = unsafe { libc::kill(daemon.0.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc, 0, "kill: {}", io::Error::last_os_error());
    assert!(daemon.0.wait().unwrap().success());
    assert!(!socket.exists());
}
