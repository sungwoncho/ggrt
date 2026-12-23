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
use std::sync::Mutex;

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

// Running out of file descriptors while accepting a gRPC client is
// logged and retried: the daemon keeps running and serves new clients
// once descriptors are free.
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

// A config with an unknown or repeated service, or a stray line, stops
// both daemons at startup with the line of the mistake.
#[tokio::test]
async fn test_daemon_refuses_bad_top_level() {
    const BGP: &str =
        "service bgp {\n  asn 65000\n  router-id 5.5.5.5\n  listen-addr 127.0.0.1:0\n}\n";
    let cases = [
        (
            format!("{BGP}service ospf {{\n}}\n"),
            "line 6: unknown service 'ospf'",
        ),
        (
            "service krib {\n}\nservice bgpp {\n}\n".to_string(),
            "line 3: unknown service 'bgpp'",
        ),
        (
            format!("{BGP}{BGP}"),
            "line 6: duplicate 'service bgp' block",
        ),
        (
            format!("{BGP}service krib {{\n}}\nservice krib {{\n}}\n"),
            "line 8: duplicate 'service krib' block",
        ),
        (
            format!("{BGP}foo bar\n"),
            "line 6: unknown top-level block 'foo'",
        ),
    ];
    for bin in [env!("CARGO_BIN_EXE_ggbgpd"), env!("CARGO_BIN_EXE_ggrtd")] {
        for (text, expected) in &cases {
            let dir = TempDir::new().unwrap();
            let config = dir.path().join("ggrt.conf");
            fs::write(&config, text).unwrap();
            let log = dir.path().join("stderr");
            let child = Command::new(bin)
                .arg("--config")
                .arg(&config)
                .arg("--grpc-socket")
                .arg(dir.path().join("daemon.sock"))
                .stdout(Stdio::null())
                .stderr(File::create(&log).unwrap())
                .spawn()
                .unwrap();
            let daemon = Mutex::new(Daemon(child));
            poll_until(
                || async { daemon.lock().unwrap().0.try_wait().unwrap().is_some() },
                &format!("{bin} kept running: {expected}"),
            )
            .await;
            let status = daemon.lock().unwrap().0.wait().unwrap();
            assert!(!status.success(), "{bin}: {expected}");
            let stderr = fs::read_to_string(&log).unwrap();
            assert!(stderr.contains(expected), "{bin}: {expected}: {stderr}");
        }
    }
}
