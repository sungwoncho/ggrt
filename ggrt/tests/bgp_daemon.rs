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

use ggrt::bgp::grpc::BgpClient;
use ggrt::conf::testutil::TempDir;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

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

impl Daemon {
    fn signal(&self, signal: libc::c_int) {
        // SAFETY: kill(2) on our own child's pid.
        let rc = unsafe { libc::kill(self.0.id() as libc::pid_t, signal) };
        assert_eq!(rc, 0, "kill: {}", io::Error::last_os_error());
    }
}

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

// SIGHUP leaves the daemon running, also when its log goes away with the
// terminal. SIGTERM still stops it cleanly.
#[tokio::test]
async fn test_daemon_ignores_sighup() {
    let dir = TempDir::new().unwrap();
    let config = dir.path().join("ggrt.conf");
    fs::write(
        &config,
        "service bgp {\n  asn 65000\n  router-id 5.5.5.5\n  listen-addr 127.0.0.1:0\n}\n",
    )
    .unwrap();
    let socket = dir.path().join("ggbgpd.sock");
    let (log, writer) = io::pipe().unwrap();
    let mut log = BufReader::new(log);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ggbgpd"));
    cmd.arg("--config")
        .arg(&config)
        .arg("--grpc-socket")
        .arg(&socket)
        .stdout(writer.try_clone().unwrap())
        .stderr(writer);
    let mut daemon = Daemon(cmd.spawn().unwrap());
    // Close our copies of the pipe's write end.
    drop(cmd);
    let url = format!("unix:{}", socket.display());
    poll_until(
        || async { BgpClient::connect(url.clone()).await.is_ok() },
        "gRPC never came up",
    )
    .await;
    let client = BgpClient::connect(url).await.unwrap();

    daemon.signal(libc::SIGHUP);
    let mut line = String::new();
    while !line.contains("received SIGHUP") {
        line.clear();
        assert_ne!(log.read_line(&mut line).unwrap(), 0, "daemon exited");
    }

    drop(log);
    daemon.signal(libc::SIGHUP);
    for (index, addr) in ["192.0.2.1", "192.0.2.2"].into_iter().enumerate() {
        client.add_peer(addr.to_string(), None).await.unwrap();
        assert_eq!(client.get_peers().await.unwrap().len(), index + 1);
    }

    daemon.signal(libc::SIGTERM);
    assert!(daemon.0.wait().unwrap().success());
}
