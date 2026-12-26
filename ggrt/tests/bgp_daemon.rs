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
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::thread;
use tokio::process::Command as TokioCommand;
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

/// A pipe with no room left, as when its reader has stopped reading.
fn full_pipe() -> (io::PipeReader, io::PipeWriter) {
    let (reader, writer) = io::pipe().unwrap();
    let set_flags = |flags: libc::c_int| {
        // SAFETY: the descriptor is open.
        let result = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, flags) };
        assert_eq!(result, 0);
    };
    set_flags(libc::O_NONBLOCK);
    for chunk_len in [4096, 1] {
        while (&writer).write(&vec![b'\n'; chunk_len]).is_ok() {}
    }
    set_flags(0);
    (reader, writer)
}

// When nothing reads stdout, the daemon serves and stops as usual. Lines
// that waited come out once it is read again.
#[tokio::test]
async fn test_daemon_survives_blocked_stdout() {
    let tests = [
        ("logs", "info", "", "BGP starting"),
        ("json", "error", "json {}", "\"metric\":\"PeerCount\""),
        (
            "cloudwatch-emf",
            "error",
            "cloudwatch-emf { namespace Ggrt/Bgp }",
            "\"PeerCount\":0",
        ),
    ];
    for (name, log_level, sink, expected) in tests {
        for read_again in [false, true] {
            let dir = TempDir::new().unwrap();
            let config = dir.path().join("ggrt.conf");
            fs::write(
                &config,
                format!(
                    "service bgp {{\n  asn 65000\n  router-id 5.5.5.5\n  listen-addr 127.0.0.1:0\n  log-level {log_level}\n  telemetry {{ {sink} }}\n}}\n"
                ),
            )
            .unwrap();
            let socket = dir.path().join("ggbgpd.sock");
            let (mut reader, writer) = full_pipe();
            let mut daemon = TokioCommand::new(env!("CARGO_BIN_EXE_ggbgpd"))
                .arg("--config")
                .arg(&config)
                .arg("--grpc-socket")
                .arg(&socket)
                .stdout(writer)
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();

            let url = format!("unix:{}", socket.display());
            let get_peers = || async {
                match BgpClient::connect(url.clone()).await {
                    Ok(client) => client.get_peers().await.is_ok(),
                    Err(_) => false,
                }
            };
            timeout(
                Duration::from_secs(60),
                poll_until(get_peers, "gRPC never came up"),
            )
            .await
            .unwrap_or_else(|_| panic!("{name}: server never answered"));

            let (output, _blocked) = if read_again {
                let output = thread::spawn(move || {
                    let mut output = String::new();
                    reader.read_to_string(&mut output).unwrap();
                    output
                });
                (Some(output), None)
            } else {
                (None, Some(reader))
            };
            let pid = daemon.id().unwrap() as libc::pid_t;
            // SAFETY: the daemon is our child and not reaped yet.
            unsafe { libc::kill(pid, libc::SIGTERM) };
            let status = timeout(Duration::from_secs(30), daemon.wait())
                .await
                .unwrap_or_else(|_| panic!("{name}: still running after SIGTERM"))
                .unwrap();
            assert!(status.success(), "{name}: {status}");
            if let Some(output) = output {
                let output = output.join().unwrap();
                assert!(output.contains(expected), "{name}: {output}");
            }
        }
    }
}
