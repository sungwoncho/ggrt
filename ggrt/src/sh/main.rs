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

mod cmd_bgp;
mod cmd_configure;
mod cmd_configure_edit;
mod cmd_krib;
mod cmd_rpki;
mod cmd_show;
mod grammar;
mod parser;
mod shell;
mod util;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process;

use ggrt::conf::fs::{default_socket_path, system_socket_path};
use shell::{Service, Shell};

#[tokio::main]
async fn main() {
    let (grpc_addrs, command) = parse_args();
    let shell = Shell::new(grpc_addrs, command);

    if let Err(err) = shell.run().await {
        eprintln!("{}", err);
        process::exit(1);
    }
}

const USAGE: &str = "Usage: ggsh [OPTIONS] [COMMAND...]

Without COMMAND, ggsh starts an interactive shell. With COMMAND, it runs
that command once and exits, e.g. `ggsh show bgp summary`.

Options:
      --bgp-addr <addr>    gRPC address of ggrtd or ggbgpd (default: the
                           user's daemon socket, then the one in /run/ggrt)
  -h, --help               Print this help
  -V, --version            Print version";

fn parse_args() -> (HashMap<Service, String>, Option<Vec<String>>) {
    let mut args = std::env::args().skip(1);
    let mut bgp_addr: Option<String> = None;
    let mut command = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bgp-addr" => {
                bgp_addr = Some(args.next().unwrap_or_else(|| {
                    eprintln!("{arg} requires a value");
                    process::exit(1);
                }));
            }
            "--help" | "-h" => {
                println!("{}", USAGE);
                process::exit(0);
            }
            "--version" | "-V" => {
                println!("ggsh {}", env!("CARGO_PKG_VERSION"));
                process::exit(0);
            }
            _ => {
                command.push(arg);
                command.extend(args);
                break;
            }
        }
    }

    let bgp_addr = bgp_addr.unwrap_or_else(|| {
        let sockets = daemon_sockets(default_socket_path, system_socket_path);
        match sockets.iter().find(|socket| socket.exists()) {
            Some(socket) => format!("unix:{}", socket.display()),
            None => {
                let tried: Vec<String> = sockets
                    .iter()
                    .map(|socket| socket.display().to_string())
                    .collect();
                eprintln!(
                    "no daemon socket at {}; is ggrtd or ggbgpd running? Or pass --bgp-addr <addr>",
                    tried.join(" or ")
                );
                process::exit(1);
            }
        }
    });

    let mut grpc_addrs = HashMap::new();
    // One daemon serves both.
    grpc_addrs.insert(Service::Krib, bgp_addr.clone());
    grpc_addrs.insert(Service::Bgpgg, bgp_addr);

    let command = if command.is_empty() {
        None
    } else {
        Some(command)
    };

    (grpc_addrs, command)
}

/// A daemon's socket path, by daemon name.
type SocketPath = fn(&str) -> PathBuf;

/// Daemon sockets to try, in order: the user's own daemons, then the
/// system's. `ggrtd` before `ggbgpd` in each.
fn daemon_sockets(user: SocketPath, system: SocketPath) -> Vec<PathBuf> {
    let mut sockets = Vec::new();
    for socket_path in [user, system] {
        for daemon in ["ggrtd", "ggbgpd"] {
            let socket = socket_path(daemon);
            if !sockets.contains(&socket) {
                sockets.push(socket);
            }
        }
    }
    sockets
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(daemon: &str) -> PathBuf {
        PathBuf::from(format!("/run/user/1000/ggrt/{}.sock", daemon))
    }

    fn system(daemon: &str) -> PathBuf {
        PathBuf::from(format!("/run/ggrt/{}.sock", daemon))
    }

    #[test]
    fn test_daemon_sockets() {
        let cases: [(SocketPath, &[&str]); 2] = [
            (
                user,
                &[
                    "/run/user/1000/ggrt/ggrtd.sock",
                    "/run/user/1000/ggrt/ggbgpd.sock",
                    "/run/ggrt/ggrtd.sock",
                    "/run/ggrt/ggbgpd.sock",
                ],
            ),
            // Root: the user's sockets are the system's.
            (system, &["/run/ggrt/ggrtd.sock", "/run/ggrt/ggbgpd.sock"]),
        ];
        for (user_path, expected) in cases {
            let expected: Vec<PathBuf> = expected.iter().map(PathBuf::from).collect();
            assert_eq!(daemon_sockets(user_path, system), expected);
        }
    }
}
