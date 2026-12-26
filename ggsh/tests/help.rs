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

//! `--help` and `--version` must work without a running daemon.

mod common;

use std::process::Command;

use common::ggsh_bin_path;
use ggrt::conf::testutil::TempDir;

fn run_ggsh(flag: &str) -> (bool, String) {
    let runtime_dir = TempDir::new().unwrap();
    let output = Command::new(ggsh_bin_path())
        .env("XDG_RUNTIME_DIR", runtime_dir.path())
        .arg(flag)
        .output()
        .expect("spawn ggsh");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[test]
fn test_help_without_daemon() {
    for flag in ["--help", "-h"] {
        let (ok, stdout) = run_ggsh(flag);
        assert!(ok, "{} should exit 0", flag);
        assert!(stdout.contains("Usage:"), "{}: {}", flag, stdout);
        assert!(stdout.contains("--bgp-addr"), "{}: {}", flag, stdout);
    }
}

#[test]
fn test_version_without_daemon() {
    for flag in ["--version", "-V"] {
        let (ok, stdout) = run_ggsh(flag);
        assert!(ok, "{} should exit 0", flag);
        assert!(
            stdout.contains(env!("CARGO_PKG_VERSION")),
            "{}: {}",
            flag,
            stdout
        );
    }
}
