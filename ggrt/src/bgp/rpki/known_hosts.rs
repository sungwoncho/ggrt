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

//! Host key check against an OpenSSH known_hosts file, as OpenSSH's own
//! client does it (sshd(8), SSH_KNOWN_HOSTS_FILE_FORMAT).

use data_encoding::BASE64;
use hmac::{Hmac, Mac};
use russh::keys::ssh_key::PublicKey;
use sha1::Sha1;

/// Result of looking up a server's host key.
#[derive(Debug, PartialEq, Eq)]
pub enum HostKeyStatus {
    /// A line for the host lists the key.
    Known,
    /// A `@revoked` line for the host lists the key (1-based line number).
    Revoked(usize),
    /// Lines for the host list other keys of the same type, none this one.
    Changed(usize),
    /// No usable line for the host and key type.
    NotFound,
}

/// Checks `key` for `host` and `port` against known_hosts `contents`.
/// A revoked key is refused whatever the other lines say. Lines that don't
/// parse, `@cert-authority` lines and unknown markers are skipped.
pub fn check_host_key(contents: &str, host: &str, port: u16, key: &PublicKey) -> HostKeyStatus {
    let host = host.to_ascii_lowercase();
    let name = if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    };

    let mut known = false;
    let mut changed = None;
    for (index, line) in contents.lines().enumerate() {
        let line_no = index + 1;
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let Some(mut first) = fields.next() else {
            continue;
        };
        let marker = if first.starts_with('@') {
            let marker = first;
            let Some(next) = fields.next() else {
                continue;
            };
            first = next;
            Some(marker)
        } else {
            None
        };
        let (Some(key_type), Some(key_base64)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !hosts_match(&name, first) {
            continue;
        }
        let Ok(recorded) = PublicKey::from_openssh(&format!("{key_type} {key_base64}")) else {
            continue;
        };
        let same_key = recorded.key_data() == key.key_data();
        match marker {
            None => {}
            Some("@revoked") if same_key => return HostKeyStatus::Revoked(line_no),
            Some(_) => continue,
        }
        if same_key {
            known = true;
        } else if recorded.algorithm() == key.algorithm() && changed.is_none() {
            changed = Some(line_no);
        }
    }

    match (known, changed) {
        (true, _) => HostKeyStatus::Known,
        (false, Some(line_no)) => HostKeyStatus::Changed(line_no),
        (false, None) => HostKeyStatus::NotFound,
    }
}

/// Matches a host name against a known_hosts host field: one hashed name
/// (`|1|salt|hash`), or comma-separated patterns where a matching `!`
/// pattern rules the line out.
fn hosts_match(name: &str, field: &str) -> bool {
    if let Some(hashed) = field.strip_prefix("|1|") {
        return hashed_match(name, hashed);
    }
    let mut matched = false;
    for pattern in field.split(',') {
        let pattern = pattern.to_ascii_lowercase();
        if let Some(negated) = pattern.strip_prefix('!') {
            if glob_match(name.as_bytes(), negated.as_bytes()) {
                return false;
            }
        } else if glob_match(name.as_bytes(), pattern.as_bytes()) {
            matched = true;
        }
    }
    matched
}

/// HMAC-SHA1 of the name keyed by the salt, as `ssh-keygen -H` writes it.
fn hashed_match(name: &str, hashed: &str) -> bool {
    let Some((salt, hash)) = hashed.split_once('|') else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (
        BASE64.decode(salt.as_bytes()),
        BASE64.decode(hash.as_bytes()),
    ) else {
        return false;
    };
    let Ok(mac) = Hmac::<Sha1>::new_from_slice(&salt) else {
        return false;
    };
    mac.chain_update(name.as_bytes())
        .verify_slice(&hash)
        .is_ok()
}

/// Glob match with `*` (any run of characters) and `?` (one character).
fn glob_match(text: &[u8], pattern: &[u8]) -> bool {
    let (mut text_pos, mut pattern_pos) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while text_pos < text.len() {
        match pattern.get(pattern_pos) {
            Some(b'*') => {
                star = Some((pattern_pos, text_pos));
                pattern_pos += 1;
            }
            Some(&byte) if byte == b'?' || byte == text[text_pos] => {
                text_pos += 1;
                pattern_pos += 1;
            }
            _ => match star {
                Some((star_pattern, star_text)) => {
                    pattern_pos = star_pattern + 1;
                    text_pos = star_text + 1;
                    star = Some((star_pattern, star_text + 1));
                }
                None => return false,
            },
        }
    }
    pattern[pattern_pos..].iter().all(|&byte| byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::rand_core::OsRng;
    use russh::keys::{Algorithm, EcdsaCurve, PrivateKey};

    fn random_key(algorithm: Algorithm) -> PublicKey {
        PrivateKey::random(&mut OsRng, algorithm)
            .unwrap()
            .public_key()
            .clone()
    }

    fn openssh(key: &PublicKey) -> String {
        key.to_openssh().unwrap()
    }

    fn hashed_name(name: &str) -> String {
        let salt = [7u8; 20];
        let mac = Hmac::<Sha1>::new_from_slice(&salt)
            .unwrap()
            .chain_update(name.as_bytes())
            .finalize()
            .into_bytes();
        format!("|1|{}|{}", BASE64.encode(&salt), BASE64.encode(&mac))
    }

    #[test]
    fn test_check_host_key() {
        let key = random_key(Algorithm::Ed25519);
        let other = random_key(Algorithm::Ed25519);
        let ecdsa = random_key(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        });
        let (key, other, ecdsa) = (openssh(&key), openssh(&other), openssh(&ecdsa));
        let host = "[172.31.97.20]:2022";

        let cases: Vec<(&str, String, HostKeyStatus)> = vec![
            ("plain", format!("{host} {key}\n"), HostKeyStatus::Known),
            (
                "no newline, CRLF",
                format!("# c\r\n{host} {key}"),
                HostKeyStatus::Known,
            ),
            (
                "comment after key",
                format!("{host} {key} cache-1\n"),
                HostKeyStatus::Known,
            ),
            (
                "revoked then normal",
                format!("@revoked {host} {key}\n{host} {key}\n"),
                HostKeyStatus::Revoked(1),
            ),
            (
                "normal then revoked",
                format!("{host} {key}\n@revoked {host} {key}\n"),
                HostKeyStatus::Revoked(2),
            ),
            (
                "revoked wildcard",
                format!("@revoked * {key}\n{host} {key}\n"),
                HostKeyStatus::Revoked(1),
            ),
            (
                "revoked other key",
                format!("@revoked {host} {other}\n{host} {key}\n"),
                HostKeyStatus::Known,
            ),
            (
                "revoked for another host",
                format!("@revoked [10.0.0.1]:2022 {key}\n{host} {key}\n"),
                HostKeyStatus::Known,
            ),
            (
                "rotation, new first",
                format!("{host} {key}\n{host} {other}\n"),
                HostKeyStatus::Known,
            ),
            (
                "rotation, old first",
                format!("{host} {other}\n{host} {key}\n"),
                HostKeyStatus::Known,
            ),
            (
                "changed",
                format!("{host} {other}\n"),
                HostKeyStatus::Changed(1),
            ),
            (
                "other type only",
                format!("{host} {ecdsa}\n"),
                HostKeyStatus::NotFound,
            ),
            (
                "unreadable line of another type",
                format!("{host} ssh-rsa AAAA!!notbase64\n{host} {key}\n"),
                HostKeyStatus::Known,
            ),
            (
                "tab, two spaces, leading space",
                format!(" \t{host}\t{}\n", key.replacen(' ', "  ", 1)),
                HostKeyStatus::Known,
            ),
            (
                "wildcard",
                format!("[172.31.97.*]:2022 {key}\n"),
                HostKeyStatus::Known,
            ),
            (
                "question mark",
                format!("[172.31.97.2?]:2022 {key}\n"),
                HostKeyStatus::Known,
            ),
            (
                "wildcard, wrong port",
                format!("[172.31.97.*]:2023 {key}\n"),
                HostKeyStatus::NotFound,
            ),
            (
                "comma list",
                format!("cache.example,{host} {key}\n"),
                HostKeyStatus::Known,
            ),
            (
                "negated",
                format!("[172.31.97.*]:2022,!{host} {key}\n"),
                HostKeyStatus::NotFound,
            ),
            (
                "bare host for another port",
                format!("172.31.97.20 {key}\n"),
                HostKeyStatus::NotFound,
            ),
            (
                "hashed",
                format!("{} {key}\n", hashed_name(host)),
                HostKeyStatus::Known,
            ),
            (
                "hashed other host",
                format!("{} {key}\n", hashed_name("[172.31.97.21]:2022")),
                HostKeyStatus::NotFound,
            ),
            (
                "cert-authority line",
                format!("@cert-authority {host} {key}\n"),
                HostKeyStatus::NotFound,
            ),
            (
                "unknown marker",
                format!("@foo {host} {key}\n"),
                HostKeyStatus::NotFound,
            ),
            ("empty", String::new(), HostKeyStatus::NotFound),
        ];

        let key = PublicKey::from_openssh(&key).unwrap();
        for (name, contents, expected) in cases {
            assert_eq!(
                check_host_key(&contents, "172.31.97.20", 2022, &key),
                expected,
                "{name}"
            );
        }

        // Port 22 uses the bare host name, case-insensitively.
        let line = format!("Cache.Example {}\n", openssh(&key));
        assert_eq!(
            check_host_key(&line, "cache.example", 22, &key),
            HostKeyStatus::Known
        );
    }

    #[test]
    fn test_glob_match() {
        let cases = [
            ("abc", "abc", true),
            ("abc", "a*", true),
            ("abc", "*c", true),
            ("abc", "a*b*c", true),
            ("abc", "a?c", true),
            ("abc", "*", true),
            ("abc", "ab", false),
            ("abc", "a?", false),
            ("abcbd", "a*bd", true),
            ("", "*", true),
            ("", "?", false),
        ];
        for (text, pattern, expected) in cases {
            assert_eq!(
                glob_match(text.as_bytes(), pattern.as_bytes()),
                expected,
                "{text} {pattern}"
            );
        }
    }
}
