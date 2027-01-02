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

//! The `service krib { ... }` block.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::conf::lang::{
    expect_word, finish_statement, parse_err, parse_items, stmts, write_block, Item, ParseError,
    Token,
};
use crate::conf::lang_bgp::ValueKind;
use crate::net::SourceAddr;

/// Kernel metric of our routes when `metric` isn't set.
pub const DEFAULT_METRIC: u32 = 20;
/// How often we read all of the kernel's routes to correct our copy, when
/// `fib-sync-interval` isn't set.
pub const DEFAULT_FIB_SYNC_INTERVAL: Duration = Duration::from_secs(600);
/// Minimum `fib-sync-interval`. Reading a big table takes seconds.
const MIN_FIB_SYNC_SECS: u32 = 60;

/// Body of `service krib { ... }`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct KribServiceBody {
    pub items: Vec<Item<KribStmt>>,
}

/// A statement of `service krib { ... }`.
#[derive(Debug, Clone, PartialEq)]
pub enum KribStmt {
    /// Kernel metric of our routes.
    Metric(u32),
    /// Whether our routes stay in the kernel when we stop.
    RetainFib(bool),
    /// Seconds between reads of all the kernel's routes. 0 for never.
    FibSyncInterval(u32),
    /// Source address of our IPv4 routes.
    SourceIpv4(Ipv4Addr),
    /// Source address of our IPv6 routes.
    SourceIpv6(Ipv6Addr),
}

impl KribServiceBody {
    pub fn metric(&self) -> u32 {
        stmts(&self.items)
            .find_map(|stmt| match stmt {
                KribStmt::Metric(metric) => Some(*metric),
                _ => None,
            })
            .unwrap_or(DEFAULT_METRIC)
    }

    pub fn retain_fib(&self) -> bool {
        stmts(&self.items)
            .find_map(|stmt| match stmt {
                KribStmt::RetainFib(retain) => Some(*retain),
                _ => None,
            })
            .unwrap_or(true)
    }

    /// Time between reads of all the kernel's routes. None for never.
    pub fn fib_sync_interval(&self) -> Option<Duration> {
        let secs = stmts(&self.items).find_map(|stmt| match stmt {
            KribStmt::FibSyncInterval(secs) => Some(*secs),
            _ => None,
        });
        match secs {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs.into())),
            None => Some(DEFAULT_FIB_SYNC_INTERVAL),
        }
    }

    pub fn source_ipv4(&self) -> Option<Ipv4Addr> {
        stmts(&self.items).find_map(|stmt| match stmt {
            KribStmt::SourceIpv4(addr) => Some(*addr),
            _ => None,
        })
    }

    pub fn source_ipv6(&self) -> Option<Ipv6Addr> {
        stmts(&self.items).find_map(|stmt| match stmt {
            KribStmt::SourceIpv6(addr) => Some(*addr),
            _ => None,
        })
    }
}

impl fmt::Display for KribServiceBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "service krib", &self.items)
    }
}

impl fmt::Display for KribStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KribStmt::Metric(metric) => write!(f, "metric {}", metric),
            KribStmt::RetainFib(retain) => write!(f, "retain-fib {}", retain),
            KribStmt::FibSyncInterval(secs) => write!(f, "fib-sync-interval {}", secs),
            KribStmt::SourceIpv4(addr) => write!(f, "source-ipv4 {}", addr),
            KribStmt::SourceIpv6(addr) => write!(f, "source-ipv6 {}", addr),
        }
    }
}

/// Settings inside `service krib { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KribKey {
    Metric,
    RetainFib,
    FibSyncInterval,
    SourceIpv4,
    SourceIpv6,
}

impl KribKey {
    pub fn all() -> &'static [KribKey] {
        &[
            KribKey::Metric,
            KribKey::RetainFib,
            KribKey::FibSyncInterval,
            KribKey::SourceIpv4,
            KribKey::SourceIpv6,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            KribKey::Metric => "metric",
            KribKey::RetainFib => "retain-fib",
            KribKey::FibSyncInterval => "fib-sync-interval",
            KribKey::SourceIpv4 => "source-ipv4",
            KribKey::SourceIpv6 => "source-ipv6",
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            KribKey::Metric => "Kernel metric of our routes",
            KribKey::RetainFib => "Keep our routes in the kernel when we stop",
            KribKey::FibSyncInterval => {
                "Seconds between reads of all the kernel's routes, 0 for never"
            }
            KribKey::SourceIpv4 => "Source address of our IPv4 routes",
            KribKey::SourceIpv6 => "Source address of our IPv6 routes",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            KribKey::Metric | KribKey::FibSyncInterval => ValueKind::U32,
            KribKey::RetainFib => ValueKind::Bool,
            KribKey::SourceIpv4 => ValueKind::Ipv4,
            KribKey::SourceIpv6 => ValueKind::Ipv6,
        }
    }
}

impl KribStmt {
    pub fn key(&self) -> KribKey {
        match self {
            KribStmt::Metric(_) => KribKey::Metric,
            KribStmt::RetainFib(_) => KribKey::RetainFib,
            KribStmt::FibSyncInterval(_) => KribKey::FibSyncInterval,
            KribStmt::SourceIpv4(_) => KribKey::SourceIpv4,
            KribStmt::SourceIpv6(_) => KribKey::SourceIpv6,
        }
    }

    pub fn parse(key: KribKey, value: &str) -> Result<KribStmt, String> {
        let stmt = match key {
            // 0 is what `ip route add` uses, so it isn't ours alone.
            KribKey::Metric => value
                .parse()
                .ok()
                .filter(|metric| *metric != 0)
                .map(KribStmt::Metric),
            KribKey::RetainFib => value.parse().ok().map(KribStmt::RetainFib),
            KribKey::FibSyncInterval => {
                let secs = value.parse().ok();
                return secs
                    .filter(|secs| *secs == 0 || *secs >= MIN_FIB_SYNC_SECS)
                    .map(KribStmt::FibSyncInterval)
                    .ok_or_else(|| {
                        format!(
                            "invalid fib-sync-interval '{}': must be 0 or at least {} seconds",
                            value, MIN_FIB_SYNC_SECS
                        )
                    });
            }
            KribKey::SourceIpv4 => value
                .parse()
                .ok()
                .filter(|addr: &Ipv4Addr| SourceAddr::try_from(IpAddr::V4(*addr)).is_ok())
                .map(KribStmt::SourceIpv4),
            KribKey::SourceIpv6 => value
                .parse()
                .ok()
                .filter(|addr: &Ipv6Addr| SourceAddr::try_from(IpAddr::V6(*addr)).is_ok())
                .map(KribStmt::SourceIpv6),
        };
        stmt.ok_or_else(|| format!("invalid {} '{}'", key.as_str(), value))
    }
}

pub(crate) fn parse_krib_body(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<KribServiceBody, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "service krib", |word, line, tokens, pos| {
        let key = KribKey::all()
            .iter()
            .copied()
            .find(|key| key.as_str() == word)
            .ok_or_else(|| parse_err(line, format!("unknown krib setting '{}'", word)))?;
        if seen.contains(&key) {
            return Err(parse_err(line, format!("duplicate '{}'", word)));
        }
        seen.push(key);
        let (value, _) = expect_word(tokens, pos).map_err(|_| {
            let expected = match key {
                KribKey::Metric | KribKey::FibSyncInterval => "a number",
                KribKey::RetainFib => "true or false",
                KribKey::SourceIpv4 => "an IPv4 address",
                KribKey::SourceIpv6 => "an IPv6 address",
            };
            parse_err(line, format!("{} requires {}", word, expected))
        })?;
        let stmt = KribStmt::parse(key, &value).map_err(|err| parse_err(line, err))?;
        finish_statement(tokens, pos)?;
        Ok(stmt)
    })?;
    Ok(KribServiceBody { items })
}

#[cfg(test)]
mod tests {
    use crate::conf::lang::parse;

    #[test]
    fn test_parse_krib() {
        // (input, metric and retain-fib or the error)
        let cases = [
            ("service krib {}", Ok((20, true))),
            ("service krib {\n  metric 30\n}", Ok((30, true))),
            (
                "service krib {\n  # ours\n  metric 30 # high\n}\n",
                Ok((30, true)),
            ),
            ("service krib {\n  retain-fib false\n}", Ok((20, false))),
            (
                "service krib {\n  retain-fib true\n  metric 30\n}",
                Ok((30, true)),
            ),
            (
                "service krib { retain-fib }",
                Err("retain-fib requires true or false"),
            ),
            (
                "service krib { retain-fib yes }",
                Err("invalid retain-fib 'yes'"),
            ),
            (
                "service krib {\n retain-fib true\n retain-fib true\n}",
                Err("duplicate 'retain-fib'"),
            ),
            ("service krib { metric }", Err("metric requires a number")),
            ("service krib { metric x }", Err("invalid metric 'x'")),
            ("service krib { metric 0 }", Err("invalid metric '0'")),
            ("service krib { metric 1 2 }", Err("")),
            (
                "service krib {\n metric 1\n metric 2\n}",
                Err("duplicate 'metric'"),
            ),
            (
                "service krib { source-ipv4 }",
                Err("source-ipv4 requires an IPv4 address"),
            ),
            (
                "service krib { source-ipv4 fd00::1 }",
                Err("invalid source-ipv4 'fd00::1'"),
            ),
            (
                "service krib { source-ipv4 127.0.0.1 }",
                Err("invalid source-ipv4 '127.0.0.1'"),
            ),
            (
                "service krib { source-ipv6 192.0.2.1 }",
                Err("invalid source-ipv6 '192.0.2.1'"),
            ),
            (
                "service krib { source-ipv6 fe80::1 }",
                Err("invalid source-ipv6 'fe80::1'"),
            ),
            (
                "service krib { table 5 }",
                Err("unknown krib setting 'table'"),
            ),
        ];
        for (input, expected) in cases {
            match (parse(input), expected) {
                (Ok(root), Ok(expected)) => {
                    let body = root.krib().unwrap();
                    let parsed = (body.metric(), body.retain_fib());
                    assert_eq!(parsed, expected, "{:?}", input);
                    assert!(root.bgp().is_none(), "{:?}", input);
                    assert_eq!(root.to_string(), input, "{:?}", input);
                }
                (Err(err), Err(message)) => {
                    assert!(err.message.contains(message), "{:?}: {}", input, err)
                }
                (result, _) => panic!("{:?}: unexpected {:?}", input, result),
            }
        }
    }

    #[test]
    fn test_fib_sync_interval() {
        // (setting, seconds between checks)
        let cases = [
            ("", Ok(Some(600))),
            ("fib-sync-interval 0", Ok(None)),
            ("fib-sync-interval 60", Ok(Some(60))),
            (
                "fib-sync-interval 59",
                Err("invalid fib-sync-interval '59': must be 0 or at least 60 seconds"),
            ),
            ("fib-sync-interval 1", Err("must be 0 or at least 60")),
            ("fib-sync-interval -1", Err("must be 0 or at least 60")),
            (
                "fib-sync-interval",
                Err("fib-sync-interval requires a number"),
            ),
        ];
        for (setting, expected) in cases {
            let input = format!("service krib {{\n  {}\n}}\n", setting);
            match (parse(&input), expected) {
                (Ok(root), Ok(expected)) => {
                    let interval = root.krib().unwrap().fib_sync_interval();
                    assert_eq!(interval.map(|interval| interval.as_secs()), expected);
                    assert!(root.to_string().contains(setting), "{}", setting);
                }
                (Err(err), Err(message)) => {
                    assert!(err.message.contains(message), "{:?}: {}", input, err)
                }
                (result, _) => panic!("{:?}: unexpected {:?}", input, result),
            }
        }
    }

    #[test]
    fn test_parse_source_addrs() {
        let ipv4 = "source-ipv4 172.23.211.1";
        let ipv6 = "source-ipv6 fd0d:fbde:bca5::1";
        // (settings, whether there is an IPv4 and an IPv6 source address)
        let cases = [
            (vec![], false, false),
            (vec![ipv4], true, false),
            (vec![ipv6], false, true),
            (vec![ipv4, ipv6], true, true),
        ];
        for (settings, has_ipv4, has_ipv6) in cases {
            let input = format!("service krib {{\n  {}\n}}\n", settings.join("\n  "));
            let root = parse(&input).unwrap();
            let body = root.krib().unwrap();
            let expected = has_ipv4.then_some("172.23.211.1".parse().unwrap());
            assert_eq!(body.source_ipv4(), expected, "{:?}", input);
            let expected = has_ipv6.then_some("fd0d:fbde:bca5::1".parse().unwrap());
            assert_eq!(body.source_ipv6(), expected, "{:?}", input);
            for setting in settings {
                assert!(root.to_string().contains(setting), "{:?}", input);
            }
        }
    }

    #[test]
    fn test_parse_krib_and_bgp() {
        let input =
            "service krib {\n  metric 30\n}\n\nservice bgp {\n  asn 1\n  router-id 1.1.1.1\n}\n";
        let root = parse(input).unwrap();
        assert_eq!(root.krib().unwrap().metric(), 30);
        assert!(root.bgp().is_some());
        assert_eq!(root.to_string(), input);
    }
}
