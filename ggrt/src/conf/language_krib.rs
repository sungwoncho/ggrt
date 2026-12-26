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

use crate::conf::language::{
    expect_word, finish_statement, parse_err, parse_items, stmts, write_block, Item, ParseError,
    Token,
};

/// Kernel metric of our routes when `metric` isn't set.
pub const DEFAULT_METRIC: u32 = 20;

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
}

impl KribServiceBody {
    pub fn metric(&self) -> u32 {
        stmts(&self.items)
            .find_map(|stmt| match stmt {
                KribStmt::Metric(metric) => Some(*metric),
                KribStmt::RetainFib(_) => None,
            })
            .unwrap_or(DEFAULT_METRIC)
    }

    pub fn retain_fib(&self) -> bool {
        stmts(&self.items)
            .find_map(|stmt| match stmt {
                KribStmt::RetainFib(retain) => Some(*retain),
                KribStmt::Metric(_) => None,
            })
            .unwrap_or(true)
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
        }
    }
}

pub(crate) fn parse_krib_body(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<KribServiceBody, ParseError> {
    let mut seen_metric = false;
    let mut seen_retain_fib = false;
    let items = parse_items(tokens, pos, "service krib", |key, line, tokens, pos| {
        let stmt = match key {
            "metric" => {
                if seen_metric {
                    return Err(parse_err(line, "duplicate 'metric'"));
                }
                seen_metric = true;
                let (value, _) = expect_word(tokens, pos)
                    .map_err(|_| parse_err(line, "metric requires a number"))?;
                // 0 is what `ip route add` uses, so it isn't ours alone.
                let metric = value
                    .parse()
                    .ok()
                    .filter(|metric| *metric != 0)
                    .ok_or_else(|| parse_err(line, format!("invalid metric '{}'", value)))?;
                KribStmt::Metric(metric)
            }
            "retain-fib" => {
                if seen_retain_fib {
                    return Err(parse_err(line, "duplicate 'retain-fib'"));
                }
                seen_retain_fib = true;
                let (value, _) = expect_word(tokens, pos)
                    .map_err(|_| parse_err(line, "retain-fib requires true or false"))?;
                let retain = value
                    .parse()
                    .map_err(|_| parse_err(line, format!("invalid retain-fib '{}'", value)))?;
                KribStmt::RetainFib(retain)
            }
            other => return Err(parse_err(line, format!("unknown krib setting '{}'", other))),
        };
        finish_statement(tokens, pos)?;
        Ok(stmt)
    })?;
    Ok(KribServiceBody { items })
}

#[cfg(test)]
mod tests {
    use crate::conf::language::parse;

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
    fn test_parse_krib_and_bgp() {
        let input =
            "service krib {\n  metric 30\n}\n\nservice bgp {\n  asn 1\n  router-id 1.1.1.1\n}\n";
        let root = parse(input).unwrap();
        assert_eq!(root.krib().unwrap().metric(), 30);
        assert!(root.bgp().is_some());
        assert_eq!(root.to_string(), input);
    }
}
