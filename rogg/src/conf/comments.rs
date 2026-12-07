// Copyright 2026 rogg Authors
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

//! Carry `#` comments from a config text over to its canonical rewrite.
//!
//! The parser drops comments, so a rewrite from the config model has none.
//! A comment belongs to the line after it, or to the line it ends. Lines are
//! keyed by their block path, so a comment goes back above the same line in
//! the same block. A comment whose line is gone is dropped. Only comments
//! inside a `service` block are carried: the rest of the file is not
//! rewritten.

use std::collections::{HashMap, VecDeque};
use std::mem;

/// The comments that belong to one line.
#[derive(Debug, Default, Clone)]
struct Comments {
    above: Vec<String>,
    inline: Option<String>,
}

/// One code line: its block path, its code with whitespace collapsed, and
/// its comments.
struct Line {
    path: Vec<String>,
    code: String,
    comments: Comments,
}

/// `canonical` with the comments of `source` put back.
pub fn carry_comments(source: &str, canonical: &str) -> String {
    let mut exact: HashMap<(Vec<String>, String), VecDeque<Comments>> = HashMap::new();
    let mut by_word: HashMap<(Vec<String>, String), Vec<Comments>> = HashMap::new();
    for line in code_lines(source) {
        if line.path.is_empty() {
            continue;
        }
        by_word
            .entry((line.path.clone(), first_word(&line.code)))
            .or_default()
            .push(line.comments.clone());
        if line.comments.above.is_empty() && line.comments.inline.is_none() {
            continue;
        }
        exact
            .entry((line.path, line.code))
            .or_default()
            .push_back(line.comments);
    }

    let canonical_lines = code_lines(canonical);
    let mut word_count: HashMap<(Vec<String>, String), usize> = HashMap::new();
    for line in &canonical_lines {
        *word_count
            .entry((line.path.clone(), first_word(&line.code)))
            .or_default() += 1;
    }

    let mut out = String::new();
    let mut lines = canonical_lines.into_iter();
    for raw in canonical.lines() {
        let (code, _) = split_comment(raw);
        if code.trim().is_empty() {
            out.push_str(raw);
            out.push('\n');
            continue;
        }
        let Some(line) = lines.next() else {
            break;
        };
        let closes = line.code.starts_with('}');
        let word_key = (line.path.clone(), first_word(&line.code));
        let comments = exact
            .get_mut(&(line.path, line.code))
            .and_then(|queue| queue.pop_front())
            .or_else(|| {
                // A line whose value changed keeps its comments if its first
                // word is unique in its block on both sides.
                let source = by_word.get(&word_key)?;
                if source.len() == 1 && word_count.get(&word_key) == Some(&1) {
                    source.first().cloned()
                } else {
                    None
                }
            })
            .unwrap_or_default();
        // Comments at the end of a block are indented like its body.
        let mut indent = raw[..raw.len() - raw.trim_start().len()].to_string();
        if closes {
            indent.push_str("  ");
        }
        for comment in &comments.above {
            out.push_str(&indent);
            out.push_str(comment);
            out.push('\n');
        }
        out.push_str(raw.trim_end());
        if let Some(inline) = &comments.inline {
            out.push(' ');
            out.push_str(inline);
        }
        out.push('\n');
    }
    if !canonical.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

/// The code lines of `text` with their block paths and comments. Comments
/// after the last code line at their level are dropped.
fn code_lines(text: &str) -> Vec<Line> {
    let mut lines = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    for raw in text.lines() {
        let (code, comment) = split_comment(raw);
        let code = code.split_whitespace().collect::<Vec<_>>().join(" ");
        if code.is_empty() {
            if let Some(comment) = comment {
                pending.push(comment.to_string());
            }
            continue;
        }
        lines.push(Line {
            path: path.clone(),
            code: code.clone(),
            comments: Comments {
                above: mem::take(&mut pending),
                inline: comment.map(str::to_string),
            },
        });
        if let Some(header) = code.strip_suffix('{') {
            path.push(header.trim_end().to_string());
        } else if code.starts_with('}') {
            path.pop();
        }
    }
    lines
}

/// Split a line into its code and its `#` comment, outside quotes.
fn split_comment(line: &str) -> (&str, Option<&str>) {
    let mut in_quote = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_quote = !in_quote,
            '#' if !in_quote => return (&line[..i], Some(line[i..].trim_end())),
            _ => {}
        }
    }
    (line, None)
}

fn first_word(code: &str) -> String {
    code.split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_carry_comments() {
        let source = "\
service bgp {
  # our AS
  asn 65001 # public
  router-id 1.1.1.1

  # upstream
  peer 10.0.0.1 {
    remote-as 65002
    # end of peer
  }

  # gone
  peer 10.0.0.9 {
    remote-as 9
  }
  sys-descr \"a # not a comment\"
  # end of bgp
}
# after the block
";
        // (name, canonical, expected)
        let cases = [
            (
                "unchanged",
                "service bgp {\n  asn 65001\n  router-id 1.1.1.1\n  peer 10.0.0.1 {\n    remote-as 65002\n  }\n  peer 10.0.0.9 {\n    remote-as 9\n  }\n  sys-descr \"a # not a comment\"\n}\n",
                "service bgp {\n  # our AS\n  asn 65001 # public\n  router-id 1.1.1.1\n  # upstream\n  peer 10.0.0.1 {\n    remote-as 65002\n    # end of peer\n  }\n  # gone\n  peer 10.0.0.9 {\n    remote-as 9\n  }\n  sys-descr \"a # not a comment\"\n  # end of bgp\n}\n",
            ),
            (
                "value changed, block removed, block added",
                "service bgp {\n  asn 65003\n  router-id 1.1.1.1\n  peer 10.0.0.1 {\n    remote-as 65004\n  }\n  peer 10.0.0.2 {\n    remote-as 7\n  }\n}\n",
                "service bgp {\n  # our AS\n  asn 65003 # public\n  router-id 1.1.1.1\n  # upstream\n  peer 10.0.0.1 {\n    remote-as 65004\n    # end of peer\n  }\n  peer 10.0.0.2 {\n    remote-as 7\n  }\n  # end of bgp\n}\n",
            ),
            (
                "no trailing newline",
                "service bgp {\n  asn 1\n}",
                "service bgp {\n  # our AS\n  asn 1 # public\n  # end of bgp\n}",
            ),
        ];
        for (name, canonical, expected) in cases {
            assert_eq!(carry_comments(source, canonical), expected, "{}", name);
        }
        let plain = "service bgp {\n  asn 1\n}\n";
        assert_eq!(carry_comments(plain, plain), plain);
    }
}
