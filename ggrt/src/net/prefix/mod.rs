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

//! Prefix data structures for IP routing tables.
//!
//! - `PrefixTrie`: Arena-allocated Patricia trie for subtree/covering queries.
//! - `PrefixMap`: HashMap + PrefixTrie kept in sync for hot-path lookups
//!   and prefix queries.

mod prefix_map;
mod trie;

pub use prefix_map::PrefixMap;
pub use trie::Prefix;
pub(crate) use trie::PrefixTrie;

use crate::net::IpNetwork;

/// The prefixes no other one in `prefixes` covers, each once.
pub(crate) fn outermost(prefixes: impl IntoIterator<Item = IpNetwork>) -> Vec<IpNetwork> {
    let mut prefixes: Vec<IpNetwork> = prefixes.into_iter().collect();
    // Shorter first, so a prefix comes after any that covers it.
    prefixes.sort_unstable_by_key(IpNetwork::prefix_len);
    let mut ipv4 = PrefixTrie::new();
    let mut ipv6 = PrefixTrie::new();
    prefixes.retain(|prefix| match prefix {
        IpNetwork::V4(net) => insert_uncovered(&mut ipv4, *net),
        IpNetwork::V6(net) => insert_uncovered(&mut ipv6, *net),
    });
    prefixes
}

/// Insert `key` unless an entry covers it. Returns whether it was inserted.
fn insert_uncovered<K: Prefix>(trie: &mut PrefixTrie<K, ()>, key: K) -> bool {
    let uncovered = trie.covering(&key).is_empty();
    if uncovered {
        trie.insert(key, ());
    }
    uncovered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_outermost() {
        let cases: [(&str, &[&str], &[&str]); 5] = [
            ("empty", &[], &[]),
            (
                "duplicates",
                &["10.0.0.0/8", "10.0.0.0/8", "10.0.0.0/8"],
                &["10.0.0.0/8"],
            ),
            (
                "nested, longest first",
                &["10.1.1.0/24", "10.1.0.0/16", "10.0.0.0/8", "11.0.0.0/8"],
                &["10.0.0.0/8", "11.0.0.0/8"],
            ),
            (
                "siblings",
                &["10.0.0.0/24", "10.0.1.0/24"],
                &["10.0.0.0/24", "10.0.1.0/24"],
            ),
            (
                "default route covers its own family only",
                &[
                    "0.0.0.0/0",
                    "10.0.0.0/8",
                    "2001:db8:1::/48",
                    "2001:db8::/32",
                ],
                &["0.0.0.0/0", "2001:db8::/32"],
            ),
        ];
        let parse = |list: &[&str]| -> Vec<IpNetwork> {
            list.iter().map(|prefix| prefix.parse().unwrap()).collect()
        };
        for (name, prefixes, expected) in cases {
            let mut got = outermost(parse(prefixes));
            got.sort_by_key(|prefix| prefix.to_string());
            assert_eq!(got, parse(expected), "{name}");
        }
    }
}
