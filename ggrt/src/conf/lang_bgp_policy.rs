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

//! `policy` blocks and the sets that they match on.

use crate::conf::bgp_asn::Asn;
use crate::conf::lang::{
    expect_word, finish_statement, parse_err, parse_items, peek_kind, stmts, take_word,
    write_block, Item, ParseError, Token, TokenKind,
};
use crate::conf::lang_bgp::{check_once, expect_arg, open_block, quote_word, quoted, split_list};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// `policy <name> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyBlock {
    pub name: String,
    pub items: Vec<Item<PolicyRule>>,
}

impl PolicyBlock {
    /// The rules of the policy.
    pub fn rules(&self) -> impl Iterator<Item = &PolicyRule> {
        stmts(&self.items)
    }
}

/// Rule inside a policy block. Two surfaces coexist: shorthand `match SET
/// ACTION` / `default ACTION` for the common case, and full `statement
/// { ... }` / `default { ... }` blocks for the rest of `StatementConfig`.
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyRule {
    /// `match <prefix-set> <accept|reject>` shorthand.
    Match { set_name: String, action: String },
    /// `default <accept|reject>` or `default { ... }`. It has no name and
    /// no match clauses.
    Default(StatementBlock),
    /// Full statement block.
    Statement(StatementBlock),
}

/// Full statement block with arbitrary match clauses, set clauses, and a
/// final filter action. Mirrors `conf::bgp::StatementConfig`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StatementBlock {
    pub name: Option<String>,
    pub items: Vec<Item<PolicyStatementStmt>>,
}

/// A statement of a policy `statement { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyStatementStmt {
    Match(MatchClause),
    Set(SetClause),
    FilterAction(FilterAction),
}

/// A block on one line with only `accept` or `reject`.
impl From<FilterAction> for StatementBlock {
    fn from(filter_action: FilterAction) -> Self {
        Self {
            name: None,
            items: vec![Item::Stmt(PolicyStatementStmt::FilterAction(filter_action))],
        }
    }
}

impl StatementBlock {
    pub fn matches(&self) -> impl Iterator<Item = &MatchClause> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            PolicyStatementStmt::Match(value) => Some(value),
            _ => None,
        })
    }

    pub fn sets(&self) -> impl Iterator<Item = &SetClause> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            PolicyStatementStmt::Set(value) => Some(value),
            _ => None,
        })
    }

    /// The `accept` or `reject` of the statement.
    pub fn filter_action(&self) -> Option<FilterAction> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PolicyStatementStmt::FilterAction(filter_action) => Some(*filter_action),
            _ => None,
        })
    }
}

/// Match clause inside a statement block. Each variant maps to a single
/// `ConditionsConfig` field.
#[derive(Debug, Clone, PartialEq)]
pub enum MatchClause {
    PrefixSet(MatchSetRef),
    NeighborSet(MatchSetRef),
    AsPathSet(MatchSetRef),
    CommunitySet(MatchSetRef),
    ExtCommunitySet(MatchSetRef),
    LargeCommunitySet(MatchSetRef),
    Prefix(String),
    Neighbor(String),
    HasAsn(Asn),
    RouteType(String),
    Community(String),
    Rpki(RpkiValidationKind),
    AfiSafi(String),
    LsNlriType(String),
    LsProtocolId(String),
    LsInstanceId(u64),
    LsNodeAs(u32),
    LsNodeRouterId(String),
    /// Of an EVPN or BGP-LS-VPN route, e.g. `65000:100`.
    RouteDistinguisher(String),
    /// EVPN route type name, e.g. `mac-ip`.
    EvpnRouteType(String),
    EvpnVni(u32),
    /// Has a tunnel: the attribute or an Encapsulation extended community.
    TunnelEncap,
    /// Tunnel type name, e.g. `ip-in-ip`.
    TunnelType(String),
    TunnelColor(u32),
}

/// Reference to a defined-set in a match clause.
#[derive(Debug, Clone, PartialEq)]
pub struct MatchSetRef {
    pub set_name: String,
    pub option: MatchOptionKind,
}

/// `any` (default), `all`, or `invert` modifier on a defined-set match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchOptionKind {
    Any,
    All,
    Invert,
}

/// RFC 6811 RPKI validation states recognized in match / set clauses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpkiValidationKind {
    Valid,
    Invalid,
    NotFound,
}

/// Set clause inside a statement block. Each variant maps to a single
/// `ActionsConfig` field.
#[derive(Debug, Clone, PartialEq)]
pub enum SetClause {
    LocalPref(u32),
    Med(MedSet),
    NextHop(IpAddr),
    AsPath(AsPathOp),
    Community(CommunityOp),
    ExtCommunity(CommunityOp),
    LargeCommunity(CommunityOp),
    SetRpkiState(RpkiValidationKind),
    TunnelEncap(TunnelEncapSet),
}

/// `set as-path prepend <asn> [<count>]`.
#[derive(Debug, Clone, PartialEq)]
pub enum AsPathOp {
    Prepend { asn: Asn, count: u8 },
}

/// `set tunnel-encap <tunnel>[,<tunnel>]...|remove|remove-type <type>`.
#[derive(Debug, Clone, PartialEq)]
pub enum TunnelEncapSet {
    /// Names of tunnels.
    Set(Vec<String>),
    Remove,
    /// Tunnel type name, e.g. `ip-in-ip`.
    RemoveType(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum MedSet {
    Set(u32),
    Remove,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommunityOp {
    pub op: CommunityOpKind,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityOpKind {
    Add,
    Remove,
    Replace,
}

/// What a statement or policy decides for a route: `accept` or `reject`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Accept,
    Reject,
}

/// `prefix-list <name> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct PrefixListBlock {
    pub name: String,
    pub items: Vec<Item<PrefixListEntry>>,
}

impl PrefixListBlock {
    /// The entries of the prefix list.
    pub fn prefixes(&self) -> impl Iterator<Item = &PrefixListEntry> {
        stmts(&self.items)
    }
}

/// One entry in a `prefix-list` block. The optional `range` lets an
/// operator widen or narrow the match: `prefix exact` matches only the
/// configured masklen; `prefix ge N le M` matches masklens in `[N, M]`.
#[derive(Debug, Clone, PartialEq)]
pub struct PrefixListEntry {
    pub prefix: String,
    pub range: Option<MasklengthRange>,
}

/// Optional masklength qualifier on a prefix-list entry.
#[derive(Debug, Clone, PartialEq)]
pub enum MasklengthRange {
    /// `prefix exact` -- matches only the prefix's own masklen.
    Exact,
    /// `prefix [ge N] [le M]` -- at least one of `ge`/`le` is `Some`.
    /// `ge` defaults to the prefix's masklen; `le` defaults to the AFI max.
    Range { ge: Option<u8>, le: Option<u8> },
}

/// `neighbor-set <name> { ADDR; ADDR }` block. Entries are IP literals
/// (parsing accepts any token; the runtime validates the address shape).
#[derive(Debug, Clone, PartialEq)]
pub struct NeighborSetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

/// `as-path-set <name> { "REGEX"; "REGEX" }` block. Entries are
/// quote-wrapped regex strings; parser strips the quotes.
#[derive(Debug, Clone, PartialEq)]
pub struct AsPathSetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

/// `community-set <name> { AA:NN; AA:NN }` block. Entry shape is a
/// 32-bit community in `AA:NN` notation; parser stores it as a token.
#[derive(Debug, Clone, PartialEq)]
pub struct CommunitySetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

/// `ext-community-set <name> { rt:AA:NN; soo:AA:NN }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct ExtCommunitySetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

/// `large-community-set <name> { GA:LD1:LD2 }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct LargeCommunitySetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

impl fmt::Display for PolicyRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyRule::Match { set_name, action } => {
                write!(f, "match {} {}", quote_word(set_name), quote_word(action))
            }
            PolicyRule::Default(blk) => match blk.items.as_slice() {
                [Item::Stmt(PolicyStatementStmt::FilterAction(filter_action))] => {
                    write!(f, "default {}", filter_action)
                }
                items => write_block(f, "default", items),
            },
            PolicyRule::Statement(block) => write!(f, "{}", block),
        }
    }
}

impl fmt::Display for PolicyBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("policy {}", quote_word(&self.name)),
            &self.items,
        )
    }
}

impl fmt::Display for StatementBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write_block(f, &format!("statement {}", quote_word(name)), &self.items),
            None => write_block(f, "statement", &self.items),
        }
    }
}

impl FromStr for FilterAction {
    type Err = String;

    fn from_str(action: &str) -> Result<Self, Self::Err> {
        match action {
            "accept" => Ok(FilterAction::Accept),
            "reject" => Ok(FilterAction::Reject),
            other => Err(format!(
                "policy rule action must be 'accept' or 'reject', got '{}'",
                other
            )),
        }
    }
}

impl fmt::Display for FilterAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FilterAction::Accept => write!(f, "accept"),
            FilterAction::Reject => write!(f, "reject"),
        }
    }
}

impl fmt::Display for PolicyStatementStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyStatementStmt::Match(clause) => write!(f, "{}", clause),
            PolicyStatementStmt::Set(clause) => write!(f, "{}", clause),
            PolicyStatementStmt::FilterAction(filter_action) => write!(f, "{}", filter_action),
        }
    }
}

impl fmt::Display for MatchSetRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.option {
            MatchOptionKind::Any => write!(f, "{}", quote_word(&self.set_name)),
            MatchOptionKind::All => write!(f, "{} all", quote_word(&self.set_name)),
            MatchOptionKind::Invert => write!(f, "{} invert", quote_word(&self.set_name)),
        }
    }
}

impl fmt::Display for MatchClause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MatchClause::PrefixSet(r) => write!(f, "match prefix-set {}", r),
            MatchClause::NeighborSet(r) => write!(f, "match neighbor-set {}", r),
            MatchClause::AsPathSet(r) => write!(f, "match as-path-set {}", r),
            MatchClause::CommunitySet(r) => write!(f, "match community-set {}", r),
            MatchClause::ExtCommunitySet(r) => write!(f, "match ext-community-set {}", r),
            MatchClause::LargeCommunitySet(r) => write!(f, "match large-community-set {}", r),
            MatchClause::Prefix(s) => write!(f, "match prefix {}", quote_word(s)),
            MatchClause::Neighbor(s) => write!(f, "match neighbor {}", quote_word(s)),
            MatchClause::HasAsn(v) => write!(f, "match has-asn {}", v),
            MatchClause::RouteType(s) => write!(f, "match route-type {}", quote_word(s)),
            MatchClause::Community(s) => write!(f, "match community {}", quote_word(s)),
            MatchClause::Rpki(v) => write!(f, "match rpki {}", rpki_validation_to_str(*v)),
            MatchClause::AfiSafi(s) => write!(f, "match afi-safi {}", quote_word(s)),
            MatchClause::LsNlriType(s) => write!(f, "match ls-nlri-type {}", quote_word(s)),
            MatchClause::LsProtocolId(s) => write!(f, "match ls-protocol-id {}", quote_word(s)),
            MatchClause::LsInstanceId(v) => write!(f, "match ls-instance-id {}", v),
            MatchClause::LsNodeAs(v) => write!(f, "match ls-node-as {}", v),
            MatchClause::LsNodeRouterId(s) => {
                write!(f, "match ls-node-router-id {}", quote_word(s))
            }
            MatchClause::RouteDistinguisher(rd) => {
                write!(f, "match route-distinguisher {}", quote_word(rd))
            }
            MatchClause::EvpnRouteType(name) => {
                write!(f, "match evpn-route-type {}", quote_word(name))
            }
            MatchClause::EvpnVni(vni) => write!(f, "match evpn-vni {}", vni),
            MatchClause::TunnelEncap => write!(f, "match tunnel-encap"),
            MatchClause::TunnelType(s) => write!(f, "match tunnel-type {}", quote_word(s)),
            MatchClause::TunnelColor(v) => write!(f, "match tunnel-color {}", v),
        }
    }
}

impl fmt::Display for SetClause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SetClause::LocalPref(value) => write!(f, "set local-pref {}", value),
            SetClause::Med(MedSet::Set(v)) => write!(f, "set med {}", v),
            SetClause::Med(MedSet::Remove) => write!(f, "set med remove"),
            SetClause::NextHop(addr) => write!(f, "set next-hop {}", addr),
            SetClause::AsPath(AsPathOp::Prepend { asn, count: 1 }) => {
                write!(f, "set as-path prepend {}", asn)
            }
            SetClause::AsPath(AsPathOp::Prepend { asn, count }) => {
                write!(f, "set as-path prepend {} {}", asn, count)
            }
            SetClause::Community(op) => write_community_set(f, "community", op),
            SetClause::ExtCommunity(op) => write_community_set(f, "ext-community", op),
            SetClause::LargeCommunity(op) => write_community_set(f, "large-community", op),
            SetClause::SetRpkiState(v) => {
                write!(f, "set rpki-state {}", rpki_validation_to_str(*v))
            }
            SetClause::TunnelEncap(TunnelEncapSet::Set(names)) => {
                write!(f, "set tunnel-encap {}", quote_word(&names.join(",")))
            }
            SetClause::TunnelEncap(TunnelEncapSet::Remove) => write!(f, "set tunnel-encap remove"),
            SetClause::TunnelEncap(TunnelEncapSet::RemoveType(tunnel_type)) => {
                write!(f, "set tunnel-encap remove-type {}", tunnel_type)
            }
        }
    }
}

fn write_community_set(f: &mut fmt::Formatter<'_>, keyword: &str, op: &CommunityOp) -> fmt::Result {
    let op_str = match op.op {
        CommunityOpKind::Add => "add",
        CommunityOpKind::Remove => "remove",
        CommunityOpKind::Replace => "replace",
    };
    write!(f, "set {} {}", keyword, op_str)?;
    for v in &op.values {
        write!(f, " {}", quote_word(v))?;
    }
    Ok(())
}

fn rpki_validation_to_str(v: RpkiValidationKind) -> &'static str {
    match v {
        RpkiValidationKind::Valid => "valid",
        RpkiValidationKind::Invalid => "invalid",
        RpkiValidationKind::NotFound => "not-found",
    }
}

impl fmt::Display for PrefixListBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("prefix-list {}", quote_word(&self.name)),
            &self.items,
        )
    }
}

impl fmt::Display for PrefixListEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.range {
            None => write!(f, "{}", quote_word(&self.prefix)),
            Some(MasklengthRange::Exact) => write!(f, "{} exact", quote_word(&self.prefix)),
            Some(MasklengthRange::Range { ge, le }) => {
                write!(f, "{}", quote_word(&self.prefix))?;
                if let Some(g) = ge {
                    write!(f, " ge {}", g)?;
                }
                if let Some(l) = le {
                    write!(f, " le {}", l)?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Display for NeighborSetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("neighbor-set {}", quote_word(&self.name)),
            &quoted(&self.items),
        )
    }
}

impl fmt::Display for AsPathSetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // AS-path patterns can contain whitespace; quote them so each one
        // stays a single token.
        let items: Vec<Item<String>> = self
            .items
            .iter()
            .map(|item| match item {
                Item::Stmt(pattern) => Item::Stmt(format!("\"{}\"", pattern)),
                Item::Comment(text) => Item::Comment(text.clone()),
                Item::Newline => Item::Newline,
            })
            .collect();
        write_block(
            f,
            &format!("as-path-set {}", quote_word(&self.name)),
            &items,
        )
    }
}

impl fmt::Display for CommunitySetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("community-set {}", quote_word(&self.name)),
            &quoted(&self.items),
        )
    }
}

impl fmt::Display for ExtCommunitySetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("ext-community-set {}", quote_word(&self.name)),
            &quoted(&self.items),
        )
    }
}

impl fmt::Display for LargeCommunitySetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("large-community-set {}", quote_word(&self.name)),
            &quoted(&self.items),
        )
    }
}

pub(super) fn parse_policy_block(
    name: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<PolicyBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "policy", |key, line, tokens, pos| {
        let rule = match key {
            "match" => {
                let set_name = expect_arg(key, "a set name", line, tokens, pos)?;
                let action = expect_arg(key, "an action", line, tokens, pos)?;
                PolicyRule::Match { set_name, action }
            }
            "default" => {
                check_once(&mut seen, key, line)?;
                if matches!(peek_kind(tokens, *pos), Some(TokenKind::OpenBrace)) {
                    open_block(tokens, pos)?;
                    let blk = parse_statement_block(key, None, tokens, pos)?;
                    return Ok(PolicyRule::Default(blk));
                }
                let action = expect_arg(key, "an action", line, tokens, pos)?;
                let filter_action: FilterAction =
                    action.parse().map_err(|err: String| parse_err(line, err))?;
                PolicyRule::Default(StatementBlock::from(filter_action))
            }
            "statement" => {
                // `statement [NAME] { ... }`: the optional name precedes the open brace.
                let stmt_name = match peek_kind(tokens, *pos) {
                    Some(TokenKind::Word(_)) => Some(expect_word(tokens, pos)?.0),
                    _ => None,
                };
                open_block(tokens, pos)?;
                return Ok(PolicyRule::Statement(parse_statement_block(
                    key, stmt_name, tokens, pos,
                )?));
            }
            other => {
                return Err(parse_err(line, format!("unknown policy rule '{}'", other)));
            }
        };
        finish_statement(tokens, pos)?;
        Ok(rule)
    })?;
    Ok(PolicyBlock { name, items })
}

/// Parse the body of a `statement` or `default` block, named by `keyword`.
fn parse_statement_block(
    keyword: &str,
    name: Option<String>,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<StatementBlock, ParseError> {
    let mut has_filter_action = false;
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, keyword, |key, line, tokens, pos| {
        // Community set lines apply in order. Other clauses appear once.
        match (key, peek_kind(tokens, *pos)) {
            ("set", Some(TokenKind::Word(kind)))
                if matches!(
                    kind.as_str(),
                    "community" | "ext-community" | "large-community"
                ) => {}
            ("match" | "set", Some(TokenKind::Word(kind))) => {
                check_once(&mut seen, &format!("{} {}", key, kind), line)?;
            }
            _ => {}
        }
        let stmt = match key {
            "match" if keyword == "default" => {
                return Err(parse_err(line, "'default' can't have 'match'"));
            }
            "match" => PolicyStatementStmt::Match(parse_match_clause(line, tokens, pos)?),
            "set" => PolicyStatementStmt::Set(parse_set_clause(line, tokens, pos)?),
            "accept" | "reject" => {
                if has_filter_action {
                    return Err(parse_err(line, "duplicate 'accept' or 'reject'"));
                }
                has_filter_action = true;
                finish_statement(tokens, pos)?;
                PolicyStatementStmt::FilterAction(if key == "accept" {
                    FilterAction::Accept
                } else {
                    FilterAction::Reject
                })
            }
            other => {
                return Err(parse_err(
                    line,
                    format!("unknown {} directive '{}'", keyword, other),
                ));
            }
        };
        Ok(stmt)
    })?;
    Ok(StatementBlock { name, items })
}

fn parse_match_clause(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<MatchClause, ParseError> {
    let (kind, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "match requires a directive"))?;
    let clause = match kind.as_str() {
        "prefix-set" => MatchClause::PrefixSet(parse_match_set_ref(line, tokens, pos)?),
        "neighbor-set" => MatchClause::NeighborSet(parse_match_set_ref(line, tokens, pos)?),
        "as-path-set" => MatchClause::AsPathSet(parse_match_set_ref(line, tokens, pos)?),
        "community-set" => MatchClause::CommunitySet(parse_match_set_ref(line, tokens, pos)?),
        "ext-community-set" => {
            MatchClause::ExtCommunitySet(parse_match_set_ref(line, tokens, pos)?)
        }
        "large-community-set" => {
            MatchClause::LargeCommunitySet(parse_match_set_ref(line, tokens, pos)?)
        }
        "prefix" => MatchClause::Prefix(expect_word(tokens, pos)?.0),
        "neighbor" => MatchClause::Neighbor(expect_word(tokens, pos)?.0),
        "has-asn" => {
            let (s, _) = expect_word(tokens, pos)?;
            MatchClause::HasAsn(
                s.parse()
                    .map_err(|_| parse_err(line, format!("invalid has-asn '{}'", s)))?,
            )
        }
        "route-type" => MatchClause::RouteType(expect_word(tokens, pos)?.0),
        "community" => MatchClause::Community(expect_word(tokens, pos)?.0),
        "rpki" => MatchClause::Rpki(parse_rpki_validation(line, tokens, pos)?),
        "afi-safi" => MatchClause::AfiSafi(expect_word(tokens, pos)?.0),
        "ls-nlri-type" => MatchClause::LsNlriType(expect_word(tokens, pos)?.0),
        "ls-protocol-id" => MatchClause::LsProtocolId(expect_word(tokens, pos)?.0),
        "ls-instance-id" => {
            let (s, _) = expect_word(tokens, pos)?;
            MatchClause::LsInstanceId(
                s.parse()
                    .map_err(|_| parse_err(line, format!("invalid ls-instance-id '{}'", s)))?,
            )
        }
        "ls-node-as" => {
            let (s, _) = expect_word(tokens, pos)?;
            MatchClause::LsNodeAs(
                s.parse()
                    .map_err(|_| parse_err(line, format!("invalid ls-node-as '{}'", s)))?,
            )
        }
        "ls-node-router-id" => MatchClause::LsNodeRouterId(expect_word(tokens, pos)?.0),
        "route-distinguisher" => MatchClause::RouteDistinguisher(expect_word(tokens, pos)?.0),
        "evpn-route-type" => MatchClause::EvpnRouteType(expect_word(tokens, pos)?.0),
        "evpn-vni" => {
            let (value, _) = expect_word(tokens, pos)?;
            MatchClause::EvpnVni(
                value
                    .parse()
                    .map_err(|_| parse_err(line, format!("invalid evpn-vni '{}'", value)))?,
            )
        }
        "tunnel-encap" => MatchClause::TunnelEncap,
        "tunnel-type" => MatchClause::TunnelType(expect_word(tokens, pos)?.0),
        "tunnel-color" => {
            let (value, _) = expect_word(tokens, pos)
                .map_err(|_| parse_err(line, "tunnel-color requires a color"))?;
            MatchClause::TunnelColor(
                value
                    .parse()
                    .map_err(|_| parse_err(line, format!("invalid tunnel-color '{}'", value)))?,
            )
        }
        other => {
            return Err(parse_err(
                line,
                format!("unknown match directive '{}'", other),
            ));
        }
    };
    finish_statement(tokens, pos)?;
    Ok(clause)
}

fn parse_match_set_ref(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<MatchSetRef, ParseError> {
    let (set_name, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "match-set requires a set name"))?;
    let mut option = MatchOptionKind::Any;
    if let Some(TokenKind::Word(w)) = peek_kind(tokens, *pos) {
        match w.as_str() {
            "all" => {
                take_word(tokens, pos);
                option = MatchOptionKind::All;
            }
            "invert" => {
                take_word(tokens, pos);
                option = MatchOptionKind::Invert;
            }
            "any" => {
                take_word(tokens, pos);
                option = MatchOptionKind::Any;
            }
            _ => {}
        }
    }
    Ok(MatchSetRef { set_name, option })
}

fn parse_rpki_validation(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<RpkiValidationKind, ParseError> {
    let (s, _) = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "rpki requires valid|invalid|not-found"))?;
    match s.as_str() {
        "valid" => Ok(RpkiValidationKind::Valid),
        "invalid" => Ok(RpkiValidationKind::Invalid),
        "not-found" => Ok(RpkiValidationKind::NotFound),
        other => Err(parse_err(
            line,
            format!("rpki must be valid|invalid|not-found, got '{}'", other),
        )),
    }
}

fn parse_set_clause(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<SetClause, ParseError> {
    let (kind, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "set requires a directive"))?;
    let clause = match kind.as_str() {
        "local-pref" => {
            let (val, _) = expect_word(tokens, pos)?;
            SetClause::LocalPref(
                val.parse()
                    .map_err(|_| parse_err(line, format!("invalid local-pref '{}'", val)))?,
            )
        }
        "med" => {
            let (val, _) = expect_word(tokens, pos)?;
            if val == "remove" {
                SetClause::Med(MedSet::Remove)
            } else {
                SetClause::Med(MedSet::Set(
                    val.parse()
                        .map_err(|_| parse_err(line, format!("invalid med '{}'", val)))?,
                ))
            }
        }
        "next-hop" => {
            let (val, _) = expect_word(tokens, pos)
                .map_err(|_| parse_err(line, "next-hop requires an address"))?;
            SetClause::NextHop(
                val.parse()
                    .map_err(|_| parse_err(line, format!("invalid next-hop '{}'", val)))?,
            )
        }
        "as-path" => SetClause::AsPath(parse_as_path_op(line, tokens, pos)?),
        "community" => SetClause::Community(parse_comm_op(line, tokens, pos)?),
        "ext-community" => SetClause::ExtCommunity(parse_comm_op(line, tokens, pos)?),
        "large-community" => SetClause::LargeCommunity(parse_comm_op(line, tokens, pos)?),
        "rpki-state" => SetClause::SetRpkiState(parse_rpki_validation(line, tokens, pos)?),
        "tunnel-encap" => {
            let (value, _) = expect_word(tokens, pos).map_err(|_| {
                parse_err(line, "tunnel-encap requires tunnels, remove or remove-type")
            })?;
            SetClause::TunnelEncap(match value.as_str() {
                "remove" => TunnelEncapSet::Remove,
                "remove-type" => TunnelEncapSet::RemoveType(expect_word(tokens, pos)?.0),
                _ => TunnelEncapSet::Set(split_list(&value)),
            })
        }
        other => {
            return Err(parse_err(
                line,
                format!("unknown set directive '{}'", other),
            ));
        }
    };
    finish_statement(tokens, pos)?;
    Ok(clause)
}

fn parse_as_path_op(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<AsPathOp, ParseError> {
    let (op, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "as-path requires prepend"))?;
    if op != "prepend" {
        return Err(parse_err(
            line,
            format!("as-path op must be prepend, got '{}'", op),
        ));
    }
    let (asn, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "as-path prepend requires an ASN"))?;
    let asn = asn
        .parse()
        .map_err(|_| parse_err(line, format!("invalid as-path prepend ASN '{}'", asn)))?;
    let count = match peek_kind(tokens, *pos) {
        Some(TokenKind::Word(_)) => {
            let (count, _) = expect_word(tokens, pos)?;
            count.parse().map_err(|_| {
                parse_err(line, format!("invalid as-path prepend count '{}'", count))
            })?
        }
        _ => 1,
    };
    Ok(AsPathOp::Prepend { asn, count })
}

fn parse_comm_op(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<CommunityOp, ParseError> {
    let (op_str, _) = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "community requires add|remove|replace"))?;
    let op = match op_str.as_str() {
        "add" => CommunityOpKind::Add,
        "remove" => CommunityOpKind::Remove,
        "replace" => CommunityOpKind::Replace,
        other => {
            return Err(parse_err(
                line,
                format!("community op must be add|remove|replace, got '{}'", other),
            ));
        }
    };
    let mut values = Vec::new();
    while let Some(TokenKind::Word(_)) = peek_kind(tokens, *pos) {
        let (v, _) = expect_word(tokens, pos)?;
        values.push(v);
    }
    Ok(CommunityOp { op, values })
}

pub(super) fn parse_prefix_list_block(
    name: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<PrefixListBlock, ParseError> {
    let items = parse_items(tokens, pos, "prefix-list", |prefix, line, tokens, pos| {
        let range = parse_optional_masklength_range(line, tokens, pos)?;
        finish_statement(tokens, pos)?;
        Ok(PrefixListEntry {
            prefix: prefix.to_string(),
            range,
        })
    })?;
    Ok(PrefixListBlock { name, items })
}

/// Parse the optional `exact | ge N [le M] | le M [ge N]` tail after a
/// prefix-list entry's prefix. Caller has consumed the prefix word.
/// Returns `None` if the next token is a newline or close brace.
fn parse_optional_masklength_range(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Option<MasklengthRange>, ParseError> {
    let mut ge = None;
    let mut le = None;
    let mut exact = false;
    while let Some(TokenKind::Word(w)) = peek_kind(tokens, *pos) {
        match w.as_str() {
            "exact" => {
                if exact {
                    return Err(parse_err(line, "duplicate 'exact'"));
                }
                if ge.is_some() || le.is_some() {
                    return Err(parse_err(line, "'exact' cannot combine with ge/le"));
                }
                take_word(tokens, pos);
                exact = true;
            }
            "ge" => {
                if exact {
                    return Err(parse_err(line, "'ge' cannot combine with 'exact'"));
                }
                take_word(tokens, pos);
                let (val, _) = expect_word(tokens, pos)
                    .map_err(|_| parse_err(line, "'ge' requires a masklen value"))?;
                let n: u8 = val
                    .parse()
                    .map_err(|_| parse_err(line, format!("invalid masklen for 'ge': '{}'", val)))?;
                if ge.is_some() {
                    return Err(parse_err(line, "duplicate 'ge'"));
                }
                ge = Some(n);
            }
            "le" => {
                if exact {
                    return Err(parse_err(line, "'le' cannot combine with 'exact'"));
                }
                take_word(tokens, pos);
                let (val, _) = expect_word(tokens, pos)
                    .map_err(|_| parse_err(line, "'le' requires a masklen value"))?;
                let n: u8 = val
                    .parse()
                    .map_err(|_| parse_err(line, format!("invalid masklen for 'le': '{}'", val)))?;
                if le.is_some() {
                    return Err(parse_err(line, "duplicate 'le'"));
                }
                le = Some(n);
            }
            _ => break,
        }
    }
    if exact {
        Ok(Some(MasklengthRange::Exact))
    } else if ge.is_some() || le.is_some() {
        Ok(Some(MasklengthRange::Range { ge, le }))
    } else {
        Ok(None)
    }
}

/// The entries of a defined-set block, one word per line.
pub(super) fn parse_word_list_block(
    block: &str,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<String>>, ParseError> {
    parse_items(tokens, pos, block, |entry, _, tokens, pos| {
        finish_statement(tokens, pos)?;
        Ok(entry.to_string())
    })
}

/// Rule keyword inside `policy <name> { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyRuleKey {
    Match,
    Default,
}

impl PolicyRuleKey {
    pub fn all() -> &'static [PolicyRuleKey] {
        &[PolicyRuleKey::Match, PolicyRuleKey::Default]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyRuleKey::Match => "match",
            PolicyRuleKey::Default => "default",
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            PolicyRuleKey::Match => "Match a prefix-list and apply an action",
            PolicyRuleKey::Default => "Default action when no rules match",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::lang::parse;

    #[test]
    fn test_parse_policy_and_prefix_list() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  policy mine-only {
    match my-prefixes accept
    default reject
  }

  prefix-list my-prefixes {
    172.23.211.0/27
    fd0d:fbde:bca5::/48
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();

        let policy = body.policies().next().unwrap();
        assert_eq!(policy.name, "mine-only");
        assert!(matches!(
            policy.rules().next().unwrap(),
            PolicyRule::Match { set_name, action } if set_name == "my-prefixes" && action == "accept"
        ));
        assert!(matches!(
            policy.rules().nth(1).unwrap(),
            PolicyRule::Default(blk) if blk.filter_action() == Some(FilterAction::Reject)
        ));

        let prefix_list = body.prefix_lists().next().unwrap();
        assert_eq!(prefix_list.name, "my-prefixes");
        let prefix_strings: Vec<&str> = prefix_list.prefixes().map(|e| e.prefix.as_str()).collect();
        assert_eq!(
            prefix_strings,
            vec!["172.23.211.0/27", "fd0d:fbde:bca5::/48"]
        );
        assert!(prefix_list.prefixes().all(|e| e.range.is_none()));
    }

    #[test]
    fn test_parse_statement_repeated_clauses() {
        // (statement body, expected error or None if accepted)
        let cases = [
            ("match community 100:1\n set community add 500:1", None),
            ("match prefix 10.0.0.0/8\n match community 100:1", None),
            (
                "match community 100:1\n match community 100:2",
                Some("duplicate 'match community'"),
            ),
            ("set community remove 100:1\n set community add 500:1", None),
            (
                "set ext-community remove color:100\n set ext-community add color:500",
                None,
            ),
            (
                "set rpki-state valid\n set rpki-state invalid",
                Some("duplicate 'set rpki-state'"),
            ),
            (
                "set local-pref 10\n set local-pref 20",
                Some("duplicate 'set local-pref'"),
            ),
            ("set med 10\n set med remove", Some("duplicate 'set med'")),
            (
                "set next-hop 10.0.0.1\n set next-hop fd42::1",
                Some("duplicate 'set next-hop'"),
            ),
            (
                "set as-path prepend 65001\n set as-path prepend 65002 2",
                Some("duplicate 'set as-path'"),
            ),
            ("set med 10\n set as-path", Some("as-path requires prepend")),
            (
                "set med 10\n set as-path add 65001",
                Some("as-path op must be prepend, got 'add'"),
            ),
            (
                "set med 10\n set as-path prepend",
                Some("as-path prepend requires an ASN"),
            ),
            (
                "set med 10\n set as-path prepend 0",
                Some("invalid as-path prepend ASN '0'"),
            ),
            (
                "set med 10\n set as-path prepend 65001 -1",
                Some("invalid as-path prepend count '-1'"),
            ),
            (
                "set med 10\n set next-hop",
                Some("next-hop requires an address"),
            ),
            (
                "set med 10\n set next-hop self",
                Some("invalid next-hop 'self'"),
            ),
        ];
        for (body, expected) in cases {
            let input = format!(
                "service bgp {{\n policy p {{\n statement s {{\n {}\n accept\n }}\n }}\n}}",
                body
            );
            let result = parse(&input);
            match expected {
                None => assert!(result.is_ok(), "{}: {:?}", body, result),
                Some(want) => {
                    let err = result.unwrap_err();
                    assert!(err.message.contains(want), "{}: {}", body, err.message);
                    assert_eq!(err.line, 5, "{}", body);
                }
            }
        }
    }

    #[test]
    fn test_parse_default_errors() {
        // (policy rules, error, line)
        let cases = [
            ("default accept\n default reject", "duplicate 'default'", 4),
            (
                "default accept\n default {\n reject\n }",
                "duplicate 'default'",
                4,
            ),
            (
                "default {\n match prefix 10.0.0.0/8\n accept\n }",
                "'default' can't have 'match'",
                4,
            ),
            (
                "default {\n accept\n reject\n }",
                "duplicate 'accept' or 'reject'",
                5,
            ),
            (
                "default permit",
                "policy rule action must be 'accept' or 'reject', got 'permit'",
                3,
            ),
            (
                "default {\n permit\n }",
                "unknown default directive 'permit'",
                4,
            ),
        ];
        for (rules, want, line) in cases {
            let input = format!("service bgp {{\n policy filter {{\n {rules}\n }}\n}}");
            let err = parse(&input).unwrap_err();
            assert_eq!(err.message, want, "{rules}");
            assert_eq!(err.line, line, "{rules}");
        }
    }

    #[test]
    fn test_default_keeps_form() {
        let cases = [
            "default reject",
            "default {\n    reject\n  }",
            "default {\n    # everyone else\n    set local-pref 50\n    accept\n  }",
        ];
        for rule in cases {
            let policy = format!("policy filter {{\n  {rule}\n}}");
            let root = parse(&format!("service bgp {{\n{policy}\n}}")).unwrap();
            let body = root.bgp().unwrap();
            assert_eq!(body.policies().next().unwrap().to_string(), policy);
        }
    }

    #[test]
    fn test_policy_rule_key_round_trip() {
        let input = "service bgp {\n  asn 1\n  router-id 0.0.0.0\n  policy mine-only {\n    match my-prefixes accept\n    default reject\n  }\n}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.policies().next().unwrap().rules().count(), 2);
        assert!(matches!(
            body.policies().next().unwrap().rules().next().unwrap(),
            PolicyRule::Match { .. }
        ));
        assert!(matches!(
            body.policies().next().unwrap().rules().nth(1).unwrap(),
            PolicyRule::Default(_)
        ));
    }
}
