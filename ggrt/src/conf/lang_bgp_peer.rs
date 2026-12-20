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

//! The `peer` block and its keywords.

use crate::conf::bgp::{Afi, Safi};
use crate::conf::bgp_timer::{RestartTime, StaleTime};
use crate::conf::lang::{
    expect_word, finish_statement, parse_err, parse_items, peek_kind, push_block, remove_stmts,
    set_stmt, stmts, stmts_mut, take_word, write_block, Item, ParseError, Token, TokenKind,
};
use crate::conf::lang_bgp::{
    check_once, check_once_block, expect_arg, open_block, parse_scalar, parse_setting, quote_word,
    Setting, ValueKind,
};
use std::fmt;

/// `peer <NAME> { addr <ADDRESS> ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerBlock {
    pub name: String,
    pub items: Vec<Item<PeerStmt>>,
}

/// A statement of a peer block.
#[derive(Debug, Clone, PartialEq)]
pub enum PeerStmt {
    Setting(Setting),
    Family(FamilyBlock),
    /// `max-prefix N [action terminate|discard]`, for families without one.
    MaxPrefix {
        limit: u32,
        action: MaxPrefixActionKind,
    },
    /// `add-path-send all|disabled`, for families without one.
    AddPathSend(AddPathSendMode),
    GracefulRestart(GracefulRestartBlock),
    Llgr(LlgrBlock),
}

impl PeerBlock {
    pub fn settings(&self) -> impl Iterator<Item = &Setting> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            PeerStmt::Setting(value) => Some(value),
            _ => None,
        })
    }

    pub fn families(&self) -> impl Iterator<Item = &FamilyBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            PeerStmt::Family(value) => Some(value),
            _ => None,
        })
    }

    pub fn families_mut(&mut self) -> impl Iterator<Item = &mut FamilyBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            PeerStmt::Family(value) => Some(value),
            _ => None,
        })
    }

    /// The peer-wide `max-prefix`.
    pub fn max_prefix(&self) -> Option<(u32, MaxPrefixActionKind)> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PeerStmt::MaxPrefix { limit, action } => Some((*limit, *action)),
            _ => None,
        })
    }

    /// The peer-wide `add-path-send`.
    pub fn add_path_send(&self) -> Option<AddPathSendMode> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PeerStmt::AddPathSend(mode) => Some(*mode),
            _ => None,
        })
    }

    pub fn graceful_restart(&self) -> Option<&GracefulRestartBlock> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PeerStmt::GracefulRestart(block) => Some(block),
            _ => None,
        })
    }

    pub fn llgr(&self) -> Option<&LlgrBlock> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PeerStmt::Llgr(block) => Some(block),
            _ => None,
        })
    }

    /// Set `setting`, in place of the one for the same key.
    pub fn set(&mut self, key: PeerKey, setting: Setting) {
        set_stmt(
            &mut self.items,
            PeerStmt::Setting(setting),
            |stmt| matches!(stmt, PeerStmt::Setting(old) if key.matches(old)),
        );
    }

    /// Remove the setting for `key`. Returns whether there was one.
    pub fn unset(&mut self, key: PeerKey) -> bool {
        remove_stmts(
            &mut self.items,
            |stmt| matches!(stmt, PeerStmt::Setting(old) if key.matches(old)),
        )
    }

    /// The `family` block for `afi` and `safi`, added if there is none.
    pub fn family_mut(&mut self, afi: Afi, safi: Safi) -> Option<&mut FamilyBlock> {
        let is_family = |family: &FamilyBlock| family.afi == afi && family.safi == safi;
        if !self.families().any(is_family) {
            let family = FamilyBlock {
                afi,
                safi,
                items: Vec::new(),
            };
            push_block(&mut self.items, PeerStmt::Family(family));
        }
        self.families_mut().find(|family| is_family(family))
    }
}

/// `family <afi> <safi> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct FamilyBlock {
    pub afi: Afi,
    pub safi: Safi,
    pub items: Vec<Item<FamilyDirective>>,
}

impl FamilyBlock {
    /// The directives of the block.
    pub fn directives(&self) -> impl Iterator<Item = &FamilyDirective> {
        stmts(&self.items)
    }
}

/// Directive inside a family block.
#[derive(Debug, Clone, PartialEq)]
pub enum FamilyDirective {
    ExportPolicy(String),
    ImportPolicy(String),
    /// `max-prefix N [action terminate|discard]`. Action defaults to
    /// terminate (matches `MaxPrefixSetting`'s default).
    MaxPrefix {
        limit: u32,
        action: MaxPrefixActionKind,
    },
    /// `add-path-send all|disabled` — RFC 7911 send mode override.
    AddPathSend(AddPathSendMode),
}

/// `action` qualifier on `max-prefix`. Maps to `conf::bgp::MaxPrefixAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxPrefixActionKind {
    Terminate,
    Discard,
}

/// `add-path-send` value. Maps to `conf::bgp::AddPathSend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddPathSendMode {
    All,
    Disabled,
}

/// `graceful-restart { ... }` block of a peer (RFC 4724).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GracefulRestartBlock {
    pub items: Vec<Item<GracefulRestartStmt>>,
}

/// A statement of a peer's `graceful-restart` block.
#[derive(Debug, Clone, PartialEq)]
pub enum GracefulRestartStmt {
    Enabled(bool),
    RestartTime(RestartTime),
}

impl GracefulRestartBlock {
    pub fn enabled(&self) -> Option<bool> {
        stmts(&self.items).find_map(|stmt| match stmt {
            GracefulRestartStmt::Enabled(value) => Some(*value),
            _ => None,
        })
    }

    pub fn restart_time(&self) -> Option<RestartTime> {
        stmts(&self.items).find_map(|stmt| match stmt {
            GracefulRestartStmt::RestartTime(value) => Some(*value),
            _ => None,
        })
    }
}

/// `llgr { ... }` block (RFC 9494).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LlgrBlock {
    pub items: Vec<Item<LlgrStmt>>,
}

/// A statement of an `llgr` block.
#[derive(Debug, Clone, PartialEq)]
pub enum LlgrStmt {
    Enabled(bool),
    StaleTime(StaleTime),
    Family(Afi, Safi),
}

impl LlgrBlock {
    pub fn enabled(&self) -> Option<bool> {
        stmts(&self.items).find_map(|stmt| match stmt {
            LlgrStmt::Enabled(value) => Some(*value),
            _ => None,
        })
    }

    pub fn stale_time(&self) -> Option<StaleTime> {
        stmts(&self.items).find_map(|stmt| match stmt {
            LlgrStmt::StaleTime(value) => Some(*value),
            _ => None,
        })
    }

    pub fn families(&self) -> impl Iterator<Item = (Afi, Safi)> + '_ {
        stmts(&self.items).filter_map(|stmt| match stmt {
            LlgrStmt::Family(afi, safi) => Some((*afi, *safi)),
            _ => None,
        })
    }
}

impl fmt::Display for FamilyDirective {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FamilyDirective::ExportPolicy(name) => write!(f, "export policy {}", quote_word(name)),
            FamilyDirective::ImportPolicy(name) => write!(f, "import policy {}", quote_word(name)),
            FamilyDirective::MaxPrefix { limit, action } => write_max_prefix(f, *limit, *action),
            FamilyDirective::AddPathSend(mode) => write!(f, "add-path-send {}", mode),
        }
    }
}

fn write_max_prefix(
    f: &mut fmt::Formatter<'_>,
    limit: u32,
    action: MaxPrefixActionKind,
) -> fmt::Result {
    match action {
        MaxPrefixActionKind::Terminate => write!(f, "max-prefix {}", limit),
        MaxPrefixActionKind::Discard => write!(f, "max-prefix {} action discard", limit),
    }
}

impl fmt::Display for AddPathSendMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddPathSendMode::All => write!(f, "all"),
            AddPathSendMode::Disabled => write!(f, "disabled"),
        }
    }
}

impl fmt::Display for GracefulRestartBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "graceful-restart", &self.items)
    }
}

impl fmt::Display for GracefulRestartStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GracefulRestartStmt::Enabled(value) => write!(f, "enabled {}", value),
            GracefulRestartStmt::RestartTime(value) => write!(f, "restart-time {}", value),
        }
    }
}

impl fmt::Display for LlgrBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "llgr", &self.items)
    }
}

impl fmt::Display for LlgrStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LlgrStmt::Enabled(value) => write!(f, "enabled {}", value),
            LlgrStmt::StaleTime(value) => write!(f, "stale-time {}", value),
            LlgrStmt::Family(afi, safi) => {
                write!(f, "family {} {}", afi.as_config_str(), safi.as_config_str())
            }
        }
    }
}

impl fmt::Display for FamilyBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header = format!(
            "family {} {}",
            self.afi.as_config_str(),
            self.safi.as_config_str()
        );
        write_block(f, &header, &self.items)
    }
}

impl fmt::Display for PeerBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, &format!("peer {}", quote_word(&self.name)), &self.items)
    }
}

impl fmt::Display for PeerStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerStmt::Setting(setting) => write!(f, "{}", setting),
            PeerStmt::Family(family) => write!(f, "{}", family),
            PeerStmt::MaxPrefix { limit, action } => write_max_prefix(f, *limit, *action),
            PeerStmt::AddPathSend(mode) => write!(f, "add-path-send {}", mode),
            PeerStmt::GracefulRestart(block) => write!(f, "{}", block),
            PeerStmt::Llgr(block) => write!(f, "{}", block),
        }
    }
}

pub(super) fn parse_peer_block(
    name: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<PeerBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "peer", |key, line, tokens, pos| {
        match key {
            "max-prefix" => {
                check_once(&mut seen, key, line)?;
                let (limit, action) = parse_max_prefix(line, tokens, pos)?;
                finish_statement(tokens, pos)?;
                return Ok(PeerStmt::MaxPrefix { limit, action });
            }
            "add-path-send" => {
                check_once(&mut seen, key, line)?;
                let mode = parse_add_path_send(line, tokens, pos)?;
                finish_statement(tokens, pos)?;
                return Ok(PeerStmt::AddPathSend(mode));
            }
            "graceful-restart" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                return Ok(PeerStmt::GracefulRestart(parse_graceful_restart_block(
                    tokens, pos,
                )?));
            }
            "llgr" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                return Ok(PeerStmt::Llgr(parse_llgr_block(tokens, pos)?));
            }
            "family" => {}
            _ => return Ok(PeerStmt::Setting(parse_setting(key, line, tokens, pos)?)),
        }
        let afi_str = expect_arg(key, "afi", line, tokens, pos)?;
        let afi: Afi = afi_str
            .parse()
            .map_err(|err| parse_err(line, format!("invalid afi '{}': {}", afi_str, err)))?;
        let safi_str = expect_arg(key, "safi", line, tokens, pos)?;
        let safi: Safi = safi_str
            .parse()
            .map_err(|err| parse_err(line, format!("invalid safi '{}': {}", safi_str, err)))?;
        open_block(tokens, pos)?;
        Ok(PeerStmt::Family(FamilyBlock {
            afi,
            safi,
            items: parse_items(tokens, pos, "family", parse_family_directive)?,
        }))
    })?;
    Ok(PeerBlock { name, items })
}

fn parse_family_directive(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<FamilyDirective, ParseError> {
    let directive = match key {
        "export" | "import" => {
            let sub = expect_word(tokens, pos)
                .map_err(|_| parse_err(line, format!("{} requires 'policy'", key)))?
                .0;
            if sub != "policy" {
                return Err(parse_err(
                    line,
                    format!("{} requires 'policy', got '{}'", key, sub),
                ));
            }
            let policy_name = expect_word(tokens, pos)
                .map_err(|_| parse_err(line, format!("{} policy requires a name", key)))?
                .0;
            if key == "export" {
                FamilyDirective::ExportPolicy(policy_name)
            } else {
                FamilyDirective::ImportPolicy(policy_name)
            }
        }
        "max-prefix" => {
            let (limit, action) = parse_max_prefix(line, tokens, pos)?;
            FamilyDirective::MaxPrefix { limit, action }
        }
        "add-path-send" => FamilyDirective::AddPathSend(parse_add_path_send(line, tokens, pos)?),
        other => {
            return Err(parse_err(
                line,
                format!("unknown family directive '{}'", other),
            ));
        }
    };
    finish_statement(tokens, pos)?;
    Ok(directive)
}

/// The value of `max-prefix N [action terminate|discard]`.
fn parse_max_prefix(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<(u32, MaxPrefixActionKind), ParseError> {
    let (limit_str, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "max-prefix requires a value"))?;
    let limit: u32 = limit_str
        .parse()
        .map_err(|_| parse_err(line, format!("invalid max-prefix value '{}'", limit_str)))?;
    let mut action = MaxPrefixActionKind::Terminate;
    if let Some(TokenKind::Word(word)) = peek_kind(tokens, *pos) {
        if word == "action" {
            take_word(tokens, pos);
            let action_word = expect_word(tokens, pos)
                .map_err(|_| parse_err(line, "action requires terminate|discard"))?
                .0;
            action = match action_word.as_str() {
                "terminate" => MaxPrefixActionKind::Terminate,
                "discard" => MaxPrefixActionKind::Discard,
                other => {
                    return Err(parse_err(
                        line,
                        format!(
                            "max-prefix action must be 'terminate' or 'discard', got '{}'",
                            other
                        ),
                    ));
                }
            };
        }
    }
    Ok((limit, action))
}

/// The value of `add-path-send all|disabled`.
fn parse_add_path_send(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<AddPathSendMode, ParseError> {
    let val = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "add-path-send requires a value"))?
        .0;
    match val.as_str() {
        "all" => Ok(AddPathSendMode::All),
        "disabled" => Ok(AddPathSendMode::Disabled),
        other => Err(parse_err(
            line,
            format!("add-path-send must be 'all' or 'disabled', got '{}'", other),
        )),
    }
}

fn parse_graceful_restart_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<GracefulRestartBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "graceful-restart", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "enabled" => Ok(GracefulRestartStmt::Enabled(parse_scalar(
                key, line, tokens, pos,
            )?)),
            "restart-time" => Ok(GracefulRestartStmt::RestartTime(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown graceful-restart directive '{}'", other),
            )),
        }
    })?;
    Ok(GracefulRestartBlock { items })
}

pub(super) fn parse_llgr_block(tokens: &[Token], pos: &mut usize) -> Result<LlgrBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "llgr", |key, line, tokens, pos| match key {
        "enabled" => {
            check_once(&mut seen, key, line)?;
            Ok(LlgrStmt::Enabled(parse_scalar(key, line, tokens, pos)?))
        }
        "stale-time" => {
            check_once(&mut seen, key, line)?;
            Ok(LlgrStmt::StaleTime(parse_scalar(key, line, tokens, pos)?))
        }
        "family" => {
            let afi_str = expect_arg(key, "afi", line, tokens, pos)?;
            let afi: Afi = afi_str
                .parse()
                .map_err(|err| parse_err(line, format!("invalid afi '{}': {}", afi_str, err)))?;
            let safi_str = expect_arg(key, "safi", line, tokens, pos)?;
            let safi: Safi = safi_str
                .parse()
                .map_err(|err| parse_err(line, format!("invalid safi '{}': {}", safi_str, err)))?;
            finish_statement(tokens, pos)?;
            Ok(LlgrStmt::Family(afi, safi))
        }
        other => Err(parse_err(
            line,
            format!("unknown llgr directive '{}'", other),
        )),
    })?;
    Ok(LlgrBlock { items })
}

/// Per-peer settings inside `peer <name> { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerKey {
    Address,
    RemoteAs,
    Port,
    Md5KeyFile,
    TtlMin,
    LocalAddr,
    NextHopSelf,
    Passive,
    RrClient,
    RsClient,
    GracefulShutdown,
    DelayOpenTimeSecs,
    IdleHoldTimeSecs,
    DampPeerOscillations,
    AllowAutomaticStop,
    SendNotificationWithoutOpen,
    MinRouteAdvertisementIntervalSecs,
    EnforceFirstAs,
    SendRpkiCommunity,
    ExtendedNextHop,
    TunnelEncapAccept,
    TunnelEncapSend,
    Multihop,
    TunnelEndpointCheck,
    AdminDown,
    AddPathReceive,
}

impl PeerKey {
    /// Whether `setting` sets this key.
    pub fn matches(self, setting: &Setting) -> bool {
        matches!(
            (self, setting),
            (PeerKey::Address, Setting::Address(_))
                | (PeerKey::RemoteAs, Setting::RemoteAs(_))
                | (PeerKey::Port, Setting::Port(_))
                | (PeerKey::Md5KeyFile, Setting::Md5KeyFile(_))
                | (PeerKey::TtlMin, Setting::TtlMin(_))
                | (PeerKey::LocalAddr, Setting::LocalAddr(_))
                | (PeerKey::NextHopSelf, Setting::NextHopSelf(_))
                | (PeerKey::Passive, Setting::Passive(_))
                | (PeerKey::RrClient, Setting::RrClient(_))
                | (PeerKey::RsClient, Setting::RsClient(_))
                | (PeerKey::GracefulShutdown, Setting::GracefulShutdown(_))
                | (PeerKey::DelayOpenTimeSecs, Setting::DelayOpenTimeSecs(_))
                | (PeerKey::IdleHoldTimeSecs, Setting::IdleHoldTimeSecs(_))
                | (
                    PeerKey::DampPeerOscillations,
                    Setting::DampPeerOscillations(_)
                )
                | (PeerKey::AllowAutomaticStop, Setting::AllowAutomaticStop(_))
                | (
                    PeerKey::SendNotificationWithoutOpen,
                    Setting::SendNotificationWithoutOpen(_)
                )
                | (
                    PeerKey::MinRouteAdvertisementIntervalSecs,
                    Setting::MinRouteAdvertisementIntervalSecs(_)
                )
                | (PeerKey::EnforceFirstAs, Setting::EnforceFirstAs(_))
                | (PeerKey::SendRpkiCommunity, Setting::SendRpkiCommunity(_))
                | (PeerKey::ExtendedNextHop, Setting::ExtendedNextHop(_))
                | (PeerKey::TunnelEncapAccept, Setting::TunnelEncapAccept(_))
                | (PeerKey::TunnelEncapSend, Setting::TunnelEncapSend(_))
                | (PeerKey::Multihop, Setting::Multihop(_))
                | (
                    PeerKey::TunnelEndpointCheck,
                    Setting::TunnelEndpointCheck(_)
                )
                | (PeerKey::AdminDown, Setting::AdminDown(_))
                | (PeerKey::AddPathReceive, Setting::AddPathReceive(_))
        )
    }

    pub fn all() -> &'static [PeerKey] {
        &[
            PeerKey::Address,
            PeerKey::RemoteAs,
            PeerKey::Port,
            PeerKey::Md5KeyFile,
            PeerKey::TtlMin,
            PeerKey::LocalAddr,
            PeerKey::NextHopSelf,
            PeerKey::Passive,
            PeerKey::RrClient,
            PeerKey::RsClient,
            PeerKey::GracefulShutdown,
            PeerKey::DelayOpenTimeSecs,
            PeerKey::IdleHoldTimeSecs,
            PeerKey::DampPeerOscillations,
            PeerKey::AllowAutomaticStop,
            PeerKey::SendNotificationWithoutOpen,
            PeerKey::MinRouteAdvertisementIntervalSecs,
            PeerKey::EnforceFirstAs,
            PeerKey::SendRpkiCommunity,
            PeerKey::ExtendedNextHop,
            PeerKey::TunnelEncapAccept,
            PeerKey::TunnelEncapSend,
            PeerKey::Multihop,
            PeerKey::TunnelEndpointCheck,
            PeerKey::AdminDown,
            PeerKey::AddPathReceive,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PeerKey::RemoteAs => "remote-as",
            PeerKey::Port => "port",
            PeerKey::Address => "addr",
            PeerKey::Md5KeyFile => "md5-key-file",
            PeerKey::TtlMin => "ttl-min",
            PeerKey::LocalAddr => "local-addr",
            PeerKey::NextHopSelf => "next-hop-self",
            PeerKey::Passive => "passive",
            PeerKey::RrClient => "rr-client",
            PeerKey::RsClient => "rs-client",
            PeerKey::GracefulShutdown => "graceful-shutdown",
            PeerKey::DelayOpenTimeSecs => "delay-open-time-secs",
            PeerKey::IdleHoldTimeSecs => "idle-hold-time-secs",
            PeerKey::DampPeerOscillations => "damp-peer-oscillations",
            PeerKey::AllowAutomaticStop => "allow-automatic-stop",
            PeerKey::SendNotificationWithoutOpen => "send-notification-without-open",
            PeerKey::MinRouteAdvertisementIntervalSecs => "min-route-advertisement-interval-secs",
            PeerKey::EnforceFirstAs => "enforce-first-as",
            PeerKey::SendRpkiCommunity => "send-rpki-community",
            PeerKey::ExtendedNextHop => "extended-next-hop",
            PeerKey::TunnelEncapAccept => "tunnel-encap-accept",
            PeerKey::TunnelEncapSend => "tunnel-encap-send",
            PeerKey::Multihop => "multihop",
            PeerKey::TunnelEndpointCheck => "tunnel-endpoint-check",
            PeerKey::AdminDown => "admin-down",
            PeerKey::AddPathReceive => "add-path-receive",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            PeerKey::RemoteAs => ValueKind::Asn,
            PeerKey::Port => ValueKind::U16,
            PeerKey::Address => ValueKind::PeerAddr,
            PeerKey::Md5KeyFile => ValueKind::String,
            PeerKey::TtlMin => ValueKind::U8,
            PeerKey::LocalAddr => ValueKind::IpAddr,
            PeerKey::NextHopSelf => ValueKind::Bool,
            PeerKey::Passive => ValueKind::Bool,
            PeerKey::RrClient => ValueKind::Bool,
            PeerKey::RsClient => ValueKind::Bool,
            PeerKey::GracefulShutdown => ValueKind::Bool,
            PeerKey::DelayOpenTimeSecs => ValueKind::U64,
            PeerKey::IdleHoldTimeSecs => ValueKind::U64,
            PeerKey::DampPeerOscillations => ValueKind::Bool,
            PeerKey::AllowAutomaticStop => ValueKind::Bool,
            PeerKey::SendNotificationWithoutOpen => ValueKind::Bool,
            PeerKey::MinRouteAdvertisementIntervalSecs => ValueKind::U64,
            PeerKey::EnforceFirstAs => ValueKind::Bool,
            PeerKey::SendRpkiCommunity => ValueKind::Bool,
            PeerKey::ExtendedNextHop => ValueKind::Bool,
            PeerKey::TunnelEncapAccept => ValueKind::Bool,
            PeerKey::TunnelEncapSend => ValueKind::Bool,
            PeerKey::Multihop => ValueKind::Bool,
            PeerKey::TunnelEndpointCheck => ValueKind::BoolOrAsns,
            PeerKey::AdminDown => ValueKind::Bool,
            PeerKey::AddPathReceive => ValueKind::Bool,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            PeerKey::RemoteAs => "Peer ASN",
            PeerKey::Port => "Peer TCP port",
            PeerKey::Address => "Peer IP address, with %<interface> for link-local",
            PeerKey::Md5KeyFile => "Path to TCP MD5 key file",
            PeerKey::TtlMin => "Minimum incoming TTL (RFC 5082)",
            PeerKey::LocalAddr => "Source IP of connections to the peer",
            PeerKey::NextHopSelf => "Set self as next-hop on advertisements",
            PeerKey::Passive => "Passive mode (do not initiate connections)",
            PeerKey::RrClient => "Treat peer as a route-reflector client",
            PeerKey::RsClient => "Treat peer as a route-server client",
            PeerKey::GracefulShutdown => "Send graceful shutdown community on outbound",
            PeerKey::DelayOpenTimeSecs => "Delay before sending OPEN (seconds)",
            PeerKey::IdleHoldTimeSecs => "Idle hold time before retry (seconds)",
            PeerKey::DampPeerOscillations => "Damp peer oscillations",
            PeerKey::AllowAutomaticStop => "Allow automatic state transition to Idle",
            PeerKey::SendNotificationWithoutOpen => "Send NOTIFICATION before OPEN exchange",
            PeerKey::MinRouteAdvertisementIntervalSecs => "MinRouteAdvertisementInterval (seconds)",
            PeerKey::EnforceFirstAs => "Reject UPDATE if peer ASN is not first in AS_PATH",
            PeerKey::SendRpkiCommunity => "Append RPKI validation community to outbound",
            PeerKey::ExtendedNextHop => "IPv4 routes with IPv6 next hops (RFC 8950)",
            PeerKey::TunnelEncapAccept => "Keep tunnel encapsulation on received routes (RFC 9012)",
            PeerKey::TunnelEncapSend => "Keep tunnel encapsulation on sent routes (RFC 9012)",
            PeerKey::Multihop => "Allow the peer to be several hops away",
            PeerKey::TunnelEndpointCheck => {
                "Check tunnel endpoints against the route's origin AS (RFC 9012 Section 3.1.1)"
            }
            PeerKey::AdminDown => "Administratively disable the peer",
            PeerKey::AddPathReceive => "Accept multiple paths per prefix (RFC 7911)",
        }
    }
}

/// Per-family directive inside `peer <addr> { family <afi> <safi> { ... } }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FamilyDirectiveKey {
    ExportPolicy,
    ImportPolicy,
}

impl FamilyDirectiveKey {
    /// Whether `directive` sets this key.
    pub fn matches(self, directive: &FamilyDirective) -> bool {
        matches!(
            (self, directive),
            (
                FamilyDirectiveKey::ExportPolicy,
                FamilyDirective::ExportPolicy(_)
            ) | (
                FamilyDirectiveKey::ImportPolicy,
                FamilyDirective::ImportPolicy(_)
            )
        )
    }

    pub fn all() -> &'static [FamilyDirectiveKey] {
        &[
            FamilyDirectiveKey::ExportPolicy,
            FamilyDirectiveKey::ImportPolicy,
        ]
    }

    /// First word of the directive (`export` / `import`). The grammar requires
    /// the literal `policy` keyword next, then a name.
    pub fn as_str(&self) -> &'static str {
        match self {
            FamilyDirectiveKey::ExportPolicy => "export",
            FamilyDirectiveKey::ImportPolicy => "import",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        ValueKind::PolicyName
    }

    pub fn help(&self) -> &'static str {
        match self {
            FamilyDirectiveKey::ExportPolicy => "Apply policy to outbound updates",
            FamilyDirectiveKey::ImportPolicy => "Apply policy to inbound updates",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::bgp::Asn;
    use crate::conf::lang::parse;
    use crate::conf::lang_bgp::tests::sample_for;

    #[test]
    fn test_parse_bgp_peers() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 4242423914
    md5-key-file /etc/bgp/peer1.key
    next-hop-self true
    port 1179
    ttl-min 254
  }

  peer upstream {
    addr 10.0.0.1
    remote-as 65000
    passive true
    rr-client true
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.peers().count(), 2);

        let peer1 = body.peers().next().unwrap();
        assert_eq!(peer1.name, "peer1");
        assert!(peer1
            .settings()
            .any(|setting| setting == &Setting::Address("fe80::ade0%peer1-us3".into())));
        assert!(peer1
            .settings()
            .any(|setting| setting == &Setting::RemoteAs(Asn::new(4242423914).unwrap())));
        assert!(peer1
            .settings()
            .any(|setting| setting == &Setting::NextHopSelf(true)));
        assert!(peer1
            .settings()
            .any(|setting| setting == &Setting::Port(1179)));

        let upstream = body.peers().nth(1).unwrap();
        assert_eq!(upstream.name, "upstream");
        assert!(upstream
            .settings()
            .any(|setting| setting == &Setting::Address("10.0.0.1".into())));
        assert!(upstream
            .settings()
            .any(|setting| setting == &Setting::Passive(true)));
        assert!(upstream
            .settings()
            .any(|setting| setting == &Setting::RrClient(true)));
    }

    #[test]
    fn test_parse_family() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    family ipv4 unicast {
      export policy mine-only
    }
    family ipv6 unicast {
      import policy allow-all
    }
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        let peer = body.peers().next().unwrap();
        assert_eq!(peer.families().count(), 2);

        assert!(matches!(
            peer.families().next().unwrap().directives().next().unwrap(),
            FamilyDirective::ExportPolicy(name) if name == "mine-only"
        ));
        assert!(matches!(
            peer.families().nth(1).unwrap().directives().next().unwrap(),
            FamilyDirective::ImportPolicy(name) if name == "allow-all"
        ));
    }

    #[test]
    fn test_family_directive_key_round_trip() {
        for &key in FamilyDirectiveKey::all() {
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  peer 10.0.0.1 {{\n    family ipv4 unicast {{\n      {} policy mine-only\n    }}\n  }}\n}}",
                key.as_str()
            );
            let root = parse(&input).unwrap_or_else(|err| {
                panic!("FamilyDirectiveKey::{:?} parse failed: {:?}", key, err)
            });
            let body = root.bgp().unwrap();
            assert_eq!(
                body.peers()
                    .next()
                    .unwrap()
                    .families()
                    .next()
                    .unwrap()
                    .directives()
                    .count(),
                1
            );
        }
    }

    #[test]
    fn test_peer_key_parity() {
        for &key in PeerKey::all() {
            let value = sample_for(key.value_kind());
            let parsed = Setting::parse(key.as_str(), Some(value));
            assert!(
                parsed.is_ok(),
                "PeerKey::{:?} ({}) failed to parse value {:?}: {:?}",
                key,
                key.as_str(),
                value,
                parsed.err()
            );
        }
    }

    #[test]
    fn test_peer_key_round_trip_through_grammar() {
        for &key in PeerKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  peer 10.0.0.1 {{\n    {} {}\n  }}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("PeerKey::{:?} grammar parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            let peer = body.peers().next().unwrap();
            assert!(
                peer.settings()
                    .any(|s| s.to_string().starts_with(key.as_str())),
                "PeerKey::{:?} ({}) not present after round-trip",
                key,
                key.as_str()
            );
        }
    }
}
