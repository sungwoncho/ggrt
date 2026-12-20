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

//! BGP-specific AST types and parsing for the ggrt config language.
//!
//! ## Grammar (BGP scope)
//!
//! ```text
//! bgp_body     = (setting | peer | policy | prefix_list | bmp_server | rpki_cache)*
//! peer         = "peer" NAME '{' (setting | family)* '}'
//! family       = "family" AFI SAFI '{' family_dir* '}'
//! family_dir   = ("export" | "import") "policy" NAME
//! policy       = "policy" NAME '{' policy_rule* '}'
//! policy_rule  = "match" NAME ACTION | "default" ACTION
//!              | "default" '{' (set_clause | ACTION)* '}'
//!              | "statement" NAME? '{' (match_clause | set_clause | ACTION)* '}'
//! prefix_list  = "prefix-list" NAME '{' PREFIX* '}'
//! bmp_server   = "bmp-server" ADDR '{' bmp_directive* '}'
//! bmp_directive = "statistics-timeout" N
//! rpki_cache   = "rpki-cache" ADDR '{' rpki_directive* '}'
//! rpki_directive = "preference" N | "transport" ("tcp" | "ssh")
//!                | "ssh-username" NAME | "ssh-private-key-file" PATH
//!                | "ssh-known-hosts-file" PATH
//!                | "retry-interval" N | "refresh-interval" N | "expire-interval" N
//! setting      = KEY VALUE NEWLINE
//! ```

pub use crate::conf::lang_bgp_bmp::*;
pub use crate::conf::lang_bgp_ls::*;
pub use crate::conf::lang_bgp_originate::*;
pub use crate::conf::lang_bgp_peer::*;
pub use crate::conf::lang_bgp_policy::*;
pub use crate::conf::lang_bgp_rpki::*;
pub use crate::conf::lang_bgp_telemetry::*;
pub use crate::conf::lang_bgp_tunnel::*;

use crate::conf::bgp::{PeerAddr, TunnelEndpointCheck};
use crate::conf::bgp_asn::Asn;
use crate::conf::bgp_timer::HoldTime;
use crate::conf::lang::{
    expect_open_brace, expect_word, finish_statement, parse_err, parse_items, skip_newlines, stmts,
    stmts_mut, take_word, write_block, Item, ParseError, Token,
};
use crate::conf::lang_bgp_bmp::parse_bmp_server_block;
use crate::conf::lang_bgp_ls::parse_originate_ls_block;
use crate::conf::lang_bgp_originate::parse_originate_setting;
use crate::conf::lang_bgp_peer::{parse_llgr_block, parse_peer_block};
use crate::conf::lang_bgp_policy::{
    parse_policy_block, parse_prefix_list_block, parse_word_list_block,
};
use crate::conf::lang_bgp_rpki::parse_rpki_cache_block;
use crate::conf::lang_bgp_telemetry::parse_telemetry_block;
use crate::conf::lang_bgp_tunnel::parse_tunnel_set_block;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

/// Body of `service bgp { ... }`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BgpServiceBody {
    pub items: Vec<Item<BgpStmt>>,
}

/// A statement of `service bgp { ... }`.
#[derive(Debug, Clone, PartialEq)]
pub enum BgpStmt {
    Setting(Setting),
    Peer(PeerBlock),
    Policy(PolicyBlock),
    PrefixList(PrefixListBlock),
    NeighborSet(NeighborSetBlock),
    AsPathSet(AsPathSetBlock),
    CommunitySet(CommunitySetBlock),
    ExtCommunitySet(ExtCommunitySetBlock),
    LargeCommunitySet(LargeCommunitySetBlock),
    TunnelSet(TunnelSetBlock),
    BmpServer(BmpServerBlock),
    RpkiCache(RpkiCacheBlock),
    BgpLs(BgpLsBlock),
    Telemetry(TelemetryBlock),
    OriginateLs(OriginateLsBlock),
    GracefulRestart(ServerGracefulRestartBlock),
    Llgr(LlgrBlock),
}

impl BgpServiceBody {
    pub fn settings(&self) -> impl Iterator<Item = &Setting> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::Setting(value) => Some(value),
            _ => None,
        })
    }

    pub fn peers(&self) -> impl Iterator<Item = &PeerBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::Peer(value) => Some(value),
            _ => None,
        })
    }

    pub fn peers_mut(&mut self) -> impl Iterator<Item = &mut PeerBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::Peer(value) => Some(value),
            _ => None,
        })
    }

    pub fn policies(&self) -> impl Iterator<Item = &PolicyBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::Policy(value) => Some(value),
            _ => None,
        })
    }

    pub fn policies_mut(&mut self) -> impl Iterator<Item = &mut PolicyBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::Policy(value) => Some(value),
            _ => None,
        })
    }

    pub fn prefix_lists(&self) -> impl Iterator<Item = &PrefixListBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::PrefixList(value) => Some(value),
            _ => None,
        })
    }

    pub fn prefix_lists_mut(&mut self) -> impl Iterator<Item = &mut PrefixListBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::PrefixList(value) => Some(value),
            _ => None,
        })
    }

    pub fn neighbor_sets(&self) -> impl Iterator<Item = &NeighborSetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::NeighborSet(value) => Some(value),
            _ => None,
        })
    }

    pub fn as_path_sets(&self) -> impl Iterator<Item = &AsPathSetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::AsPathSet(value) => Some(value),
            _ => None,
        })
    }

    pub fn community_sets(&self) -> impl Iterator<Item = &CommunitySetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::CommunitySet(value) => Some(value),
            _ => None,
        })
    }

    pub fn ext_community_sets(&self) -> impl Iterator<Item = &ExtCommunitySetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::ExtCommunitySet(value) => Some(value),
            _ => None,
        })
    }

    pub fn large_community_sets(&self) -> impl Iterator<Item = &LargeCommunitySetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::LargeCommunitySet(value) => Some(value),
            _ => None,
        })
    }

    pub fn tunnel_sets(&self) -> impl Iterator<Item = &TunnelSetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::TunnelSet(value) => Some(value),
            _ => None,
        })
    }

    pub fn bmp_servers(&self) -> impl Iterator<Item = &BmpServerBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::BmpServer(value) => Some(value),
            _ => None,
        })
    }

    pub fn bmp_servers_mut(&mut self) -> impl Iterator<Item = &mut BmpServerBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::BmpServer(value) => Some(value),
            _ => None,
        })
    }

    pub fn rpki_caches(&self) -> impl Iterator<Item = &RpkiCacheBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::RpkiCache(value) => Some(value),
            _ => None,
        })
    }

    pub fn rpki_caches_mut(&mut self) -> impl Iterator<Item = &mut RpkiCacheBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::RpkiCache(value) => Some(value),
            _ => None,
        })
    }

    pub fn bgp_ls_blocks(&self) -> impl Iterator<Item = &BgpLsBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::BgpLs(value) => Some(value),
            _ => None,
        })
    }

    pub fn bgp_ls_blocks_mut(&mut self) -> impl Iterator<Item = &mut BgpLsBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::BgpLs(value) => Some(value),
            _ => None,
        })
    }

    pub fn telemetry_blocks(&self) -> impl Iterator<Item = &TelemetryBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::Telemetry(value) => Some(value),
            _ => None,
        })
    }

    pub fn telemetry_blocks_mut(&mut self) -> impl Iterator<Item = &mut TelemetryBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::Telemetry(value) => Some(value),
            _ => None,
        })
    }

    pub fn originate_ls(&self) -> impl Iterator<Item = &OriginateLsBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::OriginateLs(value) => Some(value),
            _ => None,
        })
    }

    /// The `bgp-ls` block.
    pub fn bgp_ls(&self) -> Option<&BgpLsBlock> {
        self.bgp_ls_blocks().next()
    }

    /// The `graceful-restart` block.
    pub fn graceful_restart(&self) -> Option<&ServerGracefulRestartBlock> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpStmt::GracefulRestart(value) => Some(value),
            _ => None,
        })
    }

    pub fn graceful_restart_mut(&mut self) -> Option<&mut ServerGracefulRestartBlock> {
        stmts_mut(&mut self.items).find_map(|stmt| match stmt {
            BgpStmt::GracefulRestart(value) => Some(value),
            _ => None,
        })
    }

    /// The `llgr` block.
    pub fn llgr(&self) -> Option<&LlgrBlock> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpStmt::Llgr(value) => Some(value),
            _ => None,
        })
    }

    /// The `telemetry` block.
    pub fn telemetry(&self) -> Option<&TelemetryBlock> {
        self.telemetry_blocks().next()
    }
}

/// Typed config setting. Values are parsed at parse time.
/// Boolean settings (next-hop-self, passive, etc.) take "true" or "false".
#[derive(Debug, Clone, PartialEq)]
pub enum Setting {
    Asn(Asn),
    RouterId(Ipv4Addr),
    ListenAddr(String),
    LogLevel(String),
    HoldTime(HoldTime),
    ConnectRetry(u64),
    ClusterId(Ipv4Addr),
    SysName(String),
    SysDescr(String),
    EnhancedRrStaleTtl(u64),
    Address(String),
    RemoteAs(Asn),
    Port(u16),
    Md5KeyFile(String),
    TtlMin(u8),
    LocalAddr(IpAddr),
    NextHopSelf(bool),
    Passive(bool),
    RrClient(bool),
    RsClient(bool),
    GracefulShutdown(bool),
    Originate(Box<OriginateRoute>),
    DelayOpenTimeSecs(u64),
    IdleHoldTimeSecs(u64),
    DampPeerOscillations(bool),
    AllowAutomaticStop(bool),
    SendNotificationWithoutOpen(bool),
    MinRouteAdvertisementIntervalSecs(u64),
    EnforceFirstAs(bool),
    SendRpkiCommunity(bool),
    ExtendedNextHop(bool),
    TunnelEncapAccept(bool),
    TunnelEncapSend(bool),
    Multihop(bool),
    TunnelEndpointCheck(TunnelEndpointCheck),
    AdminDown(bool),
    AddPathReceive(bool),
}

/// A comma-separated list.
pub(super) fn parse_list<T>(value: &str, parse: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    value.split(',').map(parse).collect()
}

pub(super) fn to_strings<T: ToString>(values: &[T]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

/// Whether a word prints and parses back unchanged.
pub(crate) fn is_printable_word(word: &str) -> bool {
    !word.contains(|ch: char| ch == '"' || ch.is_control())
}

/// Each statement of `items` quoted where needed.
pub(super) fn quoted(items: &[Item<String>]) -> Vec<Item<String>> {
    items
        .iter()
        .map(|item| match item {
            Item::Stmt(word) => Item::Stmt(quote_word(word)),
            Item::Comment(text) => Item::Comment(text.clone()),
            Item::Newline => Item::Newline,
        })
        .collect()
}

/// A word, quoted when it is empty or has spaces or config syntax characters.
pub(super) fn quote_word(word: &str) -> String {
    if word.is_empty() || word.contains(|ch: char| ch.is_whitespace() || "#{}".contains(ch)) {
        format!("\"{}\"", word)
    } else {
        word.to_string()
    }
}

/// `graceful-restart { ... }` block of `service bgp` (RFC 4724).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ServerGracefulRestartBlock {
    pub items: Vec<Item<ServerGracefulRestartStmt>>,
}

/// A statement of the `graceful-restart` block of `service bgp`.
#[derive(Debug, Clone, PartialEq)]
pub enum ServerGracefulRestartStmt {
    /// Seconds.
    SelectionDeferralTime(u16),
}

impl ServerGracefulRestartStmt {
    /// The key this statement sets.
    pub fn key(&self) -> ServerGracefulRestartKey {
        match self {
            ServerGracefulRestartStmt::SelectionDeferralTime(_) => {
                ServerGracefulRestartKey::SelectionDeferralTime
            }
        }
    }
}

impl ServerGracefulRestartBlock {
    pub fn selection_deferral_time(&self) -> Option<u16> {
        stmts(&self.items)
            .map(|stmt| match stmt {
                ServerGracefulRestartStmt::SelectionDeferralTime(value) => *value,
            })
            .next()
    }
}

/// `bgp-ls { ... }` block. Mirrors operational fields of `conf::bgp::BgpLsConfig`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BgpLsBlock {
    pub items: Vec<Item<BgpLsStmt>>,
}

/// A statement of a `bgp-ls` block.
#[derive(Debug, Clone, PartialEq)]
pub enum BgpLsStmt {
    InstanceId(u64),
    MaxLsEntries(u32),
}

impl BgpLsStmt {
    /// The key this statement sets.
    pub fn key(&self) -> BgpLsKey {
        match self {
            BgpLsStmt::InstanceId(_) => BgpLsKey::InstanceId,
            BgpLsStmt::MaxLsEntries(_) => BgpLsKey::MaxLsEntries,
        }
    }
}

impl BgpLsBlock {
    /// The `instance-id` of the block.
    pub fn instance_id(&self) -> Option<u64> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpLsStmt::InstanceId(value) => Some(*value),
            _ => None,
        })
    }

    /// The `max-ls-entries` of the block.
    pub fn max_ls_entries(&self) -> Option<u32> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpLsStmt::MaxLsEntries(value) => Some(*value),
            _ => None,
        })
    }
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Setting::Asn(v) => write!(f, "asn {}", v),
            Setting::RouterId(v) => write!(f, "router-id {}", v),
            Setting::ListenAddr(v) => write!(f, "listen-addr {}", quote_word(v)),
            Setting::LogLevel(v) => write!(f, "log-level {}", quote_word(v)),
            Setting::HoldTime(v) => write!(f, "hold-time {}", v),
            Setting::ConnectRetry(v) => write!(f, "connect-retry {}", v),
            Setting::ClusterId(v) => write!(f, "cluster-id {}", v),
            Setting::SysName(v) => write!(f, "sys-name {}", quote_word(v)),
            Setting::SysDescr(v) => write!(f, "sys-descr {}", quote_word(v)),
            Setting::EnhancedRrStaleTtl(v) => write!(f, "enhanced-rr-stale-ttl {}", v),
            Setting::Address(v) => write!(f, "addr {}", quote_word(v)),
            Setting::RemoteAs(v) => write!(f, "remote-as {}", v),
            Setting::Port(v) => write!(f, "port {}", v),
            Setting::Md5KeyFile(v) => write!(f, "md5-key-file {}", quote_word(v)),
            Setting::TtlMin(v) => write!(f, "ttl-min {}", v),
            Setting::LocalAddr(v) => write!(f, "local-addr {}", v),
            Setting::NextHopSelf(v) => write!(f, "next-hop-self {}", v),
            Setting::Passive(v) => write!(f, "passive {}", v),
            Setting::RrClient(v) => write!(f, "rr-client {}", v),
            Setting::RsClient(v) => write!(f, "rs-client {}", v),
            Setting::GracefulShutdown(v) => write!(f, "graceful-shutdown {}", v),
            Setting::Originate(r) => write!(f, "{}", r),
            Setting::DelayOpenTimeSecs(v) => write!(f, "delay-open-time-secs {}", v),
            Setting::IdleHoldTimeSecs(v) => write!(f, "idle-hold-time-secs {}", v),
            Setting::DampPeerOscillations(v) => write!(f, "damp-peer-oscillations {}", v),
            Setting::AllowAutomaticStop(v) => write!(f, "allow-automatic-stop {}", v),
            Setting::SendNotificationWithoutOpen(v) => {
                write!(f, "send-notification-without-open {}", v)
            }
            Setting::MinRouteAdvertisementIntervalSecs(v) => {
                write!(f, "min-route-advertisement-interval-secs {}", v)
            }
            Setting::EnforceFirstAs(v) => write!(f, "enforce-first-as {}", v),
            Setting::SendRpkiCommunity(v) => write!(f, "send-rpki-community {}", v),
            Setting::TunnelEncapAccept(v) => write!(f, "tunnel-encap-accept {}", v),
            Setting::TunnelEncapSend(v) => write!(f, "tunnel-encap-send {}", v),
            Setting::Multihop(v) => write!(f, "multihop {}", v),
            Setting::TunnelEndpointCheck(v) => write!(f, "tunnel-endpoint-check {}", v),
            Setting::ExtendedNextHop(v) => write!(f, "extended-next-hop {}", v),
            Setting::AdminDown(v) => write!(f, "admin-down {}", v),
            Setting::AddPathReceive(v) => write!(f, "add-path-receive {}", v),
        }
    }
}

impl fmt::Display for ServerGracefulRestartBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "graceful-restart", &self.items)
    }
}

impl fmt::Display for ServerGracefulRestartStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerGracefulRestartStmt::SelectionDeferralTime(value) => {
                write!(f, "selection-deferral-time {}", value)
            }
        }
    }
}

impl fmt::Display for BgpLsBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "bgp-ls", &self.items)
    }
}

impl fmt::Display for BgpLsStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BgpLsStmt::InstanceId(value) => write!(f, "instance-id {}", value),
            BgpLsStmt::MaxLsEntries(value) => write!(f, "max-ls-entries {}", value),
        }
    }
}

impl fmt::Display for BgpServiceBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "service bgp", &self.items)
    }
}

impl fmt::Display for BgpStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BgpStmt::Setting(stmt) => write!(f, "{}", stmt),
            BgpStmt::Peer(stmt) => write!(f, "{}", stmt),
            BgpStmt::Policy(stmt) => write!(f, "{}", stmt),
            BgpStmt::PrefixList(stmt) => write!(f, "{}", stmt),
            BgpStmt::NeighborSet(stmt) => write!(f, "{}", stmt),
            BgpStmt::AsPathSet(stmt) => write!(f, "{}", stmt),
            BgpStmt::CommunitySet(stmt) => write!(f, "{}", stmt),
            BgpStmt::ExtCommunitySet(stmt) => write!(f, "{}", stmt),
            BgpStmt::LargeCommunitySet(stmt) => write!(f, "{}", stmt),
            BgpStmt::TunnelSet(stmt) => write!(f, "{}", stmt),
            BgpStmt::BmpServer(stmt) => write!(f, "{}", stmt),
            BgpStmt::RpkiCache(stmt) => write!(f, "{}", stmt),
            BgpStmt::BgpLs(stmt) => write!(f, "{}", stmt),
            BgpStmt::GracefulRestart(stmt) => write!(f, "{}", stmt),
            BgpStmt::Llgr(stmt) => write!(f, "{}", stmt),
            BgpStmt::Telemetry(stmt) => write!(f, "{}", stmt),
            BgpStmt::OriginateLs(stmt) => write!(f, "{}", stmt),
        }
    }
}

impl Setting {
    /// Parse a typed Setting from a keyword and optional value word. Line-free;
    /// config-file callers attach line context, ggsh uses the message directly.
    pub fn parse(key: &str, value: Option<&str>) -> Result<Setting, String> {
        Ok(match key {
            "asn" => Setting::Asn(parse_value(key, value)?),
            "router-id" => Setting::RouterId(parse_value(key, value)?),
            "listen-addr" => Setting::ListenAddr(parse_value(key, value)?),
            "log-level" => Setting::LogLevel(parse_value(key, value)?),
            "hold-time" => Setting::HoldTime(parse_value(key, value)?),
            "connect-retry" => Setting::ConnectRetry(parse_value(key, value)?),
            "cluster-id" => Setting::ClusterId(parse_value(key, value)?),
            "sys-name" => Setting::SysName(parse_value(key, value)?),
            "sys-descr" => Setting::SysDescr(parse_value(key, value)?),
            "enhanced-rr-stale-ttl" => Setting::EnhancedRrStaleTtl(parse_value(key, value)?),
            "addr" => Setting::Address(parse_value(key, value)?),
            "remote-as" => Setting::RemoteAs(parse_value(key, value)?),
            "port" => Setting::Port(parse_value(key, value)?),
            "md5-key-file" => Setting::Md5KeyFile(parse_value(key, value)?),
            "ttl-min" => Setting::TtlMin(parse_value(key, value)?),
            "local-addr" => Setting::LocalAddr(parse_value(key, value)?),
            "next-hop-self" => Setting::NextHopSelf(parse_value(key, value)?),
            "passive" => Setting::Passive(parse_value(key, value)?),
            "rr-client" => Setting::RrClient(parse_value(key, value)?),
            "rs-client" => Setting::RsClient(parse_value(key, value)?),
            "graceful-shutdown" => Setting::GracefulShutdown(parse_value(key, value)?),
            "originate" => {
                return Err(
                    "originate must be written as 'originate <prefix> nexthop <addr>'".to_string(),
                )
            }
            "delay-open-time-secs" => Setting::DelayOpenTimeSecs(parse_value(key, value)?),
            "idle-hold-time-secs" => Setting::IdleHoldTimeSecs(parse_value(key, value)?),
            "damp-peer-oscillations" => Setting::DampPeerOscillations(parse_value(key, value)?),
            "allow-automatic-stop" => Setting::AllowAutomaticStop(parse_value(key, value)?),
            "send-notification-without-open" => {
                Setting::SendNotificationWithoutOpen(parse_value(key, value)?)
            }
            "min-route-advertisement-interval-secs" => {
                Setting::MinRouteAdvertisementIntervalSecs(parse_value(key, value)?)
            }
            "enforce-first-as" => Setting::EnforceFirstAs(parse_value(key, value)?),
            "send-rpki-community" => Setting::SendRpkiCommunity(parse_value(key, value)?),
            "tunnel-encap-accept" => Setting::TunnelEncapAccept(parse_value(key, value)?),
            "tunnel-encap-send" => Setting::TunnelEncapSend(parse_value(key, value)?),
            "multihop" => Setting::Multihop(parse_value(key, value)?),
            "tunnel-endpoint-check" => Setting::TunnelEndpointCheck(parse_value(key, value)?),
            "extended-next-hop" => Setting::ExtendedNextHop(parse_value(key, value)?),
            "admin-down" => Setting::AdminDown(parse_value(key, value)?),
            "add-path-receive" => Setting::AddPathReceive(parse_value(key, value)?),
            other => return Err(format!("unknown setting '{}'", other)),
        })
    }
}

/// Parse a value of type `T` for the given keyword. `T`'s `FromStr` impl validates;
/// the Setting variant's inner type decides `T` via inference.
pub(super) fn parse_value<T>(key: &str, value: Option<&str>) -> Result<T, String>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    let val = value.ok_or_else(|| format!("{} requires a value", key))?;
    val.parse::<T>()
        .map_err(|err| format!("invalid {} '{}': {}", key, val, err))
}

pub(crate) fn parse_bgp_body(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<BgpServiceBody, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "service bgp", |key, line, tokens, pos| {
        let stmt = match key {
            "peer" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::Peer(parse_peer_block(name, tokens, pos)?)
            }
            "policy" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::Policy(parse_policy_block(name, tokens, pos)?)
            }
            "prefix-list" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::PrefixList(parse_prefix_list_block(name, tokens, pos)?)
            }
            "neighbor-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::NeighborSet(NeighborSetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "as-path-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::AsPathSet(AsPathSetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "community-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::CommunitySet(CommunitySetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "ext-community-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::ExtCommunitySet(ExtCommunitySetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "large-community-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::LargeCommunitySet(LargeCommunitySetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "tunnel-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::TunnelSet(TunnelSetBlock {
                    name,
                    items: parse_tunnel_set_block(tokens, pos)?,
                })
            }
            "bmp-server" => {
                let addr = expect_arg(key, "an address", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::BmpServer(parse_bmp_server_block(addr, tokens, pos)?)
            }
            "rpki-cache" => {
                let addr = expect_arg(key, "an address", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::RpkiCache(parse_rpki_cache_block(addr, tokens, pos)?)
            }
            "bgp-ls" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BgpStmt::BgpLs(parse_bgp_ls_block(tokens, pos)?)
            }
            "graceful-restart" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BgpStmt::GracefulRestart(parse_server_graceful_restart_block(tokens, pos)?)
            }
            "llgr" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BgpStmt::Llgr(parse_llgr_block(tokens, pos)?)
            }
            "telemetry" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BgpStmt::Telemetry(parse_telemetry_block(line, tokens, pos)?)
            }
            "originate" => {
                let route = parse_originate_setting(tokens, pos, line)?;
                finish_statement(tokens, pos)?;
                BgpStmt::Setting(Setting::Originate(Box::new(route)))
            }
            "originate-ls" => {
                let kind = expect_arg(key, "a type", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::OriginateLs(parse_originate_ls_block(&kind, line, tokens, pos)?)
            }
            _ => BgpStmt::Setting(parse_setting(key, line, tokens, pos)?),
        };
        Ok(stmt)
    })?;
    Ok(BgpServiceBody { items })
}

/// The rest of a `<key> [<value>]` setting line.
pub(super) fn parse_setting(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Setting, ParseError> {
    let value = take_word(tokens, pos);
    finish_statement(tokens, pos)?;
    Setting::parse(key, value.as_deref()).map_err(|msg| parse_err(line, msg))
}

/// The word after `key`, which names a block.
pub(super) fn expect_arg(
    key: &str,
    what: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<String, ParseError> {
    expect_word(tokens, pos)
        .map(|(word, _)| word)
        .map_err(|_| parse_err(line, format!("{} requires {}", key, what)))
}

/// Consume the `{` of a block, which may be on the next line.
pub(super) fn open_block(tokens: &[Token], pos: &mut usize) -> Result<(), ParseError> {
    skip_newlines(tokens, pos);
    expect_open_brace(tokens, pos)
}

fn parse_server_graceful_restart_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<ServerGracefulRestartBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "graceful-restart", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "selection-deferral-time" => Ok(ServerGracefulRestartStmt::SelectionDeferralTime(
                parse_scalar(key, line, tokens, pos)?,
            )),
            other => Err(parse_err(
                line,
                format!("unknown graceful-restart directive '{}'", other),
            )),
        }
    })?;
    Ok(ServerGracefulRestartBlock { items })
}

/// The rest of a `<key> <value>` line, parsed with `parse`.
pub(super) fn parse_line_value<T>(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T, ParseError> {
    let value = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
        .0;
    let parsed =
        parse(&value).ok_or_else(|| parse_err(line, format!("invalid {} '{}'", key, value)))?;
    finish_statement(tokens, pos)?;
    Ok(parsed)
}

/// The rest of a `<key> <value>` line, parsed with `FromStr`.
pub(super) fn parse_line_from_str<T: FromStr>(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<T, ParseError> {
    parse_line_value(key, line, tokens, pos, |value| value.parse().ok())
}

/// Fail when a keyword was already seen in this block.
pub(super) fn check_once(seen: &mut Vec<String>, key: &str, line: usize) -> Result<(), ParseError> {
    if seen.iter().any(|other| other == key) {
        return Err(parse_err(line, format!("duplicate '{}'", key)));
    }
    seen.push(key.to_string());
    Ok(())
}

/// Fail when a block was already seen in this block.
pub(super) fn check_once_block(
    seen: &mut Vec<String>,
    key: &str,
    line: usize,
) -> Result<(), ParseError> {
    check_once(seen, key, line).map_err(|_| parse_err(line, format!("duplicate '{}' block", key)))
}

/// A comma-separated list of numbers.
pub(super) fn parse_number_list<T: FromStr>(value: &str) -> Option<Vec<T>> {
    parse_list(value, |item| item.parse().ok())
}

/// Parse a scalar `key VALUE\n` line. `T` decides how the value is interpreted.
pub(super) fn parse_scalar<T>(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<T, ParseError>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    let value = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
        .0;
    let parsed = value
        .parse::<T>()
        .map_err(|err| parse_err(line, format!("invalid {} '{}': {}", key, value, err)))?;
    finish_statement(tokens, pos)?;
    Ok(parsed)
}

fn parse_bgp_ls_block(tokens: &[Token], pos: &mut usize) -> Result<BgpLsBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "bgp-ls", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "instance-id" => Ok(BgpLsStmt::InstanceId(parse_scalar(key, line, tokens, pos)?)),
            "max-ls-entries" => Ok(BgpLsStmt::MaxLsEntries(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown bgp-ls directive '{}'", other),
            )),
        }
    })?;
    Ok(BgpLsBlock { items })
}

/// Token shape vocabulary. Each variant is a predicate over a single token,
/// shared by config-setting values and grammar-tree args (peer addresses,
/// AFI/SAFI keywords, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Asn,
    Ipv4,
    IpAddr,
    PeerAddr,
    AddrPort,
    Prefix,
    Afi,
    Safi,
    LogLevel,
    String,
    Bool,
    U8,
    U16,
    U32,
    U64,
    Transport,
    PolicyName,
    SetName,
    Action,
    /// `true`, `false` or a comma-separated AS list.
    BoolOrAsns,
}

impl ValueKind {
    pub fn validate(self, token: &str) -> bool {
        match self {
            ValueKind::Asn => token.parse::<u32>().is_ok(),
            ValueKind::Ipv4 => token.parse::<std::net::Ipv4Addr>().is_ok(),
            ValueKind::IpAddr => token.parse::<std::net::IpAddr>().is_ok(),
            ValueKind::PeerAddr => token.parse::<PeerAddr>().is_ok(),
            ValueKind::AddrPort => token.parse::<std::net::SocketAddr>().is_ok(),
            ValueKind::Prefix => token.contains('/'),
            ValueKind::Afi => matches!(token, "ipv4" | "ipv6" | "ls"),
            ValueKind::Safi => matches!(token, "unicast" | "multicast"),
            ValueKind::LogLevel
            | ValueKind::String
            | ValueKind::PolicyName
            | ValueKind::SetName
            | ValueKind::Action => !token.is_empty(),
            ValueKind::Bool => matches!(token, "true" | "false"),
            ValueKind::U8 => token.parse::<u8>().is_ok(),
            ValueKind::U16 => token.parse::<u16>().is_ok(),
            ValueKind::U32 => token.parse::<u32>().is_ok(),
            ValueKind::U64 => token.parse::<u64>().is_ok(),
            ValueKind::Transport => matches!(token, "tcp" | "ssh"),
            ValueKind::BoolOrAsns => token.parse::<TunnelEndpointCheck>().is_ok(),
        }
    }
}

/// Top-level settings inside `service bgp { ... }` (excluding `originate`,
/// which is multi-valued and handled separately).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BgpKey {
    Asn,
    RouterId,
    ListenAddr,
    LogLevel,
    HoldTime,
    ConnectRetry,
    ClusterId,
    SysName,
    SysDescr,
    EnhancedRrStaleTtl,
}

impl BgpKey {
    /// Whether `setting` sets this key.
    pub fn matches(self, setting: &Setting) -> bool {
        matches!(
            (self, setting),
            (BgpKey::Asn, Setting::Asn(_))
                | (BgpKey::RouterId, Setting::RouterId(_))
                | (BgpKey::ListenAddr, Setting::ListenAddr(_))
                | (BgpKey::LogLevel, Setting::LogLevel(_))
                | (BgpKey::HoldTime, Setting::HoldTime(_))
                | (BgpKey::ConnectRetry, Setting::ConnectRetry(_))
                | (BgpKey::ClusterId, Setting::ClusterId(_))
                | (BgpKey::SysName, Setting::SysName(_))
                | (BgpKey::SysDescr, Setting::SysDescr(_))
                | (BgpKey::EnhancedRrStaleTtl, Setting::EnhancedRrStaleTtl(_))
        )
    }

    pub fn all() -> &'static [BgpKey] {
        &[
            BgpKey::Asn,
            BgpKey::RouterId,
            BgpKey::ListenAddr,
            BgpKey::LogLevel,
            BgpKey::HoldTime,
            BgpKey::ConnectRetry,
            BgpKey::ClusterId,
            BgpKey::SysName,
            BgpKey::SysDescr,
            BgpKey::EnhancedRrStaleTtl,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BgpKey::Asn => "asn",
            BgpKey::RouterId => "router-id",
            BgpKey::ListenAddr => "listen-addr",
            BgpKey::LogLevel => "log-level",
            BgpKey::HoldTime => "hold-time",
            BgpKey::ConnectRetry => "connect-retry",
            BgpKey::ClusterId => "cluster-id",
            BgpKey::SysName => "sys-name",
            BgpKey::SysDescr => "sys-descr",
            BgpKey::EnhancedRrStaleTtl => "enhanced-rr-stale-ttl",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            BgpKey::Asn => ValueKind::Asn,
            BgpKey::RouterId => ValueKind::Ipv4,
            BgpKey::ListenAddr => ValueKind::AddrPort,
            BgpKey::LogLevel => ValueKind::LogLevel,
            BgpKey::HoldTime => ValueKind::U64,
            BgpKey::ConnectRetry => ValueKind::U64,
            BgpKey::ClusterId => ValueKind::Ipv4,
            BgpKey::SysName => ValueKind::String,
            BgpKey::SysDescr => ValueKind::String,
            BgpKey::EnhancedRrStaleTtl => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            BgpKey::Asn => "Local autonomous system number",
            BgpKey::RouterId => "BGP router ID (IPv4)",
            BgpKey::ListenAddr => "BGP listen address (host:port)",
            BgpKey::LogLevel => "Daemon log level (e.g. debug, info)",
            BgpKey::HoldTime => "Hold time in seconds",
            BgpKey::ConnectRetry => "Connect retry interval in seconds",
            BgpKey::ClusterId => "Route reflector cluster ID (IPv4)",
            BgpKey::SysName => "System name advertised in BMP / ops tooling",
            BgpKey::SysDescr => "System description string",
            BgpKey::EnhancedRrStaleTtl => "Enhanced route refresh stale TTL (seconds)",
        }
    }
}

/// Directive keyword inside `graceful-restart { ... }` of `service bgp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerGracefulRestartKey {
    SelectionDeferralTime,
}

impl ServerGracefulRestartKey {
    pub fn all() -> &'static [ServerGracefulRestartKey] {
        &[ServerGracefulRestartKey::SelectionDeferralTime]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ServerGracefulRestartKey::SelectionDeferralTime => "selection-deferral-time",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            ServerGracefulRestartKey::SelectionDeferralTime => ValueKind::U16,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            ServerGracefulRestartKey::SelectionDeferralTime => {
                "Longest wait for peers' routes after a restart (seconds)"
            }
        }
    }
}

/// Directive keyword inside `bgp-ls { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BgpLsKey {
    InstanceId,
    MaxLsEntries,
}

impl BgpLsKey {
    pub fn all() -> &'static [BgpLsKey] {
        &[BgpLsKey::InstanceId, BgpLsKey::MaxLsEntries]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BgpLsKey::InstanceId => "instance-id",
            BgpLsKey::MaxLsEntries => "max-ls-entries",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            BgpLsKey::InstanceId => ValueKind::U64,
            BgpLsKey::MaxLsEntries => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            BgpLsKey::InstanceId => "BGP-LS instance ID (RFC 9552)",
            BgpLsKey::MaxLsEntries => "Most BGP-LS routes in the RIB, 0 for no limit",
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::conf::lang::parse;

    #[test]
    fn test_parse_bgp_basic() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:179
  log-level debug
  hold-time 90
  connect-retry 10
}";
        let root = parse(input).unwrap();

        let body = root.bgp().unwrap();
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(Asn::new(65001).unwrap())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::RouterId("1.1.1.1".parse().unwrap())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::ListenAddr("127.0.0.1:179".to_string())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::LogLevel("debug".to_string())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::HoldTime(HoldTime::new(90).unwrap())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::ConnectRetry(10)));
    }

    #[test]
    fn test_parse_full_config() {
        let input = "\
service bgp {
  asn 4242423930
  router-id 172.23.211.1
  listen-addr [::]:179
  log-level debug
  hold-time 90

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 4242423914
    next-hop-self true
    md5-key-file /etc/bgp/peer1.key

    family ipv4 unicast {
      export policy mine-only
    }

    family ipv6 unicast {
      export policy mine-only
    }
  }

  originate 172.23.211.0/27 nexthop 192.168.217.19
  originate fd0d:fbde:bca5::/48 nexthop fe80::ade1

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

        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(Asn::new(4242423930).unwrap())));
        assert_eq!(body.peers().count(), 1);
        assert!(body.settings().any(|setting| setting
            == &Setting::Originate(Box::new(OriginateRoute {
                prefix: "172.23.211.0/27".to_string(),
                nexthop: "192.168.217.19".to_string(),
                ..Default::default()
            }))));
        assert_eq!(body.policies().count(), 1);
        assert_eq!(body.prefix_lists().count(), 1);
        assert!(body
            .peers()
            .next()
            .unwrap()
            .settings()
            .any(|setting| setting == &Setting::NextHopSelf(true)));
    }

    #[test]
    fn test_setting_parse_ok() {
        let cases = vec![
            ("asn", Some("65001"), Setting::Asn(Asn::new(65001).unwrap())),
            (
                "router-id",
                Some("1.2.3.4"),
                Setting::RouterId("1.2.3.4".parse().unwrap()),
            ),
            (
                "cluster-id",
                Some("10.0.0.1"),
                Setting::ClusterId("10.0.0.1".parse().unwrap()),
            ),
            ("port", Some("179"), Setting::Port(179)),
            ("ttl-min", Some("254"), Setting::TtlMin(254)),
            ("multihop", Some("false"), Setting::Multihop(false)),
            ("multihop", Some("true"), Setting::Multihop(true)),
            (
                "local-addr",
                Some("2001:db8::1"),
                Setting::LocalAddr("2001:db8::1".parse().unwrap()),
            ),
            (
                "hold-time",
                Some("90"),
                Setting::HoldTime(HoldTime::new(90).unwrap()),
            ),
            ("next-hop-self", Some("true"), Setting::NextHopSelf(true)),
            ("passive", Some("false"), Setting::Passive(false)),
            ("rr-client", Some("true"), Setting::RrClient(true)),
            ("rs-client", Some("true"), Setting::RsClient(true)),
            (
                "extended-next-hop",
                Some("true"),
                Setting::ExtendedNextHop(true),
            ),
            (
                "graceful-shutdown",
                Some("true"),
                Setting::GracefulShutdown(true),
            ),
            (
                "addr",
                Some("fe80::1%eth0"),
                Setting::Address("fe80::1%eth0".to_string()),
            ),
            (
                "md5-key-file",
                Some("/etc/bgp/x.key"),
                Setting::Md5KeyFile("/etc/bgp/x.key".to_string()),
            ),
            (
                "listen-addr",
                Some("[::]:179"),
                Setting::ListenAddr("[::]:179".to_string()),
            ),
        ];
        for (key, value, expected) in cases {
            let got = Setting::parse(key, value).unwrap();
            assert_eq!(got, expected, "for ({:?}, {:?})", key, value);
        }
    }

    #[test]
    fn test_setting_parse_originate_rejected() {
        // originate is multi-token (`originate <prefix> nexthop <addr>`) and
        // is parsed by parse_bgp_body, not Setting::parse. Single-value form
        // surfaces a clear hint.
        let err = Setting::parse("originate", Some("10.0.0.0/24")).unwrap_err();
        assert!(
            err.contains("originate <prefix> nexthop <addr>"),
            "expected hint message, got: {}",
            err
        );
    }

    #[test]
    fn test_setting_parse_errors() {
        let cases = vec![
            ("asn", None, "asn requires a value"),
            ("asn", Some("true"), "invalid asn 'true'"),
            ("asn", Some("foo"), "invalid asn 'foo'"),
            ("asn", Some("0"), "invalid asn '0': AS 0 is reserved"),
            ("remote-as", Some("0"), "invalid remote-as '0'"),
            (
                "hold-time",
                Some("2"),
                "invalid hold-time '2': must be 0 or at least 3",
            ),
            ("router-id", Some("300.0.0.0"), "invalid router-id"),
            ("port", Some("99999"), "invalid port"),
            ("next-hop-self", Some("yes"), "invalid next-hop-self 'yes'"),
            ("next-hop-self", None, "next-hop-self requires a value"),
            ("multihop", Some("yes"), "invalid multihop 'yes'"),
            ("multihop", None, "multihop requires a value"),
            ("weird-key", Some("x"), "unknown setting 'weird-key'"),
            ("weird-key", None, "unknown setting 'weird-key'"),
        ];
        for (key, value, expected) in cases {
            let err = Setting::parse(key, value).unwrap_err();
            assert!(
                err.contains(expected),
                "for ({:?}, {:?}): expected {:?} in {:?}",
                key,
                value,
                expected,
                err
            );
        }
    }

    #[test]
    fn test_display_round_trip() {
        let cases = vec![
            // minimal config
            "service bgp {\n  asn 65001\n  router-id 1.1.1.1\n}",
            // top-level service settings
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:179
  log-level debug
  hold-time 90
  connect-retry 10
}",
            // peer settings
            "\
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
}",
            // peer family directives (export/import policy, max-prefix, add-path-send)
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    family ipv4 unicast {
      export policy mine-only
      max-prefix 1000 action discard
      add-path-send all
    }

    family ipv6 unicast {
      import policy allow-all
    }
  }
}",
            // originate + shorthand-form policy + bare prefix-list
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  originate 172.23.211.0/27 nexthop 192.168.217.19
  originate fd0d:fbde:bca5::/48 nexthop fe80::ade1

  policy mine-only {
    match my-prefixes accept
    default reject
  }

  prefix-list my-prefixes {
    172.23.211.0/27
    fd0d:fbde:bca5::/48
  }
}",
            // bmp-server and rpki-cache blocks
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  bmp-server 127.0.0.1:1790 {
    statistics-timeout 60
  }

  rpki-cache 10.0.0.1:323 {
    preference 1
    transport ssh
    ssh-username rtr-user
    ssh-private-key-file /etc/bgp/rtr.key
    retry-interval 60
  }
}",
            // statement-form policy with typed match/set clauses
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  policy mine-only {
    statement allow-customers {
      match prefix-set my-prefixes
      match neighbor-set my-neighbors all
      match as-path-set transit-as invert
      match community-set well-known
      match has-asn 65000
      match rpki valid
      match afi-safi ipv4-unicast
      set local-pref 200
      set med remove
      set community add 65001:100 65001:200
      set ext-community remove rt:65001:1
      set large-community replace 65001:1:1
      set rpki-state valid
      accept
    }
    default reject
  }
}",
            // prefix-list masklength range variants
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  prefix-list ranged {
    10.0.0.0/8 exact
    172.16.0.0/12 ge 16
    192.168.0.0/16 ge 24 le 28
    fd00::/8
  }
}",
            // named set blocks + bgp-ls
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  neighbor-set my-neighbors {
    10.0.0.1
    10.0.0.2
  }

  as-path-set transit-as {
    \"_65000_\"
    \"^65001$\"
  }

  community-set well-known {
    65001:100
  }

  ext-community-set rt-set {
    rt:65001:1
  }

  large-community-set lc-set {
    65001:1:1
  }

  bgp-ls {
    instance-id 0
  }
}",
            // tunnel-set and tunnel policy clauses
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  tunnel-set edge-tunnels {
    tunnel ip-in-ip {
      endpoint 2001:db8::1
      color 10
      protocol ipv6
      ds 46
    }
    tunnel ip-in-ip {
      endpoint next-hop
    }
    tunnel vxlan {
      endpoint 10.0.0.20
      vn-id 100
      mac aa:bb:cc:00:00:01
      udp-port 4790
      label-handling payload
      label 16
      label-index 5
      srgb 16000-23999
      srgb 100000-100009
    }
    tunnel l2tpv3 {
      endpoint 10.0.0.30
      session-id 9
      cookie 0xdead
    }
    tunnel mpls-in-gre {
      endpoint 10.0.0.40
      key 42
      protocol mpls
    }
  }

  policy p {
    statement {
      match tunnel-encap
      match tunnel-type ip-in-ip
      match tunnel-color 10
      set tunnel-encap edge-tunnels
      accept
    }
    statement {
      set tunnel-encap remove-type ip-in-ip
      reject
    }
  }
}",
            // telemetry variants
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    json {}
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    cloudwatch-emf {
      namespace Ggrt/Bgp
    }
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    json {}
    prometheus {}
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    prometheus {
      listen 0.0.0.0:9273
    }
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    prometheus {
      max-connections 8
      idle-timeout 5
      max-connection-age 30
    }
  }
}",
        ];
        for input in cases {
            let root =
                parse(input).unwrap_or_else(|err| panic!("parse failed for {:?}: {}", input, err));
            let serialized = root.to_string();
            let reparsed = parse(&serialized).unwrap_or_else(|err| {
                panic!(
                    "reparse failed for {:?}:\nserialized:\n{}\nerror: {}",
                    input, serialized, err
                )
            });
            assert_eq!(
                root, reparsed,
                "round-trip mismatch for input {:?}\nserialized:\n{}",
                input, serialized
            );
        }
    }

    #[test]
    fn test_display_format() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    remote-as 65002
  }
}";
        let root = parse(input).unwrap();
        assert_eq!(root.to_string(), input);
    }

    #[test]
    fn test_parse_invalid_afi_safi_rejected_at_parse_time() {
        let cases = vec![
            (
                "service bgp { peer x { family ipvv4 unicast { } } }",
                "invalid afi 'ipvv4'",
            ),
            (
                "service bgp { peer x { family ipv4 unicorn { } } }",
                "invalid safi 'unicorn'",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }

    #[test]
    fn test_parse_invalid_settings_carry_line() {
        // Errors from Setting::parse are wrapped with the keyword's line by the
        // recursive-descent parser.
        let cases = vec![
            ("service bgp { asn }", "asn requires a value"),
            ("service bgp { asn true }", "invalid asn 'true'"),
            ("service bgp { weird-key x }", "unknown setting 'weird-key'"),
            (
                "service bgp { peer x { weird-key x } }",
                "unknown setting 'weird-key'",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }

    #[test]
    fn test_parse_restart_block_errors() {
        let cases = [
            (
                "service bgp { peer x { graceful-restart { }\n graceful-restart { } } }",
                "duplicate 'graceful-restart' block",
            ),
            (
                "service bgp { graceful-restart { }\n graceful-restart { } }",
                "duplicate 'graceful-restart' block",
            ),
            (
                "service bgp { graceful-restart { restart-time 120 } }",
                "unknown graceful-restart directive 'restart-time'",
            ),
            (
                "service bgp { graceful-restart { selection-deferral-time 70000 } }",
                "invalid selection-deferral-time '70000'",
            ),
            (
                "service bgp { peer x { graceful-restart { selection-deferral-time 120 } } }",
                "unknown graceful-restart directive 'selection-deferral-time'",
            ),
            (
                "service bgp { selection-deferral-time 120 }",
                "unknown setting 'selection-deferral-time'",
            ),
            (
                "service bgp { peer x { graceful-restart { weird 1 } } }",
                "unknown graceful-restart directive 'weird'",
            ),
            (
                "service bgp { peer x { graceful-restart { restart-time 70000 } } }",
                "invalid restart-time '70000'",
            ),
            (
                "service bgp { peer x { max-prefix 1\n max-prefix 2 } }",
                "duplicate 'max-prefix'",
            ),
            (
                "service bgp { peer x { add-path-send some } }",
                "add-path-send must be 'all' or 'disabled'",
            ),
            (
                "service bgp { llgr { }\n llgr { } }",
                "duplicate 'llgr' block",
            ),
            (
                "service bgp { llgr { stale-time x } }",
                "invalid stale-time 'x'",
            ),
            (
                "service bgp { llgr { family ipv4 } }",
                "family requires safi",
            ),
            (
                "service bgp { bgp-ls { max-ls-entries -1 } }",
                "invalid max-ls-entries '-1'",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }

    #[test]
    fn test_parse_trailing_tokens_rejected() {
        let cases = vec![
            (
                "service bgp { asn 65001 junk }",
                "unexpected trailing token",
            ),
            (
                "service bgp { peer 10.0.0.1 { remote-as 65001 junk } }",
                "unexpected trailing token",
            ),
            (
                "service bgp { peer x { family ipv4 unicast { export policy p extra } } }",
                "unexpected trailing token",
            ),
            (
                "service bgp { policy p { default reject extra } }",
                "unexpected trailing token",
            ),
            (
                "service bgp { prefix-list p { 10.0.0.0/24 extra } }",
                "unexpected trailing token",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }

    pub(in crate::conf) fn sample_for(kind: ValueKind) -> &'static str {
        match kind {
            ValueKind::Asn => "65001",
            ValueKind::Ipv4 => "1.2.3.4",
            ValueKind::IpAddr => "1.2.3.4",
            ValueKind::PeerAddr => "fe80::1%eth0",
            ValueKind::AddrPort => "127.0.0.1:179",
            ValueKind::LogLevel => "debug",
            ValueKind::String => "value",
            ValueKind::Prefix => "10.0.0.0/24",
            ValueKind::Afi => "ipv4",
            ValueKind::Safi => "unicast",
            ValueKind::U8 => "100",
            ValueKind::U16 => "1179",
            ValueKind::U32 => "4096",
            ValueKind::U64 => "90",
            ValueKind::Bool => "true",
            ValueKind::Transport => "tcp",
            ValueKind::PolicyName => "mine-only",
            ValueKind::SetName => "my-prefixes",
            ValueKind::Action => "accept",
            ValueKind::BoolOrAsns => "65001,65002",
        }
    }

    #[test]
    fn test_top_key_parity() {
        for &key in BgpKey::all() {
            let value = sample_for(key.value_kind());
            let parsed = Setting::parse(key.as_str(), Some(value));
            assert!(
                parsed.is_ok(),
                "BgpKey::{:?} ({}) failed to parse value {:?}: {:?}",
                key,
                key.as_str(),
                value,
                parsed.err()
            );
        }
    }

    #[test]
    fn test_top_key_round_trip_through_grammar() {
        for &key in BgpKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  {} {}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("BgpKey::{:?} grammar parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert!(
                body.settings()
                    .any(|s| s.to_string().starts_with(key.as_str())),
                "BgpKey::{:?} ({}) not present after round-trip",
                key,
                key.as_str()
            );
        }
    }

    #[test]
    fn test_bgp_ls_key_round_trip() {
        for &key in BgpLsKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  bgp-ls {{\n    {} {}\n  }}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("BgpLsKey::{:?} parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert!(body.bgp_ls().is_some());
        }
    }

    #[test]
    fn test_print_round_trips_or_parse_rejects() {
        // (input, parses). Accepted configs must print to text that parses
        // back to the same config.
        let cases = [
            ("service bgp { community-set \"\" {} }", true),
            ("service bgp { peer \"\" {} }", true),
            ("service bgp { sys-descr \"\" }", true),
            ("service bgp { peer p { addr \"\" } }", true),
            ("service bgp { policy \"\" { match \"\" \"\" } }", true),
            ("service bgp { policy p { default \"a{b}\" } }", false),
            ("service bgp { policy p { default { reject } } }", true),
            ("service bgp { prefix-list m {\n\"\"\n} }", true),
            ("service bgp { neighbor-set \"a b\" {\n\"\"\n} }", true),
            ("service bgp { community-set \"x y\" {\n\"1 2\"\n} }", true),
            ("service bgp { ext-community-set e {\n\"#\"\n} }", true),
            ("service bgp { large-community-set l {\n\"}\"\n} }", true),
            ("service bgp { as-path-set m {\n\"\"\n} }", true),
            (
                "service bgp { peer \"a b\" { addr \"c d\"\nmd5-key-file \"e f\" } }",
                true,
            ),
            (
                "service bgp { policy p { statement { match prefix \"\"\nmatch community \"a b\" } } }",
                true,
            ),
            ("service bgp {\nlisten-addr \"ttt}\n}", false),
            ("service bgp {\npolicy p {\nmatch p \"\n}\n}", false),
            ("service bgp {\ncommunity-set e {\"\n}\n}", false),
            ("service bgp { as-path-set m {C\"} }", false),
            ("service bgp { community-set e\"{#} }", false),
            ("service bgp { policy \x00 {} }", false),
            ("service bgp { neighbor-set \u{2000}\x01 {} }", false),
        ];
        for (input, parses) in cases {
            let root = match parse(input) {
                Ok(root) => root,
                Err(err) => {
                    assert!(!parses, "for {:?}: {}", input, err);
                    continue;
                }
            };
            assert!(parses, "for {:?}: parsed", input);
            let printed = root.to_string();
            assert_eq!(
                parse(&printed),
                Ok(root),
                "for {:?}, printed:\n{}",
                input,
                printed
            );
        }
    }
}
