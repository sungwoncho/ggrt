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

//! Peer config.

use crate::conf::bgp_afi::{default_afi_safis, is_supported_family, Afi, AfiSafi, Safi};
use crate::conf::bgp_asn::Asn;
use crate::conf::bgp_timer::{RestartTime, StaleTime};
use crate::conf::lang;
use crate::conf::lang::lines;
use crate::conf::lang_bgp::{
    parse_list, to_strings, AddPathSendMode as LangAddPathSendMode, FamilyBlock, FamilyDirective,
    GracefulRestartBlock, GracefulRestartStmt, LlgrBlock, LlgrStmt, MaxPrefixActionKind, PeerBlock,
    PeerStmt, Setting,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;
use std::{fmt, fs};
use tracing::error;

/// Action to take when max prefix limit is reached
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MaxPrefixAction {
    /// Send CEASE notification and close the session
    Terminate,
    /// Discard new prefixes but keep the session
    Discard,
}

/// Check of tunnel egress endpoints against the AS that originated the
/// route (RFC 9012 Section 3.1.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelEndpointCheck {
    #[default]
    Off,
    /// The endpoint's origin AS must be the route's.
    OriginAs,
    /// The endpoint's origin AS must be one of these.
    PermittedAs(Vec<Asn>),
}

impl FromStr for TunnelEndpointCheck {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "false" => Ok(TunnelEndpointCheck::Off),
            "true" => Ok(TunnelEndpointCheck::OriginAs),
            _ => parse_list(value, |asn| asn.parse().ok())
                .map(TunnelEndpointCheck::PermittedAs)
                .ok_or_else(|| "expected true, false or a comma-separated AS list".to_string()),
        }
    }
}

impl fmt::Display for TunnelEndpointCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelEndpointCheck::Off => write!(f, "false"),
            TunnelEndpointCheck::OriginAs => write!(f, "true"),
            TunnelEndpointCheck::PermittedAs(asns) => write!(f, "{}", to_strings(asns).join(",")),
        }
    }
}

/// Max prefix limit configuration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct MaxPrefixSetting {
    pub limit: u32,
    #[serde(default = "default_max_prefix_action")]
    pub action: MaxPrefixAction,
}

fn default_max_prefix_action() -> MaxPrefixAction {
    MaxPrefixAction::Terminate
}

/// Graceful Restart configuration (RFC 4724)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct GracefulRestartConfig {
    /// Enable Graceful Restart (default: true)
    #[serde(default = "default_gr_enabled")]
    pub enabled: bool,
    /// Restart time in seconds (default: 120, max: 4095)
    #[serde(default)]
    pub restart_time: RestartTime,
}

fn default_gr_enabled() -> bool {
    true
}

impl Default for GracefulRestartConfig {
    fn default() -> Self {
        Self {
            enabled: default_gr_enabled(),
            restart_time: RestartTime::default(),
        }
    }
}

fn default_llgr_enabled() -> bool {
    true
}

/// RFC 9494: Long-Lived Graceful Restart configuration.
/// Used at both server level and per-peer level.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct LlgrConfig {
    /// Enable LLGR (default: true). Set to false to explicitly disable.
    #[serde(default = "default_llgr_enabled")]
    pub enabled: bool,
    /// Long-Lived Stale Time in seconds (24-bit max: 16777215)
    pub stale_time: Option<StaleTime>,
    /// AFI/SAFIs to enable LLGR for. None = use default_afi_safis().
    #[serde(default)]
    pub afi_safis: Option<Vec<AfiSafi>>,
}

/// Resolve LLGR config from server-level and peer-level settings.
/// - No server + no peer = disabled (None)
/// - Server + no peer = inherit server
/// - Peer enabled: false = disabled regardless of server
/// - Peer overrides server fields (stale_time, afi_safis)
pub fn get_peer_llgr(
    server_llgr: &Option<LlgrConfig>,
    peer_llgr: &Option<LlgrConfig>,
) -> Option<LlgrConfig> {
    let effective = match (server_llgr, peer_llgr) {
        (None, None) => return None,
        (Some(server), None) => server,
        (_, Some(peer)) => {
            if !peer.enabled {
                return None;
            }
            peer
        }
    };

    if !effective.enabled {
        return None;
    }

    Some(LlgrConfig {
        enabled: true,
        stale_time: effective.stale_time,
        afi_safis: Some(
            effective
                .afi_safis
                .clone()
                .unwrap_or_else(default_afi_safis),
        ),
    })
}

/// RFC 7911: ADD-PATH send mode
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AddPathSend {
    /// Do not send multiple paths (default)
    #[default]
    Disabled,
    /// Send all paths for each prefix
    All,
}

/// Per address-family configuration. Enables the family on the peer and
/// optionally attaches per-family overrides (max-prefix, add-path) and
/// per-family policy attachments (import/export). Policies are scoped to
/// the family — runtime evaluates them only against routes of this AFI/SAFI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AfiSafiConfig {
    pub afi: Afi,
    pub safi: Safi,
    /// Override peer-level max_prefix for this family.
    #[serde(default)]
    pub max_prefix: Option<MaxPrefixSetting>,
    /// Override peer-level add_path_send for this family.
    #[serde(default)]
    pub add_path_send: Option<AddPathSend>,
    /// Import policy names applied to inbound routes for this family.
    #[serde(default)]
    pub import_policy: Vec<String>,
    /// Export policy names applied to outbound routes for this family.
    #[serde(default)]
    pub export_policy: Vec<String>,
}

impl AfiSafiConfig {
    /// Create a config entry with no overrides (just AFI/SAFI enablement).
    pub fn new(afi: Afi, safi: Safi) -> Self {
        Self {
            afi,
            safi,
            max_prefix: None,
            add_path_send: None,
            import_policy: Vec::new(),
            export_policy: Vec::new(),
        }
    }

    /// Return the plain AfiSafi for protocol-level use.
    pub fn afi_safi(&self) -> AfiSafi {
        AfiSafi::new(self.afi, self.safi)
    }
}

/// Peer configuration in YAML config file.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct PeerConfig {
    /// Peer name, unique among peers.
    #[serde(default)]
    pub name: String,
    /// Peer address. None in a config that has none yet.
    #[serde(default)]
    pub addr: Option<PeerAddr>,
    /// Remote BGP port (default: 179).
    #[serde(default = "default_port")]
    pub port: u16,
    /// IdleHoldTime - delay before automatic restart (RFC 4271 8.1.1).
    /// None disables automatic restart. Some(0) = immediate restart. Some(n) = restart after n seconds.
    #[serde(default = "default_idle_hold_time")]
    pub idle_hold_time_secs: Option<u64>,
    #[serde(default = "default_damp_peer_oscillations")]
    pub damp_peer_oscillations: bool,
    #[serde(default = "default_allow_automatic_stop")]
    pub allow_automatic_stop: bool,
    #[serde(default = "default_passive_mode")]
    pub passive_mode: bool,
    /// DelayOpenTime - seconds to wait before sending OPEN (RFC 4271 8.1.1).
    /// None disables DelayOpen, Some(secs) enables it with given delay.
    #[serde(default)]
    pub delay_open_time_secs: Option<u64>,
    #[serde(default)]
    pub max_prefix: Option<MaxPrefixSetting>,
    /// SendNOTIFICATIONwithoutOPEN - allow sending NOTIFICATION before OPEN (RFC 4271 8.2.1.5).
    /// Default false: OPEN must be sent before NOTIFICATION.
    #[serde(default)]
    pub send_notification_without_open: bool,
    /// MinRouteAdvertisementIntervalTimer - minimum seconds between route advertisements (RFC 4271 9.2.1.1).
    /// Default: 30 seconds for eBGP, 5 seconds for iBGP (or disabled for iBGP).
    #[serde(default)]
    pub min_route_advertisement_interval_secs: Option<u64>,
    /// Graceful Restart configuration (RFC 4724)
    #[serde(default)]
    pub graceful_restart: GracefulRestartConfig,
    /// RFC 4456: Mark this peer as a route reflector client
    #[serde(default)]
    pub rr_client: bool,
    /// RFC 7947: Mark this peer as a route server client (transparency mode)
    #[serde(default)]
    pub rs_client: bool,
    /// RFC 4271 Section 6.3: Enforce first AS in AS_PATH matches peer AS (default: true)
    #[serde(default = "default_enforce_first_as")]
    pub enforce_first_as: bool,
    /// RFC 7911: ADD-PATH send mode for this peer
    #[serde(default)]
    pub add_path_send: AddPathSend,
    /// RFC 7911: Whether to accept multiple paths from this peer
    #[serde(default)]
    pub add_path_receive: bool,
    /// Expected peer ASN. When set, OPEN messages with mismatched ASN are rejected.
    #[serde(default)]
    pub asn: Option<Asn>,
    /// Path to file containing TCP MD5 key (RFC 2385). File should be chmod 600.
    #[serde(default)]
    pub md5_key_file: Option<String>,
    /// Rewrite NEXT_HOP to local interface address when advertising to this peer.
    /// Useful for iBGP peers that lack a route to the original NEXT_HOP.
    #[serde(default)]
    pub next_hop_self: bool,
    /// RFC 8326: tag outbound routes with GRACEFUL_SHUTDOWN community (65535:0).
    /// Enable before taking the session down to let peers prefer alternate paths.
    #[serde(default)]
    pub graceful_shutdown: bool,
    /// RFC 5082: minimum inbound TTL for GTSM. None = disabled.
    /// 255 = directly connected peer, 254 = 1 hop away, etc.
    #[serde(default)]
    pub ttl_min: Option<u8>,
    /// Source IP of connections to this peer. None lets the OS pick it.
    #[serde(default)]
    pub local_addr: Option<IpAddr>,
    /// RFC 9494: Long-Lived Graceful Restart configuration
    #[serde(default)]
    pub llgr: Option<LlgrConfig>,
    /// RFC 8097: Attach RPKI Origin Validation State extended community on export
    #[serde(default)]
    pub send_rpki_community: bool,
    /// RFC 8950: advertise the Extended Next Hop Encoding capability for IPv4
    /// Unicast, to send and receive IPv4 routes with IPv6 next hops.
    #[serde(default)]
    pub extended_next_hop: bool,
    /// RFC 9012 Section 11: keep the Tunnel Encapsulation attribute and
    /// Encapsulation extended community on received routes.
    #[serde(default)]
    pub tunnel_encap_accept: bool,
    /// RFC 9012 Section 11: keep them on sent routes.
    #[serde(default)]
    pub tunnel_encap_send: bool,
    /// Whether the peer may be several hops away. None: by session type.
    #[serde(default)]
    pub multihop: Option<bool>,
    /// RFC 9012 Section 3.1.1 check on received tunnels.
    #[serde(default)]
    pub tunnel_endpoint_check: TunnelEndpointCheck,
    /// Additional AFI/SAFIs beyond default IPv4/IPv6 unicast (e.g. BGP-LS).
    /// Each entry can optionally override peer-level settings for that family.
    #[serde(default)]
    pub afi_safis: Vec<AfiSafiConfig>,
    /// Administratively shut down. When true the peer task does not auto-start
    /// and active sessions are stopped. DisablePeer saves it, so it survives
    /// a restart.
    #[serde(default)]
    pub admin_down: bool,
}

fn default_idle_hold_time() -> Option<u64> {
    Some(30)
}

fn default_damp_peer_oscillations() -> bool {
    true
}

fn default_allow_automatic_stop() -> bool {
    true
}

fn default_passive_mode() -> bool {
    false
}

fn default_enforce_first_as() -> bool {
    true
}

pub(super) fn default_enhanced_rr_stale_ttl() -> Option<u64> {
    Some(360)
}

pub(super) fn default_selection_deferral_time() -> u16 {
    120
}

fn default_port() -> u16 {
    179
}

impl PeerConfig {
    /// A peer at `address` in `asn`, named after its address, with defaults
    /// for everything else.
    pub fn new(addr: PeerAddr, asn: Asn) -> Self {
        PeerConfig {
            name: addr.to_string(),
            addr: Some(addr),
            asn: Some(asn),
            ..Default::default()
        }
    }

    /// Name an unnamed peer after its address.
    pub fn fill_name(&mut self) {
        if let (true, Some(addr)) = (self.name.is_empty(), &self.addr) {
            self.name = addr.to_string();
        }
    }

    /// True if `other` differs at most in its name.
    pub fn same_session(&self, other: &PeerConfig) -> bool {
        let renamed = PeerConfig {
            name: other.name.clone(),
            ..self.clone()
        };
        renamed == *other
    }

    /// The peer's IP, or None if it has no address.
    pub fn ip(&self) -> Option<IpAddr> {
        self.addr.as_ref().map(PeerAddr::ip)
    }

    /// The interface of a link-local peer.
    pub fn interface(&self) -> Option<&str> {
        self.addr.as_ref().and_then(PeerAddr::interface)
    }

    /// The peer's IP and port, or None if it has no address.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.ip().map(|ip| SocketAddr::new(ip, self.port))
    }

    /// Returns the DelayOpenTime as a Duration, or None if disabled.
    pub fn delay_open_time(&self) -> Option<Duration> {
        self.delay_open_time_secs.map(Duration::from_secs)
    }

    /// RFC 4271 8.1.2: AllowAutomaticStart is true if IdleHoldTimer is configured.
    pub fn allow_automatic_start(&self) -> bool {
        self.idle_hold_time_secs.is_some()
    }

    /// Read MD5 key bytes from file, trimming whitespace/newlines.
    pub fn read_md5_key(&self) -> Option<Vec<u8>> {
        let path = self.md5_key_file.as_ref()?;
        match fs::read_to_string(path) {
            Ok(s) => Some(s.trim().as_bytes().to_vec()),
            Err(e) => {
                error!(peer = %self.name, path = %path, error = %e, "failed to read MD5 key file");
                None
            }
        }
    }

    /// Deduplicated import-policy names across all families, in declaration order.
    pub fn import_policy_names(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for entry in &self.afi_safis {
            for name in &entry.import_policy {
                if seen.insert(name.clone()) {
                    out.push(name.clone());
                }
            }
        }
        out
    }

    /// Deduplicated export-policy names across all families, in declaration order.
    pub fn export_policy_names(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for entry in &self.afi_safis {
            for name in &entry.export_policy {
                if seen.insert(name.clone()) {
                    out.push(name.clone());
                }
            }
        }
        out
    }

    /// Extract plain AfiSafi list for protocol-level use (capability negotiation, etc.).
    pub fn afi_safi_list(&self) -> Vec<AfiSafi> {
        self.afi_safis.iter().map(|c| c.afi_safi()).collect()
    }

    /// AFI/SAFIs to advertise in our OPEN. Configured families if any are
    /// listed, otherwise IPv4 Unicast as the implicit default.
    pub fn advertised_afi_safis(&self) -> Vec<AfiSafi> {
        let configured = self.afi_safi_list();
        if configured.is_empty() {
            vec![AfiSafi::new(Afi::Ipv4, Safi::Unicast)]
        } else {
            configured
        }
    }

    /// Get the effective max_prefix setting for a given address family.
    /// Returns the per-family override if present, else the peer-level default.
    pub fn effective_max_prefix(&self, family: &AfiSafi) -> Option<MaxPrefixSetting> {
        self.afi_safis
            .iter()
            .find(|c| c.afi == family.afi && c.safi == family.safi)
            .and_then(|c| c.max_prefix)
            .or(self.max_prefix)
    }

    /// Import policy names attached to the given family. Empty if the family
    /// is not listed in `afi_safis` or has no import policies.
    pub fn import_policy_for(&self, afi: Afi, safi: Safi) -> &[String] {
        self.afi_safis
            .iter()
            .find(|c| c.afi == afi && c.safi == safi)
            .map(|c| c.import_policy.as_slice())
            .unwrap_or(&[])
    }

    /// Export policy names attached to the given family. Empty if the family
    /// is not listed in `afi_safis` or has no export policies.
    pub fn export_policy_for(&self, afi: Afi, safi: Safi) -> &[String] {
        self.afi_safis
            .iter()
            .find(|c| c.afi == afi && c.safi == safi)
            .map(|c| c.export_policy.as_slice())
            .unwrap_or(&[])
    }

    /// Validate peer configuration
    pub fn validate(&self) -> Result<(), String> {
        if let (Some(local), Some(peer)) = (self.local_addr, self.ip()) {
            if local.is_ipv4() != peer.is_ipv4() {
                return Err(format!(
                    "local-addr {} and addr {} are of different IP versions",
                    local, peer
                ));
            }
        }
        if self.rr_client && self.rs_client {
            return Err("Peer cannot be both rr-client and rs-client".to_string());
        }
        // RFC 7947 2.3.2.2.2: Route server enforces send-only ADD-PATH mode with clients.
        if self.rs_client && self.add_path_receive {
            return Err(
                "rs-client peers must not use add-path-receive (route server uses send-only ADD-PATH mode per RFC 7947)".to_string(),
            );
        }
        if let Some(llgr) = &self.llgr {
            if llgr.enabled && !self.graceful_restart.enabled {
                return Err(
                    "LLGR requires graceful-restart to be enabled (RFC 9494 Section 4.5)"
                        .to_string(),
                );
            }
        }
        // Reject duplicate and unsupported AFI/SAFI entries
        let mut seen = HashSet::new();
        for entry in &self.afi_safis {
            if !is_supported_family(entry.afi, entry.safi) {
                return Err(format!(
                    "unsupported family: {} {}",
                    entry.afi.as_config_str(),
                    entry.safi.as_config_str()
                ));
            }
            if !seen.insert((entry.afi, entry.safi)) {
                return Err(format!(
                    "duplicate afi-safis entry: {}/{}",
                    entry.afi, entry.safi
                ));
            }
        }
        Ok(())
    }
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            addr: None,
            port: default_port(),
            idle_hold_time_secs: default_idle_hold_time(),
            damp_peer_oscillations: default_damp_peer_oscillations(),
            allow_automatic_stop: default_allow_automatic_stop(),
            passive_mode: default_passive_mode(),
            delay_open_time_secs: None,
            max_prefix: None,
            send_notification_without_open: false,
            min_route_advertisement_interval_secs: None,
            graceful_restart: GracefulRestartConfig::default(),
            rr_client: false,
            rs_client: false,
            enforce_first_as: default_enforce_first_as(),
            add_path_send: AddPathSend::default(),
            add_path_receive: false,
            asn: None,
            md5_key_file: None,
            next_hop_self: false,
            graceful_shutdown: false,
            ttl_min: None,
            local_addr: None,
            llgr: None,
            send_rpki_community: false,
            extended_next_hop: false,
            tunnel_encap_accept: false,
            tunnel_encap_send: false,
            multihop: None,
            tunnel_endpoint_check: TunnelEndpointCheck::Off,
            afi_safis: Vec::new(),
            admin_down: false,
        }
    }
}

/// The `peer` block for `peer`.
pub fn peer_block_from_config(peer: &PeerConfig) -> PeerBlock {
    let mut stmts: Vec<PeerStmt> = peer_settings_from_config(peer)
        .into_iter()
        .map(PeerStmt::Setting)
        .collect();
    if let Some(setting) = &peer.max_prefix {
        let (limit, action) = max_prefix_to_lang(setting);
        stmts.push(PeerStmt::MaxPrefix { limit, action });
    }
    if peer.add_path_send != AddPathSend::default() {
        stmts.push(PeerStmt::AddPathSend(add_path_send_to_lang(
            peer.add_path_send,
        )));
    }
    let mut items = lines(stmts);
    if let Some(block) = graceful_restart_block(&peer.graceful_restart) {
        lang::push_block(&mut items, PeerStmt::GracefulRestart(block));
    }
    if let Some(llgr) = &peer.llgr {
        lang::push_block(&mut items, PeerStmt::Llgr(llgr_block(llgr)));
    }
    for family in families_from_peer_config(peer) {
        lang::push_block(&mut items, PeerStmt::Family(family));
    }
    PeerBlock {
        name: peer.name.clone(),
        items,
    }
}

/// The settings of a `peer` block. The name is the block header.
fn peer_settings_from_config(peer: &PeerConfig) -> Vec<Setting> {
    let mut out: Vec<Setting> = peer
        .addr
        .iter()
        .map(|addr| Setting::Address(addr.to_string()))
        .collect();
    if let Some(asn) = peer.asn {
        out.push(Setting::RemoteAs(asn));
    }
    if peer.port != default_port() {
        out.push(Setting::Port(peer.port));
    }
    if let Some(md5) = &peer.md5_key_file {
        out.push(Setting::Md5KeyFile(md5.clone()));
    }
    if let Some(ttl) = peer.ttl_min {
        out.push(Setting::TtlMin(ttl));
    }
    if let Some(ip) = peer.local_addr {
        out.push(Setting::LocalAddr(ip));
    }
    if peer.next_hop_self {
        out.push(Setting::NextHopSelf(true));
    }
    if peer.passive_mode {
        out.push(Setting::Passive(true));
    }
    if peer.rr_client {
        out.push(Setting::RrClient(true));
    }
    if peer.rs_client {
        out.push(Setting::RsClient(true));
    }
    if peer.graceful_shutdown {
        out.push(Setting::GracefulShutdown(true));
    }
    if let Some(v) = peer.delay_open_time_secs {
        out.push(Setting::DelayOpenTimeSecs(v));
    }
    if let Some(v) = peer.idle_hold_time_secs {
        if Some(v) != default_idle_hold_time() {
            out.push(Setting::IdleHoldTimeSecs(v));
        }
    }
    if peer.damp_peer_oscillations != default_damp_peer_oscillations() {
        out.push(Setting::DampPeerOscillations(peer.damp_peer_oscillations));
    }
    if peer.allow_automatic_stop != default_allow_automatic_stop() {
        out.push(Setting::AllowAutomaticStop(peer.allow_automatic_stop));
    }
    if peer.send_notification_without_open {
        out.push(Setting::SendNotificationWithoutOpen(true));
    }
    if let Some(v) = peer.min_route_advertisement_interval_secs {
        out.push(Setting::MinRouteAdvertisementIntervalSecs(v));
    }
    if peer.enforce_first_as != default_enforce_first_as() {
        out.push(Setting::EnforceFirstAs(peer.enforce_first_as));
    }
    if peer.send_rpki_community {
        out.push(Setting::SendRpkiCommunity(true));
    }
    if peer.extended_next_hop {
        out.push(Setting::ExtendedNextHop(true));
    }
    if peer.tunnel_encap_accept {
        out.push(Setting::TunnelEncapAccept(true));
    }
    if peer.tunnel_encap_send {
        out.push(Setting::TunnelEncapSend(true));
    }
    if let Some(multihop) = peer.multihop {
        out.push(Setting::Multihop(multihop));
    }
    if peer.tunnel_endpoint_check != TunnelEndpointCheck::Off {
        out.push(Setting::TunnelEndpointCheck(
            peer.tunnel_endpoint_check.clone(),
        ));
    }
    if peer.admin_down {
        out.push(Setting::AdminDown(true));
    }
    if peer.add_path_receive {
        out.push(Setting::AddPathReceive(true));
    }
    out
}

/// A peer's address. A link-local IPv6 address always has its interface,
/// written `fe80::2%eth1` (RFC 4007 Section 11), and no other address has one.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PeerAddr {
    ip: IpAddr,
    interface: Option<String>,
}

impl PeerAddr {
    pub fn new(ip: IpAddr, interface: Option<String>) -> Result<Self, String> {
        let ip = ip.to_canonical();
        let link_local = matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
        match interface.as_deref() {
            Some("") => Err(format!("empty interface in peer address '{}%'", ip)),
            Some(_) if !link_local => Err(format!(
                "peer address '{}': only link-local IPv6 addresses take an interface",
                ip
            )),
            None if link_local => Err(format!(
                "link-local peer address '{}' needs an interface, e.g. {}%eth0",
                ip, ip
            )),
            _ => Ok(PeerAddr { ip, interface }),
        }
    }

    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// The interface of a link-local address.
    pub fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }
}

impl FromStr for PeerAddr {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let (addr, interface) = match value.split_once('%') {
            Some((addr, interface)) => (addr, Some(interface.to_string())),
            None => (value, None),
        };
        let ip = addr
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid peer address '{}'", value))?;
        PeerAddr::new(ip, interface)
    }
}

impl fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.interface {
            Some(interface) => write!(f, "{}%{}", self.ip, interface),
            None => write!(f, "{}", self.ip),
        }
    }
}

impl TryFrom<String> for PeerAddr {
    type Error = String;

    fn try_from(value: String) -> Result<Self, String> {
        value.parse()
    }
}

impl From<Ipv4Addr> for PeerAddr {
    fn from(ip: Ipv4Addr) -> Self {
        PeerAddr {
            ip: IpAddr::V4(ip),
            interface: None,
        }
    }
}

/// Build a PeerConfig from a typed PeerBlock. Family blocks become per-(afi,
/// safi) entries in `afi_safis`, with `import policy NAME` / `export policy
/// NAME` directives flattened into the matching entry's `import_policy` /
/// `export_policy` lists.
pub(super) fn peer_config_from_block(peer: &PeerBlock) -> Result<PeerConfig, String> {
    let mut config = PeerConfig {
        name: peer.name.clone(),
        ..PeerConfig::default()
    };
    for setting in peer.settings() {
        match setting {
            Setting::Address(val) => {
                let addr = val
                    .parse()
                    .map_err(|e| format!("peer '{}': {}", peer.name, e))?;
                config.addr = Some(addr);
            }
            Setting::RemoteAs(val) => config.asn = Some(*val),
            Setting::Port(val) => config.port = *val,
            Setting::Md5KeyFile(val) => config.md5_key_file = Some(val.clone()),
            Setting::TtlMin(val) => config.ttl_min = Some(*val),
            Setting::LocalAddr(val) => config.local_addr = Some(*val),
            Setting::NextHopSelf(val) => config.next_hop_self = *val,
            Setting::Passive(val) => config.passive_mode = *val,
            Setting::RrClient(val) => config.rr_client = *val,
            Setting::RsClient(val) => config.rs_client = *val,
            Setting::GracefulShutdown(val) => config.graceful_shutdown = *val,
            Setting::DelayOpenTimeSecs(val) => config.delay_open_time_secs = Some(*val),
            Setting::IdleHoldTimeSecs(val) => config.idle_hold_time_secs = Some(*val),
            Setting::DampPeerOscillations(val) => config.damp_peer_oscillations = *val,
            Setting::AllowAutomaticStop(val) => config.allow_automatic_stop = *val,
            Setting::SendNotificationWithoutOpen(val) => {
                config.send_notification_without_open = *val
            }
            Setting::MinRouteAdvertisementIntervalSecs(val) => {
                config.min_route_advertisement_interval_secs = Some(*val)
            }
            Setting::EnforceFirstAs(val) => config.enforce_first_as = *val,
            Setting::SendRpkiCommunity(val) => config.send_rpki_community = *val,
            Setting::ExtendedNextHop(val) => config.extended_next_hop = *val,
            Setting::TunnelEncapAccept(val) => config.tunnel_encap_accept = *val,
            Setting::TunnelEncapSend(val) => config.tunnel_encap_send = *val,
            Setting::Multihop(val) => config.multihop = Some(*val),
            Setting::TunnelEndpointCheck(val) => config.tunnel_endpoint_check = val.clone(),
            Setting::AdminDown(val) => config.admin_down = *val,
            Setting::AddPathReceive(val) => config.add_path_receive = *val,
            _ => {}
        }
    }
    if let Some((limit, action)) = peer.max_prefix() {
        config.max_prefix = Some(max_prefix_from_lang(limit, action));
    }
    if let Some(mode) = peer.add_path_send() {
        config.add_path_send = add_path_send_from_lang(mode);
    }
    if let Some(block) = peer.graceful_restart() {
        config.graceful_restart = graceful_restart_config(block);
    }
    config.llgr = peer.llgr().map(llgr_config);

    for family in peer.families() {
        let entry = afi_safi_entry_mut(&mut config.afi_safis, family.afi, family.safi);
        for directive in family.directives() {
            match directive {
                FamilyDirective::ImportPolicy(name) => entry.import_policy.push(name.clone()),
                FamilyDirective::ExportPolicy(name) => entry.export_policy.push(name.clone()),
                FamilyDirective::MaxPrefix { limit, action } => {
                    entry.max_prefix = Some(max_prefix_from_lang(*limit, *action));
                }
                FamilyDirective::AddPathSend(mode) => {
                    entry.add_path_send = Some(add_path_send_from_lang(*mode));
                }
            }
        }
    }

    if config.addr.is_none() {
        return Err(format!("peer '{}' requires an address", peer.name));
    }
    Ok(config)
}

/// Mutable reference to the `AfiSafiConfig` matching `(afi, safi)`. Inserts
/// a new entry if none exists.
pub fn afi_safi_entry_mut(
    afi_safis: &mut Vec<AfiSafiConfig>,
    afi: Afi,
    safi: Safi,
) -> &mut AfiSafiConfig {
    let found = afi_safis
        .iter()
        .position(|c| c.afi == afi && c.safi == safi);
    let idx = found.unwrap_or_else(|| {
        afi_safis.push(AfiSafiConfig::new(afi, safi));
        afi_safis.len() - 1
    });
    &mut afi_safis[idx]
}

fn max_prefix_to_lang(setting: &MaxPrefixSetting) -> (u32, MaxPrefixActionKind) {
    let action = match setting.action {
        MaxPrefixAction::Terminate => MaxPrefixActionKind::Terminate,
        MaxPrefixAction::Discard => MaxPrefixActionKind::Discard,
    };
    (setting.limit, action)
}

fn max_prefix_from_lang(limit: u32, action: MaxPrefixActionKind) -> MaxPrefixSetting {
    let action = match action {
        MaxPrefixActionKind::Terminate => MaxPrefixAction::Terminate,
        MaxPrefixActionKind::Discard => MaxPrefixAction::Discard,
    };
    MaxPrefixSetting { limit, action }
}

fn add_path_send_to_lang(mode: AddPathSend) -> LangAddPathSendMode {
    match mode {
        AddPathSend::All => LangAddPathSendMode::All,
        AddPathSend::Disabled => LangAddPathSendMode::Disabled,
    }
}

fn add_path_send_from_lang(mode: LangAddPathSendMode) -> AddPathSend {
    match mode {
        LangAddPathSendMode::All => AddPathSend::All,
        LangAddPathSendMode::Disabled => AddPathSend::Disabled,
    }
}

/// The `graceful-restart` block for `cfg`, if it isn't the default.
fn graceful_restart_block(cfg: &GracefulRestartConfig) -> Option<GracefulRestartBlock> {
    let defaults = GracefulRestartConfig::default();
    let mut stmts = Vec::new();
    if cfg.enabled != defaults.enabled {
        stmts.push(GracefulRestartStmt::Enabled(cfg.enabled));
    }
    if cfg.restart_time != defaults.restart_time {
        stmts.push(GracefulRestartStmt::RestartTime(cfg.restart_time));
    }
    (!stmts.is_empty()).then(|| GracefulRestartBlock {
        items: lines(stmts),
    })
}

fn graceful_restart_config(block: &GracefulRestartBlock) -> GracefulRestartConfig {
    let defaults = GracefulRestartConfig::default();
    GracefulRestartConfig {
        enabled: block.enabled().unwrap_or(defaults.enabled),
        restart_time: block.restart_time().unwrap_or(defaults.restart_time),
    }
}

pub(super) fn llgr_block(cfg: &LlgrConfig) -> LlgrBlock {
    let mut stmts = Vec::new();
    if !cfg.enabled {
        stmts.push(LlgrStmt::Enabled(false));
    }
    if let Some(stale_time) = cfg.stale_time {
        stmts.push(LlgrStmt::StaleTime(stale_time));
    }
    for family in cfg.afi_safis.iter().flatten() {
        stmts.push(LlgrStmt::Family(family.afi, family.safi));
    }
    LlgrBlock {
        items: lines(stmts),
    }
}

pub(super) fn llgr_config(block: &LlgrBlock) -> LlgrConfig {
    let families: Vec<AfiSafi> = block
        .families()
        .map(|(afi, safi)| AfiSafi::new(afi, safi))
        .collect();
    LlgrConfig {
        enabled: block.enabled().unwrap_or(true),
        stale_time: block.stale_time(),
        afi_safis: (!families.is_empty()).then_some(families),
    }
}

/// The `family` blocks for a peer's `afi_safis` entries.
fn families_from_peer_config(peer: &PeerConfig) -> Vec<FamilyBlock> {
    let mut blocks = Vec::new();
    for entry in &peer.afi_safis {
        let mut directives = Vec::new();
        if let Some(setting) = &entry.max_prefix {
            let (limit, action) = max_prefix_to_lang(setting);
            directives.push(FamilyDirective::MaxPrefix { limit, action });
        }
        if let Some(mode) = entry.add_path_send {
            directives.push(FamilyDirective::AddPathSend(add_path_send_to_lang(mode)));
        }
        for name in &entry.import_policy {
            directives.push(FamilyDirective::ImportPolicy(name.clone()));
        }
        for name in &entry.export_policy {
            directives.push(FamilyDirective::ExportPolicy(name.clone()));
        }
        blocks.push(FamilyBlock {
            afi: entry.afi,
            safi: entry.safi,
            items: lines(directives),
        });
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::bgp::{BgpConfig, HoldTime};
    use std::env;
    use std::fs::File;
    use std::io::Write;

    #[test]
    fn test_per_family_max_prefix_round_trip() {
        let mut config = BgpConfig::new(Asn::new(65001).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(HoldTime::new(90).unwrap());
        let mut peer = PeerConfig {
            addr: Some(Ipv4Addr::new(10, 0, 0, 1).into()),
            asn: Asn::new(65002),
            ..Default::default()
        };
        peer.afi_safis.push(AfiSafiConfig {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            max_prefix: Some(MaxPrefixSetting {
                limit: 1000,
                action: MaxPrefixAction::Terminate,
            }),
            add_path_send: Some(AddPathSend::All),
            import_policy: Vec::new(),
            export_policy: Vec::new(),
        });
        peer.afi_safis.push(AfiSafiConfig {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            max_prefix: Some(MaxPrefixSetting {
                limit: 5000,
                action: MaxPrefixAction::Discard,
            }),
            add_path_send: None,
            import_policy: Vec::new(),
            export_policy: Vec::new(),
        });
        config.insert_peer(peer).unwrap();
        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        let p = reparsed.peers.first().unwrap();
        let v4 = p
            .afi_safis
            .iter()
            .find(|c| c.afi == Afi::Ipv4)
            .expect("v4 family");
        assert_eq!(v4.max_prefix.as_ref().map(|m| m.limit), Some(1000));
        assert!(matches!(
            v4.max_prefix.as_ref().map(|m| m.action),
            Some(MaxPrefixAction::Terminate)
        ));
        assert_eq!(v4.add_path_send, Some(AddPathSend::All));
        let v6 = p
            .afi_safis
            .iter()
            .find(|c| c.afi == Afi::Ipv6)
            .expect("v6 family");
        assert_eq!(v6.max_prefix.as_ref().map(|m| m.limit), Some(5000));
        assert!(matches!(
            v6.max_prefix.as_ref().map(|m| m.action),
            Some(MaxPrefixAction::Discard)
        ));
        assert!(v6.add_path_send.is_none());
    }

    #[test]
    fn test_read_md5_key() {
        let temp_path = env::temp_dir().join("test_bgp_md5.key");
        let mut file = File::create(&temp_path).unwrap();
        writeln!(file, "my-secret-key").unwrap();

        let peer = PeerConfig {
            md5_key_file: Some(temp_path.to_str().unwrap().to_string()),
            ..Default::default()
        };

        let key = peer.read_md5_key().unwrap();
        assert_eq!(key, b"my-secret-key");

        let peer = PeerConfig::default();
        assert!(peer.read_md5_key().is_none());

        fs::remove_file(temp_path).unwrap();
    }

    #[test]
    fn test_read_md5_key_missing_file() {
        let peer = PeerConfig {
            md5_key_file: Some("/nonexistent/path/bgp_md5.key".to_string()),
            ..Default::default()
        };
        assert!(peer.read_md5_key().is_none());
    }

    #[test]
    fn test_rr_and_rs_conflict() {
        let peer = PeerConfig {
            rr_client: true,
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            rs_client: true,
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            rr_client: true,
            rs_client: true,
            ..Default::default()
        };
        let result = peer.validate();
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            "Peer cannot be both rr-client and rs-client"
        );

        let peer = PeerConfig::default();
        assert!(peer.validate().is_ok());
    }

    #[test]
    fn test_validate_local_addr() {
        // (peer address, local address, valid)
        let cases = [
            ("10.0.0.1", "10.0.0.2", true),
            ("2001:db8::1", "2001:db8::2", true),
            ("10.0.0.1", "2001:db8::2", false),
            ("2001:db8::1", "10.0.0.2", false),
        ];
        for (addr, local, valid) in cases {
            let peer = PeerConfig {
                local_addr: Some(local.parse().unwrap()),
                ..PeerConfig::new(addr.parse().unwrap(), Asn::new(65001).unwrap())
            };
            assert_eq!(peer.validate().is_ok(), valid, "{addr} {local}");
        }
    }

    #[test]
    fn test_validate_family() {
        // (afi, safi, supported)
        let cases = [
            (Afi::Ipv4, Safi::Unicast, true),
            (Afi::Ipv6, Safi::Unicast, true),
            (Afi::LinkState, Safi::LinkState, true),
            (Afi::LinkState, Safi::LinkStateVpn, true),
            (Afi::Ipv4, Safi::Multicast, false),
            (Afi::Ipv6, Safi::Multicast, false),
            (Afi::Ipv4, Safi::MplsLabel, false),
            (Afi::Ipv6, Safi::LinkState, false),
            (Afi::LinkState, Safi::Unicast, false),
        ];
        for (afi, safi, supported) in cases {
            let peer = PeerConfig {
                afi_safis: vec![AfiSafiConfig::new(afi, safi)],
                ..Default::default()
            };
            assert_eq!(peer.validate().is_ok(), supported, "{afi} {safi}");
        }
    }

    #[test]
    fn test_rs_client_rejects_add_path_receive() {
        let peer = PeerConfig {
            rs_client: true,
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            add_path_receive: true,
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            rs_client: true,
            add_path_receive: true,
            ..Default::default()
        };
        let result = peer.validate();
        assert!(result.is_err());
    }

    #[test]
    fn test_llgr_requires_graceful_restart() {
        let peer = PeerConfig {
            llgr: Some(LlgrConfig {
                enabled: true,
                stale_time: StaleTime::new(3600),
                afi_safis: None,
            }),
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            graceful_restart: GracefulRestartConfig {
                enabled: false,
                ..Default::default()
            },
            llgr: Some(LlgrConfig {
                enabled: true,
                stale_time: StaleTime::new(3600),
                afi_safis: None,
            }),
            ..Default::default()
        };
        let result = peer.validate();
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("LLGR requires graceful-restart"));
    }

    #[test]
    fn test_llgr_disabled_skips_gr_check() {
        let peer = PeerConfig {
            graceful_restart: GracefulRestartConfig {
                enabled: false,
                ..Default::default()
            },
            llgr: Some(LlgrConfig {
                enabled: false,
                stale_time: StaleTime::new(3600),
                afi_safis: None,
            }),
            ..Default::default()
        };
        assert!(peer.validate().is_ok());
    }

    #[test]
    fn test_get_peer_llgr() {
        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);

        assert!(get_peer_llgr(&None, &None).is_none());

        let server = Some(LlgrConfig {
            enabled: true,
            stale_time: StaleTime::new(3600),
            afi_safis: Some(vec![ipv4_unicast]),
        });
        let merged = get_peer_llgr(&server, &None).expect("should be enabled");
        assert_eq!(merged.stale_time, StaleTime::new(3600));
        assert_eq!(merged.afi_safis, Some(vec![ipv4_unicast]));

        let peer = Some(LlgrConfig {
            enabled: true,
            stale_time: StaleTime::new(7200),
            afi_safis: Some(vec![ipv4_unicast]),
        });
        let merged = get_peer_llgr(&server, &peer).expect("should be enabled");
        assert_eq!(merged.stale_time, StaleTime::new(7200));
        assert_eq!(merged.afi_safis, Some(vec![ipv4_unicast]));

        let peer_disabled = Some(LlgrConfig {
            enabled: false,
            stale_time: None,
            afi_safis: None,
        });
        assert!(get_peer_llgr(&server, &peer_disabled).is_none());
    }

    #[test]
    fn test_effective_max_prefix() {
        let cases = vec![
            (Some(500), Some(1000), Some(500)),
            (None, Some(1000), Some(1000)),
            (Some(500), None, Some(500)),
            (None, None, None),
        ];
        for (family_limit, peer_limit, expected_limit) in cases {
            let config = PeerConfig {
                max_prefix: peer_limit.map(|limit| MaxPrefixSetting {
                    limit,
                    action: MaxPrefixAction::Terminate,
                }),
                afi_safis: vec![AfiSafiConfig {
                    afi: Afi::LinkState,
                    safi: Safi::LinkState,
                    max_prefix: family_limit.map(|limit| MaxPrefixSetting {
                        limit,
                        action: MaxPrefixAction::Terminate,
                    }),
                    add_path_send: None,
                    import_policy: Vec::new(),
                    export_policy: Vec::new(),
                }],
                ..Default::default()
            };
            let ls_family = AfiSafi::new(Afi::LinkState, Safi::LinkState);
            let effective = config.effective_max_prefix(&ls_family);
            assert_eq!(
                effective.map(|s| s.limit),
                expected_limit,
                "family_limit={family_limit:?}, peer_limit={peer_limit:?}"
            );
        }
    }

    #[test]
    fn test_effective_max_prefix_different_families() {
        let config = PeerConfig {
            max_prefix: Some(MaxPrefixSetting {
                limit: 1000,
                action: MaxPrefixAction::Terminate,
            }),
            afi_safis: vec![AfiSafiConfig {
                afi: Afi::LinkState,
                safi: Safi::LinkState,
                max_prefix: Some(MaxPrefixSetting {
                    limit: 5000,
                    action: MaxPrefixAction::Discard,
                }),
                add_path_send: None,
                import_policy: Vec::new(),
                export_policy: Vec::new(),
            }],
            ..Default::default()
        };
        let ls = AfiSafi::new(Afi::LinkState, Safi::LinkState);
        let ls_setting = config.effective_max_prefix(&ls).unwrap();
        assert_eq!(ls_setting.limit, 5000);
        assert!(matches!(ls_setting.action, MaxPrefixAction::Discard));

        let ipv4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv4_setting = config.effective_max_prefix(&ipv4).unwrap();
        assert_eq!(ipv4_setting.limit, 1000);
        assert!(matches!(ipv4_setting.action, MaxPrefixAction::Terminate));
    }

    #[test]
    fn test_afi_safi_list() {
        let config = PeerConfig {
            afi_safis: vec![
                AfiSafiConfig::new(Afi::LinkState, Safi::LinkState),
                AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast),
            ],
            ..Default::default()
        };
        let list = config.afi_safi_list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], AfiSafi::new(Afi::LinkState, Safi::LinkState));
        assert_eq!(list[1], AfiSafi::new(Afi::Ipv4, Safi::Unicast));
    }

    #[test]
    fn test_validate_duplicate_afi_safis() {
        let config = PeerConfig {
            afi_safis: vec![
                AfiSafiConfig::new(Afi::LinkState, Safi::LinkState),
                AfiSafiConfig::new(Afi::LinkState, Safi::LinkState),
            ],
            ..Default::default()
        };
        let result = config.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("duplicate"));
    }

    #[test]
    fn test_peer_same_session() {
        let peer = PeerConfig::new("10.0.0.1".parse().unwrap(), Asn::new(65001).unwrap());
        let renamed = PeerConfig {
            name: "spine1".into(),
            ..peer.clone()
        };
        let other_asn = PeerConfig {
            asn: Asn::new(65002),
            ..peer.clone()
        };
        assert!(peer.same_session(&renamed));
        assert!(!peer.same_session(&other_asn));
    }
}
