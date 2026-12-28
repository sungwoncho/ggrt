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

pub use crate::conf::bgp_afi::*;
pub use crate::conf::bgp_asn::*;
pub use crate::conf::bgp_peer::*;
pub use crate::conf::bgp_policy::*;
pub use crate::conf::bgp_timer::*;

use crate::conf::bgp_peer::{
    default_enhanced_rr_stale_ttl, default_selection_deferral_time, llgr_block, llgr_config,
    peer_config_from_block,
};
use crate::conf::bgp_policy::{
    as_path_set_block_to_config, community_set_block_to_config, ext_community_set_block_to_config,
    large_community_set_block_to_config, neighbor_set_block_to_config, policy_block_to_definition,
    prefix_list_block_to_set, tunnel_set_block_to_config, tunnel_set_to_block,
};
use crate::conf::fs::read_service_block;
use crate::conf::lang;
use crate::conf::lang::{lines, Item, Root, Service};
use crate::conf::lang_bgp::{
    is_printable_word, BgpLsBlock, BgpLsStmt, BgpServiceBody, BgpStmt, BmpServerBlock,
    BmpServerStmt, CloudwatchEmfBlock, CloudwatchEmfStmt, JsonBlock, OriginateLsBlock,
    OriginateLsRoute, OriginateRoute, PrometheusBlock, PrometheusStmt, RpkiCacheBlock,
    RpkiCacheStmt, ServerGracefulRestartBlock, ServerGracefulRestartStmt, Setting, TelemetryBlock,
    TelemetryStmt,
};
use crate::net::iface_index;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::path::Path;
use std::str::FromStr;

impl From<Safi> for u8 {
    fn from(safi: Safi) -> u8 {
        safi as u8
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct BmpConfig {
    pub addr: String,
    /// Statistics reporting interval in seconds. 0 or None disables statistics.
    #[serde(default)]
    pub statistics_timeout: Option<u64>,
}

/// Transport type for RTR cache connections.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum TransportType {
    #[default]
    Tcp,
    Ssh,
}

impl TransportType {
    /// Lowercase token as accepted by the config parser (inverse of FromStr).
    pub fn as_config_str(&self) -> &'static str {
        match self {
            TransportType::Tcp => "tcp",
            TransportType::Ssh => "ssh",
        }
    }
}

impl FromStr for TransportType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tcp" => Ok(TransportType::Tcp),
            "ssh" => Ok(TransportType::Ssh),
            _ => Err(format!("expected tcp|ssh, got '{}'", s)),
        }
    }
}

/// Configuration for an RPKI cache server (RTR, RFC 8210).
#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RpkiCacheConfig {
    /// Address in "host:port" format (e.g. "127.0.0.1:8282").
    pub addr: String,
    /// Preference tier. Lower values are preferred; a tier runs while no better tier has data.
    #[serde(default)]
    pub preference: u8,
    /// Transport type: "tcp" (default) or "ssh".
    #[serde(default)]
    pub transport: TransportType,
    /// SSH username (required when transport is "ssh").
    #[serde(default)]
    pub ssh_username: Option<String>,
    /// Path to SSH private key file (required when transport is "ssh").
    #[serde(default)]
    pub ssh_private_key_file: Option<String>,
    /// Path to OpenSSH known_hosts file. If omitted, host key is accepted without verification.
    #[serde(default)]
    pub ssh_known_hosts_file: Option<String>,
    /// Override cache-provided retry interval (seconds).
    #[serde(default)]
    pub retry_interval: Option<u64>,
    /// Override cache-provided refresh interval (seconds).
    #[serde(default)]
    pub refresh_interval: Option<u64>,
    /// Override cache-provided expire interval (seconds).
    #[serde(default)]
    pub expire_interval: Option<u64>,
}

/// BGP-LS operational configuration (RFC 9552).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct BgpLsConfig {
    /// Maximum number of LS NLRIs in Loc-RIB. 0 = unlimited.
    #[serde(default)]
    pub max_ls_entries: u32,
    /// RFC 9552 Section 8.2.3: BGP-LS Instance-ID applied to locally originated NLRIs.
    #[serde(default)]
    pub instance_id: u64,
}

/// Telemetry (metric emission) configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TelemetryConfig {
    /// Log-emission format for metrics. None = metrics disabled.
    #[serde(default)]
    pub sink: Option<TelemetrySink>,
    /// Prometheus pull endpoint. None = disabled. Coexists with any sink.
    #[serde(default)]
    pub prometheus: Option<PrometheusConfig>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TelemetrySink {
    Json,
    CloudwatchEmf { namespace: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct PrometheusConfig {
    #[serde(default = "default_prometheus_listen")]
    pub listen: String,
    /// Most scrape connections open at once.
    #[serde(default = "default_prometheus_max_connections")]
    pub max_connections: usize,
    /// Seconds a connection may sit without a request before it is closed.
    #[serde(default = "default_prometheus_idle_timeout")]
    pub idle_timeout: u64,
    /// Seconds after which a connection is closed once its request is answered.
    #[serde(default = "default_prometheus_max_connection_age")]
    pub max_connection_age: u64,
}

impl Default for PrometheusConfig {
    fn default() -> Self {
        PrometheusConfig {
            listen: default_prometheus_listen(),
            max_connections: default_prometheus_max_connections(),
            idle_timeout: default_prometheus_idle_timeout(),
            max_connection_age: default_prometheus_max_connection_age(),
        }
    }
}

pub fn default_prometheus_listen() -> String {
    "127.0.0.1:9273".to_string()
}

fn default_prometheus_max_connections() -> usize {
    32
}

fn default_prometheus_idle_timeout() -> u64 {
    10
}

fn default_prometheus_max_connection_age() -> u64 {
    60
}

/// A `listen-addr`: `10.0.0.1:179`, or `[fe80::1%eth0]:179` for a link-local
/// address, which needs its interface (RFC 4007 Section 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenAddr {
    addr: SocketAddr,
    interface: Option<String>,
}

impl ListenAddr {
    /// The address to bind to, with the interface's index as its scope.
    pub fn resolve(&self) -> Result<SocketAddr, String> {
        let (SocketAddr::V6(addr), Some(interface)) = (self.addr, &self.interface) else {
            return Ok(self.addr);
        };
        let index = iface_index(interface)
            .or_else(|| interface.parse().ok().filter(|index| *index != 0))
            .ok_or_else(|| {
                format!(
                    "listen address [{}%{}]:{}: interface not found",
                    addr.ip(),
                    interface,
                    addr.port()
                )
            })?;
        Ok(SocketAddrV6::new(*addr.ip(), addr.port(), addr.flowinfo(), index).into())
    }
}

impl FromStr for ListenAddr {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let invalid = || format!("invalid listen address {}", value);
        let (addr, interface) = match value.split_once('%') {
            Some((ip, rest)) => {
                let (interface, port) = rest.rsplit_once("]:").ok_or_else(invalid)?;
                (format!("{}]:{}", ip, port), Some(interface))
            }
            None => (value.to_string(), None),
        };
        let addr: SocketAddr = addr.parse().map_err(|_| invalid())?;
        let link_local = matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unicast_link_local());
        match interface {
            None if link_local => Err(format!(
                "link-local listen address {} needs an interface, e.g. [{}%eth0]:{}",
                addr,
                addr.ip(),
                addr.port()
            )),
            Some("") => Err(format!("empty interface in listen address {}", value)),
            // An index on another address has no effect.
            Some(interface) if !link_local && interface.parse::<u32>().is_err() => Err(format!(
                "listen address {}: only link-local IPv6 addresses take an interface",
                value
            )),
            _ => Ok(ListenAddr {
                addr,
                interface: interface.filter(|_| link_local).map(str::to_string),
            }),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct BgpConfig {
    pub asn: Asn,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    pub router_id: Ipv4Addr,
    #[serde(default)]
    pub hold_time_secs: HoldTime,
    #[serde(default = "default_connect_retry_time")]
    pub connect_retry_secs: u64,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub bmp_servers: Vec<BmpConfig>,
    /// RPKI cache servers for RTR (RFC 8210).
    #[serde(default)]
    pub rpki_caches: Vec<RpkiCacheConfig>,
    /// BMP sysName (RFC 7854). Defaults to "bgpgg {router_id}".
    #[serde(default)]
    pub sys_name: Option<String>,
    /// BMP sysDescr (RFC 7854). Defaults to "bgpgg version {VERSION}".
    #[serde(default)]
    pub sys_descr: Option<String>,
    /// Log level: "error", "warn", "info" (default), "debug"
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Defined sets for policy matching
    #[serde(default)]
    pub defined_sets: DefinedSetsConfig,
    /// Policy definitions
    #[serde(default)]
    pub policy_definitions: Vec<PolicyDefinitionConfig>,
    /// RFC 4456: Cluster ID for route reflector. Defaults to router_id if not set.
    #[serde(default)]
    pub cluster_id: Option<Ipv4Addr>,
    /// RFC 9494: Server-level LLGR configuration. Peers inherit this unless overridden.
    #[serde(default)]
    pub llgr: Option<LlgrConfig>,
    /// RFC 7313: Max seconds to retain stale routes after BoRR. None = no limit.
    #[serde(default = "default_enhanced_rr_stale_ttl")]
    pub enhanced_rr_stale_ttl: Option<u64>,
    /// Selection_Deferral_Timer (RFC 4724 Section 4.1), in seconds.
    #[serde(default = "default_selection_deferral_time")]
    pub selection_deferral_secs: u16,
    /// BGP-LS operational configuration (RFC 9552).
    #[serde(default)]
    pub bgp_ls: BgpLsConfig,
    /// Routes we originate, with their path attributes.
    #[serde(default)]
    pub originate: Vec<OriginateRoute>,
    /// BGP-LS routes we originate, with their BGP-LS attribute.
    #[serde(default)]
    pub originate_ls: Vec<OriginateLsRoute>,
    /// Metric emission. None = no telemetry.
    #[serde(default)]
    pub telemetry: Option<TelemetryConfig>,
}

fn default_listen_addr() -> String {
    "0.0.0.0:179".to_string()
}

fn default_connect_retry_time() -> u64 {
    30
}

fn default_log_level() -> String {
    "info".to_string()
}

impl BgpConfig {
    /// A config with defaults for everything but the local ASN and router ID:
    /// listen on 0.0.0.0:179, hold time 180s, no peers.
    pub fn new(asn: Asn, router_id: Ipv4Addr) -> Self {
        BgpConfig {
            asn,
            router_id,
            ..Default::default()
        }
    }

    pub fn with_listen_addr(mut self, addr: SocketAddr) -> Self {
        self.listen_addr = addr.to_string();
        self
    }

    pub fn with_hold_time(mut self, hold_time: HoldTime) -> Self {
        self.hold_time_secs = hold_time;
        self
    }

    /// Builder-style telemetry setter for single-expression construction.
    pub fn with_telemetry(mut self, telemetry: TelemetryConfig) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    /// RFC 4456: Get effective cluster_id (defaults to router_id)
    pub fn cluster_id(&self) -> Ipv4Addr {
        self.cluster_id.unwrap_or(self.router_id)
    }

    /// Get BMP sysName (RFC 7854). Returns configured value or default.
    pub fn sys_name(&self) -> String {
        self.sys_name
            .clone()
            .unwrap_or_else(|| format!("bgpgg {}", self.router_id))
    }

    /// Get BMP sysDescr (RFC 7854). Returns configured value or default.
    pub fn sys_descr(&self) -> String {
        self.sys_descr
            .clone()
            .unwrap_or_else(|| format!("bgpgg version {}", env!("CARGO_PKG_VERSION")))
    }

    /// Load the `service bgp` block of a ggrt.conf file. Other blocks are
    /// not parsed.
    pub fn from_conf_file(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let text = read_service_block(path, "bgp")?.ok_or("missing 'service bgp' block")?;
        Self::from_conf_str(&text)
    }

    /// Append a peer, named after its address if unnamed. Errors if the
    /// address is not a valid IP or if a peer with that name or IP is
    /// already present.
    pub fn insert_peer(&mut self, mut cfg: PeerConfig) -> Result<(), String> {
        cfg.fill_name();
        let peer_ip = cfg
            .ip()
            .ok_or_else(|| format!("peer '{}' has no address", cfg.name))?;
        if self.find_peer(peer_ip).is_some() {
            return Err(format!("duplicate peer address '{}'", peer_ip));
        }
        if self.peers.iter().any(|peer| peer.name == cfg.name) {
            return Err(format!("duplicate peer name '{}'", cfg.name));
        }
        self.peers.push(cfg);
        Ok(())
    }

    /// Look up a peer's config by IP. O(N) scan -- peer counts are
    /// small (typically <100, ~1000 for big route reflectors) so this
    /// is cheaper than a HashMap for our use.
    pub fn find_peer(&self, ip: IpAddr) -> Option<&PeerConfig> {
        self.peers.iter().find(|p| p.ip() == Some(ip))
    }

    pub fn find_peer_mut(&mut self, ip: IpAddr) -> Option<&mut PeerConfig> {
        self.peers.iter_mut().find(|p| p.ip() == Some(ip))
    }

    /// Remove a peer by IP. Returns the removed config, or None if absent.
    pub fn remove_peer(&mut self, ip: IpAddr) -> Option<PeerConfig> {
        let pos = self.peers.iter().position(|p| p.ip() == Some(ip))?;
        Some(self.peers.remove(pos))
    }

    /// Validate peers and the BMP, RPKI and Prometheus addresses.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(word) = self.words().find(|word| !is_printable_word(word)) {
            return Err(format!(
                "{:?} can't contain '\"' or control characters",
                word
            ));
        }
        for peer in &self.peers {
            peer.validate().map_err(|e| match &peer.addr {
                Some(addr) => format!("peer {}: {}", addr, e),
                None => format!("peer {}: {}", peer.name, e),
            })?;
        }
        for bmp in &self.bmp_servers {
            bmp.addr
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid BMP server address '{}': {}", bmp.addr, e))?;
        }
        for cache in &self.rpki_caches {
            cache
                .addr
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid RPKI cache address '{}': {}", cache.addr, e))?;
        }
        if let Some(prometheus) = self
            .telemetry
            .as_ref()
            .and_then(|telemetry| telemetry.prometheus.as_ref())
        {
            prometheus.listen.parse::<SocketAddr>().map_err(|e| {
                format!(
                    "invalid prometheus listen address '{}': {}",
                    prometheus.listen, e
                )
            })?;
            for (name, value) in [
                ("max-connections", prometheus.max_connections as u64),
                ("idle-timeout", prometheus.idle_timeout),
                ("max-connection-age", prometheus.max_connection_age),
            ] {
                if value == 0 {
                    return Err(format!("prometheus {} must be at least 1", name));
                }
            }
        }
        Ok(())
    }

    /// Names of peers, policies, statements and defined sets, and AS path
    /// patterns.
    fn words(&self) -> impl Iterator<Item = &String> {
        let sets = &self.defined_sets;
        let policies = &self.policy_definitions;
        self.peers
            .iter()
            .map(|peer| &peer.name)
            .chain(policies.iter().map(|policy| &policy.name))
            .chain(
                policies
                    .iter()
                    .flat_map(|policy| &policy.statements)
                    .filter_map(|statement| statement.name.as_ref()),
            )
            .chain(sets.prefix_sets.iter().map(|set| &set.name))
            .chain(sets.neighbor_sets.iter().map(|set| &set.name))
            .chain(sets.as_path_sets.iter().map(|set| &set.name))
            .chain(sets.community_sets.iter().map(|set| &set.name))
            .chain(sets.ext_community_sets.iter().map(|set| &set.name))
            .chain(sets.large_community_sets.iter().map(|set| &set.name))
            .chain(sets.as_path_sets.iter().flat_map(|set| &set.patterns))
            .chain(sets.tunnel_sets.iter().map(|set| &set.name))
    }

    /// Parse a ggrt.conf string into a BgpConfig.
    pub fn from_conf_str(input: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let root = lang::parse(input)?;
        let bgp = root.bgp().ok_or("missing 'service bgp' block")?;
        Ok(BgpConfig::from_body(bgp)?)
    }

    /// The config a `service bgp` block describes.
    pub fn from_body(bgp: &BgpServiceBody) -> Result<Self, String> {
        let mut config = BgpConfig::default();
        let mut has_asn = false;
        let mut has_router_id = false;

        for setting in bgp.settings() {
            match setting {
                Setting::Asn(val) => {
                    config.asn = *val;
                    has_asn = true;
                }
                Setting::RouterId(val) => {
                    config.router_id = *val;
                    has_router_id = true;
                }
                Setting::ListenAddr(val) => config.listen_addr = val.clone(),
                Setting::LogLevel(val) => config.log_level = val.clone(),
                Setting::HoldTime(val) => config.hold_time_secs = *val,
                Setting::ConnectRetry(val) => config.connect_retry_secs = *val,
                Setting::ClusterId(val) => config.cluster_id = Some(*val),
                Setting::SysName(val) => config.sys_name = Some(val.clone()),
                Setting::SysDescr(val) => config.sys_descr = Some(val.clone()),
                Setting::EnhancedRrStaleTtl(val) => config.enhanced_rr_stale_ttl = Some(*val),
                Setting::Originate(route) => config.originate.push(route.as_ref().clone()),
                _ => {}
            }
        }

        if let Some(bgp_ls) = bgp.bgp_ls() {
            config.bgp_ls.instance_id = bgp_ls.instance_id().unwrap_or_default();
            config.bgp_ls.max_ls_entries = bgp_ls.max_ls_entries().unwrap_or_default();
        }
        config.originate_ls = bgp.originate_ls().map(OriginateLsBlock::route).collect();

        if let Some(telemetry_block) = bgp.telemetry() {
            config.telemetry = Some(telemetry_config_from_block(telemetry_block));
        }
        if let Some(secs) = bgp
            .graceful_restart()
            .and_then(ServerGracefulRestartBlock::selection_deferral_time)
        {
            config.selection_deferral_secs = secs;
        }
        config.llgr = bgp.llgr().map(llgr_config);

        if !has_asn {
            return Err("missing required field 'asn'".to_string());
        }
        if !has_router_id {
            return Err("missing required field 'router-id'".to_string());
        }
        // RFC 6286 2.2: a zero BGP Identifier is rejected by every peer
        if config.router_id.is_unspecified() {
            return Err("router-id must not be 0.0.0.0".to_string());
        }

        for peer_block in bgp.peers() {
            config.insert_peer(peer_config_from_block(peer_block)?)?;
        }

        for prefix_list_block in bgp.prefix_lists() {
            config
                .defined_sets
                .prefix_sets
                .push(prefix_list_block_to_set(prefix_list_block));
        }
        for block in bgp.neighbor_sets() {
            config
                .defined_sets
                .neighbor_sets
                .push(neighbor_set_block_to_config(block));
        }
        for block in bgp.as_path_sets() {
            config
                .defined_sets
                .as_path_sets
                .push(as_path_set_block_to_config(block));
        }
        for block in bgp.community_sets() {
            config
                .defined_sets
                .community_sets
                .push(community_set_block_to_config(block));
        }
        for block in bgp.ext_community_sets() {
            config
                .defined_sets
                .ext_community_sets
                .push(ext_community_set_block_to_config(block));
        }
        for block in bgp.large_community_sets() {
            config
                .defined_sets
                .large_community_sets
                .push(large_community_set_block_to_config(block));
        }
        for block in bgp.tunnel_sets() {
            config
                .defined_sets
                .tunnel_sets
                .push(tunnel_set_block_to_config(block));
        }

        for policy_block in bgp.policies() {
            config
                .policy_definitions
                .push(policy_block_to_definition(policy_block)?);
        }

        for bmp_block in bgp.bmp_servers() {
            config.bmp_servers.push(bmp_config_from_block(bmp_block));
        }

        for rpki_block in bgp.rpki_caches() {
            config.rpki_caches.push(rpki_config_from_block(rpki_block));
        }

        Ok(config)
    }
}

impl Default for BgpConfig {
    fn default() -> Self {
        BgpConfig {
            asn: Asn::DEFAULT,
            listen_addr: "0.0.0.0:179".to_string(),
            router_id: Ipv4Addr::new(1, 1, 1, 1),
            hold_time_secs: HoldTime::default(),
            connect_retry_secs: default_connect_retry_time(),
            peers: Vec::new(),
            bmp_servers: Vec::new(),
            rpki_caches: Vec::new(),
            sys_name: None,
            sys_descr: None,
            log_level: default_log_level(),
            defined_sets: DefinedSetsConfig::default(),
            policy_definitions: Vec::new(),
            cluster_id: None,
            llgr: None,
            enhanced_rr_stale_ttl: default_enhanced_rr_stale_ttl(),
            selection_deferral_secs: default_selection_deferral_time(),
            bgp_ls: BgpLsConfig::default(),
            originate: Vec::new(),
            originate_ls: Vec::new(),
            telemetry: None,
        }
    }
}

impl BgpConfig {
    /// This config as `ggrt.conf` text.
    pub fn to_conf_str(&self) -> Result<String, String> {
        let root = Root {
            items: vec![
                Item::Stmt(Service::Bgp(self.to_bgp_service_body()?)),
                Item::Newline,
            ],
        };
        Ok(root.to_string())
    }

    /// Convert this BgpConfig back into a language-level `BgpServiceBody` AST.
    /// Settings at their default values are omitted so a parse-then-render
    /// round-trip preserves the source file's explicit-setting set.
    pub fn to_bgp_service_body(&self) -> Result<BgpServiceBody, String> {
        let mut settings = vec![Setting::Asn(self.asn), Setting::RouterId(self.router_id)];
        if self.listen_addr != default_listen_addr() {
            settings.push(Setting::ListenAddr(self.listen_addr.clone()));
        }
        if self.log_level != default_log_level() {
            settings.push(Setting::LogLevel(self.log_level.clone()));
        }
        if self.hold_time_secs != HoldTime::default() {
            settings.push(Setting::HoldTime(self.hold_time_secs));
        }
        if self.connect_retry_secs != default_connect_retry_time() {
            settings.push(Setting::ConnectRetry(self.connect_retry_secs));
        }
        if let Some(cid) = self.cluster_id {
            settings.push(Setting::ClusterId(cid));
        }
        if let Some(name) = &self.sys_name {
            settings.push(Setting::SysName(name.clone()));
        }
        if let Some(descr) = &self.sys_descr {
            settings.push(Setting::SysDescr(descr.clone()));
        }
        if let Some(ttl) = self.enhanced_rr_stale_ttl {
            if Some(ttl) != default_enhanced_rr_stale_ttl() {
                settings.push(Setting::EnhancedRrStaleTtl(ttl));
            }
        }
        for route in &self.originate {
            settings.push(Setting::Originate(Box::new(route.clone())));
        }

        let mut blocks: Vec<BgpStmt> = Vec::new();
        blocks.extend(
            self.peers
                .iter()
                .map(|peer| BgpStmt::Peer(peer_block_from_config(peer))),
        );
        blocks.extend(
            self.bmp_servers
                .iter()
                .map(|bmp| BgpStmt::BmpServer(bmp_block_from_config(bmp))),
        );
        blocks.extend(
            self.rpki_caches
                .iter()
                .map(|rpki| BgpStmt::RpkiCache(rpki_block_from_config(rpki))),
        );
        for policy in &self.policy_definitions {
            blocks.push(BgpStmt::Policy(policy_definition_to_block(policy)?));
        }
        let sets = &self.defined_sets;
        let defined_sets = sets
            .prefix_sets
            .iter()
            .cloned()
            .map(DefinedSetConfig::PrefixSet)
            .chain(
                sets.neighbor_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::NeighborSet),
            )
            .chain(
                sets.as_path_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::AsPathSet),
            )
            .chain(
                sets.community_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::CommunitySet),
            )
            .chain(
                sets.ext_community_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::ExtCommunitySet),
            )
            .chain(
                sets.large_community_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::LargeCommunitySet),
            );
        for set in defined_sets {
            blocks.push(set.block()?);
        }
        blocks.extend(
            sets.tunnel_sets
                .iter()
                .map(|set| BgpStmt::TunnelSet(tunnel_set_to_block(set))),
        );
        let bgp_ls = [
            (self.bgp_ls.instance_id != 0)
                .then_some(BgpLsStmt::InstanceId(self.bgp_ls.instance_id)),
            (self.bgp_ls.max_ls_entries != 0)
                .then_some(BgpLsStmt::MaxLsEntries(self.bgp_ls.max_ls_entries)),
        ];
        if bgp_ls.iter().any(Option::is_some) {
            blocks.push(BgpStmt::BgpLs(BgpLsBlock {
                items: lines(bgp_ls.into_iter().flatten()),
            }));
        }
        blocks.extend(
            self.originate_ls
                .iter()
                .map(|route| BgpStmt::OriginateLs(OriginateLsBlock::from(route))),
        );
        if let Some(telemetry) = &self.telemetry {
            blocks.push(BgpStmt::Telemetry(telemetry_block_from_config(telemetry)));
        }
        if self.selection_deferral_secs != default_selection_deferral_time() {
            let secs = self.selection_deferral_secs;
            blocks.push(BgpStmt::GracefulRestart(ServerGracefulRestartBlock {
                items: lines([ServerGracefulRestartStmt::SelectionDeferralTime(secs)]),
            }));
        }
        if let Some(llgr) = &self.llgr {
            blocks.push(BgpStmt::Llgr(llgr_block(llgr)));
        }

        // Settings first, then each block after a blank line.
        let mut items = lines(settings.into_iter().map(BgpStmt::Setting));
        for block in blocks {
            lang::push_block(&mut items, block);
        }
        Ok(BgpServiceBody { items })
    }
}

/// The `bmp-server` block for `cfg`.
pub fn bmp_block_from_config(cfg: &BmpConfig) -> BmpServerBlock {
    BmpServerBlock {
        addr: cfg.addr.clone(),
        items: lines(cfg.statistics_timeout.map(BmpServerStmt::StatisticsTimeout)),
    }
}

fn telemetry_config_from_block(block: &TelemetryBlock) -> TelemetryConfig {
    let sink = if block.json() {
        Some(TelemetrySink::Json)
    } else {
        block
            .cloudwatch_emf()
            .and_then(CloudwatchEmfBlock::namespace)
            .map(|namespace| TelemetrySink::CloudwatchEmf {
                namespace: namespace.to_string(),
            })
    };
    let prometheus = block.prometheus().map(|prom| PrometheusConfig {
        listen: prom
            .listen()
            .map_or_else(default_prometheus_listen, str::to_string),
        max_connections: prom
            .max_connections()
            .unwrap_or_else(default_prometheus_max_connections),
        idle_timeout: prom
            .idle_timeout()
            .unwrap_or_else(default_prometheus_idle_timeout),
        max_connection_age: prom
            .max_connection_age()
            .unwrap_or_else(default_prometheus_max_connection_age),
    });
    TelemetryConfig { sink, prometheus }
}

fn telemetry_block_from_config(cfg: &TelemetryConfig) -> TelemetryBlock {
    let mut stmts = Vec::new();
    match &cfg.sink {
        Some(TelemetrySink::Json) => stmts.push(TelemetryStmt::Json(JsonBlock::default())),
        Some(TelemetrySink::CloudwatchEmf { namespace }) => {
            stmts.push(TelemetryStmt::CloudwatchEmf(CloudwatchEmfBlock {
                items: lines([CloudwatchEmfStmt::Namespace(namespace.clone())]),
            }))
        }
        None => {}
    }
    if let Some(prom) = &cfg.prometheus {
        // Leave out defaults, so a default block is `prometheus {}`.
        let defaults = PrometheusConfig::default();
        let prom_stmts = [
            (prom.listen != defaults.listen).then(|| PrometheusStmt::Listen(prom.listen.clone())),
            (prom.max_connections != defaults.max_connections)
                .then_some(PrometheusStmt::MaxConnections(prom.max_connections)),
            (prom.idle_timeout != defaults.idle_timeout)
                .then_some(PrometheusStmt::IdleTimeout(prom.idle_timeout)),
            (prom.max_connection_age != defaults.max_connection_age)
                .then_some(PrometheusStmt::MaxConnectionAge(prom.max_connection_age)),
        ];
        stmts.push(TelemetryStmt::Prometheus(PrometheusBlock {
            items: lines(prom_stmts.into_iter().flatten()),
        }));
    }
    TelemetryBlock {
        items: lines(stmts),
    }
}

fn bmp_config_from_block(block: &BmpServerBlock) -> BmpConfig {
    BmpConfig {
        addr: block.addr.clone(),
        statistics_timeout: block.statistics_timeout(),
    }
}

/// The `rpki-cache` block for `cfg`, without the scalars at their defaults.
pub fn rpki_block_from_config(cfg: &RpkiCacheConfig) -> RpkiCacheBlock {
    let mut stmts = Vec::new();
    if cfg.preference != 0 {
        stmts.push(RpkiCacheStmt::Preference(cfg.preference));
    }
    if !matches!(cfg.transport, TransportType::Tcp) {
        stmts.push(RpkiCacheStmt::Transport(cfg.transport.clone()));
    }
    if let Some(value) = &cfg.ssh_username {
        stmts.push(RpkiCacheStmt::SshUsername(value.clone()));
    }
    if let Some(value) = &cfg.ssh_private_key_file {
        stmts.push(RpkiCacheStmt::SshPrivateKeyFile(value.clone()));
    }
    if let Some(value) = &cfg.ssh_known_hosts_file {
        stmts.push(RpkiCacheStmt::SshKnownHostsFile(value.clone()));
    }
    if let Some(value) = cfg.retry_interval {
        stmts.push(RpkiCacheStmt::RetryInterval(value));
    }
    if let Some(value) = cfg.refresh_interval {
        stmts.push(RpkiCacheStmt::RefreshInterval(value));
    }
    if let Some(value) = cfg.expire_interval {
        stmts.push(RpkiCacheStmt::ExpireInterval(value));
    }
    RpkiCacheBlock {
        addr: cfg.addr.clone(),
        items: lines(stmts),
    }
}

fn rpki_config_from_block(block: &RpkiCacheBlock) -> RpkiCacheConfig {
    RpkiCacheConfig {
        addr: block.addr.clone(),
        preference: block.preference().unwrap_or(0),
        transport: block.transport().unwrap_or_default(),
        ssh_username: block.ssh_username().map(str::to_string),
        ssh_private_key_file: block.ssh_private_key_file().map(str::to_string),
        ssh_known_hosts_file: block.ssh_known_hosts_file().map(str::to_string),
        retry_interval: block.retry_interval(),
        refresh_interval: block.refresh_interval(),
        expire_interval: block.expire_interval(),
    }
}

impl From<PeerAddr> for String {
    fn from(addr: PeerAddr) -> String {
        addr.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::bgp::Asn;
    use crate::conf::lang_bgp::{AsSegment, AsSegmentType, RouteOrigin};

    #[test]
    fn test_listen_addr() {
        // Its name on Linux and on BSD.
        let (name, index) = ["lo", "lo0"]
            .into_iter()
            .find_map(|name| iface_index(name).map(|index| (name, index)))
            .unwrap();
        let by_name = format!("[fe80::1%{name}]:179");
        let by_index = format!("[fe80::1%{index}]:179");
        // (listen address, address to bind to or error)
        let cases = [
            ("10.0.0.1:179", Ok("10.0.0.1:179")),
            ("[::]:179", Ok("[::]:179")),
            ("[::ffff:10.0.0.1]:179", Ok("[::ffff:10.0.0.1]:179")),
            ("[2001:db8::1%5]:179", Ok("[2001:db8::1]:179")),
            (&by_index, Ok(&by_index)),
            (&by_name, Ok(&by_index)),
            ("[fe80::1]:179", Err("needs an interface")),
            ("[fe80::1%]:179", Err("empty interface")),
            ("[fe80::1%0]:179", Err("interface not found")),
            ("[fe80::1%no-such-iface]:179", Err("interface not found")),
            ("[2001:db8::1%eth0]:179", Err("only link-local")),
            ("fe80::1%eth0", Err("invalid listen address")),
            ("[fe80::1%eth0]", Err("invalid listen address")),
            ("[fe80::1%eth0]:x", Err("invalid listen address")),
            ("10.0.0.1%eth0:179", Err("invalid listen address")),
        ];
        for (value, expected) in cases {
            let resolved = value.parse::<ListenAddr>().and_then(|addr| addr.resolve());
            match (resolved, expected) {
                (Ok(addr), Ok(want)) => assert_eq!(addr, want.parse().unwrap(), "{value}"),
                (Err(err), Err(want)) => assert!(err.contains(want), "{value}: {err}"),
                (resolved, _) => panic!("{value}: got {resolved:?}"),
            }
        }
    }

    #[test]
    fn test_to_conf_str_round_trip() {
        let input = "\
service bgp {
  asn 4242423930
  router-id 172.23.211.1
  listen-addr [::]:179
  log-level debug
  hold-time 90

  peer upstream {
    addr 10.0.0.1
    remote-as 65000
    passive true
    rr-client true
    add-path-receive true
    max-prefix 1000 action discard
    add-path-send all

    graceful-restart {
      restart-time 90
    }

    llgr {
      stale-time 3600
      family ipv4 unicast
    }

    family ipv4 unicast {}

    family ls link-state {}
  }

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 65001

    graceful-restart {
      enabled false
    }

    llgr {
      enabled false
    }
  }

  bgp-ls {
    instance-id 7
    max-ls-entries 100
  }

  llgr {
    stale-time 600
  }
}
";
        let config = BgpConfig::from_conf_str(input).unwrap();
        let rendered = config.to_conf_str().unwrap();
        assert_eq!(rendered, input);
        assert_eq!(BgpConfig::from_conf_str(&rendered).unwrap(), config);
    }

    #[test]
    fn test_to_conf_str_omits_default_settings() {
        // A file that doesn't mention connect-retry/hold-time/log-level/
        // listen-addr should round-trip identically -- the
        // renderer must not re-add the defaults that fill them in.
        let input = "\
service bgp {
  asn 65000
  router-id 1.1.1.1
}";
        let rendered = BgpConfig::from_conf_str(input)
            .unwrap()
            .to_conf_str()
            .unwrap();
        for hidden in [
            "connect-retry",
            "hold-time",
            "log-level",
            "listen-addr",
            "telemetry",
        ] {
            assert!(
                !rendered.contains(hidden),
                "rendered config should omit `{hidden}` at default value:\n{rendered}"
            );
        }
    }

    #[test]
    fn test_telemetry_from_conf_and_round_trip() {
        let cases = [
            (
                "  telemetry {\n    json {}\n  }\n",
                Some(TelemetrySink::Json),
                None,
            ),
            (
                "  telemetry {\n    cloudwatch-emf {\n      namespace Ggrt/Bgp\n    }\n  }\n",
                Some(TelemetrySink::CloudwatchEmf {
                    namespace: "Ggrt/Bgp".to_string(),
                }),
                None,
            ),
            ("  telemetry {\n  }\n", None, None),
            (
                "  telemetry {\n    prometheus {}\n  }\n",
                None,
                Some(PrometheusConfig::default()),
            ),
            (
                "  telemetry {\n    json {}\n    prometheus {\n      listen 0.0.0.0:9111\n    }\n  }\n",
                Some(TelemetrySink::Json),
                Some(PrometheusConfig {
                    listen: "0.0.0.0:9111".to_string(),
                    ..Default::default()
                }),
            ),
            (
                "  telemetry {\n    prometheus {\n      max-connections 8\n      idle-timeout 5\n      max-connection-age 30\n    }\n  }\n",
                None,
                Some(PrometheusConfig {
                    max_connections: 8,
                    idle_timeout: 5,
                    max_connection_age: 30,
                    ..Default::default()
                }),
            ),
        ];
        for (block_text, expected_sink, expected_prometheus) in cases {
            let input = format!(
                "service bgp {{\n  asn 65000\n  router-id 1.1.1.1\n{}}}",
                block_text
            );
            let config = BgpConfig::from_conf_str(&input).unwrap();
            let telemetry = config.telemetry.as_ref().unwrap();
            assert_eq!(telemetry.sink, expected_sink, "input: {}", input);
            assert_eq!(
                telemetry.prometheus, expected_prometheus,
                "input: {}",
                input
            );

            let rendered = config.to_conf_str().unwrap();
            let reparsed = BgpConfig::from_conf_str(&rendered)
                .unwrap_or_else(|err| panic!("reparse failed:\n{}\nerror: {}", rendered, err));
            assert_eq!(
                reparsed.telemetry, config.telemetry,
                "rendered: {}",
                rendered
            );
        }
    }

    #[test]
    fn test_optional_settings_round_trip() {
        // Populate every optional scalar setting on BgpConfig and PeerConfig
        // (the ones the basic round-trip test doesn't exercise) and verify
        // they survive to_conf_str -> from_conf_str unchanged.
        let mut config = BgpConfig::new(Asn::new(65001).unwrap(), Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(HoldTime::new(90).unwrap());
        config.sys_name = Some("test-router".to_string());
        config.sys_descr = Some("test-build".to_string());
        config.enhanced_rr_stale_ttl = Some(120);
        config.selection_deferral_secs = 300;
        config.bgp_ls.instance_id = 99;
        config
            .insert_peer(PeerConfig {
                addr: Some(Ipv4Addr::new(10, 0, 0, 1).into()),
                asn: Asn::new(65002),
                delay_open_time_secs: Some(2),
                idle_hold_time_secs: Some(60),
                damp_peer_oscillations: false,
                allow_automatic_stop: false,
                send_notification_without_open: true,
                min_route_advertisement_interval_secs: Some(15),
                enforce_first_as: false,
                send_rpki_community: true,
                extended_next_hop: true,
                tunnel_encap_accept: true,
                tunnel_encap_send: true,
                multihop: Some(true),
                ..Default::default()
            })
            .unwrap();

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered)
            .unwrap_or_else(|err| panic!("reparse failed:\n{}\nerror: {}", rendered, err));

        assert_eq!(reparsed.sys_name, config.sys_name);
        assert_eq!(reparsed.sys_descr, config.sys_descr);
        assert_eq!(reparsed.enhanced_rr_stale_ttl, config.enhanced_rr_stale_ttl);
        assert_eq!(
            reparsed.selection_deferral_secs,
            config.selection_deferral_secs
        );
        assert_eq!(reparsed.bgp_ls.instance_id, config.bgp_ls.instance_id);

        assert_eq!(reparsed.peers.len(), 1);
        let original = config.peers.first().unwrap();
        let parsed = reparsed.peers.first().unwrap();
        assert_eq!(parsed.delay_open_time_secs, original.delay_open_time_secs);
        assert_eq!(parsed.idle_hold_time_secs, original.idle_hold_time_secs);
        assert_eq!(
            parsed.damp_peer_oscillations,
            original.damp_peer_oscillations
        );
        assert_eq!(parsed.allow_automatic_stop, original.allow_automatic_stop);
        assert_eq!(
            parsed.send_notification_without_open,
            original.send_notification_without_open
        );
        assert_eq!(
            parsed.min_route_advertisement_interval_secs,
            original.min_route_advertisement_interval_secs
        );
        assert_eq!(parsed.enforce_first_as, original.enforce_first_as);
        assert_eq!(parsed.send_rpki_community, original.send_rpki_community);
        assert_eq!(parsed.extended_next_hop, original.extended_next_hop);
        assert_eq!(parsed.tunnel_encap_accept, original.tunnel_encap_accept);
        assert_eq!(parsed.tunnel_encap_send, original.tunnel_encap_send);
        assert_eq!(parsed.multihop, original.multihop);
    }

    #[test]
    fn test_originate_round_trip() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  originate 10.0.0.0/24 nexthop 192.168.1.1
  originate 2001:db8::/32 nexthop fe80::1
  originate 10.1.0.0/24 nexthop 192.168.1.1 origin egp as-path \"65010 65020 {65030 65040}\" med 50 local-pref 200 atomic-aggregate aggregator 65010:1.1.1.1 community 65000:100,65535:65281 ext-community rt:65000:1 large-community 65000:1:2 originator-id 1.1.1.1 cluster-list 2.2.2.2,3.3.3.3 tunnel-encap edge-tunnels
  originate 2001:db8:1::/48 nexthop 2001:db8::1 link-local fe80::1
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        let full = OriginateRoute {
            prefix: "10.1.0.0/24".to_string(),
            nexthop: "192.168.1.1".to_string(),
            link_local: None,
            origin: RouteOrigin::Egp,
            as_path: vec![
                AsSegment {
                    segment_type: AsSegmentType::Sequence,
                    asns: vec![Asn::new(65010).unwrap(), Asn::new(65020).unwrap()],
                },
                AsSegment {
                    segment_type: AsSegmentType::Set,
                    asns: vec![Asn::new(65030).unwrap(), Asn::new(65040).unwrap()],
                },
            ],
            med: Some(50),
            local_pref: Some(200),
            atomic_aggregate: true,
            aggregator: Some((Asn::new(65010).unwrap(), Ipv4Addr::new(1, 1, 1, 1))),
            communities: vec!["65000:100".to_string(), "65535:65281".to_string()],
            ext_communities: vec!["rt:65000:1".to_string()],
            large_communities: vec!["65000:1:2".to_string()],
            originator_id: Some(Ipv4Addr::new(1, 1, 1, 1)),
            cluster_list: vec![Ipv4Addr::new(2, 2, 2, 2), Ipv4Addr::new(3, 3, 3, 3)],
            tunnel_encap: Some("edge-tunnels".to_string()),
        };
        assert_eq!(config.originate[2], full);
        assert_eq!(
            config.originate[3].link_local,
            Some("fe80::1".parse().unwrap())
        );
        let rendered = config.to_conf_str().unwrap();
        for line in input.lines().filter(|line| line.contains("originate")) {
            assert!(rendered.contains(line), "missing {line:?} in {rendered}");
        }
        assert_eq!(
            config.originate[..2],
            vec![
                OriginateRoute {
                    prefix: "10.0.0.0/24".to_string(),
                    nexthop: "192.168.1.1".to_string(),
                    ..Default::default()
                },
                OriginateRoute {
                    prefix: "2001:db8::/32".to_string(),
                    nexthop: "fe80::1".to_string(),
                    ..Default::default()
                },
            ]
        );
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.originate, config.originate);
    }

    #[test]
    fn test_bmp_and_rpki_round_trip() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  bmp-server 127.0.0.1:1790 {
    statistics-timeout 60
  }

  rpki-cache 10.0.0.1:323 {
    preference 2
    transport ssh
    ssh-username rtr-user
    ssh-private-key-file /etc/bgp/rtr.key
    ssh-known-hosts-file /etc/bgp/known_hosts
    retry-interval 60
    refresh-interval 3600
    expire-interval 7200
  }
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.bmp_servers.len(), 1);
        assert_eq!(config.bmp_servers[0].addr, "127.0.0.1:1790");
        assert_eq!(config.bmp_servers[0].statistics_timeout, Some(60));

        assert_eq!(config.rpki_caches.len(), 1);
        let cache = &config.rpki_caches[0];
        assert_eq!(cache.addr, "10.0.0.1:323");
        assert_eq!(cache.preference, 2);
        assert!(matches!(cache.transport, TransportType::Ssh));
        assert_eq!(cache.ssh_username.as_deref(), Some("rtr-user"));
        assert_eq!(cache.retry_interval, Some(60));
        assert_eq!(cache.refresh_interval, Some(3600));
        assert_eq!(cache.expire_interval, Some(7200));

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.bmp_servers.len(), 1);
        assert_eq!(
            reparsed.bmp_servers[0].statistics_timeout,
            config.bmp_servers[0].statistics_timeout
        );
        assert_eq!(reparsed.rpki_caches.len(), 1);
        assert_eq!(reparsed.rpki_caches[0].addr, cache.addr);
        assert_eq!(reparsed.rpki_caches[0].preference, cache.preference);
        assert_eq!(reparsed.rpki_caches[0].ssh_username, cache.ssh_username);
    }

    #[test]
    fn test_config_new() {
        let config = BgpConfig::new(Asn::new(65100).unwrap(), Ipv4Addr::new(192, 168, 1, 1))
            .with_listen_addr("192.168.1.1:179".parse().unwrap());
        assert_eq!(config.asn, Asn::new(65100).unwrap());
        assert_eq!(config.listen_addr, "192.168.1.1:179");
        assert_eq!(config.router_id, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(config.hold_time_secs.get(), 180);
    }

    #[test]
    fn test_config_default() {
        let config = BgpConfig::default();
        assert_eq!(config.asn, Asn::new(65000).unwrap());
        assert_eq!(config.listen_addr, "0.0.0.0:179");
        assert_eq!(config.router_id, Ipv4Addr::new(1, 1, 1, 1));
    }

    #[test]
    fn test_cluster_id() {
        let mut config = BgpConfig::new(Asn::new(65000).unwrap(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(config.cluster_id(), Ipv4Addr::new(10, 0, 0, 1));
        config.cluster_id = Some(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(config.cluster_id(), Ipv4Addr::new(1, 2, 3, 4));
    }

    #[test]
    fn test_bgp_config_validate() {
        let base = || BgpConfig::new(Asn::new(65001).unwrap(), Ipv4Addr::new(1, 1, 1, 1));
        let cases: Vec<(&str, BgpConfig, Option<&str>)> = vec![
            ("default", base(), None),
            (
                "bad peer",
                BgpConfig {
                    peers: vec![PeerConfig {
                        addr: Some(Ipv4Addr::new(192, 0, 2, 1).into()),
                        afi_safis: vec![AfiSafiConfig::new(Afi::Ipv4, Safi::Multicast)],
                        ..Default::default()
                    }],
                    ..base()
                },
                Some("peer 192.0.2.1: unsupported family"),
            ),
            (
                "bad BMP address",
                BgpConfig {
                    bmp_servers: vec![BmpConfig {
                        addr: "nope".to_string(),
                        statistics_timeout: None,
                    }],
                    ..base()
                },
                Some("invalid BMP server address 'nope'"),
            ),
            (
                "bad RPKI address",
                BgpConfig {
                    rpki_caches: vec![RpkiCacheConfig {
                        addr: "nope".to_string(),
                        ..Default::default()
                    }],
                    ..base()
                },
                Some("invalid RPKI cache address 'nope'"),
            ),
            (
                "bad prometheus address",
                BgpConfig {
                    telemetry: Some(TelemetryConfig {
                        sink: None,
                        prometheus: Some(PrometheusConfig {
                            listen: "nope".to_string(),
                            ..Default::default()
                        }),
                    }),
                    ..base()
                },
                Some("invalid prometheus listen address 'nope'"),
            ),
            (
                "zero prometheus idle timeout",
                BgpConfig {
                    telemetry: Some(TelemetryConfig {
                        sink: None,
                        prometheus: Some(PrometheusConfig {
                            idle_timeout: 0,
                            ..Default::default()
                        }),
                    }),
                    ..base()
                },
                Some("prometheus idle-timeout must be at least 1"),
            ),
        ];
        for (name, config, want_err) in cases {
            match (config.validate(), want_err) {
                (Ok(()), None) => {}
                (Err(err), Some(want)) => assert!(err.contains(want), "{name}: {err}"),
                (got, want) => panic!("{name}: got {got:?}, want {want:?}"),
            }
        }
    }

    #[test]
    fn test_bgp_ls_config_default() {
        let config = BgpConfig::default();
        assert_eq!(config.bgp_ls.max_ls_entries, 0);
    }

    #[test]
    fn test_from_conf_basic() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:179
  log-level debug
  hold-time 90
  connect-retry 10
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.asn, Asn::new(65001).unwrap());
        assert_eq!(config.router_id, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(config.listen_addr, "127.0.0.1:179");
        assert_eq!(config.log_level, "debug");
        assert_eq!(config.hold_time_secs.get(), 90);
        assert_eq!(config.connect_retry_secs, 10);
    }

    #[test]
    fn test_from_conf_hold_time_range() {
        // (configured, parsed value or None if rejected)
        let cases = [
            ("0", Some(0)),
            ("1", None),
            ("2", None),
            ("3", Some(3)),
            ("65535", Some(65535)),
            ("65536", None),
        ];
        for (hold_time, expected) in cases {
            let input = format!(
                "service bgp {{\n  asn 65001\n  router-id 1.1.1.1\n  hold-time {hold_time}\n}}"
            );
            let parsed = BgpConfig::from_conf_str(&input)
                .ok()
                .map(|config| config.hold_time_secs.get());
            assert_eq!(parsed, expected, "hold-time {hold_time}");
        }
    }

    #[test]
    fn test_from_conf_defaults() {
        let input = "\
service bgp {
  asn 65001
  router-id 2.2.2.2
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.asn, Asn::new(65001).unwrap());
        assert_eq!(config.router_id, Ipv4Addr::new(2, 2, 2, 2));
        assert_eq!(config.listen_addr, "0.0.0.0:179");
        assert_eq!(config.hold_time_secs.get(), 180);
    }

    #[test]
    fn test_from_conf_with_peers() {
        let input = "\
service bgp {
  asn 4242423930
  router-id 172.23.211.1

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 4242423914
    md5-key-file /etc/bgp/peer1.key
    next-hop-self true
    port 1179
    ttl-min 254
  }

  peer upstream {
    addr ::ffff:10.0.0.1
    local-addr 10.0.0.2
    remote-as 65000
    passive true
    rr-client true
  }
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.asn, Asn::new(4242423930).unwrap());
        assert_eq!(config.peers.len(), 2);

        let peer1 = config.find_peer("fe80::ade0".parse().unwrap()).unwrap();
        assert_eq!(peer1.name, "peer1");
        assert_eq!(peer1.addr, Some("fe80::ade0%peer1-us3".parse().unwrap()));
        assert_eq!(peer1.asn, Asn::new(4242423914));
        assert_eq!(peer1.md5_key_file.as_deref(), Some("/etc/bgp/peer1.key"));
        assert!(peer1.next_hop_self);
        assert_eq!(peer1.port, 1179);
        assert_eq!(peer1.ttl_min, Some(254));

        let upstream = config.find_peer("10.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(upstream.name, "upstream");
        assert_eq!(upstream.addr, Some(Ipv4Addr::new(10, 0, 0, 1).into()));
        assert_eq!(upstream.local_addr, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(upstream.asn, Asn::new(65000));
        assert!(upstream.passive_mode);
        assert!(upstream.rr_client);
    }

    #[test]
    fn test_from_conf_peer_errors() {
        let cases = [
            (
                "peer p1 { remote-as 65001 }",
                "peer 'p1' requires an address",
            ),
            ("peer p1 { addr bogus }", "invalid peer address 'bogus'"),
            ("peer p1 { addr fe80::1 }", "needs an interface"),
            ("peer p1 { addr fe80::1% }", "empty interface"),
            (
                "peer p1 { addr 10.0.0.1%eth0 }",
                "only link-local IPv6 addresses take an interface",
            ),
            (
                "peer p1 { addr 2001:db8::1%eth0 }",
                "only link-local IPv6 addresses take an interface",
            ),
            (
                "peer p1 { addr 10.0.0.1 }\n  peer p1 { addr 10.0.0.2 }",
                "duplicate peer name 'p1'",
            ),
            (
                "peer p1 { addr 10.0.0.1 }\n  peer p2 { addr 10.0.0.1 }",
                "duplicate peer address '10.0.0.1'",
            ),
        ];
        for (peers, expected) in cases {
            let input = format!(
                "service bgp {{\n  asn 65001\n  router-id 1.1.1.1\n  {}\n}}",
                peers
            );
            let err = BgpConfig::from_conf_str(&input).unwrap_err().to_string();
            assert!(err.contains(expected), "{peers}: got {err:?}");
        }
    }

    #[test]
    fn test_peer_order_preserved_round_trip() {
        // Operator-written order in ggrt.conf must survive parse -> serialize.
        // Listed deliberately out of IP-sort order so we'd notice if the
        // container resorted them.
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer p5 { addr 10.0.0.5 }
  peer p1 { addr 10.0.0.1 }
  peer p3 { addr 10.0.0.3 }
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        let order: Vec<Option<IpAddr>> = config.peers.iter().map(PeerConfig::ip).collect();
        let expected = ["10.0.0.5", "10.0.0.1", "10.0.0.3"].map(|ip| Some(ip.parse().unwrap()));
        assert_eq!(order, expected);

        let reparsed = BgpConfig::from_conf_str(&config.to_conf_str().unwrap()).unwrap();
        let reparsed_order: Vec<Option<IpAddr>> =
            reparsed.peers.iter().map(PeerConfig::ip).collect();
        assert_eq!(reparsed_order, order);
    }

    #[test]
    fn test_from_conf_missing_service_bgp() {
        let result = BgpConfig::from_conf_str("");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("service bgp"));
    }

    #[test]
    fn test_from_conf_unknown_service() {
        let input = "service ospf { router-id 1.1.1.1 }";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unknown service"));
    }

    #[test]
    fn test_from_conf_missing_required() {
        let input = "service bgp { router-id 1.1.1.1 }";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("asn"));

        let input = "service bgp { asn 65001 }";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("router-id"));

        let input = "service bgp {\n  asn 65001\n  router-id 0.0.0.0\n}";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("0.0.0.0"));
    }

    #[test]
    fn test_from_conf_rejects_other_services() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
}

service ospf {
  router-id 1.1.1.1
}";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
    }
}
