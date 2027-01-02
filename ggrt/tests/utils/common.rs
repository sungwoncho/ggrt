// Copyright 2025 bgpgg Authors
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

//! Common test utilities for BGP server testing

pub use tokio::time::Duration;

use ggrt::bgp::grpc::proto::bgp_service_server::BgpServiceServer;
use ggrt::bgp::grpc::proto::{
    add_route_request, defined_set_config, route, ActionsConfig, AddIpRouteRequest,
    AddLsRouteRequest, AddRouteRequest, AdminState, AfiSafiConfig, Aggregator, AsPathSegment,
    AsPathSegmentType, BgpState, ConditionsConfig, DefinedSetConfig, EvpnAttributes,
    ExtendedCommunity, GracefulRestartConfig, LargeCommunity, ListRoutesRequest, LsAttribute,
    LsNlri, Origin, Path, Peer, PeerStatistics, PrefixMatch, PrefixSetData, RibType, Route,
    SessionConfig, StatementConfig, UnknownAttribute,
};
use ggrt::bgp::grpc::proto_comm::{internal_to_proto_large_comm, u64_to_proto_extcomm};
use ggrt::bgp::grpc::{BgpClient, BgpGrpcService};
use ggrt::bgp::server::BgpServer;
use ggrt::bgp::Server;
use ggrt::conf::bgp::{Asn, BgpConfig, HoldTime};
use ggrt::conf::fs::{bind_socket, prev_path_for, ConfigChange};
use ggrt::conf::testutil::TempDir;
use ggrt::krib::{self, MemoryKernel, RouteInstall, SourceAddrs};
use ggrt::telemetry::CaptureSink;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::UnixListener;
use tokio::time::sleep;
use tokio_stream::wrappers::UnixListenerStream;
use tracing_subscriber::EnvFilter;

/// Initialize tracing for tests. Call at the start of each test.
/// Uses RUST_LOG env var, defaulting to debug for bgpgg only.
/// Safe to call multiple times - only first call takes effect.
pub fn init_test_logging() {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "bgpgg=debug".to_string());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(filter))
        .with_test_writer()
        .try_init();
}

/// A server config listening on `listen_addr` ("ip:port").
pub fn bgp_config(
    asn: u32,
    listen_addr: &str,
    router_id: Ipv4Addr,
    hold_time_secs: u16,
) -> BgpConfig {
    BgpConfig::new(Asn::new(asn).unwrap(), router_id)
        .with_listen_addr(listen_addr.parse().unwrap())
        .with_hold_time(HoldTime::new(hold_time_secs).unwrap())
}

/// Extract the IP prefix string from a Route's key. Panics if not an IP route.
pub fn route_prefix(route: &Route) -> &str {
    match &route.key {
        Some(route::Key::Prefix(p)) => p.as_str(),
        _ => panic!("expected IP prefix key, got {:?}", route.key),
    }
}

/// Returns a hashable string key for any route (IP prefix, or NLRI debug repr).
fn route_key_string(route: &Route) -> String {
    match &route.key {
        Some(route::Key::Prefix(p)) => p.clone(),
        Some(route::Key::LsNlri(n)) => format!("ls:{:?}", n),
        Some(route::Key::EvpnNlri(nlri)) => format!("evpn:{:?}", nlri),
        None => "none".to_string(),
    }
}

/// Check if a Route has a given IP prefix.
pub fn route_has_prefix(route: &Route, prefix: &str) -> bool {
    matches!(&route.key, Some(route::Key::Prefix(p)) if p == prefix)
}

/// Test server handle that includes runtime for killing the server
pub struct TestServer {
    pub client: BgpClient,
    /// In-process handle to the same server.
    pub bgp: Server,
    pub bgp_port: u16,
    pub asn: Asn,
    pub addr: std::net::IpAddr, // IP address the server is bound to (no port)
    pub config: BgpConfig,
    /// Captures every metric this server emits.
    pub metrics: CaptureSink,
    runtime: Option<tokio::runtime::Runtime>,
    /// Tempdir backing `ggrt.conf`. Held so it isn't deleted mid-test.
    config_dir: TempDir,
}

impl TestServer {
    /// Parse the on-disk ggrt.conf this server commits to. Panics if missing
    /// or unparseable.
    pub fn read_conf(&self) -> BgpConfig {
        let path = self.config_dir.path().join("ggrt.conf");
        let text =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {}", path.display(), e));
        BgpConfig::from_conf_str(&text)
            .unwrap_or_else(|e| panic!("parse {}: {}", path.display(), e))
    }

    /// Path to the `ggrt.conf` this server commits to.
    pub fn config_path(&self) -> PathBuf {
        self.config_dir.path().join("ggrt.conf")
    }

    /// True if `ggrt.conf` exists on disk for this server.
    pub fn ggrt_conf_exists(&self) -> bool {
        self.config_path().exists()
    }

    /// Parse `ggrt.conf.prev`, the file as it was before the last write.
    pub fn read_prev_conf(&self) -> BgpConfig {
        let path = prev_path_for(&self.config_path());
        let text =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {}", path.display(), e));
        BgpConfig::from_conf_str(&text)
            .unwrap_or_else(|e| panic!("parse {}: {}", path.display(), e))
    }

    /// Kill the BGP server by shutting down its runtime (simulates process death)
    pub fn kill(&mut self) {
        // Shutdown the runtime - this kills ALL tasks in it (simulates process death)
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }

    /// Replace the whole config with `text` through ApplyConfig.
    #[allow(clippy::result_large_err)]
    pub async fn apply_config(&self, text: String) -> Result<(), tonic::Status> {
        let change = ConfigChange {
            text,
            ..Default::default()
        };
        self.client.apply_config(change).await.map(|_| ())
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        // Shutdown runtime in background when TestServer is dropped
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl TestServer {
    /// Converts a TestServer to a Peer struct for use in test assertions.
    /// ASN is only known after OPEN exchange, so it's 0 for non-Established states.
    pub fn to_peer(&self, state: BgpState) -> Peer {
        Peer {
            name: self.addr.to_string(),
            addr: self.addr.to_string(),
            asn: if state == BgpState::Established {
                self.asn.get()
            } else {
                0
            },
            state: state.into(),
            admin_state: AdminState::Up.into(),
            import_policies: vec![],
            export_policies: vec![],
            session_config: None,
            established_at_ms: None,
        }
    }

    /// Add a peer to this server
    pub async fn add_peer(&self, peer: &TestServer) {
        self.add_peer_with_config(peer, SessionConfig::default())
            .await;
    }

    /// Add a peer to this server with custom session config.
    /// Port is always set from the peer's BGP port. Unless set, the local
    /// address is this server's listen address, which the peer expects.
    pub async fn add_peer_with_config(&self, peer: &TestServer, mut config: SessionConfig) {
        config.port = Some(peer.bgp_port as u32);
        let local = self.addr.to_canonical();
        if config.local_addr.is_none()
            && !local.is_unspecified()
            && local.is_ipv4() == peer.addr.to_canonical().is_ipv4()
        {
            config.local_addr = Some(local.to_string());
        }
        self.client
            .add_peer(peer.addr.to_string(), Some(config))
            .await
            .unwrap();
    }

    /// Remove a peer from this server
    pub async fn remove_peer(&self, peer: &TestServer) {
        self.client
            .remove_peer(peer.addr.to_string())
            .await
            .unwrap();
    }
}

/// Helper to convert a flat AS list to AS_SEQUENCE segment
pub fn as_sequence(asns: Vec<u32>) -> AsPathSegment {
    AsPathSegment {
        segment_type: AsPathSegmentType::AsSequence.into(),
        asns,
    }
}

/// Helper to create an AS_SET segment
pub fn as_set(asns: Vec<u32>) -> AsPathSegment {
    AsPathSegment {
        segment_type: AsPathSegmentType::AsSet.into(),
        asns,
    }
}

pub fn afi_safi_ipv4_unicast() -> AfiSafiConfig {
    AfiSafiConfig {
        afi: 1,
        safi: 1,
        ..Default::default()
    }
}

pub fn afi_safi_ipv6_unicast() -> AfiSafiConfig {
    AfiSafiConfig {
        afi: 2,
        safi: 1,
        ..Default::default()
    }
}

pub fn afi_safi_link_state() -> AfiSafiConfig {
    AfiSafiConfig {
        afi: 16388,
        safi: 71,
        ..Default::default()
    }
}

/// Create SessionConfig with custom graceful restart timer
pub fn session_config_with_gr_timer(restart_time_secs: u32) -> SessionConfig {
    SessionConfig {
        graceful_restart: Some(GracefulRestartConfig {
            enabled: Some(true),
            restart_time_secs: Some(restart_time_secs),
        }),
        ..Default::default()
    }
}

/// Parameters for building a Path in test assertions
#[derive(Default, Clone)]
pub struct PathParams {
    pub as_path: Vec<AsPathSegment>,
    pub next_hop: String,
    pub peer_addr: String,
    pub origin: Option<Origin>,
    pub local_pref: Option<u32>,
    pub med: Option<u32>,
    pub atomic_aggregate: bool,
    pub unknown_attributes: Vec<UnknownAttribute>,
    pub communities: Vec<u32>,
    pub extended_communities: Vec<ExtendedCommunity>,
    pub large_communities: Vec<LargeCommunity>,
    /// RFC 4456: ORIGINATOR_ID (IPv4 address as string)
    pub originator_id: Option<String>,
    /// RFC 4456: CLUSTER_LIST (list of IPv4 addresses as strings)
    pub cluster_list: Vec<String>,
    /// RFC 7911: locally assigned path ID (None = not in loc-rib)
    pub local_path_id: Option<u32>,
    /// RFC 7911: path ID received from peer
    pub remote_path_id: Option<u32>,
    pub aggregator: Option<Aggregator>,
    /// RFC 6811: RPKI origin validation state
    pub rpki_validation: i32,
    /// RFC 9552: BGP-LS attribute (type 29)
    pub ls_attribute: Option<LsAttribute>,
    /// RFC 2545: link-local IPv6 next-hop
    pub link_local_next_hop: Option<String>,
    /// EVPN fields outside the route key
    pub evpn_attributes: Option<EvpnAttributes>,
}

impl PathParams {
    /// Build PathParams for a route received from an eBGP peer:
    /// next_hop rewritten to peer address, AS prepended, local_pref 100.
    pub fn from_peer(peer: &TestServer) -> Self {
        PathParams {
            next_hop: peer.addr.to_string(),
            peer_addr: peer.addr.to_string(),
            as_path: vec![as_sequence(vec![peer.asn.get()])],
            local_pref: Some(100),
            ..Default::default()
        }
    }
}

pub enum ExpectedRouteKey {
    Prefix(String),
    Ls(Box<LsNlri>),
}

impl From<&str> for ExpectedRouteKey {
    fn from(prefix: &str) -> Self {
        ExpectedRouteKey::Prefix(prefix.to_string())
    }
}

impl From<&String> for ExpectedRouteKey {
    fn from(prefix: &String) -> Self {
        ExpectedRouteKey::Prefix(prefix.clone())
    }
}

impl From<&&str> for ExpectedRouteKey {
    fn from(prefix: &&str) -> Self {
        ExpectedRouteKey::Prefix((*prefix).to_string())
    }
}

impl From<LsNlri> for ExpectedRouteKey {
    fn from(nlri: LsNlri) -> Self {
        ExpectedRouteKey::Ls(Box::new(nlri))
    }
}

/// Build a single-path Route for test assertions.
/// Accepts `&str` (IP prefix) or `LsNlri` (BGP-LS) as key.
pub fn expected_route(key: impl Into<ExpectedRouteKey>, params: PathParams) -> Route {
    let key = match key.into() {
        ExpectedRouteKey::Prefix(p) => route::Key::Prefix(p),
        ExpectedRouteKey::Ls(n) => route::Key::LsNlri(n),
    };
    Route {
        paths: vec![build_path(params)],
        key: Some(key),
    }
}

/// Helper to build a Path from PathParams (new way - preferred for new tests)
pub fn build_path(params: PathParams) -> Path {
    Path {
        origin: params.origin.unwrap_or(Origin::Igp).into(),
        as_path: params.as_path,
        next_hop: params.next_hop,
        peer_addr: params.peer_addr,
        local_pref: params.local_pref,
        med: params.med,
        atomic_aggregate: params.atomic_aggregate,
        unknown_attributes: params.unknown_attributes,
        communities: params.communities,
        extended_communities: params.extended_communities,
        large_communities: params.large_communities,
        originator_id: params.originator_id,
        cluster_list: params.cluster_list,
        local_path_id: params.local_path_id,
        remote_path_id: params.remote_path_id,
        aggregator: params.aggregator,
        rpki_validation: params.rpki_validation,
        ls_attribute: params.ls_attribute,
        link_local_next_hop: params.link_local_next_hop,
        tunnel_encap: vec![],
        evpn_attributes: params.evpn_attributes,
    }
}

/// Strip path IDs from a proto Path for attribute comparison.
/// Path IDs are allocation metadata, not BGP attributes.
fn strip_path_ids(path: &Path) -> Path {
    let mut stripped = path.clone();
    stripped.local_path_id = None;
    stripped.remote_path_id = None;
    stripped
}

fn strip_route_path_ids(route: &Route) -> Route {
    Route {
        paths: route.paths.iter().map(strip_path_ids).collect(),
        key: route.key.clone(),
    }
}

/// Controls path ID validation and comparison strategy in routes_match.
#[derive(Clone, Copy)]
pub enum ExpectPathId {
    /// Don't check path IDs, compare best path only (adj-rib-in/out)
    Ignore,
    /// Assert local_path_id is Some, compare best path only (loc-rib)
    Present,
    /// Assert Some + distinct per prefix, compare all paths (ADD-PATH)
    Distinct,
}

fn assert_path_ids_present(routes: &[Route]) {
    for route in routes {
        for path in &route.paths {
            assert!(
                path.local_path_id.is_some(),
                "path for key {:?} from peer {} missing local_path_id",
                route.key,
                path.peer_addr
            );
        }
    }
}

fn assert_path_ids_distinct(routes: &[Route]) {
    for route in routes {
        let ids: Vec<u32> = route.paths.iter().filter_map(|p| p.local_path_id).collect();
        let unique: HashSet<u32> = ids.iter().copied().collect();
        assert_eq!(
            ids.len(),
            unique.len(),
            "duplicate local_path_ids for key {:?}: {:?}",
            route.key,
            ids
        );
    }
}

/// Compare actual routes against expected.
///
/// - Ignore: compare best path only, no path ID checks (adj-rib-in/out)
/// - Present: compare best path only, assert path IDs present (loc-rib)
/// - Distinct: compare all paths, assert path IDs present + distinct (ADD-PATH)
///
/// Always strips path IDs before attribute comparison — tests don't predict
/// allocator values.
pub fn routes_match(actual: &[Route], expected: &[Route], expect: ExpectPathId) -> bool {
    match expect {
        ExpectPathId::Ignore => {}
        ExpectPathId::Present => assert_path_ids_present(actual),
        ExpectPathId::Distinct => {
            assert_path_ids_present(actual);
            assert_path_ids_distinct(actual);
        }
    }

    if matches!(expect, ExpectPathId::Distinct) {
        let actual_map: HashMap<_, _> = actual
            .iter()
            .map(|r| (route_key_string(r), &r.paths))
            .collect();
        let expected_map: HashMap<_, _> = expected
            .iter()
            .map(|r| (route_key_string(r), &r.paths))
            .collect();

        if actual_map.len() != expected_map.len() {
            return false;
        }

        for (key, expected_paths) in &expected_map {
            let Some(actual_paths) = actual_map.get(key) else {
                return false;
            };
            if actual_paths.len() != expected_paths.len() {
                return false;
            }
            let actual_stripped: Vec<Path> = actual_paths.iter().map(strip_path_ids).collect();
            let expected_stripped: Vec<Path> = expected_paths.iter().map(strip_path_ids).collect();
            for expected_path in &expected_stripped {
                if !actual_stripped.contains(expected_path) {
                    return false;
                }
            }
        }
        true
    } else {
        let routes_map: HashMap<_, _> = actual
            .iter()
            .map(|r| {
                (
                    route_key_string(r),
                    strip_route_path_ids(r).paths.first().cloned(),
                )
            })
            .collect();
        let expected_map: HashMap<_, _> = expected
            .iter()
            .map(|r| {
                (
                    route_key_string(r),
                    strip_route_path_ids(r).paths.first().cloned(),
                )
            })
            .collect();

        routes_map == expected_map
    }
}

/// Helper to create a standard test config with sane defaults
pub fn test_config(asn: u32, ip_last_octet: u8) -> BgpConfig {
    let ip = format!("127.0.0.{}", ip_last_octet);
    let mut config = bgp_config(
        asn,
        &format!("{}:0", ip),
        Ipv4Addr::new(ip_last_octet, ip_last_octet, ip_last_octet, ip_last_octet),
        90,
    );
    config.sys_name = Some(format!("test-bgpgg-{}", ip));
    config.sys_descr = Some("test bgpgg router".to_string());
    config
}

/// Starts a single BGP server with gRPC interface for testing
pub async fn start_test_server(config: BgpConfig) -> TestServer {
    start_test_server_with(config, true, None).await
}

/// Like `start_test_server`, but the server is built from the config value
/// with no ggrt.conf: changes stay in memory.
pub async fn start_test_server_in_memory(config: BgpConfig) -> TestServer {
    start_test_server_with(config, false, None).await
}

/// Like `start_test_server`, with krib, which installs BGP's best routes in
/// `kernel` with kernel metric 20.
pub async fn start_test_server_with_krib(config: BgpConfig, kernel: MemoryKernel) -> TestServer {
    start_test_server_with_installs(config, kernel, false).await
}

/// Like `start_test_server_with_krib`. With `retain_fib`, the routes stay in
/// `kernel` when the server stops.
pub async fn start_test_server_with_installs(
    config: BgpConfig,
    kernel: MemoryKernel,
    retain_fib: bool,
) -> TestServer {
    let route_install = RouteInstall::On {
        metric: 20,
        retain_fib,
        fib_sync_interval: None,
        source_addrs: SourceAddrs::default(),
    };
    start_test_server_with(config, true, Some((kernel, route_install))).await
}

async fn start_test_server_with(
    mut config: BgpConfig,
    with_file: bool,
    krib: Option<(MemoryKernel, RouteInstall)>,
) -> TestServer {
    init_test_logging();

    // Use fast connect retry for tests (default 30s is too slow).
    // If the caller explicitly set a value, preserve it.
    if config.connect_retry_secs == BgpConfig::default().connect_retry_secs {
        config.connect_retry_secs = 1;
    }

    let router_id = config.router_id;
    let asn = config.asn;

    // Parse IP from listen_addr (handles both "IP:port" and "[IPv6]:port")
    let bind_ip: std::net::IpAddr = if config.listen_addr.starts_with('[') {
        let end = config
            .listen_addr
            .find(']')
            .expect("IPv6 address missing ]");
        config.listen_addr[1..end]
            .parse()
            .expect("valid IPv6 address")
    } else {
        config
            .listen_addr
            .split(':')
            .next()
            .unwrap_or("127.0.0.1")
            .parse()
            .expect("valid IPv4 address")
    };

    let config_dir = TempDir::new().expect("create config tempdir");
    let socket = config_dir.path().join("ggbgpd.sock");
    let grpc_listener = bind_socket(&socket).expect("bind gRPC socket");
    grpc_listener.set_nonblocking(true).unwrap();
    let config_path = config_dir.path().join("ggrt.conf");
    // Each server gets its own runtime to simulate a separate process. Worker
    // count is capped because cargo runs tests in parallel and each test spins
    // up several servers -- the default (one worker per core, per runtime)
    // would land us with hundreds of threads fighting for the same CPUs.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let runtime_guard = runtime.enter();
    let mut server = if with_file {
        fs::write(&config_path, config.to_conf_str().unwrap()).expect("write initial ggrt.conf");
        BgpServer::new(config_path).expect("valid server config")
    } else {
        BgpServer::from_config(config).expect("valid server config")
    };
    drop(runtime_guard);
    // TestServer.config mirrors what the daemon actually loaded -- not the
    // pre-write input. They diverge whenever the grammar can't round-trip
    // a field; tests should see what the daemon sees.
    let loaded_config = server.config.clone();
    let bgp = server.handle();
    let grpc_service = BgpGrpcService::new(bgp.clone());

    let metrics = CaptureSink::new();
    server.telemetry.set_sink(Some(Arc::new(metrics.clone())));

    // Spawn BGP server, with krib on the same runtime
    runtime.spawn(async move {
        if let Some((kernel, route_install)) = krib {
            let krib = krib::start(kernel, route_install, server.telemetry.clone())
                .await
                .expect("start krib");
            server.set_krib(krib);
        }
        server.run().await
    });

    // Spawn gRPC server
    runtime.spawn(async move {
        let grpc_listener = UnixListener::from_std(grpc_listener).unwrap();
        tonic::transport::Server::builder()
            .add_service(BgpServiceServer::new(grpc_service))
            .serve_with_incoming(UnixListenerStream::new(grpc_listener))
            .await
            .unwrap();
    });

    // Retry connecting to gRPC server until it's ready
    let mut client = None;
    for _ in 0..50 {
        match BgpClient::connect_with_router_id(format!("unix:{}", socket.display()), router_id)
            .await
        {
            Ok(c) => {
                client = Some(c);
                break;
            }
            Err(_) => {
                sleep(Duration::from_millis(100)).await;
            }
        }
    }

    let client = client.expect("Failed to connect to gRPC server after retries");

    // Query actual BGP port from server
    let mut bgp_port = 0;
    for _ in 0..50 {
        match client.get_server_info().await {
            Ok(info) if info.listen_port > 0 => {
                bgp_port = info.listen_port;
                break;
            }
            _ => {
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
    assert!(bgp_port > 0, "Failed to get BGP port from server");

    TestServer {
        client,
        bgp,
        bgp_port,
        asn,
        addr: bind_ip,
        config: loaded_config,
        metrics,
        runtime: Some(runtime),
        config_dir,
    }
}

/// Insert a passive peer at the given address into the BgpConfig before
/// starting the test server. Uses defaults for everything else; for tests
/// that need extra fields (GR, LLGR, port, ...), build the PeerConfig
/// inline and call `config.insert_peer(...)` directly.
pub fn add_passive_peer(config: &mut BgpConfig, addr: &str) {
    config
        .insert_peer(ggrt::conf::bgp::PeerConfig {
            addr: Some(addr.parse().unwrap()),
            passive_mode: true,
            ..Default::default()
        })
        .unwrap();
}

/// Setup a test server with a passive peer configured (no connection yet).
///
/// Use when you need custom handshake behavior (e.g., partial handshake for OpenConfirm tests).
pub async fn setup_server_with_passive_peer() -> TestServer {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    add_passive_peer(&mut config, "127.0.0.1");
    let server = start_test_server(config).await;
    // FakePeer will be eBGP (ASN 65002): apply accept-all policies
    apply_import_accept_all(&server, "127.0.0.1").await;
    apply_export_accept_all(&server, "127.0.0.1").await;
    server
}

/// The server's routes as sorted prefixes, without BGP-LS ones.
pub async fn route_prefixes(server: &TestServer) -> Vec<String> {
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    let mut prefixes: Vec<String> = routes
        .into_iter()
        .filter_map(|route| match route.key {
            Some(route::Key::Prefix(prefix)) => Some(prefix),
            _ => None,
        })
        .collect();
    prefixes.sort();
    prefixes
}

/// Polls until each server's full RIB matches the expected routes exactly
pub async fn poll_rib(expectations: &[(&TestServer, Vec<Route>)]) {
    poll_rib_with_timeout(expectations, Duration::from_secs(10)).await;
}

/// Polls until each server's RIB matches expected routes using ADD-PATH comparison.
/// Uses ExpectPathId::Distinct to assert multiple paths per prefix with distinct path_ids.
pub async fn poll_rib_addpath(expectations: &[(&TestServer, Vec<Route>)]) {
    poll_until(
        || async {
            for (server, expected_routes) in expectations {
                let Ok(routes) = server
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                else {
                    return false;
                };
                if !routes_match(&routes, expected_routes, ExpectPathId::Distinct) {
                    return false;
                }
            }
            true
        },
        "Timeout waiting for ADD-PATH routes to propagate",
    )
    .await;
}

/// Polls until each server's full RIB matches exactly, with custom timeout
pub async fn poll_rib_with_timeout(expectations: &[(&TestServer, Vec<Route>)], timeout: Duration) {
    poll_until_with_timeout(
        || async {
            for (server, expected_routes) in expectations {
                let Ok(routes) = server
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                else {
                    return false;
                };

                if !routes_match(&routes, expected_routes, ExpectPathId::Present) {
                    return false;
                }
            }
            true
        },
        "Timeout waiting for routes to propagate",
        timeout,
    )
    .await;
}

/// Polls until a specific route exists in a server's RIB, then asserts path attributes
/// Check if a prefix exists in a server's RIB.
pub async fn has_route(server: &TestServer, prefix: &str) -> bool {
    server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .is_ok_and(|routes| routes.iter().any(|r| route_has_prefix(r, prefix)))
}

/// Check if a server's adj-rib-out toward a peer contains a specific prefix.
pub async fn has_adj_out_route(server: &TestServer, peer: &TestServer, prefix: &str) -> bool {
    server
        .client
        .list_routes(ListRoutesRequest {
            rib_type: Some(RibType::AdjOut as i32),
            peer_addr: Some(peer.addr.to_string()),
            ..Default::default()
        })
        .await
        .is_ok_and(|routes| routes.iter().any(|r| route_has_prefix(r, prefix)))
}

pub async fn poll_route_exists(server: &TestServer, expected: Route) {
    poll_until(
        || async {
            let Ok(routes) = server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
            else {
                return false;
            };
            let actual: Vec<Route> = routes
                .into_iter()
                .filter(|r| r.key == expected.key)
                .collect();
            routes_match(
                &actual,
                std::slice::from_ref(&expected),
                ExpectPathId::Present,
            )
        },
        &format!(
            "Timeout waiting for route {:?} on server {}",
            expected.key, server.addr
        ),
    )
    .await;
}

/// Expected peer statistics for polling. None means don't check that field.
/// Uses `==` for exact match, `>=` for `min_*` fields.
#[derive(Default, Clone, Copy)]
pub struct ExpectedStats {
    pub open_sent: Option<u64>,
    pub open_received: Option<u64>,
    pub update_sent: Option<u64>,
    pub update_received: Option<u64>,
    pub notification_sent: Option<u64>,
    pub notification_received: Option<u64>,
    pub min_update_sent: Option<u64>,
    pub min_update_received: Option<u64>,
    pub min_keepalive_sent: Option<u64>,
    pub min_keepalive_received: Option<u64>,
    pub min_notification_sent: Option<u64>,
    pub min_notification_received: Option<u64>,
}

impl ExpectedStats {
    pub fn is_met_by(&self, s: &PeerStatistics) -> bool {
        self.open_sent.is_none_or(|e| s.open_sent == e)
            && self.open_received.is_none_or(|e| s.open_received == e)
            && self.update_sent.is_none_or(|e| s.update_sent == e)
            && self.update_received.is_none_or(|e| s.update_received == e)
            && self
                .notification_sent
                .is_none_or(|e| s.notification_sent == e)
            && self
                .notification_received
                .is_none_or(|e| s.notification_received == e)
            && self.min_update_sent.is_none_or(|e| s.update_sent >= e)
            && self
                .min_update_received
                .is_none_or(|e| s.update_received >= e)
            && self
                .min_keepalive_sent
                .is_none_or(|e| s.keepalive_sent >= e)
            && self
                .min_keepalive_received
                .is_none_or(|e| s.keepalive_received >= e)
            && self
                .min_notification_sent
                .is_none_or(|e| s.notification_sent >= e)
            && self
                .min_notification_received
                .is_none_or(|e| s.notification_received >= e)
    }
}

/// Poll until peer statistics meet expected thresholds.
pub async fn poll_peer_stats(server: &TestServer, peer_addr: &str, expected: ExpectedStats) {
    poll_until(
        || async {
            let Ok((_, stats)) = server.client.get_peer(peer_addr.to_string()).await else {
                eprintln!("poll_peer_stats: get_peer failed");
                return false;
            };
            let Some(s) = stats else {
                eprintln!("poll_peer_stats: stats is None");
                return false;
            };
            if !expected.is_met_by(&s) {
                eprintln!(
                    "poll_peer_stats: notification_sent={} (expecting >= {:?})",
                    s.notification_sent, expected.min_notification_sent
                );
                return false;
            }
            true
        },
        "Timeout waiting for peer statistics",
    )
    .await;
}

/// Wait for routes and peer stats to converge.
pub async fn wait_convergence(
    route_expectations: &[(&TestServer, Vec<Route>)],
    stats_expectations: &[(&TestServer, &TestServer, ExpectedStats)],
) {
    poll_until(
        || async {
            for (server, expected_routes) in route_expectations {
                let Ok(routes) = server
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                else {
                    return false;
                };
                if !routes_match(&routes, expected_routes, ExpectPathId::Present) {
                    return false;
                }
            }
            for (server, peer, expected) in stats_expectations {
                let Ok((_, stats)) = server.client.get_peer(peer.addr.to_string()).await else {
                    return false;
                };
                let Some(s) = stats else {
                    return false;
                };
                if !expected.is_met_by(&s) {
                    return false;
                }
            }
            true
        },
        "Timeout waiting for route convergence",
    )
    .await;
}

/// Polls for route withdrawal from multiple servers
///
/// # Arguments
/// * `servers` - Slice of TestServer instances to check
pub async fn poll_route_withdrawal(servers: &[&TestServer]) {
    poll_until(
        || async {
            for server in servers.iter() {
                let Ok(routes) = server
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                else {
                    return false;
                };
                if !routes.is_empty() {
                    return false;
                }
            }
            true
        },
        "Timeout waiting for route withdrawal",
    )
    .await;
}

/// Generic polling helper that retries until a condition is met
///
/// # Arguments
/// * `check` - Async function that returns true when condition is met
/// * `timeout_message` - Message to display if timeout occurs
/// * `timeout` - Maximum time to wait before panicking
pub async fn poll_until_with_timeout<F, Fut>(check: F, timeout_message: &str, timeout: Duration)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if check().await {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }

    panic!("{}", timeout_message);
}

/// Wait until the server emitted a metric matching name + dims with the
/// given context fields. Passes if any record matches. A test can emit the
/// same metric more than once, e.g. NotificationSentCount for a collision
/// Cease during peering and again for the Cease the test checks.
pub async fn assert_metric(
    server: &TestServer,
    name: &str,
    dimensions: &[(&str, &str)],
    context: &[(&str, &str)],
) {
    let matches = || {
        server.metrics.find(name, dimensions).iter().any(|record| {
            context.iter().all(|(key, expected)| {
                record
                    .context
                    .iter()
                    .any(|(rkey, rvalue)| rkey == key && rvalue == expected)
            })
        })
    };
    poll_until(
        || async { matches() },
        &format!(
            "{} metric with dims {:?} and context {:?} not emitted",
            name, dimensions, context
        ),
    )
    .await;
}

/// Generic polling helper that retries until a condition is met (default 60s timeout).
/// Generous because the FreeBSD VM in CI runs slower than dev machines. Tests
/// that need a tighter bound (timer correctness, etc.) should call
/// `poll_until_with_timeout` directly.
pub async fn poll_until<F, Fut>(check: F, timeout_message: &str)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    poll_until_with_timeout(check, timeout_message, Duration::from_secs(60)).await;
}

/// Poll to verify a condition stays true for a duration.
/// Panics immediately if condition becomes false.
pub async fn poll_while<F, Fut>(check: F, duration: Duration, fail_message: &str)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    while start.elapsed() < duration {
        assert!(check().await, "{}", fail_message);
        sleep(Duration::from_millis(100)).await;
    }
}

/// Wait until condition becomes true, then verify it stays stable for a duration.
/// Combines poll_until + poll_while to prevent race conditions.
pub async fn poll_until_stable<F, Fut>(check: F, stable_duration: Duration, fail_message: &str)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    poll_until(&check, fail_message).await;
    poll_while(check, stable_duration, fail_message).await;
}

/// Parameters for announcing a route.
///
/// ```
/// // IP route
/// announce_route(server, RouteParams::Ip(Box::new(IpRouteParams {
///     prefix: "10.0.0.0/24".to_string(),
///     next_hop: "192.168.1.1".to_string(),
///     ..Default::default()
/// }))).await;
///
/// // BGP-LS route
/// announce_route(server, RouteParams::Ls(LsRouteParams {
///     nlri: Some(nlri),
///     attribute: Some(attr),
///     ..Default::default()
/// })).await;
/// ```
pub enum RouteParams {
    Ip(Box<IpRouteParams>),
    Ls(Box<LsRouteParams>),
}

#[derive(Default)]
pub struct IpRouteParams {
    pub prefix: String,
    pub next_hop: String,
    pub origin: Option<Origin>,
    pub as_path: Vec<AsPathSegment>,
    pub local_pref: Option<u32>,
    pub med: Option<u32>,
    pub atomic_aggregate: bool,
    pub communities: Vec<u32>,
    pub extended_communities: Vec<u64>,
    pub large_communities: Vec<ggrt::bgp::wire::msg_update_types::LargeCommunity>,
    pub originator_id: Option<String>,
    pub cluster_list: Vec<String>,
}

#[derive(Default)]
pub struct LsRouteParams {
    pub nlri: Option<LsNlri>,
    pub attribute: Option<LsAttribute>,
    pub next_hop: Option<String>,
}

pub async fn announce_route(server: &TestServer, params: RouteParams) {
    let request = match params {
        RouteParams::Ip(ip) => AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: ip.prefix,
                next_hop: ip.next_hop,
                origin: ip.origin.unwrap_or(Origin::Igp) as i32,
                as_path: ip.as_path,
                local_pref: ip.local_pref,
                med: ip.med,
                atomic_aggregate: ip.atomic_aggregate,
                communities: ip.communities,
                extended_communities: ip
                    .extended_communities
                    .iter()
                    .map(|ec| u64_to_proto_extcomm(*ec))
                    .collect(),
                large_communities: ip
                    .large_communities
                    .iter()
                    .map(internal_to_proto_large_comm)
                    .collect(),
                originator_id: ip.originator_id,
                cluster_list: ip.cluster_list,
            }))),
        },
        RouteParams::Ls(ls) => AddRouteRequest {
            route: Some(add_route_request::Route::Ls(Box::new(AddLsRouteRequest {
                nlri: ls.nlri,
                attribute: ls.attribute,
                next_hop: ls.next_hop,
            }))),
        },
    };
    server.client.add_route(request).await.unwrap();
}

/// Announce route from source and verify it propagates to destinations
///
/// Reduces boilerplate for route propagation tests by handling the announce + verify pattern.
/// Supports both single and multiple destinations.
///
/// # Arguments
/// * `source` - Server that announces the route
/// * `dests` - Slice of servers that should receive the route
/// * `announce_params` - RouteParams for announcement (prefix, next_hop, communities, etc.)
/// * `expected_path` - Expected PathParams after propagation (caller sets ALL fields)
///
/// # Examples
/// ```
/// // eBGP: next_hop rewritten, AS prepended, local_pref set
/// announce_and_verify_route(
///     &mut s1,
///     &[&s2],
///     RouteParams::Ip(Box::new(IpRouteParams { prefix: "10.0.0.0/24".to_string(), next_hop: "192.168.1.1".to_string(), ..Default::default() })),
///     PathParams {
///         as_path: vec![as_sequence(vec![65001])],
///         next_hop: s1.addr.to_string(),
///         peer_addr: s1.addr.to_string(),
///         local_pref: Some(100),
///         origin: Some(Origin::Igp),
///         ..Default::default()
///     }
/// ).await;
///
/// // iBGP: next_hop preserved, no AS prepend
/// announce_and_verify_route(
///     &mut s1,
///     &[&s2],
///     RouteParams::Ip(Box::new(IpRouteParams { prefix: "10.0.0.0/24".to_string(), next_hop: "192.168.1.1".to_string(), ..Default::default() })),
///     PathParams {
///         as_path: vec![],
///         next_hop: "192.168.1.1".to_string(),
///         peer_addr: s1.addr.to_string(),
///         local_pref: Some(100),
///         origin: Some(Origin::Igp),
///         ..Default::default()
///     }
/// ).await;
///
/// // Multiple destinations with same expected path
/// announce_and_verify_route(
///     &mut s1,
///     &[&s2, &s3, &s4],
///     RouteParams::Ip(Box::new(IpRouteParams { prefix: "10.1.0.0/24".to_string(), ..Default::default() })),
///     PathParams {
///         as_path: vec![as_sequence(vec![65001])],
///         next_hop: s1.addr.to_string(),
///         peer_addr: s1.addr.to_string(),
///         local_pref: Some(100),
///         origin: Some(Origin::Igp),
///         ..Default::default()
///     }
/// ).await;
/// ```
pub async fn announce_and_verify_route(
    source: &TestServer,
    dests: &[&TestServer],
    announce_params: RouteParams,
    expected_path: PathParams,
) {
    let key = match &announce_params {
        RouteParams::Ip(ip) => route::Key::Prefix(ip.prefix.clone()),
        RouteParams::Ls(ls) => {
            route::Key::LsNlri(Box::new(ls.nlri.clone().expect("ls_nlri required")))
        }
    };
    announce_route(source, announce_params).await;

    let mut expectations = Vec::new();
    for dest in dests {
        expectations.push((
            *dest,
            vec![Route {
                paths: vec![build_path(expected_path.clone())],
                key: Some(key.clone()),
            }],
        ));
    }

    poll_rib(&expectations).await;
}

/// Helper to check if server has expected peers (returns bool, suitable for poll_until)
pub async fn verify_peers(server: &TestServer, mut expected_peers: Vec<Peer>) -> bool {
    let Ok(mut peers) = server.client.get_peers().await else {
        return false;
    };

    // Sort both by address for consistent comparison
    peers.sort_by(|a, b| a.addr.cmp(&b.addr));
    expected_peers.sort_by(|a, b| a.addr.cmp(&b.addr));

    if peers.len() != expected_peers.len() {
        eprintln!(
            "verify_peers: count mismatch: actual={} expected={}",
            peers.len(),
            expected_peers.len()
        );
        return false;
    }

    for (i, (actual, expected)) in peers.iter().zip(expected_peers.iter()).enumerate() {
        if actual.addr != expected.addr
            || actual.asn != expected.asn
            || actual.state != expected.state
            || actual.admin_state != expected.admin_state
        {
            eprintln!(
                "verify_peers mismatch at peer {}:\n  actual:   addr={} asn={} state={} admin={}\n  expected: addr={} asn={} state={} admin={}",
                i, actual.addr, actual.asn, actual.state, actual.admin_state,
                expected.addr, expected.asn, expected.state, expected.admin_state,
            );
            return false;
        }
    }

    true
}

/// Poll until server has expected peers
pub async fn poll_peers(server: &TestServer, expected_peers: Vec<Peer>) {
    poll_until(
        || async { verify_peers(server, expected_peers.clone()).await },
        "Timeout waiting for peers to match expected state",
    )
    .await;
}

pub async fn poll_peers_with_timeout(
    server: &TestServer,
    expected_peers: Vec<Peer>,
    timeout: Duration,
) {
    poll_until_with_timeout(
        || async { verify_peers(server, expected_peers.clone()).await },
        "Timeout waiting for peers to match expected state",
        timeout,
    )
    .await;
}

/// Wait for a specific peer address to reach Established on a server.
pub async fn poll_peer_established(server: &TestServer, peer_addr: &str) {
    let addr = peer_addr.to_string();
    poll_until(
        || async {
            server.client.get_peers().await.is_ok_and(|peers| {
                peers
                    .iter()
                    .any(|p| p.addr == addr && p.state == BgpState::Established as i32)
            })
        },
        &format!("Timeout waiting for peer {addr} to establish"),
    )
    .await;
}

/// Wait for a specific peer to leave Established state.
pub async fn poll_peer_not_established(server: &TestServer, peer_addr: &str) {
    let addr = peer_addr.to_string();
    poll_until(
        || async {
            server.client.get_peers().await.is_ok_and(|peers| {
                peers
                    .iter()
                    .any(|p| p.addr == addr && p.state != BgpState::Established as i32)
            })
        },
        &format!("Timeout waiting for peer {addr} to leave Established"),
    )
    .await;
}

/// Verify server info matches expected values
pub async fn verify_server_info(
    server: &TestServer,
    expected_addr: Ipv4Addr,
    expected_port: u16,
    expected_num_routes: u64,
) {
    let info = server
        .client
        .get_server_info()
        .await
        .expect("Failed to get server info");

    assert_eq!(info.listen_addr, expected_addr, "listen_addr mismatch");
    assert_eq!(info.listen_port, expected_port, "listen_port mismatch");
    assert_eq!(info.num_routes, expected_num_routes, "num_routes mismatch");
    assert_eq!(info.num_paths, expected_num_routes, "num_paths mismatch");
}

/// Wait until the server's single peer reaches the given FSM state.
pub async fn poll_peer_state(server: &TestServer, state: BgpState) {
    poll_until(
        || async {
            server
                .client
                .get_peers()
                .await
                .is_ok_and(|peers| peers.len() == 1 && peers[0].state == state as i32)
        },
        &format!("Timeout waiting for peer state {:?}", state),
    )
    .await;
}

/// Create an export policy that rejects matching prefixes and accepts the rest,
/// then assign it to the given peer.
pub async fn apply_export_prefix_reject_policy(
    server: &TestServer,
    peer_addr: &str,
    policy_name: &str,
    prefixes: Vec<(&str, Option<&str>)>,
) {
    server
        .client
        .add_defined_set(
            DefinedSetConfig {
                set_type: "prefix-set".to_string(),
                name: policy_name.to_string(),
                config: Some(defined_set_config::Config::PrefixSet(PrefixSetData {
                    prefixes: prefixes
                        .into_iter()
                        .map(|(prefix, range)| PrefixMatch {
                            prefix: prefix.to_string(),
                            masklength_range: range.map(|s| s.to_string()),
                        })
                        .collect(),
                })),
            },
            false,
        )
        .await
        .unwrap();

    server
        .client
        .add_policy(
            policy_name.to_string(),
            vec![
                StatementConfig {
                    conditions: Some(ConditionsConfig {
                        match_prefix_set: Some(ggrt::bgp::grpc::proto::MatchSetRef {
                            set_name: policy_name.to_string(),
                            match_option: "any".to_string(),
                        }),
                        ..Default::default()
                    }),
                    actions: Some(ActionsConfig {
                        reject: Some(true),
                        ..Default::default()
                    }),
                },
                StatementConfig {
                    conditions: None,
                    actions: Some(ActionsConfig {
                        accept: Some(true),
                        ..Default::default()
                    }),
                },
            ],
            None,
        )
        .await
        .unwrap();

    apply_policy_to_common_families(server, peer_addr, "export", policy_name).await;
}

/// Create an export policy that rejects routes sourced from a specific neighbor and accepts
/// the rest, then assign it to the given peer.
pub async fn apply_export_neighbor_reject_policy(
    server: &TestServer,
    peer_addr: &str,
    policy_name: &str,
    reject_neighbor: &str,
) {
    server
        .client
        .add_policy(
            policy_name.to_string(),
            vec![
                StatementConfig {
                    conditions: Some(ConditionsConfig {
                        neighbor: Some(reject_neighbor.to_string()),
                        ..Default::default()
                    }),
                    actions: Some(ActionsConfig {
                        reject: Some(true),
                        ..Default::default()
                    }),
                },
                StatementConfig {
                    conditions: None,
                    actions: Some(ActionsConfig {
                        accept: Some(true),
                        ..Default::default()
                    }),
                },
            ],
            None,
        )
        .await
        .unwrap();

    apply_policy_to_common_families(server, peer_addr, "export", policy_name).await;
}

/// Write a key to a temporary file for TCP MD5 authentication tests
pub fn write_key_file(suffix: &str, key: &[u8]) -> String {
    use std::io::Write;
    let path = format!("/tmp/bgpgg-test-md5-{}.key", suffix);
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(key).unwrap();
    path
}

/// Apply accept-all import policy on a server for a specific peer.
/// Needed for eBGP peers since RFC 8212 defaults to reject-all.
pub async fn apply_import_accept_all(server: &TestServer, peer_addr: &str) {
    let _ = server
        .client
        .add_policy(
            "permit-all".to_string(),
            vec![StatementConfig {
                conditions: None,
                actions: Some(ActionsConfig {
                    accept: Some(true),
                    ..Default::default()
                }),
            }],
            None,
        )
        .await;
    apply_policy_to_common_families(server, peer_addr, "import", "permit-all").await;
}

/// Apply accept-all export policy on a server for a specific peer.
/// Needed for eBGP peers since RFC 8212 defaults to reject-all.
pub async fn apply_export_accept_all(server: &TestServer, peer_addr: &str) {
    let _ = server
        .client
        .add_policy(
            "permit-all".to_string(),
            vec![StatementConfig {
                conditions: None,
                actions: Some(ActionsConfig {
                    accept: Some(true),
                    ..Default::default()
                }),
            }],
            None,
        )
        .await;
    apply_policy_to_common_families(server, peer_addr, "export", "permit-all").await;
}

/// Apply accept-all import and export on a server for a specific peer address.
pub async fn apply_permit_all(server: &TestServer, peer_addr: &str) {
    apply_import_accept_all(server, peer_addr).await;
    apply_export_accept_all(server, peer_addr).await;
}

/// Apply accept-all import and export policies on both sides of a peering.
pub async fn apply_permit_all_routes(server1: &TestServer, server2: &TestServer) {
    apply_permit_all(server1, &server2.addr.to_string()).await;
    apply_permit_all(server2, &server1.addr.to_string()).await;
}

/// Attach `policy_name` to whichever of the peer's IPv4-unicast,
/// IPv6-unicast and BGP-LS families it has, in `direction`.
pub async fn apply_policy_to_common_families(
    server: &TestServer,
    peer_addr: &str,
    direction: &str,
    policy_name: &str,
) {
    use ggrt::conf::bgp::{Afi, Safi};
    for (afi, safi) in [
        (Afi::Ipv4 as u32, Safi::Unicast as u32),
        (Afi::Ipv6 as u32, Safi::Unicast as u32),
        (Afi::LinkState as u32, Safi::LinkState as u32),
    ] {
        let result = server
            .client
            .set_policy_assignment(
                peer_addr.to_string(),
                afi,
                safi,
                direction.to_string(),
                vec![policy_name.to_string()],
            )
            .await;
        // Skip families the peer doesn't have.
        if let Err(status) = result {
            assert!(
                status.message().contains("not configured for peer"),
                "set_policy_assignment: {}",
                status.message()
            );
        }
    }
}
