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

//! BGP: `Server::start(config)` runs a BGP speaker on the caller's tokio
//! runtime and returns a handle to manage it. The handle, its configs and the
//! types in its signatures are re-exported here.

pub mod bmp;
pub mod grpc;
pub mod log;
pub mod metrics;
pub mod peer;
pub mod policy;
pub mod rpki;
pub mod server;
pub mod table;
pub mod wire;

pub use crate::conf::bgp::{
    ActionsConfig, AfiSafiConfig, BgpConfig as Config, ConditionsConfig, DefinedSetConfig,
    PeerAddr, PeerConfig, RpkiCacheConfig, StatementConfig,
};
pub use peer::{BgpState, PeerStatistics};
pub use policy::set::DefinedSetType;
pub use policy::PolicyResult;
pub use rpki::manager::RpkiCacheState;
pub use rpki::vrp::{RpkiValidation, Vrp};
pub use server::ops_mgmt::PolicyInfoResponse;
pub use server::{
    AdminState, ConfigChange, ConfigSnapshot, Error, GetPeerResponse, GetPeersResponse,
    PolicyDirection, ResetType, Server, ServerInfo, Table,
};
pub use table::{rank_paths, AcceptedPath, Path, PathAttrs, Route, RouteKey, RouteSource};
pub use wire::comm_large::LargeCommunity;
pub use wire::ls_attr::LsAttr;
pub use wire::ls_nlri::LsNlri;
pub use wire::mp::{Afi, AfiSafi, Safi};
pub use wire::msg_update::{
    Aggregator, AsPathSegment, AsPathSegmentType, NextHopAddr, Origin, PathAttribute,
};
pub use wire::tunnel::{Tunnel, TunnelEncap, TunnelEndpoint};

#[cfg(test)]
pub(crate) mod test_helpers {
    use crate::bgp::table::path_id::PathIdAllocator;
    use crate::bgp::table::{Path, PathAttrs, RouteSource};
    use crate::bgp::wire::msg_update::{AsPathSegment, AsPathSegmentType, NextHopAddr, Origin};
    use crate::bgp::wire::msg_update_types::PathId;
    use crate::conf::bgp::Asn;
    use crate::net::{IpNetwork, Ipv4Net};
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};
    use thin_vec::{thin_vec, ThinVec};
    use tracing::level_filters::LevelFilter;
    use tracing::subscriber::with_default;
    use tracing_subscriber::FmtSubscriber;

    /// Sequential path ID allocator for tests. Starts at 1, increments.
    /// Tracks freed IDs so tests can assert free() was called.
    pub struct FakeAllocator {
        next: u32,
        pub freed: Vec<PathId>,
    }

    impl FakeAllocator {
        pub fn new() -> Self {
            Self {
                next: 1,
                freed: Vec::new(),
            }
        }
    }

    impl PathIdAllocator for FakeAllocator {
        fn alloc(&mut self) -> PathId {
            let id = PathId::from(self.next);
            self.next += 1;
            id
        }
        fn free(&mut self, id: PathId) {
            self.freed.push(id);
        }
        fn free_all(&mut self, ids: Vec<PathId>) {
            self.freed.extend(&ids);
        }
    }

    /// An eBGP peer's route source, single-hop.
    pub fn ebgp_source(peer_ip: IpAddr, bgp_id: Ipv4Addr) -> RouteSource {
        RouteSource::Ebgp {
            peer_ip,
            bgp_id,
            multihop: false,
        }
    }

    /// An iBGP peer's route source, multihop and not an RR client.
    pub fn ibgp_source(peer_ip: IpAddr, bgp_id: Ipv4Addr) -> RouteSource {
        RouteSource::Ibgp {
            peer_ip,
            bgp_id,
            rr_client: false,
            multihop: true,
        }
    }

    pub fn create_test_path(peer_ip: IpAddr, bgp_id: Ipv4Addr) -> Arc<Path> {
        Arc::new(Path::new(PathAttrs {
            origin: Origin::IGP,
            as_path: thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(100).unwrap(), Asn::new(200).unwrap()],
            }],
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            source: ebgp_source(peer_ip, bgp_id),
            local_pref: Some(100),
            med: Some(0),
            atomic_aggregate: false,
            aggregator: None,
            communities: ThinVec::new(),
            extended_communities: ThinVec::new(),
            large_communities: ThinVec::new(),
            unknown_attrs: ThinVec::new(),
            originator_id: None,
            cluster_list: ThinVec::new(),
            ls_attr: None,
            tunnel_encap: None,
            partial_attrs: ThinVec::new(),
        }))
    }

    pub fn create_test_path_with(
        peer_ip: IpAddr,
        bgp_id: Ipv4Addr,
        f: impl FnOnce(&mut Path),
    ) -> Arc<Path> {
        let mut path = Path::new(PathAttrs {
            origin: Origin::IGP,
            as_path: thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(100).unwrap(), Asn::new(200).unwrap()],
            }],
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            source: ebgp_source(peer_ip, bgp_id),
            local_pref: Some(100),
            med: Some(0),
            atomic_aggregate: false,
            aggregator: None,
            communities: ThinVec::new(),
            extended_communities: ThinVec::new(),
            large_communities: ThinVec::new(),
            unknown_attrs: ThinVec::new(),
            originator_id: None,
            cluster_list: ThinVec::new(),
            ls_attr: None,
            tunnel_encap: None,
            partial_attrs: ThinVec::new(),
        });
        f(&mut path);
        Arc::new(path)
    }

    pub fn create_test_prefix() -> IpNetwork {
        IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        })
    }

    pub fn create_test_prefix_n(i: u8) -> IpNetwork {
        IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, i, 0),
            prefix_length: 24,
        })
    }

    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl io::Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Run `f` on this thread and return what it logged at INFO or above
    /// (the daemon's default log level).
    pub fn info_logs<R>(f: impl FnOnce() -> R) -> (R, String) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer_buf = Arc::clone(&buf);
        let collector = FmtSubscriber::builder()
            .with_max_level(LevelFilter::INFO)
            .with_ansi(false)
            .with_writer(move || LogBuf(Arc::clone(&writer_buf)))
            .finish();
        let result = with_default(collector, f);
        let logs = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
        (result, logs)
    }
}
