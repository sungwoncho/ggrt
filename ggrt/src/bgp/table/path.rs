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

use crate::bgp::rpki::vrp::RpkiValidation;
use crate::bgp::table::types::RouteSource;
use crate::bgp::table::{Intern, InternTable, Interned};
use crate::bgp::wire::comm::{Community, LLGR_STALE};
use crate::bgp::wire::ls_attr::LsAttr;
use crate::bgp::wire::merge_as_paths;
use crate::bgp::wire::mp::AfiSafi;
use crate::bgp::wire::msg::AfiSafiMask;
use crate::bgp::wire::msg_update::{
    Aggregator, AsPathSegment, AsPathSegmentType, NextHopAddr, NlriField, Origin, PathAttribute,
    UpdateMessage,
};
use crate::bgp::wire::msg_update_types::PathId;
use crate::bgp::wire::msg_update_types::{AsPath, LargeCommunity};
use crate::bgp::wire::tunnel::{Tunnel, TunnelEncap};
use crate::conf::bgp::Asn;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use thin_vec::ThinVec;

/// LOCAL_PREF for routes that carry none.
pub const DEFAULT_LOCAL_PREF: u32 = 100;

/// BGP path attributes - all BGP protocol attributes for a path.
/// Compiler-checked equality (no manual PartialEq needed).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathAttrs {
    pub origin: Origin,
    pub as_path: ThinVec<AsPathSegment>,
    pub next_hop: NextHopAddr,
    pub source: RouteSource,
    pub local_pref: Option<u32>,
    pub med: Option<u32>,
    pub atomic_aggregate: bool,
    pub aggregator: Option<Aggregator>,
    pub communities: ThinVec<Community>,
    pub extended_communities: ThinVec<u64>,
    pub large_communities: ThinVec<LargeCommunity>,
    pub unknown_attrs: ThinVec<PathAttribute>,
    /// RFC 4456: ORIGINATOR_ID attribute for route reflector loop prevention
    pub originator_id: Option<std::net::Ipv4Addr>,
    /// RFC 4456: CLUSTER_LIST attribute for route reflector loop prevention
    pub cluster_list: ThinVec<std::net::Ipv4Addr>,
    /// RFC 9552: BGP-LS Attribute (type 29) carrying link-state properties
    pub ls_attr: Option<Box<LsAttr>>,
    /// RFC 9012: Tunnel Encapsulation attribute (type 23)
    pub tunnel_encap: Option<Arc<TunnelEncap>>,
    /// RFC 4271 Section 5: type codes of recognized optional transitive
    /// attributes received with Partial set.
    pub partial_attrs: ThinVec<u8>,
}

impl Intern for PathAttrs {
    fn table() -> &'static InternTable<Self> {
        static TABLE: LazyLock<InternTable<PathAttrs>> = LazyLock::new(InternTable::default);
        &TABLE
    }
}

impl PathAttrs {
    /// Attributes for a locally originated route: origin IGP, empty AS path,
    /// no optional attributes. Set more fields with struct update syntax.
    pub fn local(nh: NextHopAddr) -> Self {
        PathAttrs {
            origin: Origin::IGP,
            as_path: ThinVec::new(),
            next_hop: nh,
            source: RouteSource::Local,
            local_pref: None,
            med: None,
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
        }
    }
}

/// Represents a BGP path with allocation metadata and attributes.
/// Production code should compare .attrs (not full path) to avoid unnecessary churn.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq))]
pub struct Path {
    /// None = not allocated (adj-rib-in), Some(id) = loc-rib allocated by PathIdAllocator
    pub local_path_id: Option<PathId>,
    /// Path ID received from peer (None = no ADD-PATH negotiated)
    pub remote_path_id: Option<PathId>,
    /// BGP path attributes. Change them with update_attrs().
    pub attrs: Interned<PathAttrs>,
    /// Stale in Adj-RIB-In (RFC 4724, RFC 7313) until the peer sends the path again.
    pub stale: bool,
    /// RFC 6811: RPKI origin validation state (local metadata, never serialized)
    pub rpki_state: RpkiValidation,
}

impl Path {
    /// Path with `attrs`, no path IDs, not stale and RPKI NotFound.
    pub fn new(attrs: PathAttrs) -> Self {
        Path {
            local_path_id: None,
            remote_path_id: None,
            attrs: attrs.into(),
            stale: false,
            rpki_state: RpkiValidation::NotFound,
        }
    }

    pub fn with_local_path_id(mut self, local_path_id: Option<PathId>) -> Self {
        self.local_path_id = local_path_id;
        self
    }

    pub fn with_remote_path_id(mut self, remote_path_id: Option<PathId>) -> Self {
        self.remote_path_id = remote_path_id;
        self
    }

    pub fn with_rpki_state(mut self, rpki_state: RpkiValidation) -> Self {
        self.rpki_state = rpki_state;
        self
    }

    pub fn set_attrs(&mut self, attrs: PathAttrs) {
        self.attrs = attrs.into();
    }

    /// Copy the attributes, apply `update`, and set the result.
    pub fn update_attrs(&mut self, update: impl FnOnce(&mut PathAttrs)) {
        let mut attrs = PathAttrs::clone(&self.attrs);
        update(&mut attrs);
        self.set_attrs(attrs);
    }

    // Accessor methods that delegate to attrs - keeps existing code working
    pub fn origin(&self) -> Origin {
        self.attrs.origin
    }

    pub fn as_path(&self) -> &[AsPathSegment] {
        &self.attrs.as_path
    }

    pub fn nh(&self) -> &NextHopAddr {
        &self.attrs.next_hop
    }

    pub fn source(&self) -> RouteSource {
        self.attrs.source
    }

    pub fn is_from_peer(&self, peer_ip: IpAddr) -> bool {
        self.attrs.source.peer_ip() == Some(peer_ip)
    }

    pub fn local_pref(&self) -> Option<u32> {
        self.attrs.local_pref
    }

    pub fn med(&self) -> Option<u32> {
        self.attrs.med
    }

    pub fn atomic_aggregate(&self) -> bool {
        self.attrs.atomic_aggregate
    }

    pub fn aggregator(&self) -> Option<Aggregator> {
        self.attrs.aggregator.clone()
    }

    pub fn comms(&self) -> &[Community] {
        &self.attrs.communities
    }

    pub fn ext_comms(&self) -> &[u64] {
        &self.attrs.extended_communities
    }

    pub fn large_comms(&self) -> &[LargeCommunity] {
        &self.attrs.large_communities
    }

    pub fn unknown_attrs(&self) -> &[PathAttribute] {
        &self.attrs.unknown_attrs
    }

    pub fn originator_id(&self) -> Option<std::net::Ipv4Addr> {
        self.attrs.originator_id
    }

    pub fn cluster_list(&self) -> &[std::net::Ipv4Addr] {
        &self.attrs.cluster_list
    }

    /// Returns the local path ID if ADD-PATH is enabled for this AFI/SAFI
    pub fn path_id_for(&self, add_path: &AfiSafiMask, afi_safi: &AfiSafi) -> Option<PathId> {
        if add_path.contains(afi_safi) {
            self.local_path_id
        } else {
            None
        }
    }

    /// Same peer address and same remote path ID (ADD-PATH identity).
    /// The peer's BGP ID can differ between its sessions.
    pub fn matches_remote(&self, other: &Path) -> bool {
        self.attrs.source.peer_ip() == other.attrs.source.peer_ip()
            && self.remote_path_id == other.remote_path_id
    }
}

impl Path {
    /// Path for the routes in `field` of an UPDATE. Returns None if required
    /// attributes are missing.
    pub fn from_update_msg(
        update_msg: &UpdateMessage,
        field: NlriField,
        source: RouteSource,
        peer_supports_4byte_asn: bool,
    ) -> Option<Self> {
        let nh = match field {
            NlriField::Classic => update_msg.nh_attr()?,
            NlriField::MpReach => update_msg.mp_reach_nh()?,
        };
        let origin = update_msg.origin()?;
        let as_path_segments = update_msg.as_path()?;

        let as_path =
            Self::merge_as4_path_if_needed(update_msg, as_path_segments, peer_supports_4byte_asn);
        let aggregator = Self::get_aggregator(update_msg, peer_supports_4byte_asn);

        Some(Path::new(PathAttrs {
            origin,
            as_path: as_path.into(),
            next_hop: nh,
            source,
            local_pref: update_msg.local_pref(),
            med: update_msg.med(),
            atomic_aggregate: update_msg.atomic_aggregate(),
            aggregator,
            communities: update_msg.comms().unwrap_or_default().into(),
            extended_communities: update_msg.ext_comms().unwrap_or_default().into(),
            large_communities: update_msg.large_comms().unwrap_or_default().into(),
            unknown_attrs: update_msg.unknown_attrs().into(),
            originator_id: update_msg.originator_id(),
            cluster_list: update_msg.cluster_list().unwrap_or_default().into(),
            ls_attr: update_msg.ls_attr().map(Box::new),
            tunnel_encap: update_msg.tunnel_encap().map(Arc::new),
            partial_attrs: update_msg.partial_attrs().into(),
        }))
    }

    /// RFC 6793: Merge AS4_PATH into AS_PATH if peer is an OLD speaker
    /// AS4_PATH/AS4_AGGREGATOR MUST NOT be sent between NEW speakers
    fn merge_as4_path_if_needed(
        update_msg: &UpdateMessage,
        as_path_segments: Vec<AsPathSegment>,
        peer_supports_4byte_asn: bool,
    ) -> Vec<AsPathSegment> {
        // NEW speakers never send AS4_PATH - use AS_PATH directly
        if peer_supports_4byte_asn {
            return as_path_segments;
        }

        // RFC 6793 Section 4.2.3: Check AGGREGATOR to decide whether to merge AS4_PATH
        // If AGGREGATOR.asn != AS_TRANS, ignore AS4_PATH (OLD speaker aggregated or stale)
        // If AGGREGATOR.asn == AS_TRANS, merge AS4_PATH (NEW speaker with 4-byte ASN aggregated)
        if let Some(aggregator) = update_msg.aggregator() {
            if !aggregator.asn.is_as_trans() {
                return as_path_segments;
            }
        }

        // Merge AS4_PATH if present
        if let Some(as4_path_segs) = update_msg.as4_path() {
            merge_as_paths(
                &AsPath {
                    segments: as_path_segments,
                },
                &AsPath {
                    segments: as4_path_segs,
                },
            )
            .segments
        } else {
            as_path_segments
        }
    }

    /// RFC 6793: Get AGGREGATOR, merging AS4_AGGREGATOR if needed
    fn get_aggregator(
        update_msg: &UpdateMessage,
        peer_supports_4byte_asn: bool,
    ) -> Option<Aggregator> {
        // NEW speaker - use AGGREGATOR directly
        if peer_supports_4byte_asn {
            return update_msg.aggregator();
        }

        // OLD speaker sent AGGREGATOR - check if we should use AS4_AGGREGATOR
        if let Some(agg) = update_msg.aggregator() {
            if agg.asn.is_as_trans() {
                // AS_TRANS in AGGREGATOR - prefer AS4_AGGREGATOR if present
                update_msg.as4_aggregator().or(Some(agg))
            } else {
                // Real 2-byte ASN or stale AS4_AGGREGATOR
                Some(agg)
            }
        } else {
            None
        }
    }

    /// Calculate AS_PATH length for best path selection per RFC 4271
    /// AS_SEQUENCE counts each ASN, AS_SET counts as 1 regardless of size
    /// Confederation segments are not counted per RFC 5065
    fn as_path_length(&self) -> usize {
        self.as_path()
            .iter()
            .map(|segment| match segment.segment_type {
                AsPathSegmentType::AsSequence => segment.asn_list.len(),
                AsPathSegmentType::AsSet => 1,
                AsPathSegmentType::AsConfedSequence | AsPathSegmentType::AsConfedSet => 0,
            })
            .sum()
    }

    /// Determine neighboring AS per RFC 4271 Section 9.1.2.2(c)
    /// Returns the first AS in the AS_PATH if present, None for locally originated routes
    fn neighboring_as(&self) -> Option<Asn> {
        // Find first AS_SEQUENCE segment and return its first ASN
        for segment in self.as_path() {
            if segment.segment_type == AsPathSegmentType::AsSequence && !segment.asn_list.is_empty()
            {
                return Some(segment.asn_list[0]);
            }
        }
        // Empty AS_PATH or no AS_SEQUENCE (locally originated or aggregated routes)
        None
    }

    /// The endpoint addresses of the path's tunnels.
    pub fn tunnel_endpoints(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.attrs
            .tunnel_encap
            .iter()
            .flat_map(|encap| encap.tunnels.iter().filter_map(Tunnel::endpoint_addr))
    }

    /// Extract origin AS from AS_PATH (RFC 6811 Section 2).
    /// Returns None for empty AS_PATH (caller should use local AS).
    /// Returns Some(0) for AS_SET/confederation final segment (cannot match any VRP).
    pub fn origin_as(&self) -> Option<u32> {
        let last = self.as_path().last()?;
        match last.segment_type {
            AsPathSegmentType::AsSequence => last.asn_list.last().map(|asn| asn.get()),
            _ => Some(0),
        }
    }
}

/// A path in the Loc-RIB.
#[derive(Debug, Clone)]
pub struct AcceptedPath {
    pub path: Arc<Path>,
    /// IGP metric of the next hop (RFC 4271 Section 9.1.2.2 (e)).
    pub igp_metric: u32,
}

impl AcceptedPath {
    /// Compare two paths per RFC 4271 Section 9.1.2.2. Greater means self is
    /// better. Not a total order across neighbor ASes: use rank_paths.
    fn best_path_cmp(&self, other: &Self) -> Ordering {
        // RFC 9494: LLGR_STALE routes are least preferred
        let self_llgr = self.path.attrs.communities.contains(&LLGR_STALE);
        let other_llgr = other.path.attrs.communities.contains(&LLGR_STALE);
        if self_llgr != other_llgr {
            return if other_llgr {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }

        // RFC 4271 Section 9.1.1: Prefer the highest LOCAL_PREF
        let self_local_pref = self.path.local_pref().unwrap_or(DEFAULT_LOCAL_PREF);
        let other_local_pref = other.path.local_pref().unwrap_or(DEFAULT_LOCAL_PREF);
        match self_local_pref.cmp(&other_local_pref) {
            Ordering::Greater => return Ordering::Greater,
            Ordering::Less => return Ordering::Less,
            Ordering::Equal => {}
        }

        // RFC 4271 Section 9.1.2.2 (a): Prefer the shortest AS_PATH. An AS_SET counts as 1
        match other.path.as_path_length().cmp(&self.path.as_path_length()) {
            Ordering::Greater => return Ordering::Greater,
            Ordering::Less => return Ordering::Less,
            Ordering::Equal => {}
        }

        // RFC 4271 Section 9.1.2.2 (b): Prefer the lowest ORIGIN (IGP < EGP < INCOMPLETE)
        let self_origin = self.path.origin() as u8;
        let other_origin = other.path.origin() as u8;
        match other_origin.cmp(&self_origin) {
            Ordering::Greater => return Ordering::Greater,
            Ordering::Less => return Ordering::Less,
            Ordering::Equal => {}
        }

        // RFC 4271 Section 9.1.2.2 (c): Prefer the lowest MED, only between routes
        // from the same neighboring AS
        let self_neighbor = self.path.neighboring_as();
        let other_neighbor = other.path.neighboring_as();
        if self_neighbor == other_neighbor {
            let self_med = self.path.med().unwrap_or(0);
            let other_med = other.path.med().unwrap_or(0);
            match other_med.cmp(&self_med) {
                Ordering::Greater => return Ordering::Greater,
                Ordering::Less => return Ordering::Less,
                Ordering::Equal => {}
            }
        }

        // RFC 4271 Section 9.1.2.2 (d): Prefer eBGP over iBGP routes
        match (&self.path.source(), &other.path.source()) {
            (RouteSource::Ebgp { .. }, RouteSource::Ibgp { .. }) => return Ordering::Greater,
            (RouteSource::Ibgp { .. }, RouteSource::Ebgp { .. }) => return Ordering::Less,
            // Local routes are considered better than any BGP-learned route
            (RouteSource::Local, RouteSource::Ebgp { .. } | RouteSource::Ibgp { .. }) => {
                return Ordering::Greater
            }
            (RouteSource::Ebgp { .. } | RouteSource::Ibgp { .. }, RouteSource::Local) => {
                return Ordering::Less
            }
            _ => {}
        }

        // RFC 4271 Section 9.1.2.2 (e): Prefer the lowest IGP metric to the next hop
        match other.igp_metric.cmp(&self.igp_metric) {
            Ordering::Greater => return Ordering::Greater,
            Ordering::Less => return Ordering::Less,
            Ordering::Equal => {}
        }

        // RFC 4271 Section 9.1.2.2 (f): Prefer the lowest BGP Identifier. A route's
        // ORIGINATOR_ID, if any, is its BGP Identifier (RFC 4456 Section 9)
        if let (
            RouteSource::Ibgp {
                bgp_id: self_bgp_id,
                ..
            },
            RouteSource::Ibgp {
                bgp_id: other_bgp_id,
                ..
            },
        ) = (&self.path.source(), &other.path.source())
        {
            let self_id = self.path.originator_id().unwrap_or(*self_bgp_id);
            let other_id = other.path.originator_id().unwrap_or(*other_bgp_id);
            match other_id.cmp(&self_id) {
                Ordering::Greater => return Ordering::Greater,
                Ordering::Less => return Ordering::Less,
                Ordering::Equal => {}
            }
        }

        // RFC 4456 Section 9: Prefer the shorter CLUSTER_LIST, between steps (f) and (g)
        match other
            .path
            .cluster_list()
            .len()
            .cmp(&self.path.cluster_list().len())
        {
            Ordering::Greater => return Ordering::Greater,
            Ordering::Less => return Ordering::Less,
            Ordering::Equal => {}
        }

        // RFC 4271 Section 9.1.2.2 (f) for eBGP routes. iBGP routes with the same
        // ORIGINATOR_ID fall back to the peer's BGP Identifier
        let self_source = self.path.source();
        let other_source = other.path.source();
        match other_source.bgp_id().cmp(&self_source.bgp_id()) {
            Ordering::Greater => return Ordering::Greater,
            Ordering::Less => return Ordering::Less,
            Ordering::Equal => {}
        }

        // RFC 4271 Section 9.1.2.2 (g): Prefer the lowest peer address
        other_source.peer_ip().cmp(&self_source.peer_ip())
    }
}

/// Order paths best first per RFC 4271 Section 9.1.2.2. MED only compares
/// paths from the same neighbor AS, so we sort each neighbor AS's paths, then
/// merge them by repeatedly taking the best head.
pub fn rank_paths(paths: &mut Vec<AcceptedPath>) {
    let mut group_of: HashMap<Option<Asn>, usize> = HashMap::new();
    let mut groups: Vec<Group> = Vec::new();
    for path in paths.drain(..) {
        let idx = *group_of
            .entry(path.path.neighboring_as())
            .or_insert_with(|| {
                groups.push(Group(Vec::new()));
                groups.len() - 1
            });
        groups[idx].0.push(path);
    }
    // Worst first, so each group's best path is at the end.
    for group in &mut groups {
        group.0.sort_by(|worse, better| worse.best_path_cmp(better));
    }
    let mut heap = BinaryHeap::from(groups);
    while let Some(mut group) = heap.pop() {
        if let Some(path) = group.0.pop() {
            paths.push(path);
        }
        if !group.0.is_empty() {
            heap.push(group);
        }
    }
}

/// Paths of one neighbor AS, worst first. Orders by best path.
struct Group(Vec<AcceptedPath>);

impl Ord for Group {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.0.last(), other.0.last()) {
            (Some(mine), Some(theirs)) => mine.best_path_cmp(theirs),
            _ => Ordering::Equal,
        }
    }
}

impl PartialOrd for Group {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Group {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Group {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::{ebgp_source, ibgp_source};
    use crate::bgp::wire::DEFAULT_FORMAT;
    use crate::net::IpNetwork;
    use std::net::{IpAddr, Ipv4Addr};
    use thin_vec::thin_vec;

    fn test_ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    fn test_bgp_id(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(1, 1, 1, last)
    }

    fn accepted(path: Path, igp_metric: u32) -> AcceptedPath {
        AcceptedPath {
            path: Arc::new(path),
            igp_metric,
        }
    }

    impl Path {
        /// Compares the paths as if their next hops had the same IGP metric.
        fn best_path_cmp(&self, other: &Self) -> Ordering {
            accepted(self.clone(), 0).best_path_cmp(&accepted(other.clone(), 0))
        }
    }

    fn make_base_path() -> Path {
        Path::new(PathAttrs {
            origin: Origin::IGP,
            as_path: thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65001).unwrap()],
            }],
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
            source: ebgp_source(test_ip(1), test_bgp_id(1)),
            local_pref: Some(100),
            med: None,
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
        })
    }

    #[test]
    fn test_rank_paths() {
        // (name, paths as (bgp_id, neighbor_as, med, local_pref), expected bgp_ids)
        let tests = [
            (
                "MED within neighbor AS, then BGP ID across",
                vec![(3, 100, 10, 100), (1, 100, 20, 100), (2, 200, 0, 100)],
                vec![2, 3, 1],
            ),
            (
                "MED not compared across neighbor ASes",
                vec![(1, 100, 100, 100), (2, 200, 0, 100)],
                vec![1, 2],
            ),
            (
                "LOCAL_PREF before MED",
                vec![(1, 100, 10, 100), (2, 100, 50, 200)],
                vec![2, 1],
            ),
            (
                "each neighbor AS ranked by MED",
                vec![
                    (1, 100, 30, 100),
                    (2, 200, 20, 100),
                    (3, 100, 10, 100),
                    (4, 200, 5, 100),
                ],
                vec![3, 1, 4, 2],
            ),
            ("no paths", vec![], vec![]),
        ];

        for (name, specs, expected) in tests {
            let paths: Vec<AcceptedPath> = specs
                .into_iter()
                .map(|(bgp_id, asn, med, local_pref)| {
                    let mut path = make_base_path();
                    path.update_attrs(|attrs| {
                        attrs.source = ebgp_source(test_ip(bgp_id), test_bgp_id(bgp_id));
                        attrs.as_path[0].asn_list = vec![Asn::new(asn).unwrap()];
                        attrs.med = Some(med);
                        attrs.local_pref = Some(local_pref);
                    });
                    accepted(path, 0)
                })
                .collect();
            let mut reversed = paths.clone();
            reversed.reverse();
            for mut input in [paths, reversed] {
                rank_paths(&mut input);
                let ranked: Vec<u8> = input
                    .iter()
                    .filter_map(|accepted| match accepted.path.source() {
                        RouteSource::Ebgp { bgp_id, .. } => Some(bgp_id.octets()[3]),
                        _ => None,
                    })
                    .collect();
                assert_eq!(ranked, expected, "test case: {name}");
            }
        }
    }

    #[test]
    fn test_igp_metric_ordering() {
        let ebgp = || ebgp_source(test_ip(1), test_bgp_id(1));
        let ibgp = |last| ibgp_source(test_ip(last), test_bgp_id(last));
        // (name, source and IGP metric of each path, expected)
        let tests = [
            (
                "lower metric before lower BGP ID",
                (ibgp(2), 10),
                (ibgp(1), 20),
                Ordering::Greater,
            ),
            (
                "same metric: lower BGP ID",
                (ibgp(2), 10),
                (ibgp(1), 10),
                Ordering::Less,
            ),
            (
                "eBGP before lower metric",
                (ebgp(), 20),
                (ibgp(2), 10),
                Ordering::Greater,
            ),
        ];
        for (name, first, second, expected) in tests {
            let [first, second] = [first, second].map(|(source, igp_metric)| {
                let mut path = make_base_path();
                path.update_attrs(|attrs| attrs.source = source);
                accepted(path, igp_metric)
            });
            assert_eq!(first.best_path_cmp(&second), expected, "{}", name);
            assert_eq!(second.best_path_cmp(&first), expected.reverse(), "{}", name);
        }
    }

    #[test]
    fn test_llgr_stale_ordering() {
        // (name, communities1, local_pref1, communities2, local_pref2, expected)
        let tests = [
            (
                "non-stale preferred over stale",
                vec![],
                100,
                vec![LLGR_STALE],
                100,
                Ordering::Greater,
            ),
            (
                "stale loses to non-stale",
                vec![LLGR_STALE],
                100,
                vec![],
                100,
                Ordering::Less,
            ),
            (
                "both stale falls through to next tiebreaker",
                vec![LLGR_STALE],
                200,
                vec![LLGR_STALE],
                100,
                Ordering::Greater,
            ),
        ];

        for (name, comms1, lp1, comms2, lp2, expected) in tests {
            let mut path1 = make_base_path();
            let mut path2 = make_base_path();
            path1.update_attrs(|attrs1| {
                attrs1.communities = comms1.into();
                attrs1.local_pref = Some(lp1);
            });
            path2.update_attrs(|attrs2| {
                attrs2.communities = comms2.into();
                attrs2.local_pref = Some(lp2);
            });
            assert_eq!(path1.best_path_cmp(&path2), expected, "test case: {}", name);
        }
    }

    #[test]
    fn test_local_pref_ordering() {
        let mut path1 = make_base_path();
        let mut path2 = make_base_path();
        path1.update_attrs(|attrs| attrs.local_pref = Some(200));
        path2.update_attrs(|attrs| attrs.local_pref = Some(100));

        assert_eq!(path1.best_path_cmp(&path2), Ordering::Greater);
    }

    #[test]
    fn test_as_path_length_ordering() {
        let mut path1 = make_base_path();
        let mut path2 = make_base_path();
        path1.update_attrs(|attrs| {
            attrs.as_path = thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65001).unwrap()],
            }]
        });
        path2.update_attrs(|attrs| {
            attrs.as_path = thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65001).unwrap(), Asn::new(65002).unwrap()],
            }]
        });

        assert_eq!(path1.best_path_cmp(&path2), Ordering::Greater);
    }

    #[test]
    fn test_as_set_length_ordering() {
        let mut path1 = make_base_path();
        let mut path2 = make_base_path();
        // path1: AS_SET with 3 ASNs (counts as length 1)
        path1.update_attrs(|attrs| {
            attrs.as_path = thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSet,
                asn_list: vec![
                    Asn::new(65001).unwrap(),
                    Asn::new(65002).unwrap(),
                    Asn::new(65003).unwrap()
                ],
            }]
        });
        // path2: AS_SEQUENCE with 2 ASNs (counts as length 2)
        path2.update_attrs(|attrs| {
            attrs.as_path = thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65001).unwrap(), Asn::new(65002).unwrap()],
            }]
        });

        // path1 (AS_SET, length=1) should be preferred over path2 (AS_SEQUENCE, length=2)
        assert_eq!(path1.best_path_cmp(&path2), Ordering::Greater);
    }

    #[test]
    fn test_origin_ordering() {
        let mut path1 = make_base_path();
        let mut path2 = make_base_path();
        path1.update_attrs(|attrs| attrs.origin = Origin::IGP);
        path2.update_attrs(|attrs| attrs.origin = Origin::INCOMPLETE);

        assert_eq!(path1.best_path_cmp(&path2), Ordering::Greater);
    }

    #[test]
    fn test_med_ordering() {
        let mut path1 = make_base_path();
        let mut path2 = make_base_path();
        path1.update_attrs(|attrs| attrs.med = Some(50));
        path2.update_attrs(|attrs| attrs.med = Some(100));

        assert_eq!(path1.best_path_cmp(&path2), Ordering::Greater);
    }

    #[test]
    fn test_med_missing_treated_as_zero() {
        let mut path1 = make_base_path();
        let mut path2 = make_base_path();
        path1.update_attrs(|attrs| attrs.med = None); // treated as 0
        path2.update_attrs(|attrs| attrs.med = Some(100));

        // path1 (MED=0) should be preferred over path2 (MED=100)
        assert_eq!(path1.best_path_cmp(&path2), Ordering::Greater);
    }

    #[test]
    fn test_local_vs_ebgp_ordering() {
        let mut path1 = make_base_path();
        let mut path2 = make_base_path();
        path1.update_attrs(|attrs| attrs.source = RouteSource::Local);
        path2.update_attrs(|attrs| attrs.source = ebgp_source(test_ip(1), test_bgp_id(1)));

        assert_eq!(path1.best_path_cmp(&path2), Ordering::Greater);
    }

    #[test]
    fn test_local_vs_ibgp_ordering() {
        let mut path1 = make_base_path();
        let mut path2 = make_base_path();
        path1.update_attrs(|attrs| attrs.source = RouteSource::Local);
        path2.update_attrs(|attrs| attrs.source = ibgp_source(test_ip(1), test_bgp_id(1)));

        assert_eq!(path1.best_path_cmp(&path2), Ordering::Greater);
    }

    #[test]
    fn test_ebgp_vs_ibgp_ordering() {
        let mut path1 = make_base_path();
        let mut path2 = make_base_path();
        path1.update_attrs(|attrs| attrs.source = ebgp_source(test_ip(1), test_bgp_id(1)));
        path2.update_attrs(|attrs| attrs.source = ibgp_source(test_ip(2), test_bgp_id(2)));

        assert_eq!(path1.best_path_cmp(&path2), Ordering::Greater);
    }

    #[test]
    fn test_peer_tiebreakers() {
        // (name, source of the better path, source of the other path)
        let tests = [
            (
                "eBGP: lower BGP ID wins over lower peer address",
                ebgp_source(test_ip(2), test_bgp_id(1)),
                ebgp_source(test_ip(1), test_bgp_id(2)),
            ),
            (
                "eBGP: same BGP ID, lower peer address wins",
                ebgp_source(test_ip(1), test_bgp_id(1)),
                ebgp_source(test_ip(2), test_bgp_id(1)),
            ),
            (
                "iBGP: same BGP ID, lower peer address wins",
                ibgp_source(test_ip(1), test_bgp_id(1)),
                ibgp_source(test_ip(2), test_bgp_id(1)),
            ),
        ];

        for (name, better, worse) in tests {
            let [better, worse] = [better, worse].map(|source| {
                let mut path = make_base_path();
                path.update_attrs(|attrs| attrs.source = source);
                path
            });
            assert_eq!(better.best_path_cmp(&worse), Ordering::Greater, "{name}");
            assert_eq!(worse.best_path_cmp(&better), Ordering::Less, "{name}");
        }
    }

    #[test]
    fn test_route_reflector_tiebreakers() {
        // (name, path1, path2 as (peer_bgp_id, originator_id, cluster_list_len), expected)
        let tests = [
            (
                "lower ORIGINATOR_ID wins over lower peer BGP ID",
                (10, Some(1), 0),
                (1, Some(2), 0),
                Ordering::Greater,
            ),
            (
                "no ORIGINATOR_ID falls back to peer BGP ID",
                (1, None, 0),
                (2, None, 0),
                Ordering::Greater,
            ),
            (
                "shorter CLUSTER_LIST wins over lower peer BGP ID",
                (2, Some(5), 1),
                (1, Some(5), 2),
                Ordering::Greater,
            ),
            (
                "ORIGINATOR_ID compared before CLUSTER_LIST length",
                (1, Some(1), 2),
                (2, Some(9), 1),
                Ordering::Greater,
            ),
        ];

        for (name, spec1, spec2, expected) in tests {
            let [path1, path2] = [spec1, spec2].map(|(bgp_id, originator_id, cluster_len)| {
                let mut path = make_base_path();
                path.update_attrs(|attrs| {
                    attrs.source = ibgp_source(test_ip(bgp_id), test_bgp_id(bgp_id));
                    attrs.originator_id = originator_id.map(test_bgp_id);
                    attrs.cluster_list = (0..cluster_len).map(|i| test_bgp_id(100 + i)).collect();
                });
                path
            });
            assert_eq!(path1.best_path_cmp(&path2), expected, "test case: {name}");
        }
    }

    #[test]
    fn test_from_update_msg() {
        let source = ebgp_source(test_ip(1), test_bgp_id(1));

        // Valid UPDATE with all required attrs
        let path = Path::new(PathAttrs {
            origin: Origin::IGP,
            as_path: thin_vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![Asn::new(65001).unwrap()],
            }],
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            source: RouteSource::Local,
            local_pref: Some(100),
            med: Some(50),
            atomic_aggregate: true,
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
        let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let update = UpdateMessage::new(&path, vec![prefix], DEFAULT_FORMAT);
        let path = Path::from_update_msg(&update, NlriField::Classic, source, false);
        assert!(path.is_some());
        let path = path.unwrap();
        assert_eq!(path.origin(), Origin::IGP);
        assert_eq!(path.nh(), &NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(path.local_pref(), Some(100));
        assert_eq!(path.med(), Some(50));
        assert!(path.atomic_aggregate());

        // Missing required attrs -> None
        let empty_update = UpdateMessage::new_withdraw(vec![], DEFAULT_FORMAT);
        assert!(Path::from_update_msg(&empty_update, NlriField::Classic, source, false).is_none());
    }

    #[test]
    fn test_neighboring_as() {
        let tests = [
            (
                "AS_SEQUENCE with multiple ASNs",
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(65001).unwrap(), Asn::new(65002).unwrap()],
                }],
                Some(65001),
            ),
            ("empty AS_PATH", vec![], None),
            (
                "AS_SET then AS_SEQUENCE",
                vec![
                    AsPathSegment {
                        segment_type: AsPathSegmentType::AsSet,
                        asn_list: vec![Asn::new(65001).unwrap(), Asn::new(65002).unwrap()],
                    },
                    AsPathSegment {
                        segment_type: AsPathSegmentType::AsSequence,
                        asn_list: vec![Asn::new(65003).unwrap()],
                    },
                ],
                Some(65003),
            ),
        ];

        for (name, as_path, expected) in tests {
            let mut path = make_base_path();
            path.update_attrs(|attrs| attrs.as_path = as_path.into());
            assert_eq!(
                path.neighboring_as().map(Asn::get),
                expected,
                "test case: {}",
                name
            );
        }
    }

    #[test]
    fn test_med_comparison() {
        let tests = [
            (
                "same AS - lower MED wins",
                ebgp_source(test_ip(1), test_bgp_id(1)),
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(65001).unwrap()],
                }],
                Some(50),
                ebgp_source(test_ip(1), test_bgp_id(1)),
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(65001).unwrap()],
                }],
                Some(100),
                Ordering::Greater, // path1 wins due to lower MED
            ),
            (
                "different AS - MED not compared",
                ebgp_source(test_ip(1), test_bgp_id(1)),
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(65001).unwrap()],
                }],
                Some(100),
                ebgp_source(test_ip(1), test_bgp_id(1)),
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(65002).unwrap()],
                }],
                Some(10),
                Ordering::Equal, // MED skipped, both eBGP from same peer
            ),
            (
                "local routes - MED compared",
                RouteSource::Local,
                vec![],
                Some(50),
                RouteSource::Local,
                vec![],
                Some(100),
                Ordering::Greater, // path1 wins due to lower MED
            ),
            (
                "local vs external - MED not compared",
                RouteSource::Local,
                vec![],
                Some(100),
                ebgp_source(test_ip(1), test_bgp_id(1)),
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(65001).unwrap()],
                }],
                Some(10),
                Ordering::Greater, // path1 wins at step 5 (Local > eBGP)
            ),
        ];

        for (name, src1, as_path1, med1, src2, as_path2, med2, expected) in tests {
            let mut path1 = make_base_path();
            path1.update_attrs(|attrs1| {
                attrs1.source = src1;
                attrs1.as_path = as_path1.into();
                attrs1.med = med1;
            });

            let mut path2 = make_base_path();
            path2.update_attrs(|attrs2| {
                attrs2.source = src2;
                attrs2.as_path = as_path2.into();
                attrs2.med = med2;
            });

            assert_eq!(path1.best_path_cmp(&path2), expected, "test case: {}", name);
        }
    }

    #[test]
    fn test_matches_remote() {
        let path1 = make_base_path();
        let mut path2 = make_base_path();

        // Same source, same remote_path_id (both None) -> matches
        assert!(path1.matches_remote(&path2));

        // Different source -> no match
        path2.update_attrs(|attrs| attrs.source = ebgp_source(test_ip(2), test_bgp_id(2)));
        assert!(!path1.matches_remote(&path2));

        // Same peer with another BGP ID -> matches
        path2.update_attrs(|attrs| attrs.source = ebgp_source(test_ip(1), test_bgp_id(2)));
        assert!(path1.matches_remote(&path2));

        // Local route -> no match
        path2.update_attrs(|attrs| attrs.source = RouteSource::Local);
        assert!(!path1.matches_remote(&path2));

        // Same source, different remote_path_id -> no match
        path2.update_attrs(|attrs| attrs.source = path1.attrs.source);
        path2.remote_path_id = Some(PathId::from(1));
        assert!(!path1.matches_remote(&path2));

        // Both have same remote_path_id -> matches
        let mut path3 = make_base_path();
        path3.remote_path_id = Some(PathId::from(5));
        let mut path4 = make_base_path();
        path4.remote_path_id = Some(PathId::from(5));
        assert!(path3.matches_remote(&path4));

        // Same remote_path_id, different source -> no match
        path4.update_attrs(|attrs| attrs.source = ebgp_source(test_ip(2), test_bgp_id(2)));
        assert!(!path3.matches_remote(&path4));
    }

    #[test]
    fn test_origin_as() {
        let tests = [
            (
                "normal AS_SEQUENCE with two ASNs",
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(65001).unwrap(), Asn::new(65002).unwrap()],
                }],
                Some(65002),
            ),
            (
                "single AS in AS_SEQUENCE",
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![Asn::new(65001).unwrap()],
                }],
                Some(65001),
            ),
            ("empty AS_PATH", vec![], None),
            (
                "AS_SET as final segment",
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSet,
                    asn_list: vec![Asn::new(65001).unwrap(), Asn::new(65002).unwrap()],
                }],
                Some(0),
            ),
            (
                "AS_CONFED_SEQUENCE as final segment",
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsConfedSequence,
                    asn_list: vec![Asn::new(65001).unwrap()],
                }],
                Some(0),
            ),
            (
                "AS_SEQUENCE then AS_SET - last segment is AS_SET",
                vec![
                    AsPathSegment {
                        segment_type: AsPathSegmentType::AsSequence,
                        asn_list: vec![Asn::new(65001).unwrap()],
                    },
                    AsPathSegment {
                        segment_type: AsPathSegmentType::AsSet,
                        asn_list: vec![Asn::new(65002).unwrap()],
                    },
                ],
                Some(0),
            ),
            (
                "AS_SET then AS_SEQUENCE - last segment is AS_SEQUENCE",
                vec![
                    AsPathSegment {
                        segment_type: AsPathSegmentType::AsSet,
                        asn_list: vec![Asn::new(65001).unwrap()],
                    },
                    AsPathSegment {
                        segment_type: AsPathSegmentType::AsSequence,
                        asn_list: vec![Asn::new(65002).unwrap(), Asn::new(65003).unwrap()],
                    },
                ],
                Some(65003),
            ),
        ];

        for (name, as_path, expected) in tests {
            let mut path = make_base_path();
            path.update_attrs(|attrs| attrs.as_path = as_path.into());
            assert_eq!(path.origin_as(), expected, "test case: {}", name);
        }
    }

    #[test]
    fn test_is_from_peer() {
        let path = make_base_path(); // source peer_ip = test_ip(1)
        assert!(path.is_from_peer(test_ip(1)));
        assert!(!path.is_from_peer(test_ip(2)));
    }
}
