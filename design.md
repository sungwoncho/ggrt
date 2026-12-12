# Tunnel Encapsulation design

Design for the Tunnel Encapsulation epic (#329, RFC 9012). It lands on the
`bgptunattr` branch one PR at a time. Remove this file when the epic merges
into master, and move anything that should last into
`docs/content/architecture.md`.

`docs/content/tunnel-encapsulation.md` and the pages it links describe the
end state for users. The RFC is RFC 9012,
https://www.rfc-editor.org/rfc/rfc9012.

## Problem

- Today attribute 23 is an unknown optional transitive attribute
  (`PathAttrValue::Unknown`). We pass it to every peer, eBGP included.
  Section 11 says a speaker that understands it must filter it on eBGP by
  default.
- Nothing validates it (Section 13), shows it, or lets policy set it.
- Best path ignores it. Section 7.1 says a route with no feasible tunnel
  is unresolvable.
- The Color, Encapsulation and Router's MAC extended communities parse and
  print (`wire/ext_community.rs`) but nothing acts on them.

## Decisions

- Families: IPv4 and IPv6 unicast. On other families (BGP-LS) we decode
  the attribute but don't validate it or use it, and pass it on unchanged.
- Received attributes go back out byte for byte. Every sub-TLV keeps its
  raw value; the decoded form is a view of it.
- Tunnels with a bad egress endpoint are removed on receipt, before the
  path enters Adj-RIB-In. Everything else is kept and only marked.
- One per-peer pair of settings, `accept-tunnel-encap` and
  `send-tunnel-encap`, covers both the attribute and the Encapsulation
  extended community. Default off for eBGP, on for iBGP.
- An Encapsulation extended community counts as a barebones tunnel
  (Section 4.1) everywhere: policy matches, ggsh, feasibility.
- Without a RIB we don't forward, so the attribute doesn't affect best
  path. With a RIB, the FIB says which tunnel types it builds; a route
  whose tunnels are all infeasible is unresolvable.
- No forwarding into tunnels in this epic.

## Wire type

New file `wire/tunnel_encap.rs`.

```rust
pub struct TunnelEncap {
    pub tunnels: Vec<Tunnel>,
    /// Partial flag as received. RFC 4271 Section 5: never cleared.
    pub partial: bool,
    /// Tunnels removed by validation. Not encoded.
    pub removed: u16,
}

pub struct Tunnel {
    pub tunnel_type: TunnelType,   // u16 newtype, consts VXLAN, GRE, ...
    sub_tlvs: Vec<SubTlv>,         // in received order
    state: TunnelState,            // set by validation, not encoded
}

pub struct SubTlv {
    code: u8,
    raw: Vec<u8>,                  // value bytes, the source of truth
    value: SubTlvValue,            // decoded view of `raw`
}

pub enum SubTlvValue {
    Encapsulation(Encapsulation),  // 1, decoded by tunnel type
    ProtocolType(u16),             // 2
    Color(u32),                    // 4, 0x030b + flags + color
    EgressEndpoint(TunnelEndpoint),// 6, reserved bytes stay in raw
    Ds(u8),                        // 7
    UdpPort(u16),                  // 8
    EmbeddedLabel(u8),             // 9
    LabelStack(Vec<u32>),          // 10, label stack entries
    PrefixSid,                     // 11, kept raw: we have no Prefix-SID attribute
    Unrecognized,                  // unknown code, or a value that doesn't parse
}

pub enum Encapsulation {
    Vxlan { vni: Option<u32>, mac: Option<[u8; 6]> },  // V and M bits
    Nvgre { vni: Option<u32>, mac: Option<[u8; 6]> },
    L2tpv3 { session_id: u32, cookie: Vec<u8> },
    Gre { key: u32 },              // GRE and MPLS-in-GRE
}

pub enum TunnelEndpoint { NextHop, Addr(IpAddr), Other { afi: u16 } }
```

- `SubTlv` fields are private. Decoding builds both from the wire.
  Constructors (`SubTlv::color(10)`, `Tunnel::with_vni`, ...) encode the
  value into `raw`. Encoding always writes `raw`, so reserved bits, flags
  and unknown sub-TLVs go back out unchanged.
- Sub-TLV length is 1 octet for codes 0-127, 2 for 128-255 (Section 2).
- Decode errors: a TLV or sub-TLV length that overruns its container, a TLV
  whose last sub-TLV doesn't end at the TLV's end, or an attribute with no
  TLVs. These are `PathAttrError::TreatAsWithdraw` (#331 reports them,
  #332 tests each rule). A sub-TLV value that doesn't parse for its code
  (a Color of length 6) is not a decode error: it becomes `Unrecognized`.
- Library constructors: `Tunnel::new(TunnelType::VXLAN,
  TunnelEndpoint::Addr(..)).with_vni(100).with_color(10)`,
  `TunnelEncap::new(tunnels)`, `Tunnel::state()`.
- `TunnelType` names: the table in the user docs, `Display` and `FromStr`
  shared by config, gRPC and ggsh.
- Fuzz target `fuzz_targets/tunnel_encap.rs`: decode, then check that
  encoding gives back the input.

## Where it lives

- `attr_type_code::TUNNEL_ENCAPSULATION = 23` and
  `PathAttrValue::TunnelEncap(TunnelEncap)`. It leaves `unknown_attrs`.
- `PathAttrs::tunnel_encap: Option<Arc<TunnelEncap>>`. The paths built from
  one UPDATE share one `Arc`, like the rest of `PathAttrs`. We don't intern
  attributes elsewhere, so no interning here either. Policy that changes it
  makes a new `TunnelEncap`.
- Encoding: optional transitive, extended length when over 255 bytes,
  Partial as received. A tunnel attached by policy to a learned route sets
  Partial; on a route we originate it is clear (RFC 4271 Section 5).

## Validation (#332)

Runs once per received UPDATE, after decoding, only for unicast NLRI.
Sets each `Tunnel::state`:

| Case | State | Propagated |
|---|---|---|
| Known type, exactly one valid endpoint | `Usable` | yes |
| Unknown tunnel type | `UnknownType` | yes |
| Endpoint with an address family other than 0, 1, 2 | `UnknownEndpoint` | yes |
| No endpoint, two or more, wrong length, or special-purpose address | removed | no |

- Special-purpose: RFC 6890 blocks with Forwardable or Destination false.
  `tunnel-encap { allow-special-endpoints true }` turns this off. The
  table goes in `net` next to the other address checks.
- More than one endpoint removes the TLV. Section 13 says both "use the
  first of the once-only sub-TLVs" and "for these families a TLV without
  exactly one endpoint is malformed". The second is specific to unicast,
  so it wins for the endpoint. Other once-only sub-TLVs (Encapsulation,
  DS, UDP port, Embedded Label, Label Stack, Prefix-SID): use the first,
  keep all.
- Sub-TLVs that are malformed or meaningless for the type (UDP port on
  GRE, a Protocol Type on an X-in-Y tunnel naming something else, Embedded
  Label on unicast) are kept and marked ignored. `Tunnel::used_sub_tlvs()`
  returns only the ones that count.
- The UDP port 0, Protocol Type 0xFFFF and Embedded Label values other than
  1 and 2 are malformed (Sections 3.3.2, 3.4.1, 3.5): `Unrecognized`.
- Treat-as-withdraw when the attribute has no valid TLV. We read "valid"
  as "not removed": an attribute whose tunnels were all removed withdraws
  the route. A TLV of unknown type is valid (Section 13 says it must not
  make the attribute malformed). This is a choice the RFC leaves open;
  the other reading (drop the attribute, keep the route) is a one-line
  change.
- Transitive flag clear: treat-as-withdraw. The existing flag check
  already does this once 23 is a known attribute.
- The AS check of Section 3.1.1 is a MAY. Not done.
- Removed tunnels are counted in `TunnelEncap::removed` (not encoded), logged
  at debug, and shown by ggsh.
- BMP pre-policy Adj-RIB-In shows the attribute after removal. That matches
  what we store; note it in the BMP docs if it comes up.

## Scoping (#333)

- `PeerConfig::accept_tunnel_encap: Option<bool>` and
  `send_tunnel_encap: Option<bool>`. `None` means `false` for eBGP and
  `true` for iBGP. Resolved when the session type is known, like other
  eBGP/iBGP defaults.
- Incoming: the decoder skips type 23 when the session doesn't accept it
  (a flag in `MessageFormat`), so a filtered attribute is never parsed and
  can't cause treat-as-withdraw ("neither processed nor distributed").
  Encapsulation extended communities are dropped after decoding, before
  import policy.
- Outgoing: `build_export_attrs` drops `tunnel_encap` and Encapsulation
  extended communities after export policy, in `build_export_extended_communities`
  and a new `build_export_tunnel_encap`. The filter wins over policy.
- `rs-client` doesn't change the default: route server clients are eBGP.
  The current RS rule "preserve everything" must not bypass this filter.
- Color and Router's MAC extended communities are not filtered (Section 11
  names only the attribute and the Encapsulation community).
- gRPC `SessionConfig` gets both as optional bools; `Peer` gets the
  effective values for ggsh.
- Release note: attribute 23 is no longer sent to eBGP peers by default.

## gRPC and ggsh (#334)

```proto
message TunnelEncapAttribute {
    repeated Tunnel tunnels = 1;
    uint32 removed = 2;                 // tunnels dropped on receipt
    bool partial = 3;
}

message Tunnel {
    uint32 tunnel_type = 1;
    repeated TunnelSubTlv sub_tlvs = 2;
    TunnelState state = 3;              // USABLE, UNKNOWN_TYPE, UNKNOWN_ENDPOINT
    optional bool feasible = 4;         // set only with a RIB (#336)
}

message TunnelSubTlv {
    uint32 code = 1;
    bytes value = 2;                    // raw, always set on output
    bool ignored = 3;                   // kept but not used
    oneof decoded {
        TunnelEndpoint endpoint = 10;   // address string, empty = next hop
        TunnelEncapsulation encapsulation = 11;
        uint32 protocol_type = 12;
        uint32 color = 13;
        uint32 ds = 14;
        uint32 udp_port = 15;
        uint32 embedded_label = 16;
        MplsLabelStack label_stack = 17;
    }
}
```

- `Path.tunnel_encap = 20`, `AddIpRouteRequest.tunnel_encap = 13`.
- Input: if `decoded` is set it is encoded, else `code` and `value` are
  sent as given. A tunnel without an endpoint is rejected.
- ggsh: one `tunnel:` line per tunnel under the path, as in
  `docs/content/cli-reference.md`. Type by name, then endpoint, then the
  used sub-TLVs, `(ignored)` after ignored ones, `(unknown type, passed on)`,
  `(unusable)` when `feasible == false`. Encapsulation extended community
  prints `encap:<name>`.
- Peer detail prints `Tunnel Encap: accept in, send out` from the effective
  values.

## Policy and origination (#335)

- `tunnel-set <name> { tunnel <type> { ... } }` in `conf`: a nested block,
  lines as in `docs/content/policy.md`. Becomes a `DefinedSet::TunnelSet`
  holding a ready `Vec<Tunnel>`.
- Conditions: `TunnelEncap` (has any tunnel, attribute or community),
  `TunnelType(TunnelType)` (any kept tunnel, unknown types included),
  `TunnelColor(u32)` (a used Color sub-TLV in a `Usable` tunnel).
- Actions: `SetTunnelEncap(Arc<TunnelSet>)` replaces the attribute and
  removes Encapsulation communities; `RemoveTunnelEncap`;
  `RemoveTunnelType(TunnelType)` removes TLVs and communities of that type.
- Barebones tunnels (endpoint `next-hop`, nothing else) are sent as an
  Encapsulation extended community, never as a TLV (Section 4.1 MUST).
  The rest go in the attribute.
- `originate <prefix> nexthop <addr> tunnel-encap <set>` and
  `AddIpRouteRequest.tunnel_encap`. Library: `PathAttrs::tunnel_encap`.
- next-hop-self: endpoints of `next-hop` follow the next hop we send.
  We don't rewrite them. Documented.
- Policy is how a tunnel is "refused by local policy" (Section 6): an
  import policy that removes a type makes those tunnels disappear before
  selection.

## Feasibility and best path (#336)

A tunnel is feasible (Section 6) when:

1. its type is in the FIB's supported set: `Fib::tunnel_types()` in
   `rogg::rib`, empty for the kernel FIB until kernel tunnels exist;
2. its state is `Usable`;
3. its endpoint is reachable: `next-hop` uses the path's next hop state,
   an address is registered with `watch_next_hops` like a next hop (#326);
4. policy didn't remove it (already true by then).

- The Encapsulation extended community adds a barebones tunnel of its type
  with endpoint `next-hop`.
- A path with tunnels (attribute or community) and none feasible is
  invalid for selection, the same way as an unreachable next hop in #326
  (RFC 4271 Section 9.1.2.1).
- Without a RIB, everything is feasible: we don't forward, and Section 6
  lets local policy ignore the attribute. Same rule as next hops without a
  RIB.
- `tunnel-encap { ignore-in-selection true }` skips the check with a RIB,
  for setups where something else builds tunnels.
- An endpoint reachability change re-runs selection for paths that use it,
  through the next hop tracking of #326. Each endpoint is one more
  tracked address; most share the next hop.
- Protocol Type (Section 6 item 2): we install IP routes only. A tunnel
  whose Protocol Type sub-TLVs don't include the route's family (IPv4 or
  IPv6), or an MPLS-in-X tunnel, is infeasible.
- Mutually recursive tunnels (Section 7.2) are caught by the RIB's
  resolution loop check: an endpoint can't resolve through the route that
  carries it.
- Section 8 (colors on recursing routes) only matters for forwarding.
  Later.

## Interop (#337)

What the others do, from their sources (2026-12-12):

- GoBGP (`pkg/packet/bgp/bgp.go`): decodes attribute 23 with several TLVs,
  sub-TLVs Encapsulation, Protocol, Color, Egress Endpoint, UDP port and
  the SR Policy ones (12-15, 128, 129). Unknown sub-TLVs are kept. The CLI
  adds the Encapsulation (`encap <type>`) and Color (`color <N>`) extended
  communities; attribute 23 on unicast routes comes through its gRPC
  `AddPath`. No Section 11 filtering that we found.
- FRR (`bgpd/bgp_attr.c`, `bgp_attr_encap`): reads one TLV only (the TLV
  length must equal the rest of the attribute), so an attribute with two
  TLVs is malformed to FRR. It sends attribute 23 only for the Encap SAFI,
  VPN and EVPN, not for unicast: FRR never propagates it on unicast.
  `neighbor <x> path-attribute discard 23` filters it.

So the systests: GoBGP originates over its gRPC API and receives; FRR
receives single-TLV attributes and shows them, and we check it doesn't
crash on several. Malformed cases use a raw speaker (`FakePeer` style).

## Order

```
#330 design
  #331 decode/encode -> #332 validation -> #336 best path (also needs #326)
                     -> #334 gRPC, ggsh
                     -> #335 policy, origination
  #333 scoping (needs only #330)
#337 interop after #332 #333 #334 #335
```

#333 can go first or in parallel with #331: the incoming filter needs only
the type code, the outgoing one only `unknown_attrs` filtering until #331
lands.
