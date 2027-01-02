---
title: Policy
weight: 3
---

Policies decide which routes are accepted from a peer and which are advertised to it:

```mermaid
flowchart LR
  a["from peer A"] --> imp["A's import policy"]
  imp --> loc["our routes"]
  loc --> exp["B's export policy"]
  exp --> b["to peer B"]
```

They live inside `service bgp { ... }` and reference reusable defined-sets (prefix lists, neighbor sets, AS-path patterns, communities).

## Defined Sets

```
prefix-list internal-prefixes {
  10.0.0.0/8
  10.0.0.0/8 ge 16 le 24
  192.168.0.0/16 exact
}

neighbor-set upstream-neighbors {
  192.168.1.1
  192.168.1.2
}

as-path-set upstream-asns {
  "^65001$"
  "_65000_"
}

community-set no-export-communities {
  65000:100
  no-export
}

ext-community-set rt-set {
  rt:65000:100
}

large-community-set lc-set {
  65000:100:200
}
```

Two sets of the same kind can't have the same name, and neither can two policies: ggrt refuses to start, and `commit` fails. To block more prefixes, add them to the existing `prefix-list`, not to a second one.

`prefix-list` entries can take an optional masklength qualifier:

- `<prefix> exact` - match only the exact masklength.
- `<prefix> ge N` / `le M` - match masklengths in the given range.

## Policy Blocks

The shorthand form covers the common case of "match a set, decide":

```
policy import-from-customer {
  match internal-prefixes accept
  default reject
}
```

For richer logic, use `statement` blocks:

```
policy import-from-customer {
  statement prefer-customer {
    match prefix-set internal-prefixes
    match neighbor-set upstream-neighbors invert
    match rpki valid
    set local-pref 200
    set community add 65000:100
    accept
  }
  statement drop-invalid {
    match rpki invalid
    reject
  }
  default reject
}
```

A policy is evaluated top to bottom; the first matching statement with `accept` or `reject` decides the route. A statement matches when all its match clauses hold. If no statement decides, the policy's `default` applies, wherever it is in the policy. A policy can have only one `default`.

```mermaid
flowchart TD
  route["route"] --> s1{"statement 1 matches?"}
  s1 -->|"yes: apply its set clauses"| d1{"accept or reject?"}
  s1 -->|no| s2["next statement, same steps"]
  d1 -->|neither| s2
  d1 -->|yes| done["decided"]
  s2 -->|none left| def{"default accepts or rejects?"}
  def -->|yes| done
  def -->|"no, or no default"| none["as without a policy"]
```

Each kind of `match` clause can appear once per statement. To require several communities, use a `community-set` with `all`. `set community`, `set ext-community` and `set large-community` can repeat and apply in order, e.g. remove one extended community and then add another. Other `set` clauses appear once.

### Match Clauses

| Clause | Description |
|---|---|
| `match prefix-set <name> [any\|all\|invert]` | Match against a `prefix-list`. |
| `match neighbor-set <name> [any\|all\|invert]` | Match against a `neighbor-set`. |
| `match as-path-set <name> [any\|all\|invert]` | Match against an `as-path-set`. |
| `match community-set <name> [any\|all\|invert]` | Match against a `community-set`. |
| `match ext-community-set <name> [any\|all\|invert]` | Match against an `ext-community-set`. |
| `match large-community-set <name> [any\|all\|invert]` | Match against a `large-community-set`. |
| `match prefix <CIDR>` | Inline prefix match. |
| `match neighbor <addr>` | Inline neighbor match. |
| `match has-asn <ASN>` | AS_PATH contains ASN. |
| `match route-type <ebgp\|ibgp\|local>` | |
| `match community <AA:NN>` | Inline community match. |
| `match rpki <valid\|invalid\|not-found>` | RFC 8097 origin validation state. |
| `match tunnel-encap` | Route has a tunnel (Tunnel Encapsulation attribute or Encapsulation extended community). |
| `match tunnel-type <type>` | Route has a tunnel of this type: `ip-in-ip`, `vxlan`, `nvgre`, `gre`, `mpls-in-gre`, `l2tpv3` or `mpls-in-udp`. |
| `match tunnel-color <N>` | Route has a tunnel with this color. |
| `match afi-safi <afi-safi>` | `ipv4-unicast`, `ipv6-unicast`, `bgp-ls` or `l2vpn-evpn`. |
| `match ls-nlri-type <type>` | BGP-LS NLRI type. |
| `match ls-protocol-id <id>` | |
| `match ls-instance-id <N>` | |
| `match ls-node-as <ASN>` | |
| `match ls-node-router-id <addr>` | |
| `match route-distinguisher <RD>` | Route Distinguisher of an EVPN or BGP-LS-VPN route: `65000:100`, `192.0.2.1:100` or `4200000000:100`. Write any other as `0x` and 16 hex digits, also one of type 2 with an AS below 65536. ggsh shows the Route Distinguisher of EVPN routes in the same form. |
| `match evpn-route-type <type>` | EVPN route type, see [EVPN Routes](#evpn-routes). |
| `match evpn-vni <N>` | EVPN route with this VNI, see [EVPN Routes](#evpn-routes). |

The `any` / `all` / `invert` modifier on set matches:

- `any` (default) - at least one element matches.
- `all` - every element matches.
- `invert` - no element matches.

### EVPN Routes

| `evpn-route-type` | Route type | Has a VNI |
|---|---|---|
| `ethernet-ad` | 1 | yes |
| `mac-ip` | 2 | yes, and also an L3 VNI if the route has one |
| `inclusive-multicast` | 3 | no |
| `ethernet-segment` | 4 | no |
| `ip-prefix` | 5 | yes |

For example, this accepts the routes of VNI 100, and what a VTEP needs to send broadcast
traffic to it:

```
policy vni-100 {
  statement macs {
    match evpn-vni 100
    accept
  }
  statement flooding {
    match evpn-route-type inclusive-multicast
    match route-distinguisher 65000:100
    accept
  }
  default reject
}
```

- `match evpn-vni` never matches a type 3 route, because its VNI isn't in the route but in
  the PMSI Tunnel attribute, which we don't read. Match its Route Distinguisher or Route
  Target instead.
- `match evpn-vni` compares the whole 24-bit label field, also if the route doesn't say that
  it uses VXLAN. We remove the Encapsulation community, which says so, by
  [default](tunnel-encapsulation.md#filtering). To match only routes that say so, add
  `match tunnel-type vxlan`, and set `tunnel-encap-accept true` on the peer.
- An MPLS label is only the first 20 bits of the field, so `match evpn-vni 100` doesn't match
  MPLS label 100. It can match another MPLS route by chance: label 100 with the
  bottom-of-stack bit set is 1601 as a 24-bit number, so `match evpn-vni 1601` matches it.
  Add `match tunnel-type vxlan` to rule that out.
- `match evpn-vni` doesn't look at the `vn-id` of a tunnel, which VTEPs use
  [instead of the route's VNI](tunnel-encapsulation.md#vxlan-on-evpn-routes).
- `match prefix` and `match prefix-set` match only IPv4 and IPv6 routes, not the prefix of a
  type 5 route.

### Set Clauses

| Clause | Description |
|---|---|
| `set local-pref <N>` | Set LOCAL_PREF. |
| `set local-pref force <N>` | Set LOCAL_PREF unconditionally. |
| `set med <N>` | Set MED. |
| `set med remove` | Strip MED. |
| `set next-hop <addr>` | Set the next hop. Only in export policies, see [Next Hop and MED](#next-hop-and-med). |
| `set community <add\|remove\|replace> <AA:NN>...` | Edit COMMUNITIES. |
| `set ext-community <add\|remove\|replace> <...>` | Edit extended communities. |
| `set large-community <add\|remove\|replace> <GA:LD1:LD2>...` | Edit large communities. |
| `set rpki-state <valid\|invalid\|not-found>` | Override RPKI state. |
| `set tunnel-encap <tunnel>[,<tunnel>]...` | Replace the route's tunnels with these [`tunnel` blocks](tunnel-encapsulation.md#tunnel-settings). |
| `set tunnel-encap remove` | Remove all tunnels: the attribute and Encapsulation extended communities. |
| `set tunnel-encap remove-type <type>` | Remove tunnels of this type (names as for `match tunnel-type`). |
| `set source-address <addr>` | Set the [source address](#source-address) of the route in the kernel. |

### Source Address

When the router itself sends traffic, the kernel picks the source address. An import policy can choose it per route. Say the router is `192.168.4.29` on the LAN and `172.23.211.1` on dn42, and dn42 hosts can only answer the second one:

```
service krib {
  source-ipv4 192.168.4.29
}

service bgp {
  prefix-list dn42 {
    172.20.0.0/14 le 32
  }

  policy import-dn42 {
    statement dn42 {
      match prefix-set dn42
      set source-address 172.23.211.1
      accept
    }
    default reject
  }
}
```

The dn42 routes get `172.23.211.1`. Routes whose policy sets no address get the one from [`service krib`](../krib/configuration.md#source-address), here `192.168.4.29`.

- The address must be on one of the router's interfaces, or the route is not installed. See [Source address](../krib/configuration.md#source-address) in the krib configuration.
- Loopback, multicast and link-local IPv6 addresses are refused.
- An IPv4 address is only set on IPv4 routes, and an IPv6 address on IPv6 routes. Routes of the other family keep the source address they have. For a policy that both families use, write one statement per address.
- It is not sent to peers, so it does nothing in an export policy.

### Accept and Reject

A statement usually ends with `accept` or `reject`. Without either, its `set` clauses apply and the route goes on to the next statement.

The policy's `default` applies to routes that no statement accepted or rejected. It is `default <accept|reject>`, or a block to also change those routes:

```
default {
  set local-pref 50
  accept
}
```

The block takes the same lines as a `statement`, except `match`. Without `accept` or `reject`, its `set` clauses apply and the route goes on to the family's next policy. After the last one, it is handled as [without a policy](#without-a-policy).

## Attaching Policies

Policies bind to a peer's address family:

```
peer customer1 {
  addr 192.168.1.1
  remote-as 65001

  family ipv4 unicast {
    import policy import-from-customer
    export policy to-upstreams
  }
}
```

A family can have several `import` and several `export` policies, one per line. They run in the order they are written, until one accepts or rejects the route:

```
family ipv4 unicast {
  import policy drop-bogons
  import policy import-from-customer
}
```

Setting an import policy through `ggsh configure` replaces all import policies in the `family` block, and the same goes for export policies. If the family is split over several blocks, only the first block changes.

A policy must be defined before a peer can name it: ggrt refuses to start, and `commit` fails, if a peer names a policy that doesn't exist.

The Tunnel Encapsulation attribute and the Encapsulation and Router's MAC extended communities are removed before the import policy runs and after the export policy runs, unless the peer has `tunnel-encap-accept` or `tunnel-encap-send` (see [Tunnel Encapsulation](tunnel-encapsulation.md#filtering)). An export policy can't send tunnels to a peer without `tunnel-encap-send true`.

### Next Hop and MED

The export policy runs after we choose the next hop and MED, so what it sets wins, for every kind of peer:

1. We set the defaults: [the next hop for this peer](next-hop.md), and no MED if an eBGP peer would get another AS's.
2. The export policy runs.
3. We add our AS to the AS_PATH and remove LOCAL_PREF for eBGP peers, and add the route reflector attributes for iBGP peers. `match as-path-set` therefore doesn't see our own AS.

For example, this sends Carol our routes with the next hop fd42::1 and MED 50, whatever her session's address is:

```
policy carol-v6 {
  default {
    set next-hop fd42::1
    set med 50
    accept
  }
}
```

- The address can be ours or another router's. We send it as it is, without our link-local address.
- It must fit the route. An IPv4 address doesn't fit an IPv6 route, and an IPv6 address fits an IPv4 route only if the peer negotiated extended next hop (RFC 8950). If it doesn't fit, the route isn't sent, and we log a warning.
- An address that can't be a next hop, such as 0.0.0.0, a loopback, multicast or link-local one, is refused at `commit`.
- `commit` also fails if a peer's import policy has `set next-hop`.

### Without a Policy

An eBGP peer with no policy for a family accepts and advertises nothing (RFC 8212). An iBGP peer accepts and advertises everything. A route that no policy accepts or rejects gets the same treatment.

To exchange every route with an eBGP peer, attach a policy that accepts all:

```
policy accept-all {
  default accept
}

peer upstream1 {
  addr 192.168.1.1
  remote-as 65001

  family ipv4 unicast {
    import policy accept-all
    export policy accept-all
  }
}
```
