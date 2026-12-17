---
title: Policy
weight: 3
---

Policies decide which routes are accepted from a peer and which are advertised back. They live inside `service bgp { ... }` and reference reusable defined-sets (prefix lists, neighbor sets, AS-path patterns, communities).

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

tunnel-set edge-tunnels {
  tunnel ip-in-ip {
    endpoint 10.0.0.10
    color 10
  }
  tunnel ip-in-ip {
    endpoint next-hop
  }
}
```

`prefix-list` entries can take an optional masklength qualifier:

- `<prefix> exact` - match only the exact masklength.
- `<prefix> ge N` / `le M` - match masklengths in the given range.

A `tunnel-set` is not matched against: it lists the tunnels that `set tunnel-encap` and `originate` attach. Each `tunnel <type>` block names a tunnel type (`ip-in-ip`, `vxlan`, `nvgre`, `gre`, `mpls-in-gre`, `l2tpv3` or `mpls-in-udp`) and takes:

| Line | Tunnel types | Description |
|---|---|---|
| `endpoint <addr\|next-hop>` | all | Required. Tunnel egress endpoint. |
| `color <N>` | all | Color, may repeat. |
| `protocol <ipv4\|ipv6\|mpls>` | all | Allowed payload, may repeat. IP-in-IP takes only `ipv4` and `ipv6`, MPLS-in-GRE and MPLS-in-UDP only `mpls`. |
| `ds <N>` | all | DS byte of the outer IP header. |
| `vn-id <N>` | VXLAN, NVGRE | VNI or VSID, up to 24 bits. |
| `mac <aa:bb:cc:dd:ee:ff>` | VXLAN, NVGRE | Inner destination MAC address. |
| `label-handling <payload\|vn-id>` | VXLAN, NVGRE | Where the route's MPLS label goes. |
| `session-id <N>` | L2TPv3 | Not 0. |
| `cookie <0x...>` | L2TPv3 | Up to 8 bytes. Needs `session-id`. |
| `key <N>` | GRE, MPLS-in-GRE | GRE key. |
| `udp-port <N>` | VXLAN, MPLS-in-UDP | UDP destination port. |
| `label <N>` | all | MPLS label to push, may repeat, topmost first. |
| `label-index <N>`, `srgb <first>-<last>` | all | Prefix-SID label index and SRGB ranges. `srgb` may repeat. |

A line the tunnel type doesn't use is a config error. An endpoint in a special-purpose block that can't be a destination or isn't forwarded (RFC 6890, such as loopback or documentation addresses) is a config error. Multicast addresses are accepted. A `tunnel-set` can't be named `remove` or `remove-type`.

See [Tunnel Encapsulation](tunnel-encapsulation.md).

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
| `match afi-safi <afi-safi>` | |
| `match ls-nlri-type <type>` | BGP-LS NLRI type. |
| `match ls-protocol-id <id>` | |
| `match ls-instance-id <N>` | |
| `match ls-node-as <ASN>` | |
| `match ls-node-router-id <addr>` | |

The `any` / `all` / `invert` modifier on set matches:

- `any` (default) - at least one element matches.
- `all` - every element matches.
- `invert` - no element matches.

### Set Clauses

| Clause | Description |
|---|---|
| `set local-pref <N>` | Set LOCAL_PREF. |
| `set local-pref force <N>` | Set LOCAL_PREF unconditionally. |
| `set med <N>` | Set MED. |
| `set med remove` | Strip MED. |
| `set community <add\|remove\|replace> <AA:NN>...` | Edit COMMUNITIES. |
| `set ext-community <add\|remove\|replace> <...>` | Edit extended communities. |
| `set large-community <add\|remove\|replace> <GA:LD1:LD2>...` | Edit large communities. |
| `set rpki-state <valid\|invalid\|not-found>` | Override RPKI state. |
| `set tunnel-encap <tunnel-set>` | Replace the route's tunnels with those of a `tunnel-set`. |
| `set tunnel-encap remove` | Remove all tunnels: the attribute and Encapsulation extended communities. |
| `set tunnel-encap remove-type <type>` | Remove tunnels of this type (names as for `match tunnel-type`). |

### Accept and Reject

A statement usually ends with `accept` or `reject`. Without either, its `set` clauses apply and the route goes on to the next statement.

The policy's `default` applies to routes that no statement accepted or rejected. It is `default <accept|reject>`, or a block to also change those routes:

```
default {
  set local-pref 50
  accept
}
```

The block takes the same lines as a `statement`, except `match`. Without `accept` or `reject`, its `set` clauses apply and the route is handled as [without a policy](#without-a-policy).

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

Each family takes one `import` and one `export` policy. Setting it again through `ggsh configure` replaces the previous binding. A policy must be defined before a peer can name it: ggrt refuses to start, and `commit` fails, if a peer names a policy that doesn't exist.

The Tunnel Encapsulation attribute is removed before the import policy runs and after the export policy runs, unless the peer has `tunnel-encap-accept` or `tunnel-encap-send` (see [Tunnel Encapsulation](tunnel-encapsulation.md#filtering)). An export policy can't send tunnels to a peer without `tunnel-encap-send true`.

### Without a Policy

An eBGP peer with no policy for a family accepts and advertises nothing (RFC 8212). An iBGP peer accepts and advertises everything. A route that a policy neither accepts nor rejects gets the same treatment.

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
