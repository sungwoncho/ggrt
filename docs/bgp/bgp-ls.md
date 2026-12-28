---
title: BGP-LS
weight: 10
sidebar:
  group: Features
---

BGP-LS (RFC 9552) carries the topology of an IGP over BGP: its nodes, links and
prefixes. A controller can then learn the topology without running the IGP.

Enable it on each peer with a `family ls link-state` block, and set the global options in
`service bgp`:

```
service bgp {
  bgp-ls {
    instance-id 1
    max-ls-entries 100000
  }

  peer controller {
    addr 192.0.2.5
    remote-as 65000
    family ls link-state {}
  }
}
```

`instance-id` is the Identifier of the BGP-LS routes we originate. `max-ls-entries` caps the BGP-LS routes we keep (default 0, no limit).

## Originate BGP-LS routes

An `originate-ls` block originates one BGP-LS route. The type is `node`, `link`, `prefix-v4` or `prefix-v6`:

```
originate-ls link {
  protocol ospfv2
  nexthop 10.0.0.1
  local-node {
    as 65001
    igp-router-id 0x0a000001
  }
  remote-node {
    as 65001
    igp-router-id 0x0a000002
  }
  link {
    local-id 1
    remote-id 2
    ipv4-interface 10.0.0.1
    ipv4-neighbor 10.0.0.2
  }
  attribute {
    igp-metric 10
    max-bandwidth 125000000
    srlg 1,2
    tlv 1099 0x0a0b
  }
}
```

| Line or block | Value |
|---|---|
| `protocol` | Required. `isis-l1`, `isis-l2`, `ospfv2`, `direct`, `static`, `ospfv3` or a number |
| `nexthop`, `link-local` | Next hop. When left out, each peer gets our address on its session. `link-local` as for `originate` |
| `local-node`, `remote-node` | `as`, `bgp-ls-id`, `ospf-area-id`, `igp-router-id` (hex). `remote-node` is for links only |
| `link` | Links only. `local-id` and `remote-id` (together), `ipv4-interface`, `ipv4-neighbor`, `ipv6-interface`, `ipv6-neighbor`, `multi-topology-id` |
| `prefix` | Prefixes only. `multi-topology-id`, `ospf-route-type`, `ip-reachability` (e.g. `10.1.0.0/16`) |
| `attribute` | The BGP-LS attribute, one TLV per line, in order. Leave the block out to send no attribute |

The `attribute` block takes the node, link and prefix attributes of RFC 9552 Section 5.3: `node-flags`, `node-opaque`, `node-name`, `isis-area-id`, `local-ipv4-router-id`, `local-ipv6-router-id`, `remote-ipv4-router-id`, `remote-ipv6-router-id`, `admin-group`, `max-bandwidth`, `max-reservable-bandwidth`, `unreserved-bandwidth` (8 values), `te-default-metric`, `link-protection`, `mpls-protocol-mask`, `igp-metric`, `srlg`, `link-opaque`, `link-name`, `igp-flags`, `route-tag`, `extended-route-tag`, `prefix-metric`, `ospf-forwarding-address` and `prefix-opaque`. Bandwidths are in bytes per second. Lists are comma-separated, and opaque values and router IDs are hex (`0x...`).

The sub-blocks also take `tlv <type> <hex>` lines, for TLVs without a keyword.
