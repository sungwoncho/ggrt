---
title: Tunnel Encapsulation
weight: 7
---

A route can say how to reach its destination through a tunnel: "send
packets for 10.1.0.0/16 to 192.0.2.10 in VXLAN, VNI 100". BGP carries this
in the Tunnel Encapsulation attribute (path attribute 23, RFC 9012) and in
three extended communities that go with it. rogg receives, checks, shows
and passes on all of them, and policy can add or remove them.

## What rogg Supports

- The Tunnel Encapsulation attribute on IPv4 and IPv6 unicast routes.
- The Encapsulation extended community (`encapsulation:<type>`): a tunnel
  of that type to the route's next hop, with no other parameters.
- The Color extended community (`color:<N>`) and the Router's MAC extended
  community. rogg shows them and passes them on, and policy can match and
  set colors, but they don't change what rogg does with a route.

Not supported:

- Labeled unicast, VPN and EVPN routes. rogg doesn't carry these families.
- The old Encapsulation SAFI (7, RFC 5512). RFC 9012 deprecates it.
- Forwarding into tunnels. rogg doesn't create tunnel interfaces or
  install tunnel routes in the kernel. See [Route Selection](#route-selection)
  for what this means when rogg installs routes.
- Checking that a tunnel endpoint belongs to the AS that originated the
  route (RFC 9012 Section 3.1.1, optional).

## Tunnels

The attribute is a list of tunnels. Each has a type and a few parameters:

| Parameter | Meaning |
|---|---|
| Type | `vxlan`, `gre`, `ip-in-ip`, `mpls-in-udp`, ... or a number. |
| Endpoint | The address to send the tunnel to, IPv4 or IPv6. `next-hop` means the route's next hop. Every tunnel has exactly one. |
| Encapsulation | Type-specific fields: the VNI and MAC for VXLAN and NVGRE, the key for GRE and MPLS-in-GRE, the session ID and cookie for L2TPv3. |
| Color | One or more colors. rogg shows them and policy matches them; it doesn't use them to pick a tunnel. |
| Protocol | The payload types allowed in the tunnel (IPv4, IPv6, MPLS, ...). |
| UDP port | A non-standard UDP destination port, for tunnels over UDP. |
| DS | The DS (DSCP) byte for the outer IP header. |
| Label stack | MPLS labels to push before sending into the tunnel. |

Tunnel type names:

| Name | Type | Name | Type |
|---|---|---|---|
| `l2tpv3` | 1 | `mpls` | 10 |
| `gre` | 2 | `mpls-in-gre` | 11 |
| `ip-in-ip` | 7 | `vxlan-gpe` | 12 |
| `vxlan` | 8 | `mpls-in-udp` | 13 |
| `nvgre` | 9 | `sr-policy` | 15 |
| | | `geneve` | 19 |

## Receiving and Passing On

rogg passes the attribute on as it received it, byte for byte, including
tunnel types and parameters it doesn't know. The exceptions come from
RFC 9012 Section 13:

- A tunnel whose endpoint is missing, given twice, has the wrong length, or
  is an address that can't be a destination (for example 0.0.0.0/8,
  127.0.0.0/8, 224.0.0.0/4, ::1, ff00::/8) is dropped from the attribute.
  The route is kept. Set `allow-special-endpoints true` to accept such
  addresses.
- If every tunnel was dropped, the attribute has no tunnels, or its lengths
  don't add up, the route is treated as withdrawn (RFC 7606). The session
  stays up.
- A parameter that is malformed or means nothing for its tunnel type (a
  UDP port on a GRE tunnel) is ignored but passed on.
- A tunnel of a type rogg doesn't know is ignored but passed on.

`ggsh show bgp routes` marks tunnels that rogg ignores.

## Session Defaults

The attribute tells routers where to send traffic, so it must not leak out
of the network it was meant for (RFC 9012 Section 11). By default rogg
removes the attribute and the Encapsulation extended community:

- from routes received over eBGP, before anything else looks at them, and
- from routes sent over eBGP.

iBGP sessions keep both. Change it per peer:

```
peer partner {
  address 192.0.2.2
  remote-as 65002
  accept-tunnel-encap true   # keep them on routes from this peer
  send-tunnel-encap true     # keep them on routes to this peer
}
```

Turn these on only for eBGP peers inside the same administration, for
example the ASes of one operator. `ggsh show bgp peers <peer>` shows the
setting in effect. Route server clients (`rs-client`) are eBGP and follow
the same defaults.

Before this, rogg treated attribute 23 as an unknown attribute and passed
it to every peer, eBGP included. Peers that relied on that need
`send-tunnel-encap true`.

## Adding Tunnels With Policy

Tunnels are defined in a `tunnel-set`, then attached by policy or to an
originated route:

```
tunnel-set dc-east {
  tunnel vxlan {
    endpoint 192.0.2.10
    vni 100
    mac 00:00:5e:00:53:01
    color 10
  }
  tunnel gre {
    endpoint next-hop
    key 7
  }
}

policy to-dc {
  statement tunnel-dc-prefixes {
    match prefix-set dc-prefixes
    set tunnel-encap dc-east
    accept
  }
  default accept
}

originate 10.10.0.0/16 nexthop 192.0.2.1 tunnel-encap dc-east
```

`set tunnel-encap` replaces the route's tunnels. A tunnel with only an
endpoint of `next-hop` is sent as the Encapsulation extended community, as
RFC 9012 Section 4.1 requires. See [Policy](policy.md) for the match and set
clauses.

`endpoint next-hop` follows the next hop as it is sent: with
`next-hop-self`, the tunnel ends at this router. rogg doesn't rewrite
endpoints.

## Route Selection

RFC 9012 Section 7.1: a route whose tunnels are all unusable can't be
selected. A tunnel is usable when:

- its type is one the forwarding plane can build, and it carries the
  route's packets (an MPLS-only tunnel doesn't carry IP),
- its endpoint is reachable (`next-hop` is reachable when the next hop is),
- and policy hasn't removed it.

This only applies when rogg installs routes in the kernel (`service rib`).
Without a RIB, rogg doesn't forward, and the attribute doesn't affect
selection.

rogg's kernel FIB doesn't build tunnels yet, so with `service rib` a route
that carries the attribute or the Encapsulation extended community is not
selected or installed. A program using the [library](library.md) with its
own FIB says which tunnel types it builds. If tunnels are built by
something else, turn the check off:

```
tunnel-encap {
  ignore-in-selection true
}
```

## Settings

```
service bgp {
  tunnel-encap {
    allow-special-endpoints false  # Optional: accept special-purpose endpoint addresses
    ignore-in-selection false      # Optional: let routes with only unusable tunnels win
  }
}
```

Per peer: `accept-tunnel-encap` and `send-tunnel-encap`, default `false`
for eBGP and `true` for iBGP.
