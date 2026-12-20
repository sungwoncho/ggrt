---
title: Tunnel Encapsulation
weight: 4
---

A route can say how to reach its destination through a tunnel: "send
packets for 10.1.0.0/16 to 10.0.0.10 in an IP-in-IP tunnel". BGP carries
this in the Tunnel Encapsulation attribute (path attribute 23, RFC 9012)
and in the Encapsulation extended community. ggrt checks, shows and passes
on IP-in-IP, VXLAN, NVGRE, GRE, MPLS-in-GRE, L2TPv3 and MPLS-in-UDP
tunnels, and policy can match, add and remove them.

## What ggrt Supports

- The Tunnel Encapsulation attribute on IPv4 and IPv6 unicast routes, with
  these tunnel types:

  | Type | Name |
  |---|---|
  | 1 | `l2tpv3` |
  | 2 | `gre` |
  | 7 | `ip-in-ip` |
  | 8 | `vxlan` |
  | 9 | `nvgre` |
  | 11 | `mpls-in-gre` |
  | 13 | `mpls-in-udp` |

- The Encapsulation extended community (`encapsulation:<type>` in config,
  `encap:<name>(<type>)` or `encap:<type>` in ggsh): a tunnel of that type
  to the route's next hop, with no other parameters.
- The Color extended community (`color:<N>`) is shown and passed on, and
  policy can match and set it like any extended community.

Other tunnel types (Geneve, SR Policy, ...) are passed on unchanged, byte
for byte. ggrt shows them by type number, but doesn't check or decode them,
and policy can't name them.

Not supported:

- Labeled unicast, VPN and EVPN routes. ggrt doesn't carry these families.
- The old Encapsulation SAFI (7, RFC 5512). RFC 9012 deprecates it.
- Forwarding into tunnels. ggrt doesn't create tunnel interfaces or
  install tunnel routes in the kernel, and the attribute doesn't affect
  route selection (RFC 9012 Section 7.1 needs forwarding).

## Tunnel Parameters

Each tunnel in the attribute has a type and a few parameters (sub-TLVs).
ggrt reads these:

| Parameter | Tunnel types | Meaning |
|---|---|---|
| Endpoint | all | The address to send the tunnel to, IPv4 or IPv6. `next-hop` means the route's next hop. Every tunnel has exactly one. |
| Encapsulation | VXLAN, NVGRE | The virtual network ID (VNI or VSID) and inner destination MAC address, each optional. |
| | L2TPv3 | The session ID and an optional cookie of up to 8 bytes. |
| | GRE, MPLS-in-GRE | The GRE key. |
| Protocol | all | The payload types allowed in the tunnel. IP-in-IP carries only IPv4 and IPv6, MPLS-in-GRE and MPLS-in-UDP only MPLS. |
| Color | all | One or more colors. ggrt shows them and policy matches them. |
| DS | all | The DS (DSCP) byte for the outer IP header. |
| UDP port | VXLAN, MPLS-in-UDP | A UDP destination port other than the standard one. |
| Label handling | VXLAN, NVGRE | Where the route's MPLS label goes on labeled routes: on top of the payload's label stack, or in the virtual network ID. |
| Label stack | all | MPLS labels to push before the route's own. |
| Prefix-SID | all | A segment routing label index and the originator's SRGB (RFC 8669). |

Other parameters are kept and passed on.

## Receiving and Passing On

ggrt passes the attribute on as it received it, byte for byte, including
tunnel types and parameters it doesn't read. The exceptions come from
RFC 9012 Section 13:

- A tunnel of a type in the table above whose endpoint is missing, given
  twice, has the wrong length, or is an address that can't be a
  destination (for example 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4, the documentation ranges such as
  192.0.2.0/24, ::1, ff00::/8) is dropped from the attribute.
- If no tunnels are left, the attribute's lengths don't add up, or it
  isn't marked transitive, the route is treated as withdrawn (RFC 7606).
  The session stays up.
- A parameter that is malformed (a UDP port of 0, a GRE key of 3 bytes) or
  means nothing for its tunnel type (a UDP port on a GRE tunnel, a
  Protocol of MPLS on IP-in-IP) is ignored but passed on.
- If a parameter other than Protocol and Color appears more than once,
  only the first counts. The tunnel is kept and every copy is passed on
  (RFC 9012 Section 13).

`ggsh show bgp routes` and the gRPC API show parameters as received, including
ones that don't count.

## Checking Tunnel Endpoints

A peer can send a tunnel whose endpoint sits in another AS than the one
the route comes from, and so pull traffic somewhere it wouldn't go
without the tunnel. RFC 9012 Section 3.1.1 offers a check against this,
off by default. Turn it on per peer:

```
peer partner {
  address 192.0.2.2
  remote-as 65002
  tunnel-encap-accept true
  tunnel-endpoint-check true          # endpoint in the route's origin AS
  # tunnel-endpoint-check 65002,65003 # or in one of these ASes
}
```

For each tunnel with an endpoint address, ggrt finds the route it would
use to reach the endpoint: the longest match in its BGP table, other than
the route that carries the tunnel. The origin AS of that route (the last
AS in its AS_PATH) is the endpoint's AS. Without such a route, or with an
empty AS_PATH, it is ggrt's own AS.

- With `true`, a tunnel is kept if the endpoint's AS is the origin AS of
  the route that carries it.
- With a list of ASes, a tunnel is kept if the endpoint's AS is one of
  them, whatever the route's origin. List the ASes of your network.

Other tunnels are dropped from the route. If none are left, the route is
treated as withdrawn. Tunnels to `next-hop` and tunnels of types ggrt
doesn't decode are kept unchecked. ggrt keeps the route as received and
checks it again whenever the route to an endpoint changes, so a tunnel
can come back.

## Filtering

The attribute tells routers where to send traffic, so it must not leak out
of the network it was meant for (RFC 9012 Section 11). By default ggrt
removes the attribute, whatever tunnels it carries, and the Encapsulation
extended community, on every session, iBGP included:

- from received routes, before anything else looks at them, and
- from sent routes.

Turn it on per peer:

```
peer partner {
  addr 192.0.2.2
  remote-as 65002
  tunnel-encap-accept true   # keep them on routes from this peer
  tunnel-encap-send true     # keep them on routes to this peer
}
```

Turn them on for the iBGP sessions that carry tunnels, and for eBGP peers
only inside the same administration, for example the ASes of one operator.
`ggsh show bgp peers <peer>` shows the settings. Route server clients
(`rs-client`) follow the same rule.

Before this, ggrt treated attribute 23 as an unknown attribute and passed
it to every peer. Sessions that relied on that need both settings.

## Adding Tunnels With Policy

Tunnels are defined in a `tunnel-set`, then attached by policy or to an
originated route:

```
tunnel-set edge-tunnels {
  tunnel ip-in-ip {
    endpoint 10.0.0.10
    color 10
    ds 46
  }
  tunnel ip-in-ip {
    endpoint next-hop
  }
  tunnel vxlan {
    endpoint 10.0.0.20
    vn-id 100
    udp-port 4790
  }
}

policy to-edge {
  statement tunnel-edge-prefixes {
    match prefix-set edge-prefixes
    set tunnel-encap edge-tunnels
    accept
  }
  default accept
}

originate 10.10.0.0/16 nexthop 192.0.2.1 tunnel-encap edge-tunnels
```

Each `tunnel <type>` block takes a type from the table at the top. See
[Policy](policy.md#defined-sets) for the parameters each type takes.

`set tunnel-encap` replaces the route's tunnels. A tunnel with only an
endpoint of `next-hop` is sent as the Encapsulation extended community, as
RFC 9012 Section 4.1 requires. See
[Policy](policy.md) for the match and set clauses.

`endpoint next-hop` follows the next hop as it is sent: with
`next-hop-self`, the tunnel ends at this router. ggrt doesn't rewrite
endpoints.
