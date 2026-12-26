---
title: Configuration
weight: 2
---

A `service krib` block installs the best routes in the kernel. Without it,
BGP still works, for route servers and reflectors, and installs nothing.

```
service krib {
  metric 20
}
```

- `metric`: the kernel metric for all our routes. Default `20`. Set
  another if a different routing daemon on the host uses 20. It can't be
  0, the metric of routes added by hand. A change
  takes effect when the daemon restarts.

Our routes use kernel protocol 210 and the main table. `ip route show
proto 210` lists them. On Linux 5.3 and later they point to next hop
objects, also with protocol 210: `ip nexthop show proto 210`. The
metric is ours: we may replace or delete any route at it in the main
table. We never change routes at other metrics.

A route for a subnet one of our interfaces is on isn't installed while
the interface is up, whatever the metrics: the host keeps reaching that
subnet directly.

Installing routes needs root, or `CAP_NET_ADMIN`, and works on Linux
only for now. IPv4 routes with an IPv6 next hop (RFC 8950) need Linux
5.2 or later. On FreeBSD the daemon exits at startup if there is a
`service krib` block. On Linux without the permission, it logs an error
for the routes it can't install and keeps running, unless it finds
routes left from a crash that it can't delete: then it exits.

We delete our routes when we stop, and any left from a crash when we
start. When a link goes down, the kernel deletes our routes through it;
we install them again when it comes back up. If someone else deletes or
changes one of our routes, we install it again.

Next hops from a peer with `multihop false` (eBGP by default) must be on a
connected subnet. Next hops from a peer with `multihop true` (iBGP by
default) are looked up in the kernel's routing table, the IGP's routes
and our own included, and we install the gateway they are reached
through. The default route doesn't count. If the route to a next hop
changes, for example the IGP moves it to another gateway, we rewrite
our routes through it to match.

With `service krib`, BGP doesn't use a route whose next hop can't be
reached. For example, two iBGP peers send `10.0.0.0/24`, one with next
hop `10.255.0.1` and one with `10.255.0.2`. When the IGP loses its route
to `10.255.0.1`, BGP switches to the path through `10.255.0.2` and tells
its peers. When the IGP has the route again, BGP can use the first path
again. `show bgp peers <peer> in` shows the routes a peer sent, also the
ones we can't use.

The metric of the kernel's route to the next hop also matters. If two
paths have the same local preference, AS path length, origin and MED,
and both come from iBGP or both from eBGP, BGP prefers the one whose next
hop has the lower metric. A next hop on a connected subnet counts as
metric 0.

- If the kernel's route to a next hop is a `blackhole` route, BGP uses
  and advertises the route but we don't install it. This lets a router
  pass blackhole routes on to its peers.
- Without `service krib`, for example on a route reflector or a route
  server, BGP doesn't check next hops.

When a link goes down or loses carrier, the next hops on it can't be
reached: BGP picks other paths, and we delete our routes through the link.
On carrier loss the kernel keeps other programs' routes through it and
still forwards with them. To make the kernel skip those too, set:

```
sysctl -w net.ipv4.conf.all.ignore_routes_with_linkdown=1
sysctl -w net.ipv6.conf.all.ignore_routes_with_linkdown=1
```
