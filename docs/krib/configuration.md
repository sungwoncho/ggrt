---
title: Configuration
weight: 2
---

A `service krib` block installs the best routes in the kernel. Without it,
BGP still works, for route servers and reflectors, and installs nothing.

```
service krib {
  metric 20
  retain-fib true
  fib-sync-interval 600
}
```

- `metric`: the kernel metric for all our routes. Default `20`. Set
  another if a different routing daemon on the host uses 20. It can't be
  0, the metric of routes added by hand.
- `retain-fib`: whether our routes stay in the kernel when we stop. Default
  `true`, so that traffic keeps flowing while we restart, for example for an
  upgrade. With `false` we delete them.
- `fib-sync-interval`: how often we read all of the kernel's routes to
  correct our copy, in seconds. Default `600`. With `0` we read them only at
  startup and when the kernel dropped changes, and 1 to 59 is
  rejected: with 500,000 routes a read takes 3 to 4 seconds of CPU, and no
  routes are installed meanwhile. See [FIB sync](#fib-sync).
- `source-ipv4`, `source-ipv6`: the source address of our IPv4 and IPv6 routes,
  unless a BGP policy sets another one. Not set by default. See
  [Source address](#source-address).

`retain-fib`, `fib-sync-interval`, `source-ipv4` and `source-ipv6` can be changed
while the daemon runs, with ggsh's [configure mode](../ggrt/ggsh.md#krib). To change
`metric`, or to add or remove `service krib`, stop the daemon, edit `ggrt.conf` and
start it again.

Our routes use kernel protocol 210 and the main table. `ip route show
proto 210` lists them. On Linux 5.3 and later they point to next hop
objects, also with protocol 210: `ip nexthop show proto 210`. The
metric is ours: we may replace or delete any route at it in the main
table. We never change routes at other metrics.

We don't install a route for a subnet that one of our interfaces is on, while
the interface is up. Say eth0 has `192.0.2.10/24`, and a peer sends us
`192.0.2.0/24`. With that route, the host would send traffic for its neighbors
on eth0 to the peer. So we leave it out, and the host keeps reaching them
directly.

Installing routes needs root, or `CAP_NET_ADMIN`, and works on Linux
only for now. IPv4 routes with an IPv6 next hop (RFC 8950) need Linux
5.2 or later. On FreeBSD the daemon exits at startup if there is a
`service krib` block. On Linux without the permission, it logs an error
for the routes it can't install and keeps running, unless it finds
routes of ours at another metric that it can't delete: then it exits.

The daemon also exits at startup if another of our daemons already
installs routes on the same host (on Linux, in the same network
namespace).

Our routes stay in the kernel when we stop or crash, so traffic keeps
flowing. BGP peers with graceful restart keep sending us traffic too, for up
to our `restart-time` (120 seconds by default). When we start again, we keep
the routes until our peers have sent theirs, or until
`selection-deferral-time` in
[`service bgp`](../bgp/graceful-restart.md#configuration) has passed. Then we
delete those that no peer sent again. We don't wait for peers without
graceful restart.

If you stop the daemon for good, or remove `service krib`, nobody updates or
deletes the routes anymore. Set `retain-fib false` before you stop it, or
delete them by hand:

```
ip route flush proto 210
ip -6 route flush proto 210
ip nexthop flush proto 210
```

When a link goes down, the kernel deletes our routes through it;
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

## FIB sync

We keep a copy of the kernel's routes to look up next hops in, and update it when
the kernel tells us about a change. The kernel doesn't tell everything. For
example, it deletes IPv4 routes through a link that goes down without telling
anyone, so we work out which ones. Every `fib-sync-interval` we read all routes
and correct our copy.

Our copy can be wrong if:

- the kernel had more changes than it could tell us, and dropped some. We log a
  warning and read all routes at once, or a minute after the last read if that
  was less than a minute ago.
- other programs deleted routes while we read them at startup. Linux then leaves
  out some that are still there.
- we worked out wrong which routes the kernel deleted.

Until the next complete sync, we may then use a next hop that is gone, or not use
one that is there. That is normally up to 10 minutes, or up to a minute if the kernel
dropped changes and no routes were deleted while we read them. With
`fib-sync-interval 0`, a mistake that is left lasts until the kernel tells us about
that route again or drops changes again, or until a restart.

When a sync corrects something, we log a warning and count it in
`KribRouteRepairCount`. A sync during which other programs delete routes can't
tell which routes are gone, so it removes none. `KribRouteReadCount` counts it as
`Incomplete`. See [metrics](../ggrt/metrics.md).

## Source address

When the router itself sends traffic, the kernel picks the source address. If the
outgoing interface has no suitable one, it takes one from another interface. The
other side may have no route back to that address, and then replies never arrive.

Say the router reaches the network `172.20.0.0/14` through a WireGuard tunnel,
wg0:

| Interface | Addresses |
|---|---|
| eth0 | `192.168.4.29/24`, the LAN |
| lo | `172.23.211.1/32`, `fd0d:fbde:bca5::1/128` |
| wg0 | only `fe80::1/64` |

`ping 172.20.0.53` may then go out of wg0 from `192.168.4.29`, which nobody in
that network can reach. To use the addresses on lo instead, set:

```
service krib {
  source-ipv4 172.23.211.1
  source-ipv6 fd0d:fbde:bca5::1
}
```

Our routes then have that address, `src` in `ip route`. Traffic that the router
forwards for others keeps its own source address, and so does a program that
binds to an address.

To use another address for some routes, set it in a BGP import policy with
[`set source-address`](../bgp/policy.md#source-address). It wins over
`source-ipv4` and `source-ipv6`.

Each address must be on one of the router's interfaces:

- **It is missing:** Linux refuses the routes that have it, and `show krib routes`
  shows them as `failed: no interface has the source address`. The router doesn't
  forward traffic through them either. We install them once the address is there.
- **It is removed later:** Linux deletes our IPv4 routes that have it, and they
  fail until the address is back. IPv6 routes stay and keep forwarding, but one
  that changes meanwhile fails too. Before Linux 5.3, all IPv6 routes that have it
  fail.

So put it on an interface that is always up, like lo.

## Show routes and next hops

`show krib routes` in [ggsh](../ggrt/ggsh.md) lists our routes and the
kernel's other routes, and says why one of ours isn't in the kernel:

```
ggsh> show krib routes
Prefix           Proto   Metric  Next hop     Gateway    Interface  State
10.0.2.0/24      bgp     20      192.0.2.7    192.0.2.7  eth0       failed: route exists
192.0.2.0/24     kernel  0       -            -          eth0       kernel
198.51.100.0/24  bgp     20      203.0.113.2  192.0.2.1  eth0       installed

Total routes: 3
```

| State | Meaning |
|---|---|
| `installed` | The kernel has it |
| `pending` | Not written yet, or about to change |
| `unreachable` | None of its next hops can be reached. Only for a moment: BGP then withdraws it |
| `blackhole` | The route to its next hop is a `blackhole` route |
| `failed` | The kernel refused it, with the kernel's error |
| `stale` | Ours from before a restart, not sent again yet |
| `kernel` | From the OS or another program. We only use it to reach next hops |
| `skipped` | We don't install it, because one of our interfaces is on this subnet. The kernel reaches the subnet directly |

`show krib routes failed` lists only the routes in that state.

This is what krib knows from the kernel's replies and events. To see what the
kernel has, use `ip route show proto 210`.

If a route from a peer is missing from `show krib routes`, its next hop may be
unreachable. BGP doesn't use such a route, so krib never gets it. For example,
a peer sends `10.0.1.0/24` with next hop `10.255.0.9`, and we have no route to
`10.255.0.9`. `show bgp peers <peer> in` still shows the route, and
`show krib nexthops` shows that its next hop is unreachable:

```
ggsh> show krib nexthops
Next hop     Type       Route           Metric  Gateway    Interface  State
192.0.2.7    direct     -               0       192.0.2.7  eth0       reachable
10.255.0.9   recursive  -               -       -          -          unreachable
203.0.113.2  recursive  203.0.113.0/30  0       192.0.2.1  eth0       reachable

Total next hops: 3
```

- `direct` next hops have to be on a connected subnet. `recursive` ones are
  looked up in the routing table, and `Route` is the route they matched.
- A next hop can also be `pending` (not looked up yet), `blackhole` (the route
  to it is a `blackhole` route) or `loop` (the routes to it need each other).
- Without `service krib`, krib has no routes of ours and no next hops.
