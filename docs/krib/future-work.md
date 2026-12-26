---
title: Future Work
weight: 4
---

Nothing here is built yet. In order:

1. [FreeBSD route writes](#freebsd-route-writes)
2. [Restarts](#restarts)
3. [Others' next hop objects](#others-next-hop-objects)
4. `ggsh show interfaces`

Later, when needed: a second protocol with admin distance, BGP
multipath, VRFs, redistribution and the [other items](#later).

## FreeBSD route writes

- `PF_ROUTE` socket: `RTM_ADD`, `RTM_CHANGE`, `RTM_DELETE`. Our routes
  are marked with `RTF_PROTO1` (to check). Main table is FIB 0.
- No route metric, so a prefix holds one route. Someone else's route
  there gives `EEXIST`: we report `Exists` and never replace it.
- Reading routes: a `sysctl NET_RT_DUMP`, and route events on the socket
  we already watch, skipping our own (`rtm_pid`). This also finds the right
  tunnel for a peer when several have the same IPv4 address.
- Tests: `tests/system/test_linux_krib.py` run in `make test-freebsd`. Needs root in
  the FreeBSD CI VM.

## Others' next hop objects

With `nexthop_compat_mode=0` the kernel lists a route through a next hop
object by id only, and we skip the route. To resolve through it, krib reads
others' next hop objects too (`ip nexthop show`, and next hop events), and an
object that changes marks its routes changed.

This also covers an object that someone deletes: the kernel then deletes its
IPv4 routes without telling us, and we keep resolving through them.

## Restarts

- A panic in a protocol's task restarts that task. krib keeps its routes
  as stale until it converges, as it does
  [after a restart](design.md#startup-and-shutdown).
- With a second protocol, krib waits until each of them has converged.

## Later

- **Route model**: table, admin distance, metric and tag on a route.
  Next hops with MPLS labels, encapsulation, source address and MTU.
  Each comes with the feature that needs it.
- **Admin distance**: with the second protocol. BGP sets 20 for eBGP and
  200 for iBGP; krib compares numbers.
- **Blackhole routes**: for aggregates, RFC 7999 and static discards.
  Linux `ip route add blackhole`, FreeBSD `RTF_BLACKHOLE`.
- **Tunnels and EVPN**: encapsulation on a next hop
  (`encap ip dst ... dev ipip0`), VRFs, and bridge and neighbor entries
  for EVPN MAC routes.
- **Resolving through encapsulated routes**: if the IGP's route to a next
  hop is `10.255.0.1/32 encap mpls 100 via 192.0.2.1`, write our route with
  `encap mpls 100` too. Today we skip that route, so BGP doesn't use iBGP
  routes over an LDP or segment routing core, unless another route covers
  the next hop.
- **IGP cost from the IGP daemon**: get the cost of a next hop from the daemon
  itself when it doesn't write it to the kernel. Until then BGP can't prefer
  the closest exit there.
- **krib in its own process**, behind the same `KribClient`, if crashes
  ever call for it: snapshots then events, and a resync on restart.
- **Route protocol name**: `ip route` shows `proto ggrt` instead of
  `proto 210` in the Docker image, with an entry in
  `/etc/iproute2/rt_protos`.
- **Permission check at startup**: with `service krib` and no
  `CAP_NET_ADMIN`, the daemon exits instead of logging an error for every
  failed write.
- **Small items**: a pending prefixes metric, a `metric` change while the
  daemon runs, timed retries of failed routes.
