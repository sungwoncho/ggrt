---
title: Architecture
weight: 13
---

How ggrt works inside: BGP and krib. For the repository layout, see
[AGENTS.md](../AGENTS.md).

## The big picture

A daemon is one process: a set of tasks that send each other messages
over channels. `ggrtd` runs krib and every protocol with a `service`
block in `ggrt.conf`. `ggbgpd` runs BGP and krib, for anyone running
just BGP. Both read the same `ggrt.conf` and serve the same gRPC API to
ggsh.

```
   ggsh / gRPC clients
          |
          v
   +-----------+  best routes   +-----------+
   |    BGP    |--------------->|   krib    |---> kernel
   |   tasks   |<---------------|   task    |<--- kernel events
   +-----------+  interfaces    +-----------+
```

- **BGP** runs sessions, applies policy and picks its best paths. It
  never touches the kernel.
- **krib** follows the kernel's links and addresses, picks a route per
  prefix across protocols, and installs it. See [krib](#krib).

Inside BGP:

```
   ggsh / gRPC clients
          |  requests: add peer, show routes, ...
          v
   +-------------+   peer up/down, routes    +-------------+
   |   Server    |-------------------------->|  BMP task   |  one per collector
   |             |                           +-------------+
   |             |   routes to send
   |             |-------------------------->+-------------+
   |             |                           |  Peer task  |  one per peer
   |             |<--------------------------|             |
   +-------------+   routes received,        +-------------+
                     session up/down                |
                                                TCP to the peer
```

- **The server** holds all routes, the peer list, policies and config. It
  is a single task, so it needs no locks. It decides which routes are best
  and what each peer is sent. It runs on its own thread, so sessions stay
  up while it works through a large table.
- **A peer task** runs one BGP session: connecting, the OPEN handshake,
  keepalives, and reading and writing messages. It holds no routes. It
  lives as long as the peer is configured and reconnects after failures.
- **A BMP task** sends events to one monitoring collector.

Each peer has 4 route update permits. Every `PeerUpdate` it sends to the
server takes one, and the permit goes back when the server drops the op.
With no permit free, the peer task stops reading its connection, so TCP
flow control slows down a peer that sends faster than the server keeps
up, and other peers' routes wait behind at most 4 of its updates.
Keepalives and timers keep running, and messages left unread still count
as received for the hold timer.

Listing routes (`ggsh`, gRPC or the library) reads a large table in steps
of 1000 routes, and the server handles other work in between. While peers'
updates are waiting, listings get at most half of the server's time. The
next step is read once the client has taken the last one, so a client that
stops reading costs only a list of prefixes, and one that disconnects ends
its listing. A listing isn't a snapshot: routes that change meanwhile show
up as they are when their step is read, and new ones are left out.

Each TCP connection has its own read and write tasks. A NOTIFICATION drops
the messages still waiting and goes out next. We keep trying to send it for
10 seconds, even after the session is closed.

## Routes

### Terms

- A **prefix** is a block of addresses, like `10.0.0.0/24`.
- A **path** is one way to reach a prefix: who sent it and its attributes
  (AS path, next hop, MED, ...).
- A **route** is a prefix and all the paths we know for it.

A peer usually sends one path per prefix. With ADD-PATH it can send
several.

### The tables

BGP has three kinds of table (RFC 4271 Section 3.2). Say peers A and B
both send `10.0.0.0/24`, and we pass it on to peer C:

- **Adj-RIB-In**, one per peer: what the peer sent us, as it sent it.
- **Loc-RIB**, one: every path from every peer that passed import policy,
  plus our own routes. Each route keeps its best path first.
- **Adj-RIB-Out**, one per peer: what we sent that peer.

We keep one route table per address family. Each peer's Adj-RIB-In and
the Loc-RIB are views of it. Each peer's Adj-RIB-Out is a separate table:

```
 RIB
 |- table, one per family (IPv4 and IPv6 have a prefix trie)
 |    10.0.0.0/24  received: path from A, path from B   <- Adj-RIBs-In
 |                 accepted: path from A (best), path from B  <- Loc-RIB
 |    10.0.1.0/24  received: path from A (rejected)
 |                 accepted: (none)
 |
 |- prefixes each peer sent, per family
 |    A -> 10.0.0.0/24, 10.0.1.0/24
 |    B -> 10.0.0.0/24
 |
 `- Adj-RIB-Out, one per peer
      C -> 10.0.0.0/24  path from A
```

Each peer also has an index of the prefixes it sent, so work on one peer's
routes costs only as much as that peer's table.

### How a route flows

```
 UPDATE from A                                          UPDATE to C
      |                                                      ^
      v                                                      |
 A's Adj-RIB-In --checks, import policy--> Loc-RIB --export policy--> C's Adj-RIB-Out
```

1. A path arrives from A. It is stored in A's Adj-RIB-In as received.
2. It is checked for AS path loops, a next hop that is our own address, a
   wrong first AS and route reflector loops. A path that fails is treated
   as withdrawn.
3. A's import policy accepts, changes or rejects it.
4. If accepted, it goes into the Loc-RIB, and the route's paths are ranked
   again.
5. If the best path changed, each other peer's export policy decides what
   to send it. Its Adj-RIB-Out records what was sent, so we know what to
   withdraw later.

### Why keep the Adj-RIB-In

The Adj-RIB-In holds what a peer sent before our checks and policy
changed or rejected it. That lets us:

- run import policy again without asking the peer to resend, e.g. when an
  RPKI change makes a route valid or invalid.
- show what a peer sent (`ggsh` and BMP).
- remember which routes are stale during a graceful restart or route
  refresh (see below).

### Keeping the tables in step

A peer's accepted paths always come from its received paths: every one of
them has a received path at the same prefix. Received paths can be more,
such as paths the import policy rejected.

An RPKI change for `10.0.0.0/8` re-checks only the prefixes under it,
including routes import policy rejected. A new address family is one more
map in the table.

### Best path

Paths are ranked by the usual BGP rules (RFC 4271 Section 9.1.2.2). MED is
only compared between paths from the same neighbor AS, so paths are ranked
within each neighbor AS first, then merged.

### ADD-PATH (RFC 7911)

With ADD-PATH, a peer can send several paths for one prefix, each with a
path ID, and we can send several to it.

- Peers without ADD-PATH are sent only best-path changes.
- Peers with ADD-PATH are sent every path that changed.
- We give each path our own ID for sending. The peer's ID is kept so its
  withdrawals find the right path.
- Configure sending with `add-path-send all` in a peer's `family` block.
  Receiving can only be turned on over gRPC.
- ADD-PATH is offered for IPv4 and IPv6 only. BGP-LS routes are sent
  and received without path IDs.

RFC 7911 Section 4: "A BGP speaker that wishes to indicate support for
multiple AFI/SAFIs MUST do so by including the information in a single
instance of the ADD-PATH Capability." A peer that splits them into one
capability per family still works: we merge them. Both OPENs below
negotiate ADD-PATH for IPv4 and IPv6:

```
one capability (RFC)                split (accepted)
Capabilities                        Capabilities
|- Multiprotocol  IPv4 unicast      |- Multiprotocol  IPv4 unicast
|- Multiprotocol  IPv6 unicast      |- Multiprotocol  IPv6 unicast
`- ADD-PATH       IPv4, IPv6        |- ADD-PATH       IPv4
                                    `- ADD-PATH       IPv6
```

### Stale routes (GR, LLGR, route refresh)

Graceful restart (RFC 4724), long-lived graceful restart (RFC 9494) and
enhanced route refresh (RFC 7313) all work the same way: keep a peer's
routes while it sends them again, then remove the ones it didn't resend.

```
 1. mark    all of A's paths in a family are marked stale
 2. resend  A sends its paths again; each one it resends is fresh again
 3. sweep   paths still stale are removed
```

- **Graceful restart** marks when the session drops and sweeps when the
  peer sends End-of-RIB or the restart timer expires. If the session drops
  again first, routes still stale from the last restart are removed. The
  server remembers which families a restart marked, so routes stale only
  from a route refresh are kept.
- **LLGR** keeps stale routes longer at low preference. When it starts,
  routes tagged NO_LLGR are dropped and the rest are tagged LLGR_STALE.
- **Route refresh** marks when the peer sends a BoRR and sweeps on EoRR or
  when the stale timer expires.

The stale mark is kept only on the received path. A sweep looks only at
that peer's routes, through its index, so its cost depends on the size of
the peer's table, not the whole table. A peer can send route refresh markers as
often as it likes, so this matters.

## Peer sessions

### States

```
 Idle --start--> Connect --dial fails--> Active --retry--> Connect
 Connect / Active --TCP up--> OpenSent --OPEN--> OpenConfirm --KEEPALIVE--> Established
```

- Any failure (hold timer, NOTIFICATION, TCP loss) goes back to Idle. The
  peer task reconnects after the idle hold time.
- A failed dial goes to Active, not Idle: we keep listening for the peer
  and redial on the retry timer. This differs from RFC 4271.
- With damping on, the idle hold time doubles on each consecutive failure,
  up to 120 seconds (RFC 4271 Section 8.1.1). Failures from collisions
  don't count.
- A passive peer never dials. It waits for the peer to connect.

### Collisions (RFC 4271 Section 6.8)

Both sides can dial at once, which gives two connections for one peer. The
peer task owns both and picks one:

- An incoming connection is handed to the peer task, never handled by the
  server.
- While our own dialed connection is still opening, an incoming one is held
  as a candidate.
- When the peer's first OPEN arrives, the side with the higher BGP ID wins
  (higher ASN on a tie, RFC 6286). The losing connection gets a CEASE.
- If the dial fails, or the dialed connection dies first, the held one takes
  over.
- A new connection from the peer while its own earlier one is still opening
  is held too. The peer only dials again once it has given up the earlier
  one, for example after a reboot. When the peer's OPEN arrives on the new
  one, the earlier one gets a CEASE and the session continues on the new
  one, without waiting out the earlier one's hold time. Routes kept for a
  graceful restart stay.
- With graceful restart negotiated, a new connection from the peer while
  Established is either the peer coming back after a restart, or the
  losing connection of a simultaneous dial that the peer is about to
  close. We keep the session and run the OPEN and KEEPALIVE exchange on
  the new connection. If the peer completes it, the peer has restarted:
  the new connection replaces the old session and the routes are kept.
  If the peer closes it instead, we drop it and keep the session.
  Without graceful restart, the new connection is rejected.

## Errors in UPDATEs (RFC 7606)

A malformed attribute doesn't reset the session:

- Bad ORIGIN, AS_PATH, NEXT_HOP and similar: the routes in the UPDATE are
  treated as withdrawn. So is an MP_REACH_NLRI next hop that can't be a
  host, like `::` or a multicast address (RFC 4760 Section 3, RFC 4271
  Section 6.3). `::` followed by a link-local address is accepted. A next
  hop of the wrong length still resets the session, as we can't find the
  NLRI after it (RFC 7606 Section 7.11).
- Most bad optional attributes: the attribute is dropped and the route
  kept.
- LOCAL_PREF from an eBGP peer is ignored.
- Routes for an address family that wasn't negotiated are dropped before
  they are parsed. An unknown AFI or SAFI code still resets the session.

## NEXT_HOP on export

- eBGP peers, and peers with `next-hop-self`, get our own address.
- iBGP peers and route server clients get the route's next hop unchanged.

Our own address comes from the session. For the other family, we use the
first address of that family on the session's interface, skipping loopback,
link-local and multicast addresses:

| | IPv4 session | IPv6 session |
|---|---|---|
| IPv4 routes | session address | first IPv4 address on the interface |
| IPv6 routes | first IPv6 address on the interface | session address |

- On an IPv6 session with extended next hop (RFC 8950), IPv4 routes get
  the IPv6 address.
- If we have no address in a route's family, eBGP keeps the route's next
  hop, and a `next-hop-self` peer isn't sent the route.
- A dual-stack listener reports IPv4 sessions as `::ffff:a.b.c.d`. We store
  them as plain IPv4.

## BMP (RFC 7854)

The daemon connects to BMP collectors (default port 11019) and streams:

- Peer Up and Peer Down when sessions change.
- Route Monitoring for routes as they are received.
- Statistics, if `statistics-timeout` is set.

A collector added while the daemon runs first gets Peer Up for every
established peer, then each peer's current routes. Messages are batched
(up to 100 messages or 100 ms). A lost collector is retried with backoff,
up to 30 seconds.

```
service bgp {
  bmp-server 127.0.0.1:11019 {
    statistics-timeout 60   # seconds; omit to disable
  }
}
```

## Metrics

Metrics go to a sink chosen in the `telemetry` config block: JSON lines,
CloudWatch EMF, or a Prometheus endpoint. Without the block they cost
nothing. Each server has its own sink, so several servers in one process
report separately.

- Metric names and dimensions are a public contract: dashboards and alarms
  depend on them, so renaming one is a breaking change.
- Names are PascalCase and end in their unit (`Count`, `Seconds`, `Bytes`).
  Counters that only grow end in `Total`. Every metric has a `RouterId`
  dimension.
- Prometheus uses snake_case names with a `bgpgg_` prefix
  (`PeerCount` -> `bgpgg_peer_count`). Its endpoint has no authentication,
  so keep it on loopback unless the network is trusted.
- Event metrics are emitted when the event happens. Gauges are emitted
  every 60 seconds.

## Config

Config changes only through ggsh, gRPC or the library, never by editing
`ggrt.conf` while the daemon runs. Every change is saved to `ggrt.conf`, so
it survives a restart. What's saved is what the router was told: peers,
policies, sets, BMP, RPKI and announced routes. What it learned, such as
routes and sessions, isn't saved.

A change is checked in full before anything happens. If it's valid, it's
written to the file and then applied. If it isn't, nothing changes. The
previous file is kept as `ggrt.conf.prev`.

`ggsh configure` edits a copy of the config. If someone else changed the
config in the meantime, `commit` doesn't overwrite their change: ggsh
redoes your commands on the new config, shows the diff and asks you to
commit again.

The daemon rewrites only its own `service` block. The rest of the file, and
the order and `#` comments in the block, stay as written.

Changing a peer resets its session only when it has to. `admin-down`,
`graceful-shutdown`, policies and the peer's name apply to the running
session.

`asn`, `router-id` and `listen-addr` can't change at runtime, since they
affect every session. To change them, stop the daemon, edit `ggrt.conf` and
start it again.

gRPC is served only on a local socket, so its file permissions decide who
can change the config. ggsh finds the socket without any setup. To manage a
remote router, forward its socket over SSH.

## Library API

ggrt is meant to be used from Rust programs as well as through the daemons.
A program imports ggrt, runs the protocols it needs in its own process and
drives them with typed calls, without the daemons or gRPC.

```rust
let bgp = ggrt::bgp::Server::start(config).await?;
bgp.add_peer(peer_config).await?;
bgp.announce(route).await?;
bgp.shutdown().await;
```

### What exists

- BGP starts from a config built in code. A config file is optional.
- The server handle has one async method per operation, with typed errors.
  The gRPC service is a thin layer over the same handle, so the Rust API
  can't fall behind gRPC.
- `ggbgpd` and `ggrtd` are thin wrappers: they start krib and the
  protocols, connect them, and serve gRPC.
- A program can start krib and connect BGP's best route stream to it,
  or run BGP with krib's installs off.
- Several servers can run in one process. The library never installs a
  logger or other global state.

### The plan

The program is the router: ggrt gives it parts and the program wires them
together.

- **Every protocol looks the same**: start it from its config, get a
  handle, call methods on it, shut it down. A shared trait covers what all
  protocols have in common (start, reload config, shut down).
- **Protocols never talk to each other**, only to krib. If krib
  ever has to move to its own process, the same calls go over the wire.
- **Policy hooks** in Rust may come later, run after config policies.

Remaining steps, each when something needs it:

1. Move types every protocol shares (next hop, route source, address
   family) out of the BGP module, and add the shared protocol trait. With
   the second protocol.
2. Rust policy hooks, when someone needs them.

## krib

krib (stands for kernel and RIB) sits between the routing protocols and the
kernel: it holds the kernel's interfaces and the routes from every
protocol. Nothing else talks to the kernel.

```
   bgp
     |  best routes   ^  interfaces
     v                |
   krib: interfaces, next hop resolution, installs
     |
   kernel (netlink on Linux, routing socket on FreeBSD)
```

- **Interfaces** are always on. krib follows links and addresses from
  kernel events. BGP asks krib for an interface when it needs one, and
  keeps no copy of its own.
- **Installs** are on with a `service krib { }` block. BGP's best route
  for each prefix goes into the kernel as a plain route.
- **Next hops.** A next hop from a `multihop false` peer must be on a
  connected subnet. One from a `multihop true` peer (iBGP, multihop
  eBGP) is looked up in the kernel's routes and ours, and we install the
  gateway we find, never through the default route. If the route to a
  next hop changes, we rewrite our routes through it to match.
- **Our routes in the kernel** all use protocol 210 and one metric (20 by
  default, configurable), in the main table. The metric is ours: we may
  replace or delete any route at it. We never change routes at other
  metrics. When another route for the same prefix has a lower
  metric, the kernel uses that one. If someone else deletes or changes
  one of ours, we install it again.
- **The kernel's routes**, connected subnets included, sit in the same
  table as ours, kept up to date from kernel events on Linux. krib resolves
  next hops through them. They never take part in choosing ours: the kernel
  picks between theirs and ours by metric.
- **Stop and start.** We delete our routes when we stop, and any left
  from a crash when we start.
- **Link down.** The kernel deletes routes through a link that goes down,
  without telling anyone. When a link goes down or comes back up, we
  read the kernel's routes again and install the missing ones of ours. A
  link that loses carrier keeps its routes in the kernel. BGP isn't told
  about links: it notices when the session fails.
