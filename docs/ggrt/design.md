---
title: Design
weight: 3
---

How BGP, krib and the daemons fit together.

## The big picture

A daemon is one process: a set of tasks that send each other messages
over channels. `ggrtd` runs krib and every protocol with a `service`
block in `ggrt.conf`. `ggbgpd` runs BGP and krib, for anyone running
just BGP. Both read the same `ggrt.conf` and serve the same gRPC API to
ggsh.

```mermaid
flowchart TD
  clients["ggsh / gRPC clients"] <-->|local socket| grpc
  peers["BGP peers"] <-->|TCP| bgp
  subgraph daemon["ggrtd or ggbgpd"]
    grpc["gRPC server"] -->|"config, show commands"| bgp["BGP tasks"]
    grpc -->|"config, show routes, next hops"| krib["krib tasks"]
    bgp -->|"best routes, next hops to track"| krib
    krib -->|"next hop states, interfaces"| bgp
  end
  krib -->|installs| kernel["kernel"]
  kernel -->|events| krib
```

- **BGP** runs sessions, applies policy and picks its best paths. It
  never touches the kernel.
- **krib** follows the kernel's links and addresses, picks a route per
  prefix across protocols, and installs it. See [krib](#krib).

For the inside of BGP, see [BGP Design](../bgp/design.md), and for krib, [krib Design](../krib/design.md).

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

Routing goes on while a change waits for the disk. The change applies once
the file is written. Until then, later changes wait, and so do showing and
checking the config.

```mermaid
sequenceDiagram
  participant ggsh
  participant daemon
  participant file as ggrt.conf
  ggsh->>daemon: configure: get the config
  daemon-->>ggsh: running config
  Note over ggsh: edit a copy
  ggsh->>daemon: commit
  Note over daemon: check all of it
  daemon->>file: write, keep the old one as ggrt.conf.prev
  Note over daemon: apply: peers, policies, routes
  daemon-->>ggsh: done
```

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
affect every session. Neither can krib's `metric`, or whether there is a
`service krib` block. To change them, stop the daemon, edit `ggrt.conf` and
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

```mermaid
flowchart TD
  bgp["BGP"] -->|best routes| krib["krib: interfaces, next hop resolution, installs"]
  krib -->|interfaces, next hop states| bgp
  krib <--> kernel["kernel: netlink on Linux, routing socket on FreeBSD"]
```

- **Interfaces** are always on. krib follows links and addresses from
  kernel events. BGP looks up a session's interface in krib when the
  session starts. With `service krib`, krib also sends BGP the interfaces
  when a link or address changes, and BGP finds each session's again.
- **Installs** are on with a `service krib { }` block. BGP's best route
  for each prefix goes into the kernel as a plain route.
- **Next hops.** A next hop from a `multihop false` peer must be on a
  connected subnet. One from a `multihop true` peer (iBGP, multihop
  eBGP) is looked up in the kernel's routes and ours, and we install the
  gateway we find, never through the default route. If the route to a
  next hop changes, we rewrite our routes through it to match.
- **Next hop tracking.** BGP subscribes to the next hop of every path it
  receives. krib sends whether it can be reached and at what metric, and
  sends it again when that changes. BGP then picks the best path again for
  each prefix with that next hop, and updates krib and its peers.
- **Peers wait for installs.** With installs on, we advertise a new best
  route once krib has tried to write it, so peers don't send traffic we
  would drop (RFC 4271 Section 9.1.3). A route the kernel refuses is still
  advertised. Routes we originate don't wait, as krib doesn't install them.
  A peer that already has the route we replace keeps the old one until then.
  A peer that gets no path for the prefix anymore gets the withdrawal at
  once. With ADD-PATH, withdrawing one of several paths waits like an
  announcement. End-of-RIB waits for the routes that were on their way to
  the kernel when the peer came up.
- **Our routes in the kernel** all use protocol 210 and one metric (20 by
  default, configurable), in the main table. The metric is ours: we may
  replace or delete any route at it. We never change routes at other
  metrics. When another route for the same prefix has a lower
  metric, the kernel uses that one. If someone else deletes or changes
  one of ours, we install it again.
- **Connected subnets.** We don't install a route for a subnet one of our
  interfaces is on while that interface is up, so a peer can't take over
  the link we reach other routers on.
- **The kernel's routes**, connected subnets included, sit in the same
  table as ours, kept up to date from kernel events on Linux. krib resolves
  next hops through them. They never take part in choosing ours: the kernel
  picks between theirs and ours by metric.
- **Stop and start.** Our routes stay in the kernel when we stop. When we
  start again, we delete those that no peer sends anymore.
- **Link down.** The kernel deletes routes through a link that goes down,
  without telling anyone about the IPv4 ones. We work out which ones are gone,
  and install ours again when the link is back. If
  a link only loses carrier, the kernel keeps its routes, but we delete
  ours. In both cases BGP learns that the next hops on the link are
  unreachable and stops using their routes, but the session stays up until
  its hold timer expires.
