# High level

Draft. The rib is the layer between ggrt's routing protocols and the
kernel. This page is the long-term design. We build it in small steps.

## Problem

- BGP selects best paths, but nothing installs them in the kernel. ggrt can
  advertise routes but can't forward with them.
- Each protocol would otherwise read interfaces and write routes on its own.
  BGP already reads interfaces once per session, and OSPF and BFD will need
  link and address events.
- Several protocols can offer a route for the same prefix. Something has to
  pick one, and resolve next hops the kernel can't reach directly.

## Vision

```
     ggsh       gNMI / OpenConfig      lgd, your apps
       |                |                    |
 ======================= gRPC =================================
       |                |                    |
       v                v                    v
 +-----------------------------------------------------------+
 |  ggrtd (one process, one task each)                       |
 |                                                           |
 |   bgp       ospf       static                             |
 |    |  ^      |  ^       |                                 |
 |    |  |  routes down; interfaces, next hops and           |
 |    |  |  selected routes up                               |
 |    v  |      v  |       v                                 |
 |   rib: links, addresses, interface config;                |
 |        selection, next hop resolution and tracking,       |
 |        redistribution, route installs                     |
 +-----------------------------------------------------------+
        |
 ======================= backend ==============================
        v
   Linux (netlink) | FreeBSD (routing socket) | memory (tests) | your own
        |
        v
  kernel FIB --- switchdev driver ---> ASIC
```

- **One process.** The rib and every protocol run as tasks in
  `ggrtd`. They talk through Rust APIs, over channels: no wire protocol
  and no resync between processes.
- **gRPC:** management. ggsh, gNMI and a looking glass talk to `ggrtd`:
  `show bgp`, `show rib`. Stable and versioned, for any language.
- **Backend:** the rib reaches the kernel only through a pluggable
  backend. Nothing else talks to the kernel. Linux (netlink) and FreeBSD
  (routing socket) are both fully supported: interfaces, addresses and
  routes, read and write.
- The kernel stays the source of truth, so `ip route` keeps working. On a
  switch, a switchdev driver mirrors it into hardware.
- BFD is the exception: it needs tight timers and must survive a control
  plane restart, so it runs outside `ggrtd` (its own process, the kernel or
  hardware).

## Parts

The rib (`ggrt::rib`) is one task with two parts:

- **interfaces**: links and addresses, kept current from kernel events,
  and later interface config. Always on. Every protocol gets its
  interfaces from the rib, and nothing else has interface code.
- **table**: a table per source, selection by admin distance, next hop
  resolution and tracking, redistribution, and route writes to the
  kernel. On only with a `service rib { ... }` block in `ggrt.conf`.

A route server or reflector runs BGP and the rib with the table off.

The task has two kernel event sockets: one joins only the link and
address groups, the other only the route groups. A full table install
floods only the route socket, so link and address changes are never
dropped because of it. Both feed the same task, so a link change reaches
the table directly.

## Binaries

Both are thin `main`s over the same library, with the same `ggrt.conf` and
the same ggsh:

- `ggrtd`: the rib and every protocol with a `service` block.
- `ggbgpd`: BGP and the rib, for anyone running just BGP. As today:
  `ggbgpd --config ggrt.conf`. Other protocols' `service` blocks are an
  error.
- The library: the rib alone, or with a protocol, in your own program.

`RibClient` is the boundary between a protocol and the rib. If crashes
ever show we need it, the rib can move to its own process behind the same
API, without changing the protocols. To keep that possible:

- Protocols reach the rib only through `RibClient`: async messages that
  carry owned data. No shared state (no `Arc<RwLock>` view of the
  interface table) and no calls into rib internals.
- Every message is plain data that could be serialized to protobuf.
- Interfaces, next hops and selected routes come as event streams, not
  synchronous lookups. A subscriber gets a snapshot first, then events,
  on its own channel. A fresh snapshot follows any resync.

A split would still need new work: a full resync when either side
restarts.

## Crashes and restarts

- A panic in a protocol's task is caught and that task restarts. The rib
  and other protocols stay up. The rib keeps the protocol's routes
  as stale until it converges again.
- If the process dies, forwarding goes on: our routes stay in the kernel
  and the ASIC. At startup we mark them stale instead of deleting them, and
  reconcile once the protocols converge (BGP End-of-RIB, or a timeout).
- Each protocol tells the rib when it has converged. Once all have, or a
  timeout passes, the rib deletes the routes still stale.
- With that, we set the F bit for BGP graceful restart (and OSPF graceful
  restart, RFC 3623), so peers keep forwarding to us while we restart.
- An init system or container policy restarts the process.

## Route model

- A route has a table, prefix, source, admin distance, metric, tag and a
  next hop group.
- A route always points to a next hop group, even with one next hop. A
  group is a list of next hops with weights (ECMP). Groups are shared:
  many routes point to one group, so a next hop is resolved once and a
  change updates one group, not every route. This maps onto kernel next
  hop objects and ASIC next hop groups.
- A next hop is a gateway, an interface, both, or a blackhole. It keeps
  the address the protocol gave and what it resolved to (gateway and
  interface), linked.
- A next hop can carry a source address for our own traffic, MPLS labels
  or a tunnel encapsulation, and an MTU.

From day one: the table field, shared groups (one next hop each at
first), and given vs resolved next hops. These are hard to add later. The
rest comes with the feature that needs it.

## Kernel rules

- All our routes use one kernel protocol ID, 210, whatever their source.
  `ip route` on the host shows `proto 210`. The Docker image names it, so
  `ip route` inside it shows `proto ggrt`. The
  rib keeps each route's source itself. Other routing daemons treat 186
  (BGP), 188 (OSPF), 196 and others as their own and delete them at
  startup, so we don't use them.
- All our routes use one metric, 20 by default, set with `metric` in
  `service rib`. The kernel tells routes apart by table, prefix and metric,
  not protocol. A metric of our own keeps our writes off routes others add
  (`ip route add` uses 0). If another daemon on the host uses 20, set a
  different one.
- Every delete names protocol, metric and table. We never change or delete
  routes with other protocol IDs.
- Main table. A table of our own would need `ip rule`s, and rules are first
  match: they would break longest prefix match across sources.
- Routes others added (kernel routes) are read only to resolve next hops.
  They don't take part in selection. The kernel picks between theirs and
  ours by metric, so theirs win unless their metric is above ours.
- Plain routes with their gateways. Kernel next hop objects come later.

## Interfaces

- Links and addresses, kept current from kernel events on the link and
  address socket, which changes rarely.
- If it drops messages anyway (`ENOBUFS`), the rib dumps links and
  addresses again and sends each subscriber a fresh snapshot.
- Without carrier, a link counts as down.

## Kernel routes in the rib

- The rib keeps the kernel's routes, ours and others', from the route
  event socket.
- The kernel echoes every route we write to every route listener, so
  installing a full table sends us one message per route. The socket gets
  a large receive buffer (`SO_RCVBUFFORCE`). When it drops messages anyway
  (`ENOBUFS`), the rib dumps routes again and fixes what differs.
- Later: a BPF filter (`SO_ATTACH_FILTER`) on the route event socket drops
  the echoes of our own writes, by the write socket's `nlmsg_pid`. A full
  table install then sends nothing to it, and `ENOBUFS` becomes rare.
- When a link goes admin down, the kernel deletes every route through it
  and sends no route message, only the link change. On that link event,
  the rib marks our routes through the link as not installed and drops
  others' routes through it from its copy, and installs the selected ones
  again when the link comes back up.

## BGP

BGP is a client of the rib, like every protocol:

- To the rib: its best routes (with `service rib`).
- From the rib: links and addresses, and with `service rib`, next hop
  reachability and routes to redistribute.
- BGP never touches the kernel itself.

BGP has no one-shot interface lookups. Every interface and address it uses
(a session's local address, a usable next hop, a peer's `interface`) comes
from the rib, in `ggbgpd` and in the library alike.

## Steps

1. Backends: Linux (netlink), FreeBSD (routing socket), in-memory for tests.
2. BGP best route stream.
3. The table's shape: per-source tables and selection by admin distance,
   with BGP as its only source.
4. The rib installs the table's selected routes, run inside `ggbgpd`.
   Single-hop eBGP works here.
5. Interfaces in the rib: links and addresses, always on. BGP's one-shot
   interface lookups in `ggrt::net` move onto it and are removed. The rib
   keeps connected and kernel routes.
6. Next hop resolution in the rib: iBGP and multihop eBGP.
7. Restarts: keep our routes as stale and reconcile, restart a panicked
   task. Then BGP's restarting speaker side of graceful restart, which it
   lacks today (it is only a helper): R and F bits set when the kernel kept
   our routes, best path selection deferred until End-of-RIB from every
   peer or the selection deferral timer (RFC 4724 Section 4.1), then
   `converged(Bgp)` to the rib.
8. `ggsh show rib` and `show interfaces`.
9. Next hop tracking in BGP.

Later, when needed: `ggrtd` with a second source (static, OSPF), ECMP,
kernel next hop objects, VRFs, redistribution, interface config, BFD,
the BPF filter for our own kernel echoes.

# Low level

The first step: kernel installs for BGP.

Goal: `ggbgpd` with a `service rib { }` block installs its best routes in
the kernel and removes them, through the rib. Done when single-hop eBGP
routes get installed and removed on Linux and FreeBSD.

We build the rib's shape now, so later steps add to it instead of
rewiring: the data flow, the rib API, per-source tables and selection.
Next hop resolution and tracking, redistribution and a second source come
later.

## Data flow

```
BGP Loc-RIB --best route feed--> bgp adapter --RibChange--> rib
                                                             |
                                              selected route changes
                                                             v
                                       installer --KernelRoute--> backend --> kernel
```

- BGP never talks to the rib or the kernel directly. It exposes a feed.
- Every source goes through the rib. The installer only installs what the
  rib selected.

## Layout

```
ggrt/src/rib/
  mod.rs            RibTask and RibClient, RouteProtocol, NextHop, config
  table.rs          RibTable: per-source routes, selection, FIB state per prefix
  bgp.rs            adapter: BGP best route feed -> rib changes
  kernel.rs         KernelRoute, Backend trait, errors, installer
  kernel_linux.rs   netlink, over libc
  kernel_bsd.rs     routing socket, over libc
  kernel_memory.rs  in-memory (MemoryBackend), for tests and dry runs
```

- Flat, like `src/net`. Split a part into a folder when it outgrows one
  file.

- New cargo feature `rib`, like `bgp`. `ggbgpd` enables both. `rib/bgp.rs`
  needs both features.
- The `ggrt::bgp` module has no rib code: it only exposes the feed. The
  `ggbgpd` binary embeds the rib and connects the two.

## Shared types

```rust
/// Source of a route.
pub enum RouteProtocol {
    Bgp,
}

pub enum NextHop {
    Gateway(IpAddr),
    /// IPv6 link-local gateway, which needs an interface.
    GatewayDev(Ipv6Addr, u32), // ifindex
}
```

Later sources add a `RouteProtocol` variant each. In the kernel all our
routes share one marking: protocol 210 on Linux, `RTF_PROTO1` on FreeBSD.

## RibTable

```rust
/// What a source sends.
pub struct RibRoute {
    pub prefix: IpNetwork,
    pub protocol: RouteProtocol,
    pub distance: u8, // admin distance
    pub metric: u32,
    pub next_hops: Vec<NextHop>, // one in v1
}

/// Shared by every route with these next hops.
struct NextHopGroup {
    next_hops: Vec<NextHop>,
}

/// A route in the table: points to a group.
struct TableRoute {
    protocol: RouteProtocol,
    distance: u8,
    metric: u32,
    next_hop_group: Arc<NextHopGroup>,
}

pub enum RibChange {
    Set(RibRoute),
    Remove(IpNetwork),
}

pub enum FibState {
    NotInstalled,
    Installed(KernelRoute),
    Failed(KernelRoute, KernelError),
}

struct RibEntry {
    routes: Vec<TableRoute>, // best first, at most one per RouteProtocol
    fib: FibState,
}

pub struct RibTable {
    ipv4: PrefixMap<Ipv4Net, RibEntry>,
    ipv6: PrefixMap<Ipv6Net, RibEntry>,
    next_hop_groups: HashMap<Vec<NextHop>, Weak<NextHopGroup>>,
}

impl RibTable {
    /// Applies a source's changes. Returns prefixes whose selected route changed.
    pub fn apply(&mut self, protocol: RouteProtocol, changes: Vec<RibChange>) -> Vec<IpNetwork>;
    /// Removes all routes of a source, e.g. when it disconnects.
    pub fn remove_protocol(&mut self, protocol: RouteProtocol) -> Vec<IpNetwork>;
    /// The selected route's next hops.
    pub fn selected(&self, prefix: &IpNetwork) -> Option<&[NextHop]>;
    pub fn set_fib(&mut self, prefix: &IpNetwork, state: FibState);
}
```

- A route always points to a next hop group, even with one next hop. The
  table interns a route's next hops into a group: the same next hops give
  the same group. Routes hold an `Arc`, the lookup map a `Weak`, so a
  group is freed when its last route goes, with no counting of our own.
- After each batch, the table drops dead map entries
  (`retain(|_, group| group.strong_count() > 0)`). The map has one entry
  per distinct set of next hops, not per route, so this is cheap. Later,
  the entries it drops are the kernel next hop objects to delete.
- One table holds every source's route per prefix. A source gives at most
  one route per prefix: its own best.
- Selection: lowest distance, then lowest metric, then `RouteProtocol` order
  as a tie-break. `routes` is kept in that order, so the selected route is
  `routes.first()`. Re-sorted only for the prefixes a change touches.
- `PrefixMap` (`ggrt::net::prefix`) is a trie, so next hop resolution can
  do longest prefix match on the rib later.
- `fib` is what the kernel has for the prefix. It feeds `ggsh show rib`
  later (installed or failed, and why).
- An entry with no routes and `NotInstalled` is dropped.
- The rib knows nothing about backends. It is plain data, unit tested on
  its own.

## RibTask and RibClient

```rust
pub struct RibClient { /* mpsc sender */ }

impl RibClient {
    pub fn update(&self, protocol: RouteProtocol, changes: Vec<RibChange>);
    pub fn remove_protocol(&self, protocol: RouteProtocol);
    pub async fn shutdown(&self);
}

struct RibTask<B: Backend> {
    table: RibTable,
    backend: B,
    dirty: HashSet<IpNetwork>, // selected changed, kernel not written yet
}
```

- `RibClient` is the API between a protocol and the rib.
- `RibTask` runs as its own task, never in the BGP server loop.
- Loop: drain the channel, applying each message to the table and adding the
  returned prefixes to `dirty`. Then write up to about 1000 dirty prefixes
  and drain again. A flapping prefix costs one kernel write per chunk, not
  one per change.
- Write, per dirty prefix, comparing `table.selected()` with its `fib`:
  - selected, not installed: add
  - selected, installed: add (replace)
  - nothing selected, installed: delete
  - then `set_fib()` with the outcome
- Selected route -> `KernelRoute`: prefix and its group's next hops.
  Distance, metric and protocol stay in the rib. Every kernel route has
  protocol 210 and the configured metric, so an eBGP <-> iBGP flip is a
  replace. Kernel next hop objects come later.
- Errors per route:
  - `Unreachable`, `Exists`: `FibState::Failed`, count, log at debug. No
    retry until the route changes. Next hop resolution brings retries.
  - `NotFound` on delete: success.
  - `Permission` on startup: `ggbgpd` exits with a clear error, since
    the config asked for the rib.
- Metrics: `RibRoutesInstalled`, `RibInstallFailureCount` with a `Reason`
  dimension.
  Nothing in ggsh yet.

## Kernel backend

The backend is the thin layer that hides Linux and FreeBSD from the rest
of the rib. Above it, the rib deals only in `KernelRoute` and `KernelError`. Below
it, each backend handles its own OS: message formats, flags, error codes
and quirks. Nothing OS-specific leaks above it.

Both backends use the `libc` crate directly, with no netlink or routing
socket crate.

```rust
pub struct KernelRoute {
    pub prefix: IpNetwork,
    pub next_hops: Vec<NextHop>, // one in v1; more is RTA_MULTIPATH
}

pub enum KernelError {
    Unreachable,     // ENETUNREACH: gateway not on a connected subnet
    Exists,          // EEXIST: someone else's route is in the way (FreeBSD)
    NotFound,        // ESRCH/ENOENT on delete: treat as success
    Permission,      // EPERM: no CAP_NET_ADMIN / not root
    Io(io::Error),
}

pub trait Backend: Send + 'static {
    async fn add(&mut self, routes: &[KernelRoute]) -> Vec<Result<(), KernelError>>;
    async fn delete(&mut self, routes: &[KernelRoute]) -> Vec<Result<(), KernelError>>;
    /// Routes in the main table with our protocol IDs.
    async fn dump_ours(&mut self) -> Result<Vec<KernelRoute>, KernelError>;
}
```

- Batch calls: one result per route, in order. Linux sends the batch with
  one ACK per message and reads the ACKs back. Routes are never written
  one syscall round trip at a time.
- Main table only (254 on Linux, FIB 0 on FreeBSD).
- Each backend marks every route with our one ID. `dump_ours()` filters
  by it.
- Linux: `RTM_NEWROUTE` with `NLM_F_CREATE | NLM_F_REPLACE`, protocol 210
  (`RTPROT_GGRT`), priority set to the configured metric. Replace only
  matches our own route: the kernel keys on (table, prefix, tos,
  priority), not protocol, and the metric is ours. `RTM_DELROUTE` sets
  protocol, priority and table, since a delete
  matches only the fields it sends. The Docker image adds
  `210 ggrt` to `/etc/iproute2/rt_protos`.
  A `NETLINK_ROUTE` socket, our own attribute encode/decode, ACK and
  multi-part dump parsing. libc lacks a few items from `linux/rtnetlink.h`
  (`rtmsg`, `ifaddrmsg`): define them, and `RTPROT_GGRT`, in `kernel_linux.rs`.
  Unit tests cover encode and decode at the byte level.
- FreeBSD: `PF_ROUTE` socket, `RTM_ADD` / `RTM_CHANGE` / `RTM_DELETE`, our
  routes marked with `RTF_PROTO1` (open: check what other implementations
  use). FreeBSD has no route metric, so a prefix holds one
  route. If someone else's route is there, `RTM_ADD` gets `EEXIST`: we
  report `Exists` and never replace or change it. `RTM_CHANGE` only on
  prefixes we installed. Dump with `sysctl NET_RT_DUMP`, filtered by
  `RTF_PROTO1`.
- Memory (`MemoryBackend`): a `BTreeMap` of routes, with a way to inject
  errors per prefix, and a shared handle to read the state. For tests, dry
  runs and platforms without a backend.
- OS code sits behind `cfg(target_os)`, like `src/net/{linux,bsd}.rs`.

## BGP best route feed

BGP sends best route changes out of the server loop:

```rust
pub enum BestRouteChange {
    Set(BestRoute),
    Remove(IpNetwork),
}

pub struct BestRoute {
    pub prefix: IpNetwork,
    pub next_hop: NextHopAddr,
    pub ebgp: bool,
    /// Interface of the session the path came from, for link-local next hops.
    pub ifindex: Option<u32>,
}
```

- Enabled with a method on `BgpServer` before `start()`, which returns
  `mpsc::UnboundedReceiver<Vec<BestRouteChange>>`. When it isn't enabled,
  there is no cost.
- Hook: at the top of `BgpServer::propagate_routes` (server/propagate.rs),
  the single place every Loc-RIB change goes through. For each key in
  `delta.best_changed`:
  - only `RouteKey::Prefix` with unicast SAFI (no BGP-LS, no tunnel SAFI)
  - `loc_rib.get_best_path(key)` -> `Set`, none -> `Remove`
  - `RouteSource::Local` best path -> `Remove` (we don't install our own
    originated routes)
- One `Vec` per `propagate_routes` call. The send is cheap and never blocks
  the server loop. The channel is unbounded, but the rib drains it right away
  into its table, so memory stays bounded by the number of prefixes.
- `ifindex`: if the peer was configured with `interface`, use that
  interface's index. Otherwise, use the scope ID of the session's
  link-local address, or else `None`.
- On start the Loc-RIB is empty, so in-process there is nothing to
  resync. Keeping routes across a restart comes later.

## BGP adapter

`rib/bgp.rs` forwards the feed to `RibClient::update(RouteProtocol::Bgp, ..)`:

- `BestRoute` -> `RibRoute`: distance 20 for eBGP, 200 for iBGP; metric 0.
- Next hop: `Ipv4`/`Ipv6` -> `Gateway`. `Ipv6WithLinkLocal(global, ll)` ->
  `GatewayDev(ll, ifindex)` when `ifindex` is known, else
  `Gateway(global)`.
- `ggbgpd` spawns it next to the rib task.

## Config

- `service rib { }`: an empty block turns the rib on.
- `metric <n>`: the kernel metric for all our routes, default 20. A change
  reinstalls every route with the new metric and deletes the old ones.
- `conf::language` accepts `rib` as a service name. `conf::fs` round-trips
  it: the printer must write back what the parser reads.

## Shutdown and startup

- Startup, before the first install: `dump_ours()`, then delete them all,
  each with the metric it has (it may differ from the configured one).
  These are leftovers from a crash. Two `ggbgpd` with the rib on one host
  would delete each other's routes. That is not supported.
- Clean shutdown in `ggbgpd`: `bgp.shutdown()`, then
  `RibClient::shutdown()`, which deletes every installed route and waits up
  to a timeout.
- Graceful restart: we must keep the F bit clear in our OPEN, since our
  routes don't survive a restart. Today `peer/messages.rs` always sends
  R=0 and F=0 for GR and LLGR. Keep it that way, and keep a test for it.

## Tests

- RibTable unit tests, table-driven, no backend: each row is a list of
  `(protocol, changes)` and the expected selected routes and returned
  prefixes. Selection across sources uses a second `RouteProtocol` variant
  under `cfg(test)`: lower distance wins, metric breaks ties, removing the
  winner selects the next, `remove_protocol`.
- `RibTask` unit tests over `MemoryBackend`: rib changes in, expected kernel state
  and `FibState` out: add, replace next hop, eBGP <-> iBGP flip, remove,
  unreachable, exists, a coalesced flap.
- Integration `ggrt/tests/rib_install.rs`: an in-process server with
  `MemoryBackend` and `FakePeer`: an eBGP route is installed, withdrawn
  and deleted; an iBGP route is installed the same way, or fails as
  unreachable while other routes stay installed; peer down deletes its
  routes; shutdown deletes everything; startup cleans leftovers.
- Real kernel: `systests/linux.sh` (root): bgpd with `service rib`, a peer
  announces, check `ip route show proto 210 metric 20`, and with `metric 30`, withdraw, check
  it's gone, stop bgpd, check it's clean. FreeBSD: the same in `make test-freebsd`
  (open: does it run as root).
- Config: parse and print `service rib { }` and `metric`.

## Out of scope

Interfaces in the rib, next hop resolution and tracking, retries, redistribution,
a second real source (static, OSPF), `ggrtd`, ECMP, kernel
next hop objects, VRFs and other tables, keeping routes across a restart.

Until the rib has interfaces, BGP keeps today's interface lookups in
`ggrt::net`. The rib's interfaces replace them and they are removed.

Until the rib has interfaces, a link going down deletes our routes
without the rib noticing: their `FibState` stays `Installed` until the
route changes.

## Open

- FreeBSD marking flag for our routes.
- Root in the FreeBSD CI VM for a real routing socket test.
