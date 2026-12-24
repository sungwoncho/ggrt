# krib

Draft. krib is the layer between ggrt's routing protocols and the
kernel. This page says what krib does today, then what comes later
under "Future work".

## Problem

- BGP selects best paths, but nothing installs them in the kernel. ggrt can
  advertise routes but can't forward with them.
- Each protocol would otherwise read interfaces and write routes on its own.
  BGP already reads interfaces once per session, and OSPF and BFD will need
  link and address events.
- Several protocols can offer a route for the same prefix. Something has to
  pick one, and resolve next hops the kernel can't reach directly.

## Vision

Where krib is going. Everything here that isn't in the sections after
it is future work.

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
 |   krib: links, addresses, interface config;               |
 |        selection, next hop resolution and tracking,       |
 |        redistribution, route installs                     |
 +-----------------------------------------------------------+
        |
 ====================== Kernel trait ===========================
        v
   Linux (netlink) | FreeBSD (routing socket) | memory (tests) | your own
        |
        v
  kernel FIB --- switchdev driver ---> ASIC
```

- **One process.** krib and every protocol run as tasks in
  `ggrtd`. They talk through Rust APIs, over channels: no wire protocol
  and no resync between processes.
- **gRPC:** management. ggsh, gNMI and a looking glass talk to `ggrtd`:
  `show bgp`, `show krib`. Stable and versioned, for any language.
- **Kernel trait:** krib reaches the kernel only through the `Kernel`
  trait. Nothing else talks to the kernel.
- The kernel stays the source of truth, so `ip route` keeps working. On a
  switch, a switchdev driver mirrors it into hardware.
- BFD is the exception: it needs tight timers and must survive a control
  plane restart, so it runs outside `ggrtd` (its own process, the kernel or
  hardware).

# Today

## What krib does

krib (`ggrt::krib`) is one task with three parts:

- **Interfaces**: links and addresses. Always on. krib keeps the only
  copy: BGP asks krib for an interface when it needs one, and keeps none
  of its own.
- **Fib**: a copy of the kernel's main table, ours and others'
  routes, connected subnets included. Always on. krib checks our routes
  against it, and next hop resolution, which comes later, looks in it;
  today `KribClient::fib_lookup()` looks one up.
- **Routes**: BGP's best routes, and installs of them in the kernel's
  main table. On only with a `service krib { ... }` block in `ggrt.conf`.

A route server or reflector runs BGP and krib with installs off.

Kernel installs and kernel routes work on Linux. On FreeBSD krib reads
interfaces, it keeps no kernel routes, and installing routes is an error
at startup.

## Binaries

Both are thin `main`s over the same library, with the same `ggrt.conf` and
the same ggsh:

- `ggrtd`: krib and every protocol with a `service` block.
- `ggbgpd`: BGP and krib, for anyone running just BGP. As today:
  `ggbgpd --config ggrt.conf`. Other protocols' `service` blocks are an
  error.
- The library: krib alone, or with a protocol, in your own program.

`KribClient` is the boundary between a protocol and krib:

- Protocols reach krib only through `KribClient`: async messages that
  carry owned data. No shared state (no `Arc<RwLock>` view of the
  interface table) and no calls into krib internals.
- Every message is plain data that could be serialized to protobuf.
- A protocol asks krib for an interface, by name or by an address of
  ours, with a
  request that carries a reply channel. krib answers from its copy. No
  protocol keeps a copy of krib's state.

## BGP

BGP is a client of krib, like every protocol:

- To krib: its best routes.
- From krib: interfaces, by asking.
- BGP never touches the kernel itself.

BGP never reads interfaces from the kernel. Every interface and address it
uses (a session's local address, a usable next hop, a peer's `interface`)
it asks krib for, in `ggbgpd` and in the library alike. A library user
who gives BGP no krib gets one started for it, with installs off.

## Kernel rules

- All our routes use one kernel protocol ID, 210, whatever their source.
  `ip route` on the host shows `proto 210`. The Docker image names it, so
  `ip route` inside it shows `proto ggrt`. krib keeps each route's
  source itself. Other routing daemons treat 186 (BGP), 188 (OSPF), 196
  and others as their own and delete them at startup, so we don't use
  them.
- All our routes use one metric, 20 by default, set with `metric` in
  `service krib`. The kernel tells routes apart by table, prefix and metric,
  not protocol. A metric of our own keeps our writes off routes others add
  (`ip route add` uses 0, so `metric 0` is an error). If another daemon on
  the host uses 20, set a different one.
- Every delete names protocol, metric and table. A replace matches prefix
  and metric, not protocol, so it takes someone else's route at our
  metric: the metric is ours. We never change routes at other metrics.
- Main table. A table of our own would need `ip rule`s, and rules are first
  match: they would break longest prefix match across sources.
- Routes others added don't take part in selection. The kernel picks
  between theirs and ours by metric, so theirs win unless their metric
  is above ours.
- Plain routes with their gateways, one next hop each.
- An IPv4 route with an IPv6 gateway carries it in `RTA_VIA`,
  which needs Linux 5.2 or later.
- On carrier loss the kernel keeps routes through the link, flagged
  `linkdown`, and still forwards with them. Until next hop tracking, an
  operator can set `net.ipv4.conf.all.ignore_routes_with_linkdown=1` (and
  the `net.ipv6` one) so the kernel skips them. BGP still advertises
  them: see "Fast external fallover".

## Interfaces

- krib keeps a copy of links and addresses, so lookups are cheap and it
  can tell what changed. It reads them again on each event from the link
  and address socket, which changes rarely.
- If that socket drops messages (`ENOBUFS`), krib reads links and
  addresses again.
- A link is up when it is admin up and has carrier. A next hop on a named
  interface that is down counts as gone. A plain gateway route stays in
  the kernel on carrier loss, flagged `linkdown`, and krib leaves it.

## Fib

- The rib is what our daemons want. The fib (`Fib`) is what the kernel
  has: every route in the main table, ours and others', from kernel
  events and our own writes. Plain data, keyed like the kernel by
  prefix and metric, in a trie for longest match. Connected
  subnets come with it: the kernel adds a route for each address's
  subnet.
- Kernel routes never take part in selection: selection is between our
  daemons' routes. The kernel picks between theirs and ours by metric.
- Each route has a kind: unicast with its next hops (gateway, interface,
  or both, several with ECMP), or blackhole, unreachable or prohibit with
  none. A next hop under a more specific blackhole is unreachable, so
  resolution needs them. Other tables and cached routes are left out.
- Resync: krib replaces the fib with a fresh read of every route at
  startup, when interfaces change, and when route events are lost
  (`ENOBUFS`). A link going down deletes the routes through it without a
  route message, so only a fresh read shows what's gone.
- Repair: after a resync or a route event, krib checks that the fib still
  has each route we installed. If another process deleted or changed
  one, krib writes ours again. A resync also retries the ones that
  failed. The kernel adds the interface to a route we wrote without one,
  so the check ignores it.
- Every route is a copy of what the kernel already holds, ours included,
  about 100 bytes each: about 100 MB for a full table.
- Lookup: `fib_lookup(addr)`, longest match then lowest metric, never
  one of ours: today all ours are BGP's, and a BGP next hop must not
  resolve through a BGP route (RFC 4271 Section 9.1.2.1). Once static or
  OSPF install too, resolution also looks in the rib for their routes.

## Data flow

```
BGP Loc-RIB
    |  KribChange
    v
krib: rib selects
    |  selected route changes
    v
KribTask write
    |  KernelRoute
    v
Kernel trait --> kernel
```

- BGP turns its best path changes into `KribChange`s and sends them to
  krib through `KribClient`. It never talks to the kernel.
- Every source goes through krib. `KribTask` writes only what the rib
  selected.

## Layout

```
ggrt/src/krib/
  mod.rs            KribClient, RouteProtocol, ProtocolRoute, KernelRoute, KribOp
  task.rs           start() and KribTask: applies ops, writes the kernel
  interface.rs      the kernel's interfaces (getifaddrs) and lookups in them
  fib.rs            Fib: the kernel's main table, longest match
  rib.rs            Rib: per-source routes, selection, FIB state per prefix
  kernel.rs         Kernel trait, errors
  kernel_linux.rs   routes and events over netlink
  netlink.rs        netlink socket, message framing, socket filter
  kernel_bsd.rs     routing socket, over libc
  kernel_memory.rs  in-memory (MemoryKernel), for tests and dry runs
```

- Flat, like `src/net`. Split a part into a folder when it outgrows one
  file.
- Cargo feature `krib`, like `bgp`. `bgp` needs `krib`.
- krib has no BGP code. Messages to it are plain data: prefixes and next
  hops, not BGP paths.

## Shared types

```rust
/// Source of a route.
pub enum RouteProtocol {
    Bgp,
}

/// A next hop as a protocol gives it: a gateway.
pub enum ProtocolNextHop {
    Global(IpAddr),                  // 192.0.2.1
    LinkLocal(Ipv6Addr, u32),        // fe80::2 on the interface with this index
}

/// A next hop of a protocol's route, with its share of the traffic.
pub struct WeightedNextHop {
    pub next_hop: ProtocolNextHop,
    pub weight: u16, // 1 to 256
}

/// A protocol's route, as it gives it.
pub struct ProtocolRoute {
    pub protocol: RouteProtocol,
    pub prefix: IpNetwork,
    pub next_hops: Vec<WeightedNextHop>, // several for ECMP, none removes
}

/// A protocol's route as the rib keeps it: its next hops in a shared group.
pub struct RibRoute {
    pub protocol: RouteProtocol,
    pub prefix: IpNetwork,
    pub next_hop_group: Arc<NextHopGroup>,
}

/// Next hops shared by every route through them.
pub struct NextHopGroup {
    pub next_hops: Vec<WeightedNextHop>, // sorted, one per next hop
}

/// A route as we write it to the kernel.
pub struct KernelRoute {
    pub prefix: IpNetwork,
    pub next_hops: Vec<KernelNextHop>, // several for ECMP
}

pub struct KernelNextHop {
    pub gateway: IpAddr,
    pub ifindex: Option<u32>, // for a link-local gateway
    pub weight: u16,
}
```

- Three forms: what a protocol gave, what the rib keeps (the same, with
  its next hops in a shared group, see "Next hop groups"), and what it
  resolves to in the kernel. A protocol gives a link-local next hop's interface by kernel
  index, which a rename keeps. BGP gives the index of the interface the
  source peer's last session ran on, so stale routes keep it after the
  session goes down. If the interface is created again, its index
  changes and those routes stay out until a new session. krib turns the
  selected route into a `KernelRoute` when it writes it. A link-local
  next hop whose interface is gone or down is left out; with none left,
  the route is not installed.
  When a link comes, goes, or goes up or down, routes with a link-local
  next hop on it are written again.
- A next hop that would resolve through the route itself once installed
  is left out too (RFC 4271 Section 9.1.2.1): the route covers its
  gateway, and beats every other route in the fib to it, by length, then
  metric. A neighbor's /128 for its own address is one: with it in the
  kernel, Linux refuses every other IPv6 route through that neighbor.
  With none left, the state is `Failed` with `ResolvesItself`. A next hop
  on a named interface needs no route, so it always stays. If the fib has
  no other route to the gateway, the kernel decides. krib remembers the
  routes that cover a next hop of their own, normally few, and checks
  them again when a kernel route overlapping them changes and after a
  resync. Routes that resolve each other aren't detected. BGP still
  selects and advertises the route until next hop tracking.
- `KernelRoute` has no protocol: every kernel route of ours has protocol
  210, whatever its source.
- One plain kernel route per prefix, with its next hops, always in
  `RTA_MULTIPATH` on Linux, even a single one, each with its weight.
  Weights are 1 to 256, the range of a multipath route on Linux. BGP
  sends weight 1 until something gives it weights (e.g. link
  bandwidth).
  The repair check wants exactly our next hops, so another next hop
  added to our route makes us write it again. Next hop objects
  save writes only when a next hop starts resolving differently. A
  single-hop eBGP gateway is the peer itself, so it never does.
- `fib_state` keeps each written route's next hops, not its group.
- A link-local next hop's interface comes from the BGP session it was
  learned on, not from the kernel's neighbor table: the same link-local
  address can be on several links, and a neighbor shows up there only
  after traffic to it.

In the kernel all our routes share one marking: protocol 210 on Linux.

## Rib

```rust
pub enum KribChange {
    Set(ProtocolRoute),
    Remove(RouteProtocol, IpNetwork),
}

/// What the kernel has for a prefix.
pub enum FibState {
    NotInstalled,
    Installed(KernelRoute),
    Failed(KernelRoute, KernelError),
}

/// A prefix: every protocol's route for it, and what the kernel has.
struct Destination {
    routes: Vec<RibRoute>, // best first, at most one per RouteProtocol
    fib_state: FibState,
}

pub struct Rib {
    ipv4: PrefixMap<Ipv4Net, Destination>,
    ipv6: PrefixMap<Ipv6Net, Destination>,
    pending: HashSet<IpNetwork>, // kernel route may not match the selected one
    next_hop_groups: HashMap<Vec<WeightedNextHop>, Weak<NextHopGroup>>,
    groups_by_interface: HashMap<u32, Vec<Weak<NextHopGroup>>>, // link-local next hops
}

impl Rib {
    /// Applies changes. Prefixes whose selected route changed become pending.
    pub fn apply(&mut self, changes: Vec<KribChange>);
    /// Removes all routes of a source, e.g. when it disconnects.
    pub fn remove_protocol(&mut self, protocol: RouteProtocol);
    /// Makes a prefix pending, so it is written again.
    pub fn mark_pending(&mut self, prefix: IpNetwork);
    /// Takes up to `max` pending prefixes.
    pub fn take_pending(&mut self, max: usize) -> Vec<IpNetwork>;
    /// The route chosen for the kernel among protocols' routes.
    pub fn selected_route(&self, prefix: &IpNetwork) -> Option<&RibRoute>;
    /// Prefixes whose selected route has a link-local next hop on one of these interfaces.
    pub fn prefixes_via_link_local(&self, ifindexes: &HashSet<u32>) -> Vec<IpNetwork>;
    pub fn set_fib_state(&mut self, prefix: &IpNetwork, state: FibState);
}
```

- The rib keeps which prefixes to write, so a route change can't be
  missed. Others mark a prefix only for reasons outside the rib: an
  interface changed, or the kernel lost a route.
- A route repeats its prefix, which is also the trie key. That costs about
  18 bytes per route, so a route makes sense on its own.
- One rib holds every source's route per prefix. A source gives at most
  one route per prefix: its own best.
- Selection: `RouteProtocol` order. With one source that is trivial.
  `routes` is kept in that order, so the selected route is
  `routes.first()`. Re-sorted only for the prefixes a change touches.
- `PrefixMap` (`ggrt::net::prefix`) is a trie.
- A destination with no routes and `NotInstalled` is dropped.

### Next hop groups

```
 rib route 10.0.0.0/24 --+
 rib route 10.0.1.0/24 --+--> NextHopGroup [192.0.2.1, 192.0.2.2]
 rib route 10.0.2.0/24 --+          ^
                                    | Weak
 next_hop_groups: [192.0.2.1, 192.0.2.2] (sorted next hops)
```

- A route doesn't own its next hops: it points to a group, shared by
  every route with the same next hops and weights, in any order.
  Several next hops make an ECMP route. A next hop given twice keeps its
  lowest weight.
- Routes hold an `Arc`, the lookup map a `Weak`. A group lives as long
  as a route uses it. Dead map entries are swept after each batch.
- A route costs a pointer for its next hops instead of a copy.
- `groups_by_interface` indexes the groups with a link-local next hop
  by interface, swept with the groups. When a link comes, goes, or goes
  up or down, only the routes through groups on it are marked pending.
  If no group is on it, the table is not walked. There is no index from
  a group to its routes: a route set per group would cost more than the
  group saves, and kernel next hop objects make it mostly unneeded.
- Groups live in krib only. The kernel gets each route with its own
  next hops. Kernel next hop objects, one per group, and next hop
  resolution per group come later (see "Route model").
- The rib knows nothing about the kernel. It is plain data, unit tested on
  its own.

## KribTask and KribClient

```rust
pub struct KribClient { /* mpsc sender */ }

impl KribClient {
    pub async fn interface(&self, name: &str) -> Option<InterfaceInfo>;
    pub async fn interface_with_addr(&self, addr: IpAddr) -> Option<InterfaceInfo>;
    pub fn update(&self, changes: Vec<KribChange>);
    pub fn remove_protocol(&self, protocol: RouteProtocol);
    pub async fn fib_lookup(&self, addr: IpAddr) -> Option<FibRoute>;
    pub async fn shutdown(&self);
}

pub enum RunMode {
    InterfacesOnly,
    InstallRoutes { metric: u32 }, // with `service krib`
}

pub async fn start<B: Kernel>(kernel: B, run_mode: RunMode)
    -> Result<KribClient, KernelError>;

struct KribTask<B: Kernel> {
    rib: Rib,
    kernel: B,
}
```

- `KribClient` is the API between a protocol and krib.
- Protocols always send their routes. Without `service krib`, krib drops
  them as they arrive (`InterfacesOnly`): it keeps no routes and never
  writes the kernel.
- `KribTask` runs as its own task, never in the BGP server loop.
- Loop: drain the channel, applying each message to the rib. Then write
  up to about 1000 pending prefixes and drain again. A flapping prefix
  costs one kernel write per chunk, not one per change.
- Write, per pending prefix, comparing `rib.selected_route()` with its `fib_state`:
  - selected, not installed: add
  - selected, installed: add (replace)
  - nothing selected, installed: delete
  - then `set_fib_state()` with the outcome
- Selected route -> the kernel: a `KernelRoute`, with protocol 210 and
  the configured metric, whatever its source.
- Errors per route:
  - `Unreachable`, `Exists`: `FibState::Failed`, log at debug. No retry
    until the route changes or interfaces change.
  - A failed replace leaves the old route in the kernel, so krib deletes
    it. `Failed` means the kernel has no route of ours for the prefix.
  - `NotFound` on delete: success.
  - `Permission` on startup: the daemon exits with a clear error, since
    the config asked for krib.
- Link up and down. `InterfaceInfo` has `up`: admin up with carrier, from
  the interface flags (`IFF_UP` and `IFF_RUNNING`). A link going down
  makes the kernel delete our routes through it, with no route message.
  Removing a link's last address does the same. So when interfaces or
  addresses change, krib resyncs the fib and repairs our routes: the
  next write adds back the ones the kernel lost, and the ones that
  failed. While the link is down the add fails; when it comes back up it
  succeeds. Plain
  gateways don't say which link they use, so this checks every route,
  which is fine at the rate interfaces change.
- A link-local next hop whose interface is down counts as gone: the route
  is deleted, and written again when the interface comes back up.

## Kernel trait

The `Kernel` trait is the thin layer that hides Linux and FreeBSD from the rest
of krib. Above it, krib deals only in `KernelRoute`, `FibRoute` and `KernelError`. Below
it, each implementation handles its own OS: message formats, flags, error codes
and quirks. Nothing OS-specific leaks above it.

Both OS implementations use the `libc` crate directly, with no netlink or routing
socket crate.

```rust
pub enum KernelError {
    Unreachable,     // ENETUNREACH: gateway not on a connected subnet
    ResolvesItself,  // the route would be the route to its own gateway
    Exists,          // EEXIST: someone else's route is in the way
    NotFound,        // ESRCH/ENOENT on delete: treat as success
    Permission,      // EPERM: no CAP_NET_ADMIN / not root
    Unsupported,     // not on this OS
    Io(i32),         // any other errno
}

/// A route in the kernel's main table, ours or another's.
pub struct FibRoute {
    pub prefix: IpNetwork,
    pub metric: u32,
    pub ours: bool,                  // our marking
    pub kind: FibRouteKind,        // unicast, blackhole, unreachable, prohibit
    pub next_hops: Vec<FibNextHop>, // unicast only; several with ECMP
}

pub struct FibNextHop {
    pub gateway: Option<IpAddr>, // None: straight out of an interface
    pub ifindex: Option<u32>,
    pub weight: u16, // 1 unless multipath
}

/// Something that changed in the kernel. Next hop events come with the
/// features that need them.
pub enum KernelEvent {
    InterfacesChanged,         // read interfaces again
    RouteAdded(FibRoute),      // by another process: ours are filtered out
    RouteDeleted(FibRoute),
    RoutesLost,                // ENOBUFS: resync the fib
}

pub trait Kernel: Send + 'static {
    async fn add_routes(&mut self, metric: u32, routes: &[KernelRoute]) -> Vec<Result<(), KernelError>>;
    /// A delete matches prefix, protocol, metric and table, not the next hop.
    async fn delete_routes(&mut self, metric: u32, prefixes: &[IpNetwork]) -> Vec<Result<(), KernelError>>;
    /// Deletes every route in the main table with our protocol ID,
    /// whatever its metric.
    async fn delete_all_routes(&mut self) -> Result<(), KernelError>;
    /// Every route in the main table, ours and others'.
    async fn routes(&mut self) -> Result<Vec<FibRoute>, KernelError>;
    /// Every interface and its addresses.
    async fn interfaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError>;
    /// Sends `events` each change to interfaces, and to routes others
    /// make, until krib is gone.
    fn subscribe(&mut self, events_tx: UnboundedSender<KernelEvent>) -> Result<(), KernelError>;
}
```

- The metric is the same for every route we install, so it is an
  argument, not part of `KernelRoute`.
- Calls take a list and return one result per item, in order.
  Linux writes them one at a time: it sends a route and reads its ACK
  before the next. The kernel applies a request inside our send, so
  batching would only save a syscall per route, and it would make
  matching replies to routes and lost replies (ENOBUFS) our problem.
- Main table only (254).
- Each implementation marks every route with our one ID.
  `delete_all_routes()` finds our routes by it.
- Linux: `RTM_NEWROUTE` with `NLM_F_CREATE | NLM_F_REPLACE`, protocol 210
  (`RTPROT_GGRT`), priority set to the configured metric. Replace only
  matches our own route: the kernel keys on (table, prefix, tos,
  priority), not protocol, and the metric is ours. `RTM_DELROUTE` sets
  protocol, priority and table, since a delete matches only the fields
  it sends. The Docker image adds `210 ggrt` to
  `/etc/iproute2/rt_protos`. A `NETLINK_ROUTE` socket, our own attribute
  encode/decode, ACK and multi-part dump parsing. libc lacks a few items
  from `linux/rtnetlink.h` (`rtmsg`, `ifaddrmsg`): they are defined, with
  `RTPROT_GGRT`, in `kernel_linux.rs` and `netlink.rs`. Unit tests cover
  encode and decode at the byte level.
- Linux events: one socket joins the link, address and route groups.
- The kernel tells every route listener about every route we write, even
  an IPv6 replace that changes nothing. A socket filter
  (`SO_ATTACH_FILTER`) on the event socket drops messages whose
  `nlmsg_pid` is our write socket's port ID, so a full table install
  sends the event socket nothing. An echo that gets through anyway
  matches the fib and changes nothing.
- The event socket has a 32 MB receive buffer (`SO_RCVBUFFORCE`, else
  `SO_RCVBUF` up to the system's limit) for bursts of others' changes.
  When it drops messages anyway (`ENOBUFS`), we send `InterfacesChanged`
  and `RoutesLost`, and krib reads everything again.
- FreeBSD: interfaces and their events over the routing socket. Route
  calls fail with `Unsupported`.
- Memory (`MemoryKernel`): a map of routes, with a way to inject
  errors per prefix, and a shared handle to read the state. Tests add
  and delete others' routes with or without an event, delete ours as
  someone else would, and lose route events. For tests, dry
  runs and platforms without a kernel implementation.
- OS code sits behind `cfg(target_os)`, like `src/net/{linux,bsd}.rs`.

## BGP to krib

BGP converts each changed best path before it sends it to krib:

- In `apply_delta`, one `update()` per batch of Loc-RIB changes. The send
  never blocks the server loop.
- Only prefixes: BGP-LS routes are skipped.
- Best path -> `ProtocolRoute` with protocol `Bgp`. No best path, or our
  own originated route -> `Remove`.
- Next hop: `Ipv4`/`Ipv6` -> `Global`. A link-local next hop, alone or in
  `Ipv6WithLinkLocal(global, ll)`, -> `LinkLocal(ll, interface)` when the
  session's interface is known, else `Global(global)`, or a remove when
  there is no global.
- The session's interface: when the session comes up, BGP asks krib for
  the peer's interface (`fe80::2%eth1` -> eth1), else the interface that
  has our session address, and keeps its name. While the session is
  down, the peer's configured interface.

## Config

- `service krib { }`: an empty block turns krib's installs on.
- `metric <n>`: the kernel metric for all our routes, default 20, not 0. A
  change takes effect when the daemon restarts.
- `conf::language` accepts `krib` as a service name. `conf::fs` round-trips
  it: the printer must write back what the parser reads.

## Shutdown and startup

- Startup, before the first install: `delete_all_routes()`, each route
  with the metric it has (it may differ from the configured one).
  These are leftovers from a crash. Two `ggbgpd` with krib on one host
  would delete each other's routes. That is not supported.
- Clean shutdown: `bgp.shutdown()`, then `KribClient::shutdown()`, which
  deletes every installed route.
- Graceful restart: we must keep the F bit clear in our OPEN, since our
  routes don't survive a restart. `peer/messages.rs` always sends R=0
  and F=0 for GR and LLGR. Keep it that way, and keep a test for it.

## Tests

- Rib unit tests, table-driven, no kernel: changes in, the expected
  selected routes and pending prefixes out. Tests use `Bgp`: no
  test-only `RouteProtocol` variant.
- `KribTask` unit tests over `MemoryKernel`: krib changes in, expected
  kernel state and `FibState` out: add, replace next hop, remove,
  unreachable, exists, a coalesced flap, a link going down and up
  (the lost route comes back), a link-local route whose interface goes
  down and up, our route deleted or changed by someone else (written
  again) and the echo of our own write (not), and the fib from
  the startup read, events, lost events and an interface change.
- `Fib` unit tests: longest match skipping ours, lowest metric,
  blackholes, replace and delete by metric. Linux decode tests: gateway, `RTA_VIA`, connected,
  multipath, and the routes left out. Encode tests: one next hop and
  multipath, read back by the decoder.
- ECMP: groups shared in any order, a link-local next hop dropped while
  its interface is down, and an extra next hop on our route rewritten.
- Integration `ggrt/tests/krib_install.rs`: an in-process server with
  `MemoryKernel` and `FakePeer`: an eBGP route is installed, withdrawn
  and deleted; an iBGP route is installed the same way, or fails as
  unreachable while other routes stay installed; peer down deletes its
  routes; shutdown deletes everything; startup cleans leftovers.
- Real kernel: `systests/linux.sh` (root): bgpd with `service krib`, a peer
  announces, check `ip route show proto 210 metric 20`, and with
  `metric 30`, withdraw, check it's gone, delete it with `ip route del`
  and check it comes back, take the link down and up and check the route
  comes back, stop bgpd, check it's clean. A link-local next hop goes
  through the session's interface, and the route isn't written again
  while nothing changes.
- Config: parse and print `service krib { }` and `metric`.

# Future work

Nothing below is built yet.

## Roadmap

1. FreeBSD route writes, and reading its routes (see below).
2. Fast external fallover (see below).
3. Connected check for single-hop eBGP (see "Next hop tracking").
4. Next hop resolution in krib: iBGP and multihop eBGP, through the
   kernel's routes. Kernel next hop objects for the rib's next hop
   groups on Linux. Each group knows its interface, so on link down krib drops the
   routes through that interface's groups instead of reading the whole
   table again.
5. Restarts: keep our routes as stale and reconcile, restart a panicked
   task. Then BGP's restarting speaker side of graceful restart, which it
   lacks today (it is only a helper): R and F bits set when the kernel kept
   our routes, best path selection deferred until End-of-RIB from every
   peer or the selection deferral timer (RFC 4724 Section 4.1), then
   `converged(Bgp)` to krib.
6. `ggsh show krib` (installed or failed, and why, from `fib_state`) and
   `show interfaces`.
7. Next hop tracking in BGP.

Later, when needed: a second source (static, OSPF) with selection by
admin distance, BGP multipath (RFC 7938 Section 6) to feed krib's ECMP,
weights from BGP (link bandwidth), VRFs, redistribution, interface config, BFD,
blackhole routes, tunnels and EVPN, and the smaller items at the end.

## Route model

- A route has a table, prefix, source, admin distance, metric, tag and
  its next hops.
- A route points to a next hop group shared by many routes (built).
  A group is a list of next hops with weights (ECMP, built).
  With next hop resolution, a next hop is resolved once per group.
- Each group becomes a kernel next hop object, and our routes point to
  it by id. When a next hop resolves differently, one write to the
  object moves every route through it, instead of one write per route.
  Groups in krib alone would save only krib's work: the kernel would
  still need every route rewritten. This also maps onto ASIC next hop
  groups.
- A next hop is a gateway, an interface, both, or a blackhole. It keeps
  the address the protocol gave and what it resolved to (gateway and
  interface), linked.
- A next hop can carry MPLS labels or a tunnel encapsulation. A route
  can carry a source address for our own traffic and an MTU.
- Admin distance and metric in selection come with the second source.
  BGP would set the distance (20 for an eBGP best path, 200 for iBGP),
  and krib compares distances without knowing what eBGP is.

Each comes with the feature that needs it: the table with VRFs, groups
with next hop resolution, the rest as their features arrive.

## Kernel next hop objects

With next hop resolution, where they pay off. What we found, and what
that step needs.

### How the kernel stores a route

```
                      plain routes         next hop objects
trie leaf             one per prefix key   same
fib_alias             one per route        same
fib_info              shared               shared
fib_nh                inside fib_info      none: fib_info points to the object
struct nexthop        -                    one per next hop or group
```

- A route is a `fib_alias` (prefix length, type, table) pointing to a
  `fib_info` (protocol, metric, source address, next hops). The kernel
  shares a `fib_info` between routes with the same protocol, metric,
  source and next hop. Our routes all have protocol 210, metric 20 and
  no source, so IPv4 routes through one gateway share one `fib_info`.
  That is why we keep one metric and no per-route source.
- IPv6 doesn't share: each route is its own `fib6_info` with its own
  next hop. It shares next hops only through next hop objects.
- Metric and protocol belong to the route (`fib_priority`,
  `fib_protocol`). A next hop object has no metric.

### Next hop objects

```
ip nexthop add id 1 via 192.0.2.1 dev eth0 protocol 210   # a next hop
ip nexthop add id 10 group 1/2 protocol 210                # a group of next hops
ip route add 10.0.0.0/24 nhid 10 proto 210 metric 20
ip nexthop replace id 1 via 192.0.2.9 dev eth0 protocol 210
```

- Linux 5.3 and later. A route points to a next hop or a group by id.
  A group holds next hops, never other groups.
- The writer creates every object, picks its id and deletes it. The
  kernel never creates or shares them on its own.
- `ip nexthop replace` changes the object in place, so every route using
  it moves with one write from us. This is the gain: when an iBGP next
  hop resolves through a different gateway, one write instead of one per
  route.
- The kernel still sends a route message for every route using a
  replaced object, so our event socket sees one message per route
  anyway.
- For IPv4 they save no kernel memory, since `fib_info` is already
  shared. For IPv6 they do.

### What the kernel doesn't do for us

- Ids are host-wide, and nothing checks who owns one. Another program
  can replace our objects and we can replace theirs. We pick ids that
  aren't in use and keep to a range of our own.
- An object's protocol is only a label for us to find ours, for cleanup
  at startup. The kernel accepts and dumps any protocol.
- Replacing a group keeps its old protocol. Only replacing a single next
  hop updates it. We create groups with protocol 210 and never create
  one with replace.
- On link down the kernel deletes the next hops on that link, and the
  routes using them, and drops them from groups. We watch next hop
  events and create them again when the link comes back.

### What the step needs

- At startup: check that the kernel supports next hop objects (a next
  hop dump succeeds). If not, plain routes, as today.
- An id of our own for each rib next hop group. Resolving is per
  group, so a change marks only the prefixes using a changed group.
- Write order: the object before its first route, its last route before
  the object.
- Startup cleanup deletes our next hop objects too, by protocol 210.
- FreeBSD, older Linux and the memory kernel keep writing plain routes.
  The `Kernel` trait gets a route with its group, and each
  implementation writes it as it can.

## Fast external fallover

When a link loses carrier, BGP doesn't know until the session's hold
timer expires, up to 180 seconds. Meanwhile its routes through the link
stay best and stay advertised.

- krib pushes interface changes to BGP: a snapshot, then events, on its
  own channel. Today BGP only asks krib.
- When the interface of a single-hop eBGP session goes down (admin down
  or no carrier), BGP drops the session at once, as if the hold timer
  expired. Its routes are withdrawn, BGP selects again and tells its
  peers, and krib deletes them from the kernel.
- On by default, with a per-peer switch to turn it off. FRR
  (`fast-external-failover`, on by default) and BIRD (`check link`) do
  the same.
- Covers the common setup, directly connected eBGP. Next hop tracking
  covers the rest, and BFD covers failures the link doesn't show.

## Next hop tracking

### Why

RFC 4271 Section 9.1.2: a route whose NEXT_HOP is not resolvable MUST be
excluded from best path selection, and SHALL be removed from the Loc-RIB
and the routing table. It SHOULD stay in the Adj-RIB-In in case it
becomes resolvable. Section 9.1.2.1: a next hop is resolvable if the
routing table has a route to it that doesn't resolve through the BGP
route itself, and a route through an interface is resolvable only if the
interface is up. Step (e) of Section 9.1.2.2 prefers the lowest interior
cost: the metric to the NEXT_HOP from the routing table.

Today BGP treats every next hop as resolvable. When a link goes down, the
routes through it stay best and stay advertised until the session itself
fails. On carrier loss the kernel keeps our routes, so traffic goes into
the dead link until then.

### Who does what

- krib resolves and tracks. It has the routing table and the interfaces:
  longest match for each next hop, not through the protocol's own
  routes, through an interface that is up. It tells the protocol when a
  next hop's answer changes.
- BGP selects. Only BGP has every path: when a best path's next hop goes
  away, it picks another from the Adj-RIB-In. krib only has BGP's best
  route and has nothing to fall back to. BGP keeps unresolvable paths,
  uses the cost in selection, and updates its peers.

### API

```rust
pub struct TrackedNextHop {
    pub addr: IpAddr,
    pub interface: Option<InterfaceName>, // for a link-local next hop
}

pub enum NextHopState {
    Unreachable,
    Resolved { gateway: IpAddr, ifindex: u32, cost: u32 },
}

impl KribClient {
    /// Starts tracking. Returns the state now; changes come on the
    /// protocol's event channel.
    pub async fn track(&self, protocol: RouteProtocol, next_hop: TrackedNextHop) -> NextHopState;
    pub fn untrack(&self, protocol: RouteProtocol, next_hop: TrackedNextHop);
    pub fn next_hop_events(&self, protocol: RouteProtocol)
        -> mpsc::UnboundedReceiver<Vec<(TrackedNextHop, NextHopState)>>;
}
```

- Messages, like the rest of `KribClient`: plain data on a channel, so
  krib could move to its own process later.
- krib keeps the tracked next hops, a few hundred, each with its state
  and the protocols tracking it. After a batch that changes interfaces
  or routes, it resolves all of them again and sends only the changed
  ones. After `ENOBUFS` it sends every subscriber all of its next hops.

### BGP

- The first path with a new next hop calls `track()` and waits for the
  answer. Until krib answers, that next hop is not usable. Further paths
  with the same next hop add to a count; at 0 BGP calls `untrack()`.
- BGP keeps `next hop -> NextHopState` for the next hops it tracks, fed
  only by krib's events. Selection needs the answer right away.
- Selection skips paths whose next hop is `Unreachable` and compares
  `cost` in step (e).
- On an event, BGP finds the prefixes with paths through that next hop,
  runs selection again for them and calls `propagate_routes`, which
  sends the new best routes to krib and to peers.

### Order

1. Connected check, from interfaces alone: for single-hop eBGP, a next
   hop is resolvable if it is on the subnet of an interface that is up.
   This closes the gap for today's setup. `InterfaceInfo` needs each
   address's prefix length.
2. Resolution through the kernel's routes krib keeps: iBGP and multihop
   eBGP.
3. Tracking in BGP for every next hop.

Open: whether a next hop may resolve through the default route.

## Restarts

- A panic in a protocol's task is caught and that task restarts. krib
  and other protocols stay up. krib keeps the protocol's routes
  as stale until it converges again.
- If the process dies, forwarding goes on: our routes stay in the kernel
  and the ASIC. At startup we mark them stale instead of deleting them, and
  reconcile once the protocols converge (BGP End-of-RIB, or a timeout).
- Each protocol tells krib when it has converged. Once all have, or a
  timeout passes, krib deletes the routes still stale.
- With that, we set the F bit for BGP graceful restart (and OSPF graceful
  restart, RFC 3623), so peers keep forwarding to us while we restart.
- An init system or container policy restarts the process.

## krib in its own process

If crashes ever show we need it, krib can move to its own process behind
the same `KribClient` API, without changing the protocols. The rules
under "Binaries" keep that possible. It would also need:

- Next hops and selected routes as event streams: a subscriber gets a
  snapshot first, then events, on its own channel. A fresh snapshot
  follows any resync, including after the link and address socket drops
  messages.
- A full resync when either side restarts.

## FreeBSD route writes

- `PF_ROUTE` socket, `RTM_ADD` / `RTM_CHANGE` / `RTM_DELETE`, our routes
  marked with `RTF_PROTO1`. Main table is FIB 0.
- FreeBSD has no route metric, so a prefix holds one route. If someone
  else's route is there, `RTM_ADD` gets `EEXIST`: we report `Exists` and
  never replace or change it. `RTM_CHANGE` only on prefixes we
  installed. Dump with `sysctl NET_RT_DUMP`, filtered by `RTF_PROTO1`.
- Kernel routes: the same dump for every route, and `RTM_ADD` /
  `RTM_CHANGE` / `RTM_DELETE` events on the routing socket we already
  watch for interfaces. Skip events from our own process (`rtm_pid`).
- Tests: the same as `systests/linux.sh` in `make test-freebsd`.

## Blackhole routes

Blackhole routes drop traffic for a prefix. Uses: originated aggregates
(so traffic to missing more specific prefixes doesn't loop back over the
default route), remote triggered blackhole (the BLACKHOLE community, RFC
7999) as a policy action, and static discard routes. In krib a next hop
becomes either a gateway or a blackhole. Linux writes it as a route of
type `RTN_BLACKHOLE` with no gateway (`ip route add blackhole
10.9.0.0/16`), or as a blackhole next hop object. FreeBSD uses
`RTF_BLACKHOLE`.

## Tunnels and EVPN

BGP already decodes the Tunnel Encapsulation attribute (RFC 9012:
IP-in-IP, GRE, VXLAN and others), and EVPN routes are coming. Installing
them needs three things in krib:

- Next hop encapsulation. Linux puts a tunnel on a next hop: a shared
  tunnel interface in external mode, and each next hop names its far
  end, e.g. `ip route add 10.2.0.0/16 encap ip dst 192.0.2.50 dev ipip0`.
  VXLAN is the same with the VNI as `id`. Next hop objects carry it too.
  `ProtocolNextHop` gets an optional encapsulation.
- Tables (VRFs), for EVPN IP prefix routes (RFC 9136).
- Bridge forwarding entries (MAC -> remote VXLAN endpoint) and neighbor
  entries (IP -> MAC), for EVPN MAC routes (RFC 7432). These are not
  routes: the `Kernel` trait gets a second kind of object.

## Smaller items

- Metrics: a gauge of pending prefixes (how far the kernel lags the
  rib).
- A metric change without a restart: the new metric in each
  `KernelRoute` makes every route differ from what's installed, so krib
  rewrites them all.
- Retries for failed routes on a timer, not only on route or link
  changes.

## Open

- FreeBSD marking flag for our routes (`RTF_PROTO1` or another; check).
- Root in the FreeBSD CI VM for a real routing socket test.
