---
title: Design
weight: 1
---

krib (kernel and rib) sits between the routing protocols and the
kernel. It is one task with two parts:

- **Interfaces**: links and addresses. krib keeps the only copy;
  protocols ask krib for them.
- **Routes**: one table, the rib, with every protocol's routes and the kernel's. krib
  selects a route per prefix, resolves its next hops and installs it in
  the kernel. Installs are on only with a `service krib { }` block.

### The main idea: a reconcile loop

The kernel can end up with other routes than we want. BGP changes a route, another
program deletes one of ours, an interface goes down, or the kernel refuses a write.
Handling each case in its own way is complex, and a case we miss leaves a wrong route.

So krib keeps two things, for routes and for [next hop groups](#next-hop-groups):

- **Intended**: what we want in the kernel. It follows from the protocols' routes and
  what their next hops resolve to.
- **Observed**: what the kernel has, as far as we know.

krib runs one loop that makes observed match intended:

```mermaid
flowchart TD
  wait["Wait for a route change, a kernel event or the end of a backoff"] --> update["Update intended and observed"]
  update --> compare{"intended == observed?"}
  compare -->|yes| wait
  compare -->|no| write["Write the difference to the kernel"]
  write -->|accepted| observed["Update observed"]
  write -->|refused| retry["Back off: leave it out for a while"]
  observed --> wait
  retry --> wait
```

Say BGP sends `10.0.0.0/24`, and its next hop resolves to `192.0.2.1`:

| What happens | Intended | Observed | What the loop does |
|---|---|---|---|
| BGP sends the route | `via 192.0.2.1` | nothing | adds it |
| The kernel accepts it | `via 192.0.2.1` | `via 192.0.2.1` | nothing |
| Another program deletes it | `via 192.0.2.1` | nothing | adds it again |
| The kernel refuses it | `via 192.0.2.1` | nothing | retries until the kernel accepts it |
| BGP withdraws it | nothing | `via 192.0.2.1` | deletes it |

It doesn't matter why the two differ: the loop does the same each time. To be fast, it
compares only what may have changed, not the whole table. [Writes](#writes) has the
details.

### Tasks and channels

krib's task holds all of krib's routes and interfaces. It runs on its own thread,
so BGP sessions stay up while it writes a large table, also on a machine with one
CPU. Everything else runs in other tasks and sends it messages:

```mermaid
flowchart TD
  ggsh["ggsh"] <-->|gRPC| grpc["gRPC service"]
  grpc -->|ConfigOp| config["config task: service krib in ggrt.conf"]
  config -->|"KribOp: retain-fib, fib-sync-interval, source addresses"| krib["krib task: interfaces, routes"]
  grpc -->|"KribOp: list routes, next hops"| krib
  bgp["BGP (OSPF, static later)"] -->|"KribOp: best routes, next hops to track"| krib
  krib -->|"KribEvent: next hop states, interfaces"| bgp
  monitor["kernel monitor"] -->|"what the event socket received"| krib
  krib <-->|"write socket: writes, full reads of routes"| kernel["kernel"]
  kernel -->|"event socket: changes by others"| monitor
```

| Channel | From | To | Carries |
|---|---|---|---|
| `KribOp` | BGP, gRPC, config task | krib task | Requests: best routes to install, next hops to track, routes to list. |
| `NetlinkEvent`, on FreeBSD `KernelEvent` | kernel monitor | krib task | What the event socket received: changes to interfaces, others' routes and our next hop groups. The monitor only passes it on, so that the socket doesn't overflow while krib is busy. |
| `KribEvent` | krib task | BGP, one channel per `watch()` | New states of tracked next hops, and all interfaces when one changes. BGP watches only with `service krib`. |
| `ConfigOp` | gRPC | config task | Reads and commits of `service krib`. A task of its own, so that a slow disk doesn't hold up routes. |
| Reply | the task that was asked | whoever asked | One answer. The question carries the channel for it. |

- All but the replies are unbounded, so sending never waits. Only a question waits,
  for its reply.
- The sockets are netlink on Linux. FreeBSD has only the event socket, which is a
  routing socket. On both, krib reads interfaces with `getifaddrs`.
- On Linux, the krib task turns the messages into `KernelEvent`s. It also follows
  which interfaces are down or have no carrier, and sets the state of each next hop
  from that. Say eth1's cable is unplugged while krib reads all routes: krib handles
  the messages that came meanwhile before it sets the states, so the next hops on eth1
  are `NoCarrier`. If the message comes later, krib corrects them then.

### Inside the krib task

These are plain function calls, not channels. For example, BGP sends
`10.0.0.0/24` with next hop `10.255.0.1`. The route manager finds the gateway `192.0.2.1`
for it, and the task writes the route to the kernel:

```mermaid
flowchart TD
  ops["KribOp"] --> routes
  kernel_events["KernelEvent"] --> routes
  subgraph task["krib task: makes all writes"]
    subgraph route_mgr["RouteManager: decides which routes to write"]
      routes["route table: ours and the kernel's"] --> resolver["resolver: next hop to gateways"]
      resolver --> nhs["next hop table"]
    end
    route_mgr -->|GroupEvent| nhg_mgr["NhGroupManager: decides which groups and next hops to write"]
    nhg_mgr -->|GroupStateChange| route_mgr
  end
  nhs -->|changed states| events["KribEvent"]
  route_mgr -->|route writes| trait["Kernel trait: Linux, FreeBSD, memory (tests)"]
  nhg_mgr -->|group writes| trait
```

[Writes](#writes) has the order of these steps, and
[Next hop groups](#next-hop-groups) says what a group is.

- Neither manager makes kernel calls or knows the other. The krib task passes
  messages between them, makes the writes and reports the results:

  | Message | Says |
  |---|---|
  | `GroupEvent` | A group is new, resolves to other gateways, or is gone. Or the first route in the kernel started to use group 210000001, or the last one stopped. |
  | `GroupStateChange` | The group's id in the kernel, e.g. 210000001. Or that it has none, or that the kernel refused it. |

- Protocols reach krib only through `KribClient`: plain data on a
  channel, no shared state.
- Nothing but krib talks to the kernel.
- Kernel installs work on Linux. On FreeBSD krib reads only interfaces
  for now: [route writes](future-work.md#freebsd-route-writes) come later.
- Both binaries run krib: `ggrtd` with every protocol, `ggbgpd` with BGP.

## Kernel rules

How our routes look in the kernel.

| Rule | Why |
|---|---|
| Protocol 210 for every route, whatever its source | Other daemons delete 186, 188 and others at startup. `ip route` shows `proto 210`. |
| One metric, 20 by default (`metric` in `service krib`) | A route at another metric is a separate route, so a metric of our own keeps us off others' routes. `metric 0` is an error: `ip route add` uses 0. |
| Main table | With a table of our own, the kernel looks in one table first and uses any match there, even if the other has a more specific route. |
| One route per prefix, listing all its next hops | That is how Linux does ECMP: it splits traffic between the next hops by weight, 1 to 256. |

- We delete only routes with protocol 210, so never someone else's.
- When we write a route, it replaces any route for that prefix at our
  metric, even someone else's. Their routes at other metrics stay.
- Others' routes never take part in selection. The kernel picks between
  theirs and ours by metric.
- On Linux 5.3+ our routes point to next hop objects, which are ours too:
  see [Next hop objects](#next-hop-objects).
- An IPv4 route with an IPv6 gateway uses `RTA_VIA` (Linux 5.2+).
- The source address from the protocol, or else from `source-ipv4` or
  `source-ipv6`, is the route's `RTA_PREFSRC`. See
  [Source address](#source-address).
- On carrier loss the kernel keeps routes with their own gateway, flagged
  `linkdown`. `net.ipv4.conf.all.ignore_routes_with_linkdown=1` makes it
  skip them. Next hop objects on the link are deleted, as when it goes down.

## Interfaces

- krib keeps links and addresses, read again on every link or address
  event. They change rarely.
- A link is up when it is admin up and has carrier.
- If the event socket drops messages (`ENOBUFS`), krib reads them again too.

## Rib

The rib is one table: every route for a prefix, the protocols' and the
kernel's, and whether ours is in the kernel.

What a protocol sends:

```rust
enum KribChange {
    Set(ProtocolRoute),               // its best route for a prefix
    Remove(RouteProtocol, IpNetwork),
}

struct ProtocolRoute {
    protocol: RouteProtocol,
    prefix: IpNetwork,
    nhs: BTreeMap<Nh, Weight>,        // several for ECMP
    source: Option<IpAddr>,           // None: source-ipv4 or source-ipv6
}

enum RouteProtocol { Bgp }            // OSPF, static later

enum Nh {
    Direct(IpAddr),                   // on a connected subnet
    Recursive(IpAddr),                // reached through other routes
    LinkLocal(Ipv6Addr, IfaceIndex),  // on this interface
}

struct IfaceIndex(NonZeroU32);        // the kernel's index of an interface, never 0

struct Weight(u16);                   // share of traffic, 1 to 256
```

What the table keeps:

```rust
struct RouteTable {
    ipv4: PrefixMap<Ipv4Net, Destination>,
    ipv6: PrefixMap<Ipv6Net, Destination>,
}

struct Destination {                  // one per prefix
    routes: Vec<Route>,               // lowest metric first, ours first when equal
    observed: ObservedInstall,        // our route as the kernel has it
    install_err: Option<KernelError>, // why the kernel refused our last write
}

enum Route {
    // from a protocol: we select among these and install one
    Protocol { protocol: RouteProtocol, metric: u32, group: Arc<NhGroup> },
    // already in the kernel: only used to resolve next hops. Boxed, or every
    // protocol route would take as much memory as one of these
    Kernel(Box<KernelRouteInfo>),
}

struct KernelRouteInfo {
    metric: u32,
    connected: bool,                  // directly on one of our links, see Connected subnets
    kind: ObservedRouteKind,
    nhs: Vec<ObservedNh>,
    other_attrs: Box<[u8]>,           // what we don't use of others' routes, e.g. the source address
}

struct NhGroup {                      // shared by routes with the same next hops
    nhs: BTreeMap<Nh, Weight>,
}

enum ObservedRouteKind { Unicast, Blackhole, Unreachable, Prohibit }

struct Gateway {                      // via 192.0.2.1 dev eth0
    addr: IpAddr,
    ifindex: IfaceIndex,
    onlink: bool,                     // on the link even if no connected subnet covers it
}

enum Via {
    Gateway(Gateway),                 // to a router: via 192.0.2.1 dev eth0
    Iface(IfaceIndex),                // straight out of the interface: dev eth0
}

struct ObservedNh {
    via: Via,
    weight: Weight,
    state: ObservedNhState,
}

enum ObservedNhState {
    Live,
    NoCarrier,                        // interface up without carrier: not used, but the route stays
    Dead,                             // interface down or without IPv4 address
}

struct NhGroupId(NonZeroU32);         // the kernel's id of a next hop group

enum ObservedInstall {                // our route in the kernel, as far as we know
    Missing,
    Unknown,                          // the kernel may have deleted it
    Installed { nhs: ObservedNhs, source: Option<Box<IpAddr>> },
    Stale(Box<ObservedRoute>),        // from before a restart
}

enum ObservedNhs {                    // of our route in the kernel
    Group(NhGroupId),                 // points to this next hop group
    Inline(Arc<Vec<ObservedNh>>),      // has its own next hops
}

enum KernelError {
    Unreachable, Exists, NotFound, Permission, InUse, Unsupported, NoSourceAddress, Io(i32),
}
```

- Per prefix, a protocol gives one route. Its next hops map each next
  hop to its weight, 1 to 256: several for ECMP, none to remove it. A
  next hop can't appear twice.
- If several protocols have a route for a prefix, the first in
  `RouteProtocol` wins. Today BGP is the only one.
- The kernel's routes are never selected and never changed.

### The kernel's routes

krib follows every route in the main table, connected subnets included.

- Others' routes go into the table as `Route::Kernel`, by prefix and
  metric like in the kernel. They are in the same table as ours because a
  next hop can be reached through either: we search one table, not two.
- The kernel can have several routes with the same prefix and metric. With
  `192.0.2.10/24` on eth0 and `192.0.2.11/24` on eth1, it has
  `192.0.2.0/24` twice. We keep both, so if eth1 loses carrier, next hops
  in that subnet go through eth0.
- Two kernel routes can have the same prefix, metric and interface, and
  differ only in something krib doesn't use, like their source address. With
  `192.0.2.10/24` and `192.0.2.11/24` both on eth0, NetworkManager adds
  `192.0.2.0/24 dev eth0` twice, once with each address as `src`. We keep
  both routes, and tell them apart by the attributes we don't use, which we
  store as the kernel sent them (`other_attrs`). So if `192.0.2.11` is
  removed, its route goes away, the other one stays, and next hops in that
  subnet are still reachable.
- Ours are in the table already, as `Route::Protocol`. When the kernel
  reports one of them, we don't store it a second time: `observed` says
  what the kernel has.
- Each route is unicast with next hops, or blackhole, unreachable or
  prohibit. Other tables and cached routes are left out. So are routes for
  only some traffic: one TOS (`tos 0x10`) or one source prefix
  (`from 2001:db8::/48`). A next hop lookup has only an address.

### FIB sync

We look up next hops in our own copy of the kernel's routes, so it has to match the
kernel. Most changes come as kernel events. But Linux doesn't send one for every
change, and events can get lost. So we also read all routes from time to time, and
correct our copy. We don't read them on every change: a read of 500,000 routes takes
seconds, and krib does nothing else meanwhile.

```mermaid
flowchart TD
  kernel["Kernel"] -->|"event"| kind{"What happened?"}
  kind -->|"a route changed"| copy["Our copy of the kernel's routes"]
  kind -->|"a link or address changed"| work["Work out which routes Linux deleted"]
  work --> copy
  kind -->|"events were lost"| read["Read all routes"]
  timer["At startup, then every 10 minutes"] --> read
  read --> check{"Was anything deleted, or did an interface change, during the read?"}
  check -->|"no: complete"| full["Add, update and remove routes"]
  check -->|"yes: incomplete"| part["Add and update routes, but remove none"]
  full --> copy
  part --> copy
  copy --> resolve["Resolve the next hops that this affects, and write our routes that changed"]
  resolve --> kernel
```

#### When an interface changes

When a link or address changes, Linux deletes routes and sends no event for
IPv4 ones. Say eth1 loses its only IPv4 address, and `192.168.2.1` was reached
through it:

| Route | What Linux does without an event |
|---|---|
| `10.6.0.0/24` via `192.168.2.1` | deletes it |
| `10.5.0.1/32` via `192.168.1.1` on eth0 and `192.168.2.1` on eth1 | keeps it, but marks `192.168.2.1` as `dead` until eth1 has an address again |

krib does the same to its copy:

| Change | Next hops on the interface |
|---|---|
| Link set down | Dead until it is up again |
| Last IPv4 address deleted | IPv4 routes: dead until it has one again |
| Carrier lost, e.g. cable unplugged | The route stays, but we don't use these next hops until carrier is back |
| Interface deleted | Gone. An IPv4 route goes even if it has others |

A route goes once all its next hops are dead. If it is ours, we write it again once
its next hop resolves. We also resolve again the next hops that are reached through
the interface.

Without carrier, Linux by default still sends traffic to these next hops, and it is
lost. We never use them, whatever `ignore_routes_with_linkdown` is.

Routes that point to a next hop object (`ip route add 10.6.0.0/24 nhid 5`) are
different. When eth1 is set down or loses carrier, Linux deletes the object, and
doesn't bring it back when eth1 recovers. So we remove the next hop for good.

When an IPv6 address is deleted, Linux takes it out of the routes that have it as
their source address (`src`), also without an event. If such a route is deleted
later, the event doesn't match ours exactly. We remove ours if it is the only one with
that prefix, metric and next hops.

This doesn't cover everything. The next complete read corrects these:

- Older Linux versions also send no event when they delete an IPv4 route because
  its source address (`src`) is deleted.
- A read doesn't show us IPv6 next hops that are dead. If eth1 is down when we first
  read a route through eth0 and eth1, we use only eth0, also after eth1 comes up.

#### When a route is replaced

When a route is replaced, the kernel's event doesn't say which one it replaced.
That matters only if several have the same prefix and metric. Say eth0 and eth1 are
both in `192.0.2.0/24`, and someone runs `ip route replace 192.0.2.0/24 dev eth2`. We
add the route on eth2, and keep the other two, although one of them is gone. The next
complete read removes it.

#### Full reads

**When events were lost**, we log a warning, and read the interfaces, our next hop
groups and all routes at once, also with `fib-sync-interval 0`. But we wait until a
minute after the last read: events get lost when a lot changes, and more can get lost
while we read. Say we read at 10:00:00 and lose events at 10:00:05 and 10:00:20: we
read once, at 10:01:00.

**Every 10 minutes** (`fib-sync-interval`), and after lost events, we read all the
kernel's routes and correct our copy. If we had missed a change, we log a warning and
count it in `KribRouteRepairCount` (see [metrics](../ggrt/metrics.md)).

#### Incomplete reads

A read can miss routes that are still there. Linux sends a long list in
chunks, and finds its place again by counting. Say the kernel has six IPv6 routes,
A to F, and A and B are deleted during the read:

| Step | The kernel has | We get |
|---|---|---|
| Linux sends the first chunk, and notes "3 sent" | A B C D E F | A B C |
| A and B are deleted | C D E F | |
| Linux skips the first 3, and sends the rest | C D E F | F |

D and E are missing, and Linux doesn't tell. If we took D for gone, we would
delete the BGP routes whose next hop is inside it. IPv4 is safer, because Linux
counts only the routes with the same address, like `10.0.0.0/24` and
`10.0.0.0/16`.

Nothing would tell us to put D back. D didn't change, so no event comes for it,
and we can't see that the read was bad: it looks just like one where D is really
gone. We would stay wrong until the next read.

So we listen for the kernel's events during each read. If one says that a route or
next hop object was deleted, or that an interface or address changed, the read is
incomplete: it may have missed routes. If there was none, it is complete. Only a
complete read removes routes from our copy. After an incomplete read:

- We use the routes it has, and keep those that we know and it lacks. Ours still
  count as installed, so we delete them when BGP withdraws them.
  If one of them is really gone and we missed that, we keep using it until the next
  complete read, and traffic through it may be lost. Removing them would be worse: we
  would drop routes that work, only because the read skipped them.
- We don't repeat it early, and wait for the next one 10 minutes later. The same
  goes for a read that failed.
- At startup it may lack [stale routes](#startup-and-shutdown). We keep or delete
  them when a later read has them.

#### When someone changes our route

If someone else deletes or changes our route, we put it back. Say we
installed `10.0.0.0/24 via 192.0.2.1 proto 210 metric 20`:

| Someone runs | krib |
|---|---|
| `ip route del 10.0.0.0/24 metric 20` | adds ours again |
| `ip route replace 10.0.0.0/24 via 192.0.2.9 metric 20` | replaces it with ours: metric 20 is ours |
| `ip route prepend 10.0.0.0/24 via 192.0.2.9 metric 20` | the kernel has both routes, and refuses to write ours again (`File exists`), so we delete ours. After 1 second we write it again, and it replaces the other one |

An event can be late, so it doesn't tell us what the kernel has now. Say
`2001:db8:5::/48` moves from eth0 to eth1, and then eth0 goes down:

| Step | In the kernel |
|---|---|
| eth0 goes down. The kernel deletes our route and sends an event | nothing |
| Before we see the event, we write the route through eth1 | `2001:db8:5::/48 dev eth1` |
| We see the event: our route through eth0 was deleted | `2001:db8:5::/48 dev eth1` |

If we now took our route for gone and BGP withdrew it, we would delete nothing,
and the route through eth1 would stay in the kernel until the next
[full read](#full-reads).

So after any event about a route at our metric, ours or not, we don't know what the
kernel has, and write the prefix again:

| BGP | We |
|---|---|
| still has the route | write it. If the kernel has it already, nothing changes |
| has withdrawn it | delete it. If it is gone already, that is fine |

If our route is [stale](#startup-and-shutdown), we haven't written it since we
started, so an event about it isn't late, and we use what it says. If another program
adds or deletes a route at our metric, we delete our stale one, and write it again once
BGP sends it.

A route someone adds at another metric is a separate route next to ours.
We leave it alone, and the kernel uses the one with the lower metric.

### Connected subnets

We don't install a route for the subnet of one of our interfaces while the
interface is up, whatever the metrics. Say eth0 has `2001:db8:1::10/64`. A
peer on the same LAN, `2001:db8:1::11`, announces `2001:db8:1::/64` with itself
as the next hop:

| Route | Metric |
|---|---|
| `2001:db8:1::/64 dev eth0 proto kernel` | 256 |
| `2001:db8:1::/64 via 2001:db8:1::11 proto 210` | 20 |

The kernel would use ours, because its metric is lower. Then packets for any
other host on the LAN, like `2001:db8:1::12`, would go to `2001:db8:1::11`
first, although we can reach that host directly. If `2001:db8:1::11` goes down,
we would lose the whole LAN until BGP removes the route.

- A route is connected when the kernel or a router advertisement added it,
  with no gateway:

  | Route | Connected? |
  |---|---|
  | `2001:db8:1::/64 dev eth0 proto kernel` | yes, eth0 has an address in it |
  | `2001:db8:1::/64 dev eth0 proto ra` | yes, a router on the LAN announced the subnet in a router advertisement (RA) |
  | `10.5.0.0/16 dev eth0 proto static` | no, someone added it by hand |
  | `10.6.0.0/16 via 192.0.2.1 dev eth0` | no, it has a gateway |

- When a prefix becomes a connected subnet, we delete our route for it.
  When it stops being one, or its interface goes down, we install ours.
- After a restart, we normally keep our old routes until BGP has sent its routes
  again. If the subnet became connected while we were stopped, we delete our old
  route for it right away.
- More specific routes inside the subnet are installed.

### When a route changes

We install a route with the gateway its next hop is reached through. When
the route to that next hop moves to another gateway, we must rewrite ours.

| Route | From | Reached through |
|---|---|---|
| `10.255.0.0/16` | OSPF | gateway `192.0.2.1` |
| `10.0.0.0/24` | BGP | next hop `10.255.0.1` |

1. `10.255.0.1` is inside `10.255.0.0/16`, so we install
   `10.0.0.0/24 via 192.0.2.1`.
2. OSPF moves `10.255.0.0/16` to gateway `192.0.2.9`.
3. We rewrite ours to `10.0.0.0/24 via 192.0.2.9`.

Ours has then changed too, so routes with a next hop inside it may need the
same:

```
nhs = to_resolve, e.g. the next hops inside a changed prefix
if any of them resolves differently now: nhs = all next hops
for each next hop in nhs:
  resolve it again
  if its gateways changed: mark the groups that have it as changed
```

The table can have a million routes, so we don't search all of it on every
change. The route manager keeps lookups instead. When OSPF moves
`10.255.0.0/16`, we need two answers:

| Question | Lookup | Answer |
|---|---|---|
| Which next hops are inside `10.255.0.0/16`? | prefix -> next hops | `10.255.0.1` |
| Which of our routes use `10.255.0.1`? | next hop -> groups -> prefixes | `10.0.0.0/24` |

The second goes through groups because many routes share one. If 100,000
routes use `10.255.0.1`, the next hop points to one group, not to 100,000
routes.

When eth1 goes down, no route has changed yet, so we start from the
interface:

| Question | Lookup | Then |
|---|---|---|
| Which of the kernel's routes go through eth1? | interface -> prefixes | treat them as changed, as above |
| Which link-local next hops are on eth1? | interface -> next hops | resolve them again: `fe80::2` on eth1 isn't reached through a route, so the lookup above misses it |

### Writes

A prefix of ours must be written to the kernel when:

- its selected route changed,
- one of its next hops resolves differently,
- it became or stopped being a [connected subnet](#connected-subnets),
- someone added, changed or deleted a route for it at our metric, ours included,
- or a read of the kernel's routes shows that ours is missing or different.

With [next hop objects](#next-hop-objects), a next hop that resolves
differently usually doesn't change the routes. krib changes the group
instead.

Each round of the [loop](#the-main-idea-a-reconcile-loop) has these steps:

1. Handle every kernel event that is waiting, and read the interfaces and our
   next hop groups again if they may have changed. Read the routes if it is time.
2. Handle every request that is waiting, such as route changes from BGP. They
   come after the events, so an answer about the kernel's routes or interfaces
   is up to date.
3. Resolve the next hops that those changes affect.
4. Write one batch to the kernel, the first of these that has any. What the kernel
   refused recently is left out until its backoff is over:
   1. Next hop groups that changed, up to 1000. Routes point to them, so they
      go first.
   2. Routes, up to 1000.
   3. Deletes of next hop groups that no route uses anymore.

The route manager picks the batch, and the task only writes it and reports the results.
Without next hop objects there are no groups to write: when a group's gateways
change, its routes are written instead.

Why only 1000: BGP can send a million routes at once, and writing them all
takes a while. By stopping after each batch, krib sees new changes in
between. If BGP changes `10.0.0.0/24` five times before its turn comes, we
write it once, with the last route.

For each prefix that changed, we compare the route we intend with the one the
kernel has (`observed`), and write only if they differ:

| We intend | The kernel has | Write |
|---|---|---|
| `via 192.0.2.1` | nothing | add |
| `via 192.0.2.1` | `via 192.0.2.1` | nothing |
| `via 192.0.2.1` | `via 192.0.2.9` | replace |
| `via 192.0.2.1` | unknown | replace |
| no route | `via 192.0.2.1`, or unknown | delete |
| no route | `via 192.0.2.1` from before a restart | nothing until the protocols have sent their routes, then delete |

We intend no route if no protocol has one, if its next hops don't resolve, if the
kernel refused its [next hop group](#next-hop-groups), or if the prefix is a connected
subnet. For a refused group or a connected subnet, we delete a route from before a
restart right away.

What the kernel has is unknown after an interface goes down: Linux deletes routes
through it without an event. It is also unknown after a route's
[source address](#source-address) is deleted, and after
[an event about a route at our metric](#when-someone-changes-our-route). So we write
those again.

**When the kernel refuses a write**, what we intend and what the kernel has still
differ, so we write again until they match. We can't always know when the kernel would
accept a write, so we don't wait for an event that may have fixed it.

Say BGP sends `10.5.0.0/16` with next hop `192.168.1.1`, and the kernel refuses it:

| Time | What happens | The route is |
|---|---|---|
| 0s | we write `10.5.0.0/16 via 192.168.1.1`, and the kernel refuses it | `Failed` |
| 1s | we write it again, and the kernel refuses it | `Failed` |
| 3s | we write it again, and the kernel accepts it | `Installed` |

- We wait 1 second before the first retry, then 2, 4, 8 and 16, and then 32 each time.
- Each route and next hop group has its own backoff. If `10.5.0.0/16` has failed for
  minutes and `10.6.0.0/16` fails for the first time, we retry `10.6.0.0/16` after 1
  second. Once the kernel accepts a write, the next failure starts at 1 second again.
- A change doesn't wait for the backoff. If BGP sends another next hop, or the gateway
  changes to `192.168.1.7`, we write the route right away. The same goes if someone adds
  or deletes a route for `10.5.0.0/16` at our metric, as theirs may have been in the way,
  and if an interface gets the route's [source address](#source-address).
- If BGP withdraws the route, or its next hop no longer resolves, there is nothing to
  write, and the route is no longer `Failed`.
- We store the error in the prefix's `install_err`. Next hops can't go through a
  `Failed` route.
- We log and count a failure when the route becomes `Failed` or the error changes, not
  on every retry. We log a failed delete each time.

**When it refuses to replace a route**, we also delete the old one. Say we
installed `10.0.0.0/24 via 192.0.2.1`, and the gateway moves to `192.0.2.9`:

1. We ask the kernel to replace the route with `via 192.0.2.9`.
2. It refuses, for example because the interface just went down.
3. The kernel still has `via 192.0.2.1`, and would keep sending traffic to
   the wrong gateway. So we delete that route.

**When we delete a route that is already gone**, that is fine: it counts as
deleted.

#### A gateway behind another gateway

Linux accepts a gateway only if it is directly on a link. If a route says to
reach the gateway through another router, Linux ignores that route for IPv4, but
for IPv6 it refuses the gateway.

Say eth0 is on `2001:db8::/64`, with two routers on that link:

| Address | What it is |
|---|---|
| `2001:db8::1` | router 1 |
| `2001:db8::2` | router 2 |
| `2001:db8:5::/48` | a remote network. BGP says its next hop is router 1 |

Normally we install `2001:db8:5::/48 via 2001:db8::1`. But if router 2 sends us
the route `2001:db8::1/128 via 2001:db8::2` over BGP, it says "to reach router 1,
go through router 2". While the kernel has it, it refuses router 1 as a gateway.

**If that route is ours**, from BGP, we install `2001:db8:5::/48` through router 2
too. When BGP withdraws the `/128`, `2001:db8:5::/48` has to move back to router 1:

1. We delete `2001:db8::1/128` first, or the kernel would refuse router 1.
2. We write `2001:db8:5::/48 via 2001:db8::1`.

We do the same when one of our interfaces gets an address in a subnet we have a
route for. Say we reach `2001:db8:1::/64` through router 3, and then eth0 gets
the address `2001:db8:1::10/64`. We delete our route for the subnet first, or
the kernel would refuse gateways in it, like `2001:db8:1::12`.

We delete other withdrawn routes only after we write the new ones.

**If another program has added such a route**, we can't delete it. Say it has added
`2001:db8::1/128 via 2001:db8::2`:

1. We write `2001:db8:5::/48 via 2001:db8::1`, and the kernel refuses it. The route is
   `Failed`, and we keep retrying.
2. The other program deletes the `/128`.
3. The next retry writes `2001:db8:5::/48 via 2001:db8::1`, and the kernel accepts it.
   That is at most 32 seconds later.

#### Source address

A protocol can give each route a source address: BGP does with
`set source-address` in an import policy. A route without one gets `source-ipv4`
or `source-ipv6`.

- Linux has one source address per route, not one per next hop. If a prefix has
  several paths with different ones, BGP gives us the best path's.
- BGP sets an address only on routes of the same family. A route of the other
  family keeps the one it has: refusing it would drop IPv6 routes only because an
  IPv4 address is set in a policy that both families use.

Linux accepts a route with a source address only if the address is on one of the
router's interfaces. An IPv6 address doesn't count until duplicate address
detection is done, about a second after it is added.

| What happens to the address | Our IPv4 routes | Our IPv6 routes |
|---|---|---|
| It is missing when we write | refused | refused |
| It is removed | Linux deletes them, in older versions without telling us | they stay, and keep the address |
| It is removed, without next hop objects | the same | they stay, but Linux clears the address without telling us |
| It is added, or detection is done | we write the refused ones again | we write the refused ones again |

- When an address is removed, we write the routes again that Linux may have deleted or
  changed: those with that address, but not IPv6 routes that point to a next hop
  object. If the address is added back at once, the kernel accepts them.
- The kernel only says that something in the route is invalid. If no interface has
  the address, we set `Failed` with `NoSourceAddress`.
- We don't install routes without the address instead. The router would then send
  traffic from an address that the operator didn't want, without a sign of it.
- We leave IPv6 routes in place when the address is removed. They still forward,
  and Linux removes IPv6 addresses each time their link goes down. Without next
  hop objects the route isn't what we wrote anymore, so we write it again, and it
  fails.
- A route in the kernel with another source address, from before a restart or a
  config or policy change, is replaced like one with another gateway.

### Startup and shutdown

Only one daemon per host can install routes: krib takes a lock at startup, and a
second daemon exits with an error. On Linux the lock is an abstract Unix socket,
`ggrt-krib`, one per network namespace. It is released when the daemon exits
or crashes.

When we stop or crash, our routes and next hop objects stay in the kernel, and
traffic keeps flowing (RFC 4724 Section 4.1). With `retain-fib false`, a stop
deletes them. The daemon waits up to 5 minutes for it. When krib finds routes of
ours at the next start, it keeps them until BGP has its routes again. BGP first
waits for the routes of its peers
([Graceful Restart](../bgp/graceful-restart.md#when-we-restart)):

1. krib marks the routes it finds as stale, and keeps using the next hop
   objects with their ids.
2. BGP sends its best routes. If the kernel has the same route for a prefix,
   there is nothing to write. If not, krib replaces it.
3. BGP tells krib that it has converged. krib deletes the routes that are still
   stale, and next hop objects that nothing uses.

For example, the kernel has `10.0.0.0/24` and `10.0.1.0/24` via `192.0.2.1` from
before the restart. The peer now sends only `10.0.0.0/24`. That route is never
touched, and `10.0.1.0/24` is deleted once the peer has sent End-of-RIB.

- BGP has converged when it has sent its best routes for every address family.
  It waits for its peers for at most `selection-deferral-time`.
- Without `service bgp`, krib deletes the stale routes at startup.
- Our routes at another metric, from before a config change, are deleted at
  startup. If we don't have permission to delete them, the daemon exits.

**We use stale routes to reach next hops.** Say an edge router sends us two
routes over iBGP:

| Route | Next hop | After the restart |
|---|---|---|
| `203.0.113.0/30`, the link between the edge router and the provider | the edge router | stale, not sent again yet |
| `198.51.100.0/24`, a network behind the provider | `203.0.113.2`, the provider's router on that link | sent again |

To reach `203.0.113.2`, we need the route to `203.0.113.0/30`. It is stale, but
we use it, so `198.51.100.0/24` stays in the kernel.

Once BGP sends `203.0.113.0/30` again, we use the new route instead, because it
is about to replace the stale one in the kernel. If BGP withdraws it before then,
we go back to the stale one until we delete it.

**A stale route keeps its gateway.** Say `10.0.0.0/24` and `10.0.1.0/24` from the
example above have the same next hop, and OSPF reaches it through gateway
`192.0.2.1`. Then OSPF finds a better gateway, `192.0.2.2`:

| Route | Gateway before | Gateway after |
|---|---|---|
| `10.0.0.0/24`, sent again | `192.0.2.1` | `192.0.2.2` |
| `10.0.1.0/24`, stale | `192.0.2.1` | `192.0.2.1`, until BGP sends it again or we delete it |

BGP tells its peers that the routes were kept, so that they go on sending us
traffic: see [Graceful Restart](../bgp/graceful-restart.md#when-we-restart).

## Next hop groups

Routes with the same next hops share one group.

```mermaid
flowchart LR
  a["10.0.0.0/24"] --> group["group: 10.255.0.1, 10.255.0.2"]
  b["10.0.1.0/24"] --> group
  c["10.0.2.0/24"] --> group
```

- Two routes share a group if they have the same next hops with the same
  weights, in any order. `10.255.0.1, 10.255.0.2` and
  `10.255.0.2, 10.255.0.1` are the same group. With another weight on
  `10.255.0.2`, it is a different group.
- A group's next hops never change. A route whose next hops change
  moves to another group.
- When the last route leaves a group, krib removes the group from the
  [lookups](#when-a-route-changes), and any next hop that no other group
  has. Otherwise it would keep resolving next hops that no route uses.
- Each next hop is resolved once, for all groups that have it: see
  [Next hop resolution](#next-hop-resolution).

### What we write to the kernel

The kernel doesn't get our next hops. It gets the gateways they are reached
through. If a next hop is directly connected, it is its own gateway. Say we
have:

| Route | From | Next hops |
|---|---|---|
| `20.0.0.0/24` | BGP | `10.255.0.1` weight 3, `192.0.2.7` weight 1 |
| `10.255.0.0/16` | OSPF | gateways `192.0.2.1` and `192.0.2.2`, weight 1 each |
| `192.0.2.0/24` | connected | eth0 |

A next hop's weight is split between its gateways. `10.255.0.1` has two, so
each gets half of 3:

| Next hop | Gateway | Share | Weight we write |
|---|---|---|---|
| `10.255.0.1` | `192.0.2.1` | 1.5 | 3 |
| `10.255.0.1` | `192.0.2.2` | 1.5 | 3 |
| `192.0.2.7` | `192.0.2.7` | 1 | 2 |

The kernel takes only whole numbers, so we write the smallest ones with the
same proportions. `10.255.0.1` gets 6 of 8, the 75% that BGP asked for.

- If OSPF's gateways had weights 3 and 1, `10.255.0.1` would be split 3 to 1
  between them. If only those weights change, we write our route again.
- Linux accepts weights from 1 to 256. If the numbers don't fit, we scale
  them down and round, but never below 1.
- A route has at most 256 gateways. If there are more, we keep the lowest
  addresses, so it is always the same ones.

Two next hops can be reached through the same gateway. Say BGP's second next hop is
`192.0.2.1` instead of `192.0.2.7`:

| Next hop | Gateway | Share |
|---|---|---|
| `10.255.0.1` | `192.0.2.1` | 1.5 |
| `10.255.0.1` | `192.0.2.2` | 1.5 |
| `192.0.2.1` | `192.0.2.1` | 1 |

We don't write `192.0.2.1` twice. We add its shares, 1.5 + 1 = 2.5, and
write `192.0.2.1` with weight 5 and `192.0.2.2` with weight 3.

### Next hop objects

On Linux 5.3 and later, a route doesn't have to contain its gateway. It can point
to a group, and the group to one or more next hops. Linux calls these next hop
objects.

Say 100,000 BGP routes have next hop `10.255.0.1`, which is reached through
`192.0.2.1`. krib writes one next hop, one group, and the routes:

```
ip nexthop add id 210000000 via 192.0.2.1 dev eth0 protocol 210
ip nexthop add id 210000001 group 210000000 protocol 210
ip route add 20.0.0.0/24 nhid 210000001 proto 210 metric 20
...
```

When OSPF moves `10.255.0.1` to gateway `192.0.2.9`, two writes move all
100,000 routes:

```
ip nexthop add id 210000002 via 192.0.2.9 dev eth0 protocol 210
ip nexthop replace id 210000001 group 210000002 protocol 210
```

A route always points to a group, even if there is only one gateway.

**Sharing groups.** BGP next hops with the same gateways and weights share one
group. If 1000 BGP next hops are all reached through `192.0.2.1`, one write moves
all their routes. This matters because the kernel walks its whole IPv4 or IPv6
route table each time a group with such routes is replaced.

- If only some of those 1000 move, they get another group, and we rewrite their
  routes. The others keep theirs.
- Two groups can end up the same. Say `10.255.0.1` is reached through
  `192.0.2.1`, and `10.255.0.2` through `192.0.2.9`, so each has its own group.
  Then `192.0.2.1` fails, and OSPF moves `10.255.0.1` to `192.0.2.9` too. We
  change its group, which is one write, and now both groups have `192.0.2.9`.
  The kernel allows that. We don't merge large groups, as every route of one
  would have to be rewritten to point to the other.
- With hundreds of small groups, those walks take longer than writing the routes
  again. So if a group has fewer than 1/128 of the routes in the table, we don't
  replace it. Its routes move to a group that has the new gateways already, or to
  a new one. This also merges small groups that end up the same.

**Writing only what differs.** Like for routes, krib compares the group it intends
with the one the kernel has, by the group's id:

| We intend | The kernel has | Write |
|---|---|---|
| `192.0.2.1` | nothing | create |
| `192.0.2.1` | `192.0.2.1` | nothing |
| `192.0.2.9` | `192.0.2.1` | replace |
| no group | `192.0.2.1` | delete, once no route uses it |

What the kernel has changes only when it accepts a write, or when we read our groups
from it. Next hops have no comparison of their own: we create those a group needs
before we write the group, and delete those that no group has anymore.

**Writing them.**

- We write next hops first, then groups, then routes. We delete a group after
  the last route that uses it.
- All programs on the host share the ids. Ours start at 210000000. If another
  program has an id already, we take the next one.
- If the kernel refuses a group, no route that points to it can be installed.
  All of them become `Failed`, and we delete any that are in the kernel, as
  they would still use the old gateway. We retry the group like a
  [route](#writes), and write its routes once the kernel accepts it.
- If the kernel refuses one of the group's next hops, the group counts as refused.

**What we remember.** krib thinks in gateways, such as `192.0.2.1` on `eth0`,
but a group in the kernel lists its next hops by id. So krib keeps a record of
what we have in the kernel:

```rust
struct NhGroupManager {
    nhs: HashMap<Gateway, NhEntry>,
    observed: HashMap<NhGroupId, ObservedGroup>,
    // and the groups we intend
}

struct ObservedGroup {
    resolved: ResolvedGroup,          // gateways and weights
    used: bool,                       // whether routes in the kernel use it
}

struct NhEntry {
    id: NhId,                         // the kernel's id of this next hop
    group_num: usize,                 // how many groups have it: at 0 we delete it
}
```

In the example above, after OSPF moves `10.255.0.1` to `192.0.2.9`:

1. `192.0.2.9` isn't in `nhs`, so we create a next hop for it, with
   id 210000002. If another group had one already, we would use that id.
2. We replace group 210000001, which now lists 210000002.
3. `observed` says that the group had `192.0.2.1` before. No other
   group has it, so we delete that next hop from the kernel.

After a link or address event, we read our next hops and groups from the kernel
and replace this record with what we find.

**When a link goes down** or loses carrier, the kernel deletes the next hops on
it. Say 100,000 routes use a group whose only next hop is `192.0.2.1` on `eth0`,
and `eth0` goes down and comes straight back up:

1. `eth0` goes down. The kernel deletes the next hop, the group, as it is now
   empty, and the 100,000 routes that use the group. It doesn't tell us that the
   next hop and the group are gone.
2. `eth0` comes back up. The kernel doesn't restore any of them.
3. krib hears that `eth0` changed. But when it looks, `eth0` is up with the
   same addresses as before, as if nothing had happened.

So after every link or address event, krib asks the kernel which of its groups
and next hops still exist. Here they are missing, so krib writes the next hop,
the group and the 100,000 routes again.

If the group also had a next hop on `eth1`, the group and its routes would stay
and use only `eth1`. krib then writes only the missing next hop and the group.

krib does the same when another program changes or deletes our groups or next
hops. The check is quick, as there are far fewer of them than routes.

**On older Linux**, we write the gateways into each route, and write every route
again when they change.

## Next hop resolution

A protocol says how each next hop is reached:

| Kind | Example | krib |
|---|---|---|
| `Direct` | single-hop eBGP peer | only through a connected route on an up interface, never recursive |
| `Recursive` | iBGP peer's loopback | looked up in others' routes and ours |
| `LinkLocal` | `fe80::2` on eth1 | used as is on that interface, no lookup; skipped while the interface is down |

BGP gives `Recursive` for peers with `multihop true` (iBGP, multihop
eBGP), `Direct` for the rest.

### Direct next hops

A `Direct` next hop must be directly connected: a route covers it that goes
straight out of an interface, with no gateway. The default route doesn't
count, even without a gateway (`default dev ppp0`): it covers every address.

Example: eth0 is up and has `192.0.2.10/24`. A route has two next hops
(ECMP):

| Next hop | Directly connected? | |
|---|---|---|
| `192.0.2.1` | yes | used, through eth0 |
| `203.0.113.1` | no | dropped |

The route is installed with `192.0.2.1` only. If krib wrote both, the kernel
would refuse the whole route.

### Recursive next hops

To find how a next hop is reached, we look for the most specific route that
covers it, among ours and others'. If two have the same prefix, the lower
metric goes first. If we can't use that route, we try the next one.

Say BGP gives us `20.0.0.0/24` with next hop `10.5.0.1`, and two routes cover
`10.5.0.1`:

- `10.5.0.0/16`, the most specific. The table below shows what happens
  depending on what this route is.
- `10.0.0.0/8` from OSPF, through gateway `192.168.1.1`.

| `10.5.0.0/16` is | We install `20.0.0.0/24` through |
|---|---|
| from OSPF, through gateway `192.168.1.9` | `192.168.1.9` |
| directly connected on eth1 | `10.5.0.1` itself, on eth1 |
| from BGP, with next hop `192.168.1.7`, which is directly connected | `192.168.1.7` |
| through an interface that is down | `192.168.1.1`, from `10.0.0.0/8` |
| from BGP, with a next hop that no route covers | `192.168.1.1`, from `10.0.0.0/8` |
| from BGP, but the kernel refused it | `192.168.1.1`, from `10.0.0.0/8` |
| from BGP, with next hop `10.5.0.1`: "to reach `10.5.0.1`, go through `10.5.0.1`" doesn't help | `192.168.1.1`, from `10.0.0.0/8` |
| a blackhole, unreachable or prohibit route: someone wants this traffic dropped | nothing, we don't install it |
| from BGP, and part of a [loop](#loops) | nothing, we don't install it |

- We never use the default route. It covers every address, so a next hop that
  is gone would still look reachable.
- A route in the kernel can point to a next hop by id (`nhid 10`). By default
  the kernel also tells us the gateway, and we use the route. With
  `nexthop_compat_mode=0` it tells us only the id, and we skip the route.
  Looking up the id is future work.
- A route in the kernel can have an `onlink` gateway: one that no connected
  subnet covers, common on unnumbered links. We write our route with `onlink`
  too, or the kernel would refuse it.
- An interface can lose its only IPv4 address and stay up. Say `10.5.0.1/32`
  goes through `192.168.1.1` on eth0 and `192.168.2.1` on eth1, and eth1 loses
  its address. The kernel keeps the route, because `192.168.1.1` still works,
  but marks `192.168.2.1` as `dead` and refuses any new route through it. So we
  skip dead gateways and install `20.0.0.0/24` through `192.168.1.1` only. Once
  eth1 has its address back, we use both again.
- We skip a next hop with encapsulation, e.g. `encap mpls 100`. We can't
  write the encapsulation yet, and without it the traffic would go out with
  no label. Writing it is [future work](future-work.md#later).
- If a next hop can only be reached through a route that we skip, BGP
  doesn't use the paths with that next hop. See
  [Next hop tracking](#next-hop-tracking).

### Why a next hop can go through BGP routes

A next hop can be reached through a BGP route, whose own next hop can be
reached through another BGP route, and so on. We allow many steps, to be
flexible: we don't have to guess how a network is built. The only limit is that
BGP doesn't use a path whose next hop is reached through more than 32 routes.

Say an edge router connects to a provider, and sends us routes over iBGP
without `next-hop-self`. OSPF gives us the route to the edge router's loopback:

| Route | From | Next hop |
|---|---|---|
| `198.51.100.0/24`, learned from the provider | iBGP | `203.0.113.2`, the provider's router |
| `203.0.113.0/30`, the link to the provider | iBGP | `10.255.0.1`, the edge router's loopback |
| `10.255.0.1/32` | OSPF | `192.168.1.1`, directly connected |

To install `198.51.100.0/24`, we take these steps:

1. Its next hop `203.0.113.2` is inside `203.0.113.0/30`, a BGP route.
2. The next hop of that route is `10.255.0.1`, which OSPF reaches through
   `192.168.1.1`.
3. We install `198.51.100.0/24` through `192.168.1.1`.

We considered two simpler rules. Neither can install `198.51.100.0/24` in this
example:

- Never go through a BGP route.
- Go through a BGP route only if its next hop is directly connected.

With either rule, routes couldn't end up in a loop. With ours they can, so we
have to detect loops. If we didn't, two routes that need each other could keep
each other installed after the route they really depend on is gone, and traffic
would be sent to a router that can't deliver it.

### Loops

Two routes can need each other (RFC 4271 Section 9.1.2.1):

| Route | From | Reached through |
|---|---|---|
| `10.1.0.0/16` | BGP | next hop `10.2.0.1` |
| `10.2.0.0/16` | BGP | next hop `10.1.0.1` |
| `10.0.0.0/8` | OSPF | gateway `192.168.1.1` |

We install neither BGP route, and we don't fall back to `10.0.0.0/8`. krib
tells BGP about the loop, and BGP removes one of the two routes. Then we can
install the other. See
[Two routes that need each other](#two-routes-that-need-each-other).

To see the loop, we have to count our routes even before they are in the
kernel. If we counted only installed ones:

1. Neither BGP route is installed, so both next hops go through
   `10.0.0.0/8`. We install both.
2. Now each next hop goes through the other BGP route. That is a loop, so we
   remove both.
3. We are back at step 1, forever.

If a route has several next hops, we drop only the ones in the loop. Say
`10.1.0.0/16` also has next hop `192.168.1.1`, which is directly connected:

- `10.1.0.0/16` is installed through `192.168.1.1`.
- `10.2.0.0/16` still isn't: its next hop needs `10.1.0.0/16`, which has a
  next hop in the loop.

### When we resolve again

Just before krib writes routes to the kernel, it resolves only the next hops
that need it:

| What happened | Next hops resolved |
|---|---|
| A route with a new next hop is added | the new one |
| A route with next hops already in use is added | none |
| A route that covers a next hop is added, changed or removed, ours or another's | that next hop |
| We write `10.5.0.0/16 via 192.168.1.1`, and the kernel refuses it | the ones inside `10.5.0.0/16`: they can't go through it after all |
| BGP then sends another next hop for it. We write `10.5.0.0/16 via 192.168.1.7`, and the kernel accepts it | the ones inside `10.5.0.0/16`: they can go through it now |
| An interface goes up or down | next hops covered by the kernel's routes or our stale ones through it, and link-local ones on it |
| A stale route is deleted | the ones inside it |

If a next hop resolves differently, the routes that use it have changed too:
see [When a route changes](#when-a-route-changes).

### The algorithm

```
answers = {}      # for each next hop: its gateways, BLACKHOLE, UNREACHABLE or LOOP

resolve(next_hop):
  waiting = [next_hop]      # next hops that still need an answer

  while waiting is not empty:
    current = last next hop in waiting
    route = most specific route that covers current, lowest metric first,
            except skipped ones

    if there is no route:
      answers[current] = UNREACHABLE

    else if route is a blackhole:
      answers[current] = BLACKHOLE

    else if route is an unreachable or prohibit route:
      answers[current] = UNREACHABLE

    else if route is from the kernel:
      if one of its interfaces is up:
        answers[current] = gateways of route
      else:
        skip route for current, and try the next one

    else if route is ours:
      if a next hop of route is in waiting:
        lowest = lowest next hop in waiting, from the one that route needs on
        answers[every next hop in waiting] = LOOP(lowest)
      else if a next hop of route has no answer:
        add that next hop to waiting, to resolve it first
      else if the answer of a next hop of route is LOOP(lowest):
        answers[current] = LOOP(lowest)
      else if a next hop of route has gateways:
        answers[current] = gateways of all next hops of route
      else if the answer of a next hop of route is BLACKHOLE:
        answers[current] = BLACKHOLE
      else:
        skip route for current, and try the next one

    remove every next hop that has an answer from waiting

  return answers[next_hop]
```

Four routes are always skipped: the default route, a route the kernel
refused, ours for a [connected subnet](#connected-subnets), and a route
whose own next hop is `current`.

For example, `10.5.0.1` is covered by our route `10.5.0.0/16`, which has next
hop `10.9.0.1`:

| `waiting` | What we do |
|---|---|
| `10.5.0.1` | It needs `10.9.0.1`, which has no answer. Add `10.9.0.1`. |
| `10.5.0.1`, `10.9.0.1` | `10.9.0.1` goes through gateway `192.168.1.7`. Save the answer and remove it. |
| `10.5.0.1` | Now `10.9.0.1` has an answer, so `10.5.0.1` goes through `192.168.1.7` too. Save the answer and remove it. |
| empty | Done. |

One change can make us resolve many next hops, and we remember the answers
while we do. Say `10.5.0.1` and `10.6.0.1` both go through `10.9.0.1`: we
resolve `10.9.0.1` for the first one, and use the same answer for the second.

We compare each answer with the one saved last time. If it is the
same, there is nothing to do. If it is different, we save the new one.
If the gateways changed, we write every route that uses this next hop again.
If the next hop is tracked and its state changed, we tell BGP.

`answers` is only for one round. The next change may make its answers wrong,
so next time we start with it empty.

## Kernel trait

The `Kernel` trait hides the OS. Above it krib deals only in
`IntendedRoute`, `ObservedRoute` and `KernelError`.

```rust
pub trait Kernel: Send + 'static {
    fn acquire_install_lock(&mut self) -> Result<(), KernelError>; // InUse if another daemon has it
    fn release_install_lock(&mut self);
    async fn add_routes(&mut self, metric: u32, routes: &[IntendedRoute]) -> Vec<Result<(), KernelError>>;
    async fn delete_routes(&mut self, metric: u32, prefixes: &[IpNetwork]) -> Vec<Result<(), KernelError>>;
    async fn fib_snapshot(&mut self) -> Result<FibSnapshot, KernelError>;
    // next hops and groups; Unsupported by default
    async fn nh_objects(&mut self) -> Result<Vec<NhObject>, KernelError>;
    async fn create_nh(&mut self, id: NhId, gateway: &Gateway) -> Result<(), KernelError>;
    async fn create_nh_group(&mut self, id: NhGroupId, members: &[(NhId, Weight)]) -> Result<(), KernelError>;
    async fn replace_nh_group(&mut self, id: NhGroupId, members: &[(NhId, Weight)]) -> Result<(), KernelError>;
    async fn delete_nh(&mut self, id: NhId) -> Result<(), KernelError>;
    async fn delete_nh_group(&mut self, id: NhGroupId) -> Result<(), KernelError>;
    fn route_outcome(iface_change: IfaceChange, prefix: &IpNetwork, nh_id: Option<NhObjectId>) -> RouteOutcome;
    async fn ifaces(&mut self) -> Result<Vec<IfaceInfo>, KernelError>;
    async fn wait_for_events(&mut self);
    async fn take_events(&mut self) -> Vec<KernelEvent>;
}

pub struct FibSnapshot {
    pub routes: Vec<ObservedRoute>,
    pub complete: bool,     // if not, routes in the kernel may be missing
}

pub enum KernelEvent {
    IfaceChanged(IfaceIndex, IfaceChange), // its link or its addresses
    AddrAdded(IpAddr),      // or it became usable
    AddrDeleted(IpAddr),
    RouteAdded(ObservedRoute), // by another process
    RouteReplaced(ObservedRoute), // took the place of one with its prefix and metric
    RouteDeleted(ObservedRoute),
    EventsLost,             // ENOBUFS
    NhGroupsChanged,        // another process changed ours
}
```

- Route writes take a list and return one result per route, in order.
- Main table only. Every route carries our protocol ID.
- A kernel supports all the next hop calls or none. It only creates, replaces
  and deletes what it is told to. Picking ids, sharing next hops between groups
  and deleting unused ones is the same for every OS, and done by krib.
- What happens to routes when an interface changes depends on the OS.
  The route manager asks `route_outcome`. Say eth1 loses its last IPv4 address: for the next hops
  of IPv4 routes on eth1, Linux answers `NhsDead`, and for those of IPv6 routes
  `None`.
- With `nh_objects`, krib finds out at startup how to write routes. If it works,
  routes point to groups, and one write moves all routes of a group. If it
  fails, each route has its own gateways, and krib writes every route again
  when they change.

| Implementation | Notes |
|---|---|
| Linux | netlink over `libc`, no crate. Up to 128 routes per send. The kernel replies to those that fail and to the last. The event socket filters out echoes of our own writes and has a 32 MB buffer. |
| FreeBSD | interfaces and their events over the routing socket. Route calls fail with `Unsupported`. |
| Memory | a map of routes for tests, with injected errors, others' routes and lost events. Next hops and groups are optional. |

## BGP

BGP is a client of krib, like every protocol:

- To krib: its best routes, one batch per Loc-RIB change. The send never
  blocks the server loop.
- From krib: events. BGP subscribes to the next hops its peers use, and krib
  sends the state of each one, and sends it again when it changes. krib also
  sends the interfaces when one changes. BGP never reads the kernel.
- When a session starts, BGP looks up its interface in krib. If that interface
  goes away, BGP resets the session.

### Routes we send to krib

How a best path becomes a `ProtocolRoute`:

| Best path | Sent |
|---|---|
| none, or our own originated route | `Remove` |
| BGP-LS | nothing |
| IPv4 next hop, peer `multihop false` | `Direct` |
| IPv4 next hop, peer `multihop true` | `Recursive` |
| IPv6 next hop | see the next table |

An IPv6 next hop can have a global address, a link-local address or both.
Which one we use depends on the peer:

| Peer | Sends both | Sends only link-local | Sends only global |
|---|---|---|---|
| `multihop false` | link-local | link-local | global, as `Direct` |
| `multihop true` | global, as `Recursive` | link-local | global, as `Recursive` |

- A link-local address works only on the peer's own link. A multihop peer may
  be further away, so we look up its global address instead. For example, an
  iBGP peer sends `2001:db8::1` and `fe80::1`, and OSPF reaches `2001:db8::1`
  through `fe80::9` on eth0: we install the route via `fe80::9` on eth0.
- A link-local address is sent as `LinkLocal` on the session's interface. If
  we don't know the interface, we use the global address, or send `Remove`
  without one.
- Some routers put a link-local address in the global field too, for example when
  the link has no global IPv6 address. We treat it as if they had sent only the
  link-local one. We never look it up like a global address: every interface has
  `fe80::/64`, so it would match any link.

### The session's interface

Say our peer Bob has the link-local address `fe80::9` on his tunnel to us, and
sends us a route with that as next hop. Another peer can have `fe80::9` on another
tunnel, so the address alone doesn't tell us where to send packets. We also need the
interface.

We use the one that Bob's session runs on. BGP looks it up when the session starts.
How depends on the peer's address in the config:

| Peer's address in the config | The session's interface |
|---|---|
| link-local, `fe80::2%eth1` | eth1. The config must name it: `fe80::2` alone is an error. |
| any other, `172.20.0.30` | the one that has our address of the session |

If the kernel has a route to the peer, the interface must also be on that route.
Without a route, we use the interface only if no other one has our address.

For example, we have two peers, Alice and Bob, each over their own tunnel. We use
172.20.0.1 on both tunnels:

| Peer | Peer's address | Our address | Kernel's route to the peer | The session's interface |
|---|---|---|---|---|
| Alice | 172.20.0.20 | 172.20.0.1 | `172.20.0.20 dev wg0` | wg0 |
| Bob | 172.20.0.30 | 172.20.0.1 | `172.20.0.30 dev wg1` | wg1 |

Now Bob sends us 2001:db8:30::/48 with his link-local next hop `fe80::9`. Our
address is on both tunnels, so it doesn't tell us which one to use. The route to
Bob does: it uses wg1. So we install 2001:db8:30::/48 via `fe80::9` on wg1. On wg0,
Bob's traffic would go to Alice.

#### The route uses an interface without our address

Our address may be on only one interface, and the peer on another. Say we use
172.20.0.1 on a dummy interface for all our peers, and Dave is on wg2:

| Interface | Our addresses |
|---|---|
| lb0 | 172.20.0.1, fd42::1 |
| wg2 | none |

The kernel's route to Dave is `172.20.0.40 dev wg2`. He sends us 2001:db8:40::/48
with the next hops fd42::40 and `fe80::9`. `fe80::9` isn't on lb0, where packets to it
would be lost. So we use fd42::40, and the kernel's route to it leads out of wg2. If
he sends only `fe80::9`, we don't use the route. If lb0 or wg2 goes away, his session
stays up until the hold timer expires.

Our address can also be on several interfaces, but not on the one that the route
uses. Say Carol is a peer with `next-hop-self`. Our session with her runs between our
loopback address 172.20.0.1 and hers, 172.20.0.2. We also use 172.20.0.1 on wg0:

| Interface | Our addresses |
|---|---|
| lo | 172.20.0.1, fd42::1 |
| wg0 | 172.20.0.1, fd42:20::1 |
| eth0 | 10.0.0.1 |

The kernel's route to Carol is `172.20.0.2 via 10.0.0.2 dev eth0`. The session
runs over eth0. lo and wg0 only have its address:

- Routes from Carol with a link-local next hop: we don't use them. 10.0.0.2 may be
  another router on the way to her, and then her link-local address isn't on eth0's
  link.
- IPv6 routes to Carol over our IPv4 session: the next hop is the IPv6 address of the
  first interface that has 172.20.0.1. That is lo, so we send fd42::1.

#### No route to the peer

Say wg0 and wg1 both have 172.20.0.1, and the kernel has no route to Bob when our
session with him starts. We don't know which tunnel he is on. We don't guess, because
a wrong guess sends his traffic to Alice. The session stays up, but:

- Routes from Bob with a link-local next hop: we don't use them.
- IPv6 routes to Bob over his IPv4 session: the next hop must be our IPv6 address
  on his tunnel. We have one on each tunnel and don't know which one he can reach,
  so we don't send him either.

We look up his tunnel only when the session starts. To fix it, add the route to Bob
and restart the session.

A default route doesn't count as a route to Bob: his own route, `172.20.0.30 dev wg1`,
may be in another routing table, which we don't read. A blackhole doesn't count
either.

On FreeBSD this is always so, since we
[don't read its routes yet](future-work.md#freebsd-route-writes).

#### When the interface goes away

Before you delete an interface or remove the address a session uses, you need to
shut down that session. If the interface of a running session goes away anyway, we
reset the session. We don't look for another interface: if Bob's tunnel is deleted,
the only one left with 172.20.0.1 is Alice's, and she would get Bob's traffic.

| What happens to wg1 | Bob's session is up | Bob's session is down, and graceful restart keeps his routes |
|---|---|---|
| it is deleted, or moved to another network namespace | we reset the session | we stop using his routes with a link-local next hop |
| 172.20.0.1 is removed from it | we reset the session | nothing changes |
| its link goes down | the session stays up until the hold timer expires. We don't use his routes with a link-local next hop while the link is down. | we don't use those routes while the link is down |

A reset drops all of Bob's routes, even with graceful restart. His tunnel is gone,
so we can't send him traffic anyway.

### Next hop tracking

BGP must not use a path whose next hop can't be reached (RFC 4271
Section 9.1.2). If two paths are otherwise equal, it prefers the one with
the lower metric to its next hop (Section 9.1.2.2 (e)). krib knows whether a
next hop can be reached and at what metric, so BGP subscribes to the next
hop of every path it receives.

```rust
pub enum NhState {
    Unreachable,
    Loop {
        /// The lowest next hop of the loop itself.
        lowest: Nh,
    },
    Reachable {
        metric: u32,
        /// Each address we looked up to resolve it, and the route it matched.
        lookups: Vec<RouteLookup>,
    },
}

pub struct NhUpdate {
    pub nh: Nh,
    pub state: NhState,
}

pub enum KribEvent {
    NhUpdates(Vec<NhUpdate>),
    IfacesChanged(Vec<IfaceInfo>),
}

impl KribClient {
    pub fn track_nhs(&self, nhs: Vec<Nh>);
    pub fn untrack_nhs(&self, nhs: Vec<Nh>);
    pub fn watch(&self) -> mpsc::UnboundedReceiver<KribEvent>;
}
```

Say a peer sends `10.0.0.0/24` with next hop `10.255.0.1`:

1. BGP hasn't seen `10.255.0.1` before, so it subscribes to it with
   `track_nhs`. BGP doesn't wait: it goes on with other work until krib sends
   the first state. Here it is `Unreachable`.
2. BGP keeps the path in the Adj-RIB-In, but not in the Loc-RIB. It isn't
   installed or sent to other peers.
3. OSPF adds a route to `10.255.0.1`. krib sends BGP the new state:
   `Reachable`.
4. BGP picks the best path again for every prefix with next hop
   `10.255.0.1`, and updates krib and its peers.
5. Later no peer sends a path with `10.255.0.1` anymore. BGP doesn't tell krib
   right away. It cleans up unused next hops when a later UPDATE arrives and it
   tracks more next hops than its peers send.

If only the metric changes and the best path stays the same, we send peers
nothing.

BGP learns states only from these events. If several for a next hop are waiting
to be read, the last one is right.

In BGP, a next hop is in one of these states:

| State | Next state | Paths with this next hop |
|---|---|---|
| `Pending`: krib hasn't sent a state yet | what krib sends, or `Unreachable` after 30 seconds | not used yet |
| `Reachable` | what krib sends | used |
| `Unreachable`, `Loop` | what krib sends | not used |

One exception: a `Reachable` next hop stays so if krib sends `Loop` with
another next hop as the lowest. See
[Two routes that need each other](#two-routes-that-need-each-other).

While a next hop is `Pending`, the peer's old path stays in use. Say the peer
moves `10.0.0.0/24` from `10.255.0.1` to `10.255.0.2`, which BGP hasn't seen
before. BGP uses the path through `10.255.0.1` until krib sends the state. If it
dropped the old path at once, peers would get a withdrawal, and right after it
the same prefix again.

krib decides the state like this:

| Next hop | State | Metric |
|---|---|---|
| `Direct`, on a connected subnet of an up interface | `Reachable` | 0 |
| `LinkLocal`, on an up interface | `Reachable` | 0 |
| `Recursive`, on a connected subnet | `Reachable` | 0 |
| `Recursive`, reached through a gateway | `Reachable` | metric of the kernel's route |
| `Recursive`, reached through a BGP route | state of that BGP route's next hop | metric of that next hop |
| `Recursive`, the route to it is a `blackhole` | `Reachable` | metric of the blackhole route |
| `Recursive`, the route to it is `unreachable` or `prohibit` | `Unreachable` | |
| `Recursive`, only the default route covers it, or no route does | `Unreachable` | |
| `Recursive`, reached through more than 32 routes | `Unreachable` | |
| `Recursive`, in a [loop](#loops), or reached through one | `Loop` | |

- We don't install a route whose next hop is blackholed, but BGP does
  advertise it. Operators use such routes to tell other routers which
  traffic to drop.
- Without `service krib`, BGP doesn't check next hops, and they all have the
  same metric. A route reflector often has no routes to them.

#### A route to its own next hop

A router can announce its own loopback, `10.255.0.1/32`, with `10.255.0.1`
itself as the next hop. If we installed that route, it would say: to reach
`10.255.0.1`, go through `10.255.0.1`. That leads nowhere, so BGP doesn't use
it (RFC 4271 Section 9.1.2.1).

This matters most when BGP has another path to the loopback:

| Path to `10.255.0.1/32` | Next hop |
|---|---|
| A | `192.0.2.1`, directly connected |
| B, preferred | `10.255.0.1` |

If BGP only checked whether B's next hop can be reached right now, it would
switch between A and B forever:

1. A is installed, so `10.255.0.1` can be reached. BGP switches to B.
2. B replaces A. Now nothing leads to `10.255.0.1`, so BGP goes back to A.
3. We are back at step 1.

To avoid this, BGP asks one more question before it uses B: which route leads
to `10.255.0.1` now, and would B be used instead of it? If so, BGP doesn't use
B.

| Route that leads to `10.255.0.1` now | Would B be used instead? | Does BGP use B? |
|---|---|---|
| `10.255.0.1/32`, path A | yes, B replaces A | no |
| `10.255.0.0/16` from OSPF | yes, a `/32` is more specific than a `/16` | no |
| `10.255.0.1/32` from OSPF, with a lower metric than ours | no, the kernel uses the lower metric | yes |

#### Two routes that need each other

Say an iBGP peer sends us two routes, and OSPF gives us a third:

| Route | From | Next hop |
|---|---|---|
| `10.1.0.0/16` | BGP | `10.2.0.1` |
| `10.2.0.0/16` | BGP | `10.1.0.1` |
| `10.0.0.0/8` | OSPF | `192.168.1.1`, directly connected |

The next hop of each BGP route is an address inside the other BGP route. To
reach `10.2.0.1` we need the second route, and to reach `10.1.0.1` we need the
first. With both in use, neither leads anywhere. This is a loop.

With only one of them in use there is no loop. If we use only `10.1.0.0/16`,
its next hop `10.2.0.1` is reached through OSPF's `10.0.0.0/8`.

So BGP keeps one of the two:

- If one is already in use when the other arrives, the first one stays.
- If both become usable at the same time, BGP drops the route with the lowest
  next hop. Here that is `10.2.0.0/16`, because `10.1.0.1` is lower than
  `10.2.0.1`. Then krib sends the new state of `10.2.0.1`. It isn't in a loop
  anymore, so `10.1.0.0/16` stays.

A route that is only reached through the loop isn't dropped. Say
`20.0.0.0/24` has next hop `10.1.0.5`. krib sends BGP `Loop` for `10.1.0.5`
too, with `10.1.0.1` as the lowest next hop of the loop itself. So BGP drops
only `10.2.0.0/16`, and peers get no withdrawal for `20.0.0.0/24`. It is out
of the kernel until the loop is gone.

Why not drop both? Two routes like these are almost always a misconfiguration,
but there are two reasons to keep one:

- One bad route could take down a good one. Say `10.1.0.0/16` works, and then a
  peer sends `10.2.0.0/16` with next hop `10.1.0.1` by mistake. If we dropped
  both, we would lose a route that was fine.
- Without the two routes there is no loop, so both would look usable again. BGP
  would add both back, and this would repeat forever.

We log a warning when we don't use a route for this reason.

### Config

- `service krib { }` turns installs and next hop tracking on.
- `metric <n>`: default 20, not 0. Can't change while the daemon runs.
- `retain-fib <bool>`: default true. Can change while the daemon runs. When BGP
  stops, it asks krib for the value in use.
- `fib-sync-interval <seconds>`: default 600, 0 for never, and not 1 to 59. Can
  change while the daemon runs.
- `source-ipv4 <addr>`, `source-ipv6 <addr>`: not set by default. Can change while
  the daemon runs: krib then writes every route of that family again that has no
  source address of its own.
- krib has its own `GetConfig` and `ApplyConfig` calls for its block.

What comes next: [krib future work](future-work.md).
