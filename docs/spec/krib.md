---
title: krib
weight: 1
---

krib (kernel and rib) sits between the routing protocols and the
kernel. It is one task with two parts:

- **Interfaces**: links and addresses. krib keeps the only copy;
  protocols ask krib for them.
- **Rib**: one table with every protocol's routes and the kernel's. krib
  selects a route per prefix, resolves its next hops and installs it in
  the kernel. Installs are on only with a `service krib { }` block.

```
 bgp   (ospf, static later)
  ^
  |  routes down, interfaces up
  v
 krib: interfaces, rib, next hop resolution
  ^
  |  our routes down; links, addresses and routes up (Kernel trait)
  v
 Linux (netlink) | FreeBSD | memory (tests)
```

- Protocols reach krib only through `KribClient`: plain data on a
  channel, no shared state.
- Nothing but krib talks to the kernel.
- Kernel installs work on Linux. On FreeBSD krib reads only interfaces
  for now: [route writes](krib-future.md#freebsd-route-writes) come later.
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
- An IPv4 route with an IPv6 gateway uses `RTA_VIA` (Linux 5.2+).
- On carrier loss the kernel keeps routes through the link, flagged
  `linkdown`. `net.ipv4.conf.all.ignore_routes_with_linkdown=1` makes it
  skip them.

## Interfaces

- krib keeps links and addresses, read again on every link or address
  event. They change rarely.
- A link is up when it is admin up and has carrier.
- If the event socket drops messages (`ENOBUFS`), krib reads everything
  again.

## Rib

The rib holds one table: every route for a prefix, the protocols' and the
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
    nhs: BTreeMap<NextHop, Weight>,   // several for ECMP
}

enum RouteProtocol { Bgp }            // OSPF, static later

enum NextHop {
    Direct(IpAddr),                   // on a connected subnet
    Recursive(IpAddr),                // reached through other routes
    LinkLocal(Ipv6Addr, InterfaceIndex), // on this interface
}

struct InterfaceIndex(NonZeroU32);    // the kernel's index of an interface, never 0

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
    fib_state: FibState,              // whether the kernel has our route
}

enum Route {
    // from a protocol: we select among these and install one
    Protocol { protocol: RouteProtocol, metric: u32, group: Arc<NextHopGroup> },
    // already in the kernel: only used to resolve next hops
    Kernel { metric: u32, kind: FibRouteKind, nhs: Vec<FibNextHop> },
}

struct NextHopGroup {                 // shared by routes with the same next hops
    nhs: BTreeMap<NextHop, Weight>,
}

enum FibRouteKind { Unicast, Blackhole, Unreachable, Prohibit }

struct Neighbor {                     // an address on an interface
    addr: IpAddr,
    ifindex: InterfaceIndex,
    onlink: bool,                     // on the link even if no connected subnet covers it
}

enum Via {
    Gateway(Neighbor),                // to a router: via 192.0.2.1 dev eth0
    Interface(InterfaceIndex),        // straight out of the interface: dev eth0
}

struct FibNextHop {
    via: Via,
    weight: Weight,
}

enum FibState { NotInstalled, Installed, Failed(KernelError) }

enum KernelError { Unreachable, Exists, NotFound, Permission, Unsupported, Io(i32) }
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
- Ours are in the table already, as `Route::Protocol`. When the kernel
  reports one of them, we don't store it a second time: `fib_state` says
  whether the kernel has it.
- Each route is unicast with next hops, or blackhole, unreachable or
  prohibit. Other tables and cached routes are left out.

**Updates** come as kernel events. krib reads every route again when
interfaces change and after lost events. A link going down deletes its
routes without a message, so only a read shows what's gone. It also reads
them again when an event doesn't tell which of several routes with the same
prefix and metric changed.

**If someone else deletes or changes our route**, we put it back. Say we
installed `10.0.0.0/24 via 192.0.2.1 proto 210 metric 20`:

| Someone runs | krib |
|---|---|
| `ip route del 10.0.0.0/24 metric 20` | adds ours again |
| `ip route replace 10.0.0.0/24 via 192.0.2.9 metric 20` | replaces it with ours: metric 20 is ours |

A route someone adds at another metric is a separate route next to ours.
We leave it alone, and the kernel uses the one with the lower metric.

**When an interface goes up or down**, we resolve again the next hops that
are reached through it.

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
while a prefix is in to_resolve:
  take it
  for each next hop inside it:
    resolve the next hop again
    if the result is the same: nothing to do
    else: add the routes that use it to to_resolve and to_write
```

The table can have a million routes, so we don't search all of it on every
change. The rib keeps lookups instead. When OSPF moves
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
- or the kernel lost or changed our route.

krib repeats these steps:

1. Read every message that is waiting: route changes from BGP, and events
   from the kernel. They share one queue and are handled in the order they
   came. Update the table.
2. Resolve the next hops that those changes affect.
3. Write up to 1000 of the prefixes in `to_write` to the kernel.

Why only 1000: BGP can send a million routes at once, and writing them all
takes a while. By stopping every 1000, krib sees new changes in between. If
BGP changes `10.0.0.0/24` five times before its turn comes, we write it
once, with the last route.

| Selected and resolved | In the kernel | Write |
|---|---|---|
| yes | no | add |
| yes | yes | replace |
| no | yes | delete |

**When the kernel refuses a new route**, we log it and set the prefix's
`fib_state` to `Failed`. While it is `Failed`, next hops can't go through
that route. We don't keep writing the same route. We write again only when
something is different:

| What happens | What we do | `fib_state` |
|---|---|---|
| We write `10.5.0.0/16 via 192.168.1.1`, and the kernel refuses | | `Failed` |
| BGP sends another next hop, or the gateway changes to `192.168.1.7` | write `10.5.0.0/16 via 192.168.1.7`: the kernel refused the old gateway, not this one | `Installed` if the kernel accepts it, else still `Failed` |
| An interface changes, or we lost kernel events | write every failed route again, as the change may have fixed it | `Failed` until the kernel accepts it |
| The kernel couldn't reach the gateway `192.168.1.1`, and a route that covers it, ours or another's, is added, changed or deleted | write `10.5.0.0/16` again: the kernel may reach the gateway now | `Failed` until the kernel accepts it |
| BGP withdraws the route, or its next hop no longer resolves | nothing to write | `NotInstalled` |

**When it refuses to replace a route**, we also delete the old one. Say we
installed `10.0.0.0/24 via 192.0.2.1`, and the gateway moves to `192.0.2.9`:

1. We ask the kernel to replace the route with `via 192.0.2.9`.
2. It refuses, for example because the interface just went down.
3. The kernel still has `via 192.0.2.1`, and would keep sending traffic to
   the wrong gateway. So we delete that route.

**Withdrawn routes that cover a gateway go first.** Linux refuses an IPv6
gateway that is itself behind a gateway. Say we have
`2001:db8::1/128 via 2001:db8::2`, and `2001:db8:5::/48` goes through it, via
`2001:db8::2`. When the `/128` is withdrawn, the `/48` moves to
`via 2001:db8::1`, and the kernel accepts that only without the `/128`. So we
delete the `/128`, then replace the `/48`. Other withdrawn routes are deleted
after the new ones are written.

**When we delete a route that is already gone**, that is fine: it counts as
deleted.

### Startup and shutdown

- Startup deletes any routes of ours left from a crash, at any metric. If
  we don't have permission to delete them, the daemon exits.
- Shutdown deletes every route we installed.

So after a restart we can't forward traffic until BGP has learned its routes
again. We tell our peers that with the graceful restart capability (RFC 4724
Section 3), which has a "forwarding state" (F) bit: "I kept my routes in the
kernel while I restarted". We always send it as 0.

When we reconnect, a peer that sees F=0 drops the routes it still had from
us, and waits for us to send them again. With F=1 it would keep sending us
traffic for routes we no longer have.

## Next hop groups

Routes with the same next hops share one group.

```
 10.0.0.0/24 --+
 10.0.1.0/24 --+--> group [10.255.0.1, 10.255.0.2]
 10.0.2.0/24 --+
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

The kernel doesn't get our next hops. It gets the neighbors they are reached
through: the gateway, or the next hop itself if it is directly connected. Say
we have:

| Route | From | Next hops |
|---|---|---|
| `20.0.0.0/24` | BGP | `10.255.0.1` weight 3, `192.0.2.7` weight 1 |
| `10.255.0.0/16` | OSPF | gateways `192.0.2.1` and `192.0.2.2`, weight 1 each |
| `192.0.2.0/24` | connected | eth0 |

A next hop's weight is split between its neighbors. `10.255.0.1` has two, so
each gets half of 3:

| Next hop | Neighbor | Share | Weight we write |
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
- A route has at most 256 neighbors. If there are more, we keep the lowest
  addresses, so it is always the same ones.

Two next hops can be reached through the same neighbor. Say BGP's second next hop is
`192.0.2.1` instead of `192.0.2.7`:

| Next hop | Neighbor | Share |
|---|---|---|
| `10.255.0.1` | `192.0.2.1` | 1.5 |
| `10.255.0.1` | `192.0.2.2` | 1.5 |
| `192.0.2.1` | `192.0.2.1` | 1 |

We don't write `192.0.2.1` twice. We add its shares, 1.5 + 1 = 2.5, and
write `192.0.2.1` with weight 5 and `192.0.2.2` with weight 3.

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
- We skip a next hop with encapsulation, e.g. `encap mpls 100`. We can't
  write the encapsulation yet, and without it the traffic would go out with
  no label. Writing it is [future work](krib-future.md#later).
- When we don't install a route, BGP still selects and advertises it, until
  we build [next hop tracking](krib-future.md#next-hop-tracking).

### Loops

Two routes can need each other (RFC 4271 Section 9.1.2.1):

| Route | From | Reached through |
|---|---|---|
| `10.1.0.0/16` | BGP | next hop `10.2.0.1` |
| `10.2.0.0/16` | BGP | next hop `10.1.0.1` |
| `10.0.0.0/8` | OSPF | gateway `192.168.1.1` |

We install neither BGP route, and we don't fall back to `10.0.0.0/8`.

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
| An interface goes up or down | next hops covered by the kernel's routes through it, and link-local ones on it |

If a next hop resolves differently, the routes that use it have changed too:
see [When a route changes](#when-a-route-changes).

### The algorithm

```
answers = {}      # for each next hop: its neighbors, UNREACHABLE or LOOP

resolve(next_hop):
  waiting = [next_hop]      # next hops that still need an answer

  while waiting is not empty:
    current = last next hop in waiting
    route = most specific route that covers current, lowest metric first,
            except skipped ones

    if there is no route:
      answers[current] = UNREACHABLE

    else if route is a blackhole:
      answers[current] = UNREACHABLE

    else if route is from the kernel:
      if one of its interfaces is up:
        answers[current] = neighbors of route
      else:
        skip route for current, and try the next one

    else if route is ours:
      if a next hop of route is in waiting:
        answers[every next hop in waiting] = LOOP
      else if a next hop of route has no answer:
        add that next hop to waiting, to resolve it first
      else if the answer of a next hop of route is LOOP:
        answers[current] = LOOP
      else if a next hop of route has neighbors:
        answers[current] = neighbors of all next hops of route
      else:
        skip route for current, and try the next one

    remove every next hop that has an answer from waiting

  return answers[next_hop]
```

Three routes are always skipped: the default route, a route the kernel
refused, and a route whose own next hop is `current`.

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

We compare each answer with the one the rib saved last time. If it is the
same, there is nothing to do. If it is different, the rib saves the new one,
and we write every route that uses this next hop again.

`answers` is only for one round. The next change may make its answers wrong,
so next time we start with it empty.

## Kernel trait

The `Kernel` trait hides the OS. Above it krib deals only in
`KernelRoute`, `FibRoute` and `KernelError`.

```rust
pub trait Kernel: Send + 'static {
    async fn add_routes(&mut self, metric: u32, routes: &[KernelRoute]) -> Vec<Result<(), KernelError>>;
    async fn delete_routes(&mut self, metric: u32, prefixes: &[IpNetwork]) -> Vec<Result<(), KernelError>>;
    async fn delete_all_routes(&mut self) -> Result<(), KernelError>; // ours, any metric
    async fn routes(&mut self) -> Result<Vec<FibRoute>, KernelError>;
    async fn interfaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError>;
    fn subscribe(&mut self, events_tx: KernelEventSender) -> Result<(), KernelError>;
}

pub enum KernelEvent {
    InterfacesChanged,
    RouteAdded(FibRoute),   // by another process
    RouteReplaced(FibRoute), // took the place of one with its prefix and metric
    RouteDeleted(FibRoute),
    RoutesLost,             // ENOBUFS: read everything again
}
```

- Calls take a list and return one result per item, in order.
- Main table only. Every route carries our protocol ID.

| Implementation | Notes |
|---|---|
| Linux | netlink over `libc`, no crate. One route per request, ACK before the next. The event socket filters out echoes of our own writes and has a 32 MB buffer. |
| FreeBSD | interfaces and their events over the routing socket. Route calls fail with `Unsupported`. |
| Memory | a map of routes for tests, with injected errors, others' routes and lost events. |

## BGP

BGP is a client of krib, like every protocol:

- To krib: its best routes, one batch per Loc-RIB change. The send never
  blocks the server loop.
- From krib: interfaces, by asking. BGP never reads the kernel.

How a best path becomes a `ProtocolRoute`:

| Best path | Sent |
|---|---|
| none, or our own originated route | `Remove` |
| BGP-LS | nothing |
| IPv4 next hop, peer `multihop false` | `Direct` |
| IPv4 next hop, peer `multihop true` | `Recursive` |
| IPv6 next hop | see below |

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

The session's interface: the peer's interface (`fe80::2%eth1`), else the
one with our session address. While the session is down, the last
session's.

### Config

- `service krib { }` turns installs on.
- `metric <n>`: default 20, not 0. Takes effect at restart.

What comes next: [krib future work](krib-future.md).
