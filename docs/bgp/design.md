---
title: Design
weight: 1
---

This page is about how BGP works inside `ggrtd`. `ggbgpd` runs the same BGP.
For how it fits with krib and the daemons, see
[ggrt Design](../ggrt/design.md). Each feature has its own page, listed
under [BGP](_index.md).

## Tasks and channels

The server task holds all of BGP's routes and policies, and the config it runs
with. BGP's other tasks send it messages. The BGP box has all of BGP's tasks:

```mermaid
flowchart TD
  ggsh["ggsh"] <-->|gRPC| grpc
  subgraph bgp["BGP"]
    grpc["gRPC service"] -->|"MgmtOp, ReadOp"| server["server task: routes, policies, config"]
    grpc -->|ConfigOp| config["config task: service bgp in ggrt.conf"]
    config -->|"ServerOp: apply"| server
    server -->|PeerOp| peer["peer tasks, one per peer"]
    peer -->|PeerEvent| server
    server -->|BmpOp| bmp["BMP tasks, one per collector"]
    server -->|RpkiOp| rtr["RPKI manager task"]
    rtr -->|"RpkiEvent: VRP changes"| server
  end
  peer <-->|TCP| remote["peers"]
  bmp -->|TCP| collectors["BMP collectors"]
  rtr <-->|RTR| caches["RPKI caches"]
  server -->|"KribOp: best routes"| krib["krib"]
  krib -->|"KribEvent: next hop states"| server
```

krib is outside the box because it isn't part of BGP: it has its own task and its
own routes, and BGP only exchanges messages with it. It does run in the same
process. See [krib Design](../krib/design.md).

An `Op` is a request: "do this". An `Event` is a fact: "this happened".

| Channel | From | To | Carries |
|---|---|---|---|
| `MgmtOp` | gRPC, library users | server | Requests that don't involve the config text: show peers, reset a peer, shut down. At most 100 wait, then the sender waits. |
| `ConfigOp` | gRPC, library users | config task | Requests to read or change the config: show it, add a peer, originate a route, commit a config. At most 100 wait, then the sender waits. |
| `ReadOp` | gRPC, library users | server | Requests for the next routes of a table. At most 100 wait, then the sender waits. |
| `PeerEvent` | peer tasks and their timers | server | Received routes, session changes, expired timers, and metrics. Has the ID of the peer task. |
| `ServerOp` | config, BMP and Prometheus tasks | server | Config changes to apply, requests for statistics, and BMP metrics. |
| `PeerOp` | server | one peer task | UPDATEs to send, start and stop, config changes, and accepted connections. |
| `KribOp` | server | krib | Best routes, and next hops to track. |
| `KribEvent` | krib | server | New states of next hops, and interface changes. Only with `service krib`. |
| `BmpOp` | server | every BMP task | Peer Up, Peer Down and received routes. |
| `RpkiOp` | server | RPKI manager | Caches to add and remove, and requests for their state. |
| `RpkiEvent` | RPKI manager | server | VRP changes. |
| Reply | the task that was asked | whoever asked | One answer. The question carries the channel for it. Lists of routes and peers are streamed. |

- **The server** decides which routes are best and what each peer is sent. It is
  a single task, so it needs no locks. It runs on its own thread, so sessions
  stay up while it works through a large table.
- **A peer task** runs one BGP session: connecting, the OPEN handshake,
  keepalives, and reading and writing messages. It holds no routes. It lives as
  long as the peer is configured and reconnects after failures. It also exits
  when the server is gone, so that no session stays up without it. See
  [Peer Sessions](sessions.md).
- **The config task** makes one config change at a time: it builds and checks the
  new config, writes it to `ggrt.conf`, and has the server apply it. It is a task
  of its own, so that a slow disk doesn't hold up routes. Showing and checking the
  config wait for a write that is running.
- All peer tasks share one `PeerEvent` channel. With a channel per peer, the
  server would have to check every peer's channel for each message. With 1000
  idle peers, small messages like route refresh markers took 6 times as long
  that way.
- The server accepts all incoming connections, and hands each to the task of
  the peer it comes from.
- All channels but `MgmtOp`, `ConfigOp` and `ReadOp` are unbounded, so sending never waits. What keeps a
  fast peer from filling up `PeerEvent` is a limit on its route updates, see
  below.

### Listing routes

Listing a large table in one go would hold up every peer's routes. So `ggsh`,
gRPC and library users get a table in steps of 1000 routes, and the server does
other work in between:

- While peers' updates or other tasks' messages are waiting, listings get at
  most half of the server's time.
- The next step is read once the client has taken the last one. A client that
  stops reading costs only a list of prefixes and one step of routes, and one
  that disconnects ends its listing.
- A listing isn't a snapshot. A route that changes meanwhile shows up as it is
  when its step is read, one withdrawn meanwhile can be missing, and new ones are
  left out.
- A listing of a peer's Adj-RIB-In or Adj-RIB-Out belongs to the session it
  started on. Once that session is over, the next step fails, even if the peer
  has a new one.

### Events of a replaced peer task

Some config changes, like `add-path-receive`, replace a peer's task with a new
one. Events of the old task can still be waiting at the server then, such as
routes of the old session. Each task has its own ID, and every `PeerEvent` has
it. The server drops events that aren't from the peer's current task, except
metrics.

### Inside a peer task

Each TCP connection has its own read and write tasks, so a slow socket doesn't
hold up keepalives and timers:

```mermaid
flowchart LR
  subgraph conn["one TCP connection"]
    read["read task"]
    write["write task"]
  end
  socket["TCP socket"] --> read
  read -->|"messages, at most 16 wait"| peer["peer task: FSM, timers"]
  peer -->|"messages to send"| write
  write --> socket
  peer -->|"PeerEvent: routes, at most 4 updates"| server["server task"]
  server -->|"PeerOp: UPDATEs"| peer
```

- **A peer that sends too fast.** Each peer has 4 route update permits. Every
  batch of routes it sends to the server takes one, and gives it back once the
  server has handled it. With no permit free, the peer task stops reading its
  connection, so TCP flow control slows the peer down, and other peers' routes
  wait behind at most 4 of its updates. Keepalives and timers keep running, and
  messages left unread still count as received for the hold timer.
- **A NOTIFICATION** drops the messages still waiting and goes out next. We keep
  trying to send it for 10 seconds, even after the session is closed.
- **A failed write** only stops sending. We still read what the peer sent before
  the connection failed, so a NOTIFICATION among it isn't mistaken for a lost
  connection.
- **A commit that stops several peers.** A session between loopbacks can run
  over a route learned from the peer on the link. If a commit removed both peers
  and deleted that route first, the Cease of the loopback session couldn't leave,
  and the other side would keep the session until its hold timer expires. So a
  commit first sends the Cease of every peer it removes, restarts or shuts down,
  and then removes their routes. It waits at most 1 second for a peer that isn't
  reading, then goes on.

## Routes

### Terms

- A **prefix** is a block of addresses, like `10.0.0.0/24`.
- A **path** is one way to reach a prefix: who sent it and its attributes
  (AS path, next hop, MED, ...).
- A **route** is a prefix and all the paths we know for it.

A peer usually sends one path per prefix. With ADD-PATH it can send
several.

### The tables

BGP has three kinds of table (RFC 4271 Section 3.2):

- **Adj-RIB-In**, one per peer: what the peer sent us, as it sent it.
- **Loc-RIB**, one: every path from every peer that passed import policy,
  plus our own routes. Each route keeps its best path first.
- **Adj-RIB-Out**, one per peer: what we sent that peer.

Say A and B both send `10.0.0.0/24`, A also sends `10.0.1.0/24`, which import
policy rejects, and we pass routes on to C:

```mermaid
flowchart LR
  subgraph table["route table, one per address family"]
    subgraph r1["10.0.0.0/24"]
      in1["received: path from A, path from B"]
      loc1["accepted: path from A (best), path from B"]
    end
    subgraph r2["10.0.1.0/24"]
      in2["received: path from A"]
      loc2["accepted: none"]
    end
  end
  subgraph out["C's Adj-RIB-Out"]
    out1["10.0.0.0/24: path from A"]
  end
  in1 -->|import| loc1
  in2 -->|rejected| loc2
  loc1 -->|export| out1
```

- We keep one route table per address family. The Adj-RIBs-In and the Loc-RIB
  are views of it: all `received` paths from A are A's Adj-RIB-In, and all
  `accepted` paths are the Loc-RIB.
- IPv4 and IPv6 tables are prefix tries.
- Each peer's Adj-RIB-Out is a table of its own.
- Each peer also has an index of the prefixes it sent, with stale ones apart, so
  work on one peer's routes costs only as much as that peer's table, and a sweep
  only as much as its stale routes.

### How a route flows

These are steps inside the server task, not channels:

```mermaid
flowchart TD
  from["UPDATE from A"] --> checks{"valid?"}
  checks -->|"no: treat as withdrawn"| gone["remove A's path"]
  checks -->|yes| in["A's Adj-RIB-In"]
  in --> policy{"import policy"}
  policy -->|"reject: stays only in the Adj-RIB-In"| gone2["not in the Loc-RIB"]
  policy -->|accept| nh{"next hop reachable?"}
  nh -->|no| gone2
  nh -->|yes| loc["Loc-RIB: rank the paths"]
  loc -->|best path changed| krib["send it to krib"]
  loc -->|"export policy of C"| out["C's Adj-RIB-Out, UPDATE to C"]
```

1. A path arrives from A. It is checked for AS path loops, a next hop that is
   our own address, a wrong first AS and route reflector loops. A path that
   fails is treated as withdrawn.
2. It is stored in A's Adj-RIB-In as received.
3. A's import policy accepts, changes or rejects it. The path's RPKI state is
   set first, so that the policy can match it.
4. With `service krib`, we check that its next hop can be reached. If it
   can't, the path stays in the Adj-RIB-In and isn't used. When the next hop
   becomes reachable, the path moves on to step 5. We don't wait for krib to
   send the state of a new next hop: until it does, the peer's old path stays
   in use.
5. It goes into the Loc-RIB. Once all routes of the UPDATE are in, each changed
   route's paths are ranked again.
6. If the best path changed, krib gets the new one. For each peer, we set the
   default next hop and MED, and then its export policy decides what to send
   it. Its Adj-RIB-Out records what was sent, so we
   know what to withdraw later and don't send the same path again. Peers with
   [ADD-PATH](add-path.md) are sent every path that changed, not only the best.

### Why keep the Adj-RIB-In

The Adj-RIB-In holds what a peer sent before import policy changed or rejected
it. So we can run the import steps again without asking the peer to resend:

```mermaid
flowchart LR
  rpki["VRPs changed"] -->|"prefixes under the VRPs"| again["import again from the Adj-RIB-In"]
  nh["next hop changed"] -->|"prefixes with that next hop"| again
  policy["peer's import policy changed"] -->|"all of the peer's prefixes"| again
  again --> loc["Loc-RIB"]
  loc -->|only what changed| rest["krib and peers"]
```

One change can affect the paths of several peers. If A and B both announce
10.0.0.0/24 and a new VRP covers it, we import both paths first, then send the
result to krib and to each peer once.

Routes we originate aren't in an Adj-RIB-In. When a VRP that covers one is
added or removed, we set its RPKI state again in the Loc-RIB. If the state changed,
export policy decides again which peers get it.

We also use the Adj-RIB-In to:

- show what a peer sent (`ggsh`), and send it to a new BMP collector.
- remember which routes are stale during a
  [graceful restart](graceful-restart.md) or route refresh.

A peer's accepted paths always come from its received paths: every one of them
has a received path at the same prefix. Received paths can be more, such as
paths the import policy rejected.

### Best path

The first rule that tells two paths apart decides (RFC 4271 Section 9.1):

```mermaid
flowchart TD
  llgr["not LLGR_STALE"] --> lp["highest LOCAL_PREF"]
  lp --> aspath["shortest AS_PATH"]
  aspath --> origin["lowest ORIGIN: igp, egp, incomplete"]
  origin --> med["lowest MED, same neighbor AS only"]
  med --> source["our own route, then eBGP, then iBGP"]
  source --> igp["closest next hop, by IGP metric"]
  igp --> id["tie breakers, from the lowest BGP ID to the lowest peer address"]
```

- MED is only compared between paths from the same neighbor AS, so paths are
  ranked within each neighbor AS first, then merged.
- Two sessions to the same router over two links have the same BGP ID. If the
  router is 10.0.1.1 on one link and 10.0.2.1 on the other, the path from
  10.0.1.1 wins.
- If the current best path ties with the new winner, it can stay best, so that
  traffic doesn't move for nothing. Say A and B are eBGP peers with equally good
  paths, and A has the lower BGP ID. When A goes down, B's path becomes best. When
  A comes back, B's path stays best.

  | Tied paths from | The current best stays best |
  |---|---|
  | two eBGP peers | with `prefer-current-path { ebgp true }`, the default (RFC 5004) |
  | two iBGP peers | with `prefer-current-path { ibgp true }` |
  | one peer, with ADD-PATH | always |

  - Paths from two peers tie if neither lost before the BGP ID comparison. Paths
    from one peer tie if they are equal on every rule.
  - Between two sessions, the tie breakers still decide if one is to a
    confederation eBGP peer, or if both are to a router with the same BGP ID
    (RFC 5004 Section 3). With two links to one router, the peer addresses can be
    chosen to prefer a link. Two paths from one peer come over the same session,
    so that reason doesn't apply and we keep the current best.
  - If the current best was withdrawn, the tie breakers decide. For several
    paths from one peer, the lowest path ID wins last.
- krib tells BGP the IGP metric of each next hop. Without `service krib` we don't
  know it, so that rule is skipped.
