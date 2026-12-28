---
title: Graceful Restart
weight: 7
sidebar:
  group: Features
---

When a router's BGP restarts, its peers normally drop its routes at once, and
traffic stops even if the router's kernel still forwards packets. With graceful
restart (RFC 4724), the peers keep the routes until the router is back. Long-lived
graceful restart (LLGR, RFC 9494) lets them keep the routes much longer, as a last
resort.

There are two sides to it:

| Who restarts | What we do |
|---|---|
| [A peer](#when-a-peer-restarts) | Keep its routes until it has sent them again |
| [We do](#when-we-restart) | Keep our routes in the kernel, and wait for our peers' routes before we choose any |

## Configuration

```
service bgp {
  graceful-restart {
    selection-deferral-time 120
  }

  peer upstream1 {
    addr 192.168.1.1
    remote-as 65001

    graceful-restart {
      enabled true
      restart-time 120
    }

    llgr {
      stale-time 3600
      family ipv4 unicast
    }
  }
}
```

| Setting | Description |
|---|---|
| `graceful-restart` in `service bgp` | |
| `selection-deferral-time` | The longest we wait for our peers' routes after we restart, in seconds (default 120). It matters only with `service krib`, when our routes from before are still in the kernel. |
| `graceful-restart` in a peer | |
| `enabled` | Default `true`. |
| `restart-time` | How long the peer should keep our routes, in seconds (default 120, at most 4095). |
| `llgr` in a peer, or in `service bgp` for every peer without its own | |
| `enabled` | Default `true`. LLGR needs graceful restart. |
| `stale-time` | How long to keep stale routes, in seconds. |
| `family <afi> <safi>` | One line per address family. |

## When a peer restarts

Say A's session drops and A comes back:

```mermaid
sequenceDiagram
  participant a as A
  participant us
  a--xus: session drops
  Note over us: mark A's routes stale, keep using them, start the restart timer
  a->>us: OPEN
  a->>us: UPDATEs
  Note over us: each route A sends again is fresh
  a->>us: End-of-RIB
  Note over us: remove A's routes that are still stale
```

How long a stale route is kept, if the peer doesn't come back:

```mermaid
stateDiagram-v2
  Fresh --> Stale: session drops
  Stale --> Fresh: sent again
  Stale --> LongLived: restart timer expires, with LLGR
  Stale --> Removed: restart timer expires, no LLGR
  Stale --> Removed: End-of-RIB
  LongLived --> Fresh: sent again
  LongLived --> Removed: stale-time expires, or End-of-RIB
```

- A session that ends with a NOTIFICATION doesn't count as a restart: the peer's
  routes are removed at once.
- The restart timer runs for the `restart-time` in the peer's OPEN.
- If the session drops again before End-of-RIB, routes still stale from the last
  restart are removed.
- When the peer is back, we remove the stale routes of each family for which it
  says it didn't keep forwarding (the F bit is 0), or that it no longer lists.
- When LLGR starts, routes tagged NO_LLGR are dropped and the rest are tagged
  LLGR_STALE. Any other path is preferred over an LLGR_STALE one.
- Import policy can match an LLGR_STALE that the peer sent, but not the one we
  add. A policy that rejects LLGR_STALE doesn't remove the routes we keep.

### Route refresh

Enhanced route refresh (RFC 7313) uses the same steps without a restart. The peer
sends a BoRR marker, then all its routes, then an EoRR marker. We mark its routes
stale on BoRR and remove those still stale on EoRR, or when
`enhanced-rr-stale-ttl` (default 360 seconds) expires.

A peer can send these markers as often as it likes, so they must be cheap: we look
only at that peer's routes, not at the whole table.

## When we restart

When we stop or crash, our routes stay in the kernel, and our peers can keep
sending us traffic while we restart:

```mermaid
sequenceDiagram
  participant kernel
  participant us
  participant peers
  us--xpeers: we stop, without a NOTIFICATION
  Note over kernel: keeps forwarding with the old routes
  Note over peers: keep our routes for up to our restart-time
  us->>kernel: we start: are our routes still there?
  us->>peers: OPEN with the R and F bits
  peers->>us: UPDATEs, End-of-RIB
  Note over us: choose the best routes
  us->>kernel: install them, delete the ones no peer sent again
  us->>peers: UPDATEs, End-of-RIB
```

**When we stop**, we close the sessions with graceful restart without a
NOTIFICATION. After a NOTIFICATION the peer would drop our routes at once. This
way it keeps them for up to our `restart-time`. With `retain-fib false`, or
without `service krib`, every peer gets a Cease.

**When we start again** and find our routes in the kernel, we are the Restarting
Speaker, and defer route selection until our peers have sent their routes
(RFC 4724 Section 4.1):

1. In our OPEN for the first session with each peer, we set the Restart State
   (R) bit, and the Forwarding State (F) bit for IPv4 and IPv6 unicast if the
   kernel still has at least one of our routes of that family, even if others
   are gone. The peer then keeps the routes it has from us. We collect the
   peers' routes.
2. While we wait, we install and advertise nothing, and don't send End-of-RIB.
   The kernel forwards with the old routes.
3. Once every peer has sent End-of-RIB, we install the best routes, advertise
   them and send End-of-RIB. The peer drops the routes we didn't send again.

- Each address family waits on its own.
- We don't wait for peers that are shut down, don't have graceful restart, or
  set the R bit (RFC 4724 Section 4.1). A route that only such a peer sends can
  be deleted from the kernel, and is installed again when the peer sends it.
- We also wait until krib has told us which next hops can be reached.
- `selection-deferral-time` limits the wait, for example if a peer is down.
- If none of our routes are in the kernel when we start, for example after a
  reboot, we skip all of this: we set neither bit, and install and advertise
  routes as they come in.

### When only a session drops

When the session comes back, we set F but not R: we didn't restart, and our routes
are still in the kernel (RFC 4724 Section 4.2). Some implementations set F
only after a restart. We chose to set it here too, so that the peer keeps using
our routes when it reconnects. With F at 0 it would drop them until we send them
again.
