---
title: Peer Sessions
weight: 4
---

How a session with a peer comes up, what happens when both sides connect at once,
and what we do with bad UPDATEs. The settings are in
[Configuration](configuration.md#peer-block).

## States

```mermaid
stateDiagram-v2
  Idle --> Connect: start
  Connect --> Active: dial fails
  Active --> Connect: retry
  Connect --> OpenSent: TCP up
  Active --> OpenSent: TCP up
  OpenSent --> OpenConfirm: OPEN
  OpenConfirm --> Established: KEEPALIVE
```

- Any failure (hold timer, NOTIFICATION, TCP loss) goes back to Idle. The
  peer task reconnects after the idle hold time.
- A failed dial goes to Active, not Idle: we keep listening for the peer
  and redial on the retry timer. This differs from RFC 4271.
- With damping on, the idle hold time doubles on each consecutive failure,
  up to 120 seconds (RFC 4271 Section 8.1.1). Failures from collisions
  don't count.
- A passive peer never dials. It waits for the peer to connect.

## Collisions

Both sides can dial at once, which gives two connections for one peer. Only one
can stay (RFC 4271 Section 6.8). Say our BGP ID is 1.1.1.1 and the peer's is
2.2.2.2:

```mermaid
sequenceDiagram
  participant us as us (1.1.1.1)
  participant peer as peer (2.2.2.2)
  us->>peer: connection 1: TCP connect
  peer->>us: connection 2: TCP connect
  Note over us: hold connection 2
  us->>peer: connection 1: OPEN
  peer->>us: connection 1: OPEN, BGP ID 2.2.2.2
  Note over us: the peer's BGP ID is higher: its connection wins
  us->>peer: connection 1: CEASE
  us->>peer: connection 2: OPEN
```

The rules:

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

## Errors in UPDATEs

A malformed attribute doesn't reset the session (RFC 7606):

- Bad ORIGIN, AS_PATH, NEXT_HOP and similar: the routes in the UPDATE are
  treated as withdrawn. So is an MP_REACH_NLRI next hop that can't be a
  host, like `::` or a multicast address (RFC 4760 Section 3, RFC 4271
  Section 6.3). `::` followed by a link-local address is accepted. A next
  hop of the wrong length still resets the session, as we can't find the
  NLRI after it (RFC 7606 Section 7.11). A NEXT_HOP that can't be a host
  only matters with routes in the classic NLRI field: in an UPDATE whose
  routes are all in MP_REACH_NLRI it is ignored (RFC 4760 Section 3).
- Most bad optional attributes: the attribute is dropped and the route
  kept.
- LOCAL_PREF from an eBGP peer is ignored.
- Announced multicast prefixes (`224.0.0.0/4`, `ff00::/8`) and IPv6 link-local
  ones (`fe80::/10`) are ignored and logged (RFC 4271 Section 6.3). Otherwise a
  peer announcing `fe80::/64` could take over our traffic to a neighbor at
  `fe80::2`. The other routes in the UPDATE are kept.
- The value of the trailing bits of a prefix is irrelevant (RFC 4271
  Section 4.3, RFC 4760 Section 5), so we set them to zero: a peer that sends
  `10.3.58.0/20` announces or withdraws `10.3.48.0/20`.
- Routes for an address family that wasn't negotiated are dropped before
  they are parsed. An unknown AFI or SAFI code still resets the session.
