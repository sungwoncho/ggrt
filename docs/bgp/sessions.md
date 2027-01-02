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
  don't count. A peer that refuses us with Cease/Connection Rejected does
  (RFC 4486 Section 4).
- A passive peer never dials. It waits for the peer to connect.
- An old router may not know capabilities and refuse our OPEN with
  NOTIFICATION 2/4 (Unsupported Optional Parameter). We then retry without
  them (RFC 5492 Section 3) until the router answers, with its own OPEN or by
  refusing ours. When that connection ends, we offer capabilities again. So if
  the old router is replaced by one that knows them, IPv6 and 4-byte AS
  numbers work again without a restart. A router that still doesn't know them
  refuses one OPEN each time its session drops.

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

The peer's connection can also arrive late, when we are already in OpenConfirm
on connection 1. We still hold it, because the peer keeps the connection it
dialed and closes ours:

```mermaid
sequenceDiagram
  participant us as us (1.1.1.1)
  participant peer as peer (2.2.2.2)
  Note over us: OpenConfirm on connection 1
  peer->>us: connection 2: TCP connect
  Note over us: hold connection 2
  Note over peer: its BGP ID is higher: its connection wins
  peer->>us: connection 1: CEASE
  us->>peer: connection 2: OPEN
```

The session continues on connection 2. Without it, both connections would be
gone and the session would have to wait for the next dial.

The rules:

- An incoming connection is handed to the peer task, never handled by the
  server.
- An incoming connection that arrives while our dial is still in flight
  starts the session at once: we send our OPEN on it. The dial goes on, and
  if it completes before OpenConfirm it is held as a candidate.
- While our own dialed connection is still opening (up to OpenConfirm), an
  incoming one is held as a candidate. If the peer connects again, the newer
  connection replaces the held one.
- When the peer's first OPEN arrives, the side with the higher BGP ID wins
  (higher ASN on a tie, RFC 6286). The losing connection gets a CEASE
  (Connection Collision Resolution).
- If the connection in use dies first, the held one takes over. The handshake
  starts again on it, even if the connection in use had reached OpenConfirm.
- If the connection in use dies while our dial is still in flight, we go back
  to Connect and wait for the dial. It keeps its original deadline.
- If the dialed connection reaches Established first, the held one gets a
  CEASE (Connection Collision Resolution).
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
  Without graceful restart, the new connection is closed with a CEASE
  (Connection Collision Resolution).
- A connection to an address other than the peer's `local-addr` belongs to
  another peering (RFC 4271 Section 8.2.1) and gets a CEASE. Without
  `local-addr`, the same goes for a connection to an address other than
  the one an Established session uses.

## Errors in UPDATEs

The session is reset if we can't tell which routes an UPDATE carries (RFC 7606
Section 3(j)). That is when its Withdrawn Routes field, NLRI field,
MP_REACH_NLRI or MP_UNREACH_NLRI is malformed, for example a prefix that is cut
short or an IPv4 prefix length of 33.

Other malformed attributes don't reset the session if the UPDATE announces
routes:

- Bad ORIGIN, AS_PATH, NEXT_HOP and similar: the routes in the UPDATE are
  treated as withdrawn. So is an MP_REACH_NLRI next hop that can't be a
  host, like `::` or a multicast address (RFC 4760 Section 3, RFC 4271
  Section 6.3). `::` followed by a link-local address is accepted. A next
  hop of the wrong length still resets the session, as we can't find the
  NLRI after it (RFC 7606 Section 7.11).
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
