---
title: Next Hop
weight: 5
sidebar:
  group: Features
---

The next hop we send with a route depends on the peer:

- eBGP peers, and peers with `next-hop-self`, get our own address.
- iBGP peers and route server clients get the route's next hop unchanged, with
  two exceptions:
  - iBGP peers don't get a [link-local next hop](#link-local-next-hops) that a
    peer sent us.
  - A route we originate without a next hop has none to keep. iBGP peers get our
    own address, and so do route server clients if it is a BGP-LS route.

Our own address comes from the session. For the other family, we use the
first address of that family on the session's interface, skipping loopback,
link-local and multicast addresses. BGP-LS routes always get the session address:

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

## Link-local next hops

A link-local address only works on the link it was learned on. Say Alice peers
with us over eth0 and has no global IPv6 address there, so her routes have the
next hop fe80::9. Bob, an iBGP peer on another link, can't reach fe80::9, so we
send him our own address instead:

| Next hop from Alice | Next hop we send Bob |
|---|---|
| 2001:db8::9 and fe80::9 | 2001:db8::9 |
| fe80::9, alone, twice or with `::` | our own address |

If we have no IPv6 address to send him, he isn't sent Alice's IPv6 routes.

Alice's IPv4 routes can have the next hop fe80::9 too, with extended next hop
(RFC 8950). What we send Bob for those depends on his session:

| Bob's session | Next hop for Alice's IPv4 routes |
|---|---|
| IPv4 | our IPv4 address |
| IPv6 with extended next hop | our IPv6 address |
| IPv6 without it | our interface's IPv4 address, or the route isn't sent if it has none |

Route server clients get a link-local next hop unchanged, because a route server
must not change it (RFC 7947 Section 2.2.1). A client on another link can't use
it.

## Tunnels with the same IPv4 address

You can use one IPv4 address on several tunnels:

```mermaid
flowchart LR
  us["us: 172.20.0.1 on both tunnels"]
  us ---|"wg0, our IPv6 fd42:20::1"| alice["Alice: 172.20.0.20"]
  us ---|"wg1, our IPv6 fd42:30::1"| bob["Bob: 172.20.0.30"]
```

When we send Bob an IPv6 route over his IPv4 session, the next hop must be
fd42:30::1. He can't reach fd42:20::1, which is on Alice's tunnel. Our address
172.20.0.1 is on both tunnels, so we look at the kernel's route to Bob. It goes out
of wg1:

```
$ ip route show 172.20.0.30
172.20.0.30 dev wg1 proto kernel scope link src 172.20.0.1
```

Without a route to Bob, we don't know which tunnel he is on, so we have no IPv6
address to send him. With `next-hop-self`, he isn't sent our IPv6 routes. Otherwise he
gets them with their original next hop. On FreeBSD this is always so, since we don't
read the kernel's routes there yet.

Before you change a tunnel or move a peer to another one, shut down the BGP session.
Start it again afterwards. If you delete wg1 while Bob's session is up, we reset the
session and drop his routes.

## Loopback address also on a tunnel

Say Carol is a peer with `next-hop-self`. Our session with her uses loopback addresses,
so that it doesn't depend on one link: 172.20.0.1 on our lo, and 172.20.0.2 on hers. We
also use 172.20.0.1 on a tunnel, wg0:

| Interface | Our IPv4 address | Our IPv6 address |
|---|---|---|
| lo | 172.20.0.1 | fd42::1 |
| wg0 | 172.20.0.1 | fd42:20::1 |
| eth0 | 10.0.0.1 | none |

Our session with Carol runs over eth0. lo and wg0 only have its address, 172.20.0.1.
For IPv6 routes, we send her lo's fd42::1. She already reaches 172.20.0.1 on lo, so
she most likely has a route to fd42::1 too. If not, she needs one.

This depends on the route to Carol in the kernel's main table:

| Kernel's route to Carol | Next hop we send her |
|---|---|
| `172.20.0.2 via 10.0.0.2 dev eth0` | fd42::1, from lo, the first interface with 172.20.0.1 |
| `172.20.0.2 dev wg0` | fd42:20::1, from wg0: the session runs over it |
| none, a blackhole, or only a default route | none of ours |

In the last case, Carol's own route may be in another routing table, which we don't
read. She could be on wg0 or behind eth0, and we don't guess: she isn't sent our IPv6
routes.
