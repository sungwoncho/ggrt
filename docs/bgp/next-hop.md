---
title: Next Hop
weight: 5
sidebar:
  group: Features
---

The next hop we send with a route depends on the peer:

- eBGP peers, and peers with `next-hop-self`, get our own address.
- iBGP peers and route server clients get the route's next hop unchanged. The
  exception is a [link-local next hop](#link-local-next-hops) that a peer sent
  us: iBGP peers don't get it.

Our own address comes from the session. For the other family, we use the
first address of that family on the session's interface, skipping loopback,
link-local and multicast addresses. An IPv4 link-local address
(169.254.0.0/16) is used if the interface has no other IPv4 address:

| | IPv4 session | IPv6 session |
|---|---|---|
| IPv4 routes | session address | first IPv4 address on the interface |
| IPv6 routes | first IPv6 address on the interface | session address |

- On an IPv6 session with extended next hop (RFC 8950), IPv4 routes get
  the IPv6 address.
- An export policy can send another next hop, with
  [`set next-hop`](policy.md#next-hop-and-med).
- A dual-stack listener reports IPv4 sessions as `::ffff:a.b.c.d`. We store
  them as plain IPv4.

If we have no address to send, we don't send the route. Say Bob is an eBGP peer on an
IPv4 session, and our interface to him has no IPv6 address: he gets our IPv4 routes,
but no IPv6 routes. To send them anyway, use `set next-hop` in his export policy.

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
address to send him. If he is an eBGP peer, or an iBGP peer with `next-hop-self`, he
isn't sent any IPv6 routes. Otherwise he gets them with their original next hop. On
FreeBSD this is always so, since we don't read the kernel's routes there yet.

If you can't add a route to Bob, set the next hop in his export policy:

```
policy bob-v6 {
  default {
    set next-hop fd42:30::1
    accept
  }
}

peer bob {
  addr 172.20.0.30
  remote-as 65000
  next-hop-self true
  family ipv6 unicast {
    export policy bob-v6
  }
}
```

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
routes. This is so on most hosts with one uplink, where Carol is behind the default
route. Set the next hop in her export policy, as for Bob above, with
`set next-hop fd42::1`.

## VRFs with the same IPv4 address

VRFs often use the same IPv4 addresses. Say eth1 is in VRF red and eth2 in VRF blue,
and both have 10.9.1.1. If you run ggbgpd in red (`ip vrf exec red ggbgpd`), we only
look at the interfaces in red, so we send eth1's IPv6 address.

If two tunnels in red have the same address, we look for the route to the peer in the
main table, not in red's. Without a route there through one of the tunnels, we have no
IPv6 address to send him. As with Bob above, he then isn't sent any IPv6 routes if he is
an eBGP peer, or an iBGP peer with `next-hop-self`. Otherwise he gets them with their
original next hop. Set the next hop in his export policy, as for Bob.
