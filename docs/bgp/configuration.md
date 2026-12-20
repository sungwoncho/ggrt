---
title: Configuration
weight: 2
---

All BGP settings go inside `service bgp { ... }` in `ggrt.conf`. For the
file itself and its syntax, see [Configuration](../ggrt/configuration.md).
These blocks have their own pages:

| Block | Page |
|---|---|
| `policy`, `prefix-list` and other sets | [Policy](policy.md) |
| `tunnel-set` | [Tunnel Encapsulation](tunnel-encapsulation.md#tunnel-sets) |
| `graceful-restart`, `llgr` | [Graceful Restart](graceful-restart.md#configuration) |
| `rpki-cache` | [RPKI](rpki.md#configuration) |
| `bmp-server` | [BMP](bmp.md) |
| `bgp-ls`, `originate-ls` | [BGP-LS](bgp-ls.md) |
| `telemetry` | [Metrics](../ggrt/metrics.md#configuration) |

## Server Settings

Top-level settings inside `service bgp { ... }`:

```
service bgp {
  asn 65000                          # Required: local ASN
  router-id 1.1.1.1                  # Required: IPv4 router ID
  listen-addr 0.0.0.0:179            # Optional: BGP listen address
  log-level info                     # Optional: error|warn|info|debug|trace
  hold-time 180                      # Optional: BGP hold time (seconds)
  connect-retry 30                   # Optional: connect retry interval (seconds)
  cluster-id 1.1.1.1                 # Optional: route reflector cluster ID
  sys-name "ggrt router"            # Optional: BMP system name
  sys-descr "BGP daemon"             # Optional: BMP system description
  enhanced-rr-stale-ttl 360          # Optional: RFC 7313 stale TTL (seconds)

  graceful-restart {                 # Optional: when we restart
    selection-deferral-time 120      # Longest wait for peers' routes (seconds)
  }
}
```

`listen-addr` is only where we accept connections. A `listen-addr` of `[::]` accepts both IPv4 and IPv6 peers. To set the source IP of the connections we open, use `local-addr` on the peer.

`asn`, `router-id` and `listen-addr` can't change while the daemon runs, since they affect every session. To change them, stop the daemon, edit `ggrt.conf` and start it again. Everything else can change at runtime.

## Peer Block

```
peer upstream1 {
  addr 192.168.1.1
  remote-as 65001
  port 179
  passive false
  idle-hold-time-secs 30
  damp-peer-oscillations true
  md5-key-file /etc/ggrt/peer1.key
  ttl-min 255
  multihop false
  local-addr 10.0.0.1
  next-hop-self false
  graceful-shutdown false
  rr-client false
  rs-client false
  enforce-first-as true
  send-rpki-community false
  tunnel-encap-accept false
  tunnel-encap-send false
  tunnel-endpoint-check false
  admin-down false
  add-path-receive false
  max-prefix 5000
  add-path-send disabled

  graceful-restart {
    enabled true
    restart-time 120
  }

  llgr {
    stale-time 3600
    family ipv4 unicast
  }

  family ipv4 unicast {
    import policy from-customers
    export policy to-upstreams
    max-prefix 1000 action terminate
    add-path-send all
  }
}
```

The block header is the peer's name, which ggsh uses to refer to it. Names and addresses must be unique.

An eBGP peer that isn't directly connected, such as one peered over loopbacks or a route collector, needs `multihop true`.

To peer with an IPv6 link-local address, add the interface it is on after a `%`, as in `fe80::1%eth0`. We dial out of that interface and accept connections from that address only on it.

| Key | Value | Description |
|---|---|---|
| `addr` | IP | Required. Peer address, with `%<interface>` for a link-local address. |
| `remote-as` | ASN | Required. Peer ASN. |
| `port` | u16 | TCP port (default 179). |
| `md5-key-file` | path | TCP MD5 key file (RFC 2385). Mode 600 recommended. |
| `ttl-min` | u8 | RFC 5082 GTSM minimum TTL. |
| `multihop` | bool | Whether the peer may be several hops away. `false`: it must be on a subnet of one of our interfaces, and we send with TTL 1. `true`: we send with TTL 255. Unset: `false` for eBGP, `true` for iBGP. With `ttl-min`, we always send with TTL 255. |
| `local-addr` | IP | Source IP of our connections to the peer. Unset, the OS picks it. |
| `passive` | bool | Do not initiate connections. |
| `next-hop-self` | bool | Rewrite NEXT_HOP to self when advertising. |
| `rr-client` | bool | Treat peer as a route reflector client (RFC 4456). |
| `rs-client` | bool | Treat peer as a route server client (RFC 7947). |
| `graceful-shutdown` | bool | Tag outbound routes with GRACEFUL_SHUTDOWN community (RFC 8326). |
| `enforce-first-as` | bool | Reject UPDATE if peer ASN is not first in AS_PATH (default `true`). |
| `send-rpki-community` | bool | Attach RPKI Origin Validation State extended community (RFC 8097). |
| `extended-next-hop` | bool | Negotiate IPv4 routes with IPv6 next hops (RFC 8950). |
| `tunnel-encap-accept` | bool | Keep the Tunnel Encapsulation attribute and Encapsulation extended community on received routes (default `false`). See [Tunnel Encapsulation](tunnel-encapsulation.md). |
| `tunnel-encap-send` | bool | Keep them on sent routes (default `false`). |
| `tunnel-endpoint-check` | bool or AS list | Keep a received tunnel only if its endpoint is in the route's origin AS (`true`) or in one of the listed ASes (`65001,65002`). Default `false`. See [Tunnel Encapsulation](tunnel-encapsulation.md#checking-tunnel-endpoints). |
| `admin-down` | bool | Administratively disable the peer. |
| `idle-hold-time-secs` | u64 | Idle hold time before retry. |
| `delay-open-time-secs` | u64 | Delay before sending OPEN. |
| `damp-peer-oscillations` | bool | Exponential backoff on flaps. |
| `min-route-advertisement-interval-secs` | u64 | MRAI. |
| `allow-automatic-stop` | bool | FSM `AutomaticStop` enabled. |
| `send-notification-without-open` | bool | Send NOTIFICATION before OPEN. |
| `add-path-receive` | bool | Accept multiple paths per prefix (RFC 7911), for IPv4 and IPv6. See [ADD-PATH](add-path.md). |
| `max-prefix` | `<N> [action terminate\|discard]` | Prefix limit for families without their own. |
| `add-path-send` | `all\|disabled` | ADD-PATH send mode for families without their own. |

Some changes to a peer reset its session, see [Commit Constraints](../ggrt/ggsh.md#commit-constraints).

A peer cannot be both `rr-client` and `rs-client`. `rs-client` is also incompatible with receiving multiple paths (route servers use send-only ADD-PATH per RFC 7947).

### Family Block

`family <afi> <safi> { ... }` enables an address family on a peer and attaches per-family directives. Supported families: `ipv4 unicast`, `ipv6 unicast`, `ls link-state`, `ls link-state-vpn`. Other families are rejected.

| Directive | Description |
|---|---|
| `import policy <name>` | Apply named policy to inbound updates. |
| `export policy <name>` | Apply named policy to outbound updates. |
| `max-prefix <N>` | Drop the session when more than N prefixes are received. |
| `max-prefix <N> action terminate` | Same as `max-prefix <N>`. |
| `max-prefix <N> action discard` | Silently ignore prefixes beyond N, keep session up. |
| `add-path-send all` | Advertise all available paths (RFC 7911), for IPv4 and IPv6. |
| `add-path-send disabled` | Send only the best path (default). |

`max-prefix` counts the prefixes kept in the peer's Adj-RIB-In. Routes treated as withdraw (an AS_PATH with our AS, a CLUSTER_LIST with our cluster ID, a failed `enforce-first-as` check, our own address as NEXT_HOP) don't count.

## Originate

Inject a static route into Loc-RIB:

```
service bgp {
  ...
  originate 10.0.0.0/24 nexthop 192.168.1.1
  originate 2001:db8::/32 nexthop fe80::1
  originate 10.1.0.0/24 nexthop 192.168.1.1 origin egp as-path "65010 65020 {65030 65040}" med 50 local-pref 200 community 65000:100
  originate 10.10.0.0/16 nexthop 192.168.1.1 tunnel-encap edge-tunnels
}
```

After `nexthop`, a line can set any of these path attributes:

| Attribute | Value |
|---|---|
| `link-local` | IPv6 link-local next hop, sent beside an IPv6 `nexthop` |
| `origin` | `igp` (default), `egp` or `incomplete` |
| `as-path` | Quoted. Plain ASNs are a sequence, `{}` a set, `()` a confederation sequence, `[]` a confederation set |
| `med`, `local-pref` | Number |
| `atomic-aggregate` | No value |
| `aggregator` | `<asn>:<ipv4>` |
| `community` | Comma-separated, `65000:100` or decimal |
| `ext-community` | Comma-separated, e.g. `rt:65000:1`, or raw hex `0x...` |
| `large-community` | Comma-separated, `65000:1:2` |
| `originator-id` | IPv4 address |
| `cluster-list` | Comma-separated IPv4 addresses |
| `tunnel-encap` | Name of a `tunnel-set`, whose tunnels are attached (see [Tunnel Encapsulation](tunnel-encapsulation.md)) |

AddRoute and RemoveRoute change these lines: an added route is saved as an `originate` line (replacing the line for the same prefix), and a removed one loses its line, so routes added through the API survive a restart. BGP-LS routes are saved the same way as `originate-ls` blocks, see [BGP-LS](bgp-ls.md#originate-bgp-ls-routes).

## Complete Example

```
service bgp {
  asn 65000
  router-id 1.1.1.1
  listen-addr 0.0.0.0:179
  log-level info

  peer upstream1 {
    addr 192.168.1.1
    remote-as 65001
    md5-key-file /etc/ggrt/peer1.key

    family ipv4 unicast {
      import policy from-customers
      export policy to-upstreams
      max-prefix 1000 action discard
    }
  }

  peer spine1 {
    addr fe80::1%eth0
    remote-as 65002
  }

  originate 10.0.0.0/24 nexthop 192.168.1.1

  rpki-cache 10.0.0.2:323 {
    preference 0
  }

  bmp-server 127.0.0.1:11019 {
    statistics-timeout 60
  }

  telemetry {
    cloudwatch-emf {
      namespace Ggrt/Bgp
    }
    prometheus {
      listen 127.0.0.1:9273
    }
  }

  prefix-list customer-prefixes {
    10.0.0.0/8
    192.168.0.0/16
  }

  policy from-customers {
    match customer-prefixes accept
    default reject
  }
}
```
