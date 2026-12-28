---
title: ggsh
weight: 5
---

`ggsh` is the gg shell - an interactive tool for inspecting and reconfiguring a running `ggrtd` or `ggbgpd`. It only speaks gRPC to the daemon. It never reads or writes `ggrt.conf`: the daemon owns the file.

## Invocation

```bash
ggsh                                       # Interactive
ggsh show bgp summary                      # One-shot
echo show bgp routes | ggsh                # Piped
```

By default, ggsh connects to a daemon you started yourself, or else to one running as root, through its socket. It tries `ggrtd` before `ggbgpd` (see [Files and Paths](configuration.md#files-and-paths)). To use another socket:

```bash
ggsh --bgp-addr unix:/tmp/peer1.sock show bgp summary
```

The daemon only serves local clients. To manage a remote router, forward its socket over SSH:

```bash
ssh -N -L /tmp/router1.sock:/run/ggrt/ggrtd.sock router1 &
ggsh --bgp-addr unix:/tmp/router1.sock show bgp summary
```

## Modes

ggsh has three modes, shown in the prompt:

| Prompt | Mode | Entered by |
|---|---|---|
| `ggsh>` | Operational | Default |
| `ggsh(config)>` | Configure (root) | `configure` |
| `ggsh(config-bgp)>` | Configure / BGP service | `service bgp` (from `(config)`) |
| `ggsh(config-krib)>` | Configure / krib service | `service krib` (from `(config)`) |

`exit` (or Ctrl-D) pops one level. From `(config)`, `exit` discards the candidate. From operational, it quits ggsh.

Tab completion and inline help are available at every level. Hitting Tab on a partial command lists valid continuations with help text.

## Operational Commands

```
show bgp summary                        # Peer table overview
show bgp info                           # Server info (ASN, router-id, uptime)
show bgp peers                          # List peers
show bgp peers <peer>                   # Peer detail, by name or address
show bgp peers <peer> in [afi safi]     # Adj-RIB-In for a peer
show bgp peers <peer> out [afi safi]    # Adj-RIB-Out for a peer
show bgp routes [afi safi]              # Loc-RIB
show bgp routes <prefix>                # Routes for a specific prefix

show krib routes                        # Routes in krib, and whether the kernel has them
show krib routes <prefix>               # Routes for a specific prefix
show krib routes <state>                # Routes in one state, e.g. failed
show krib nexthops                      # Next hops, and how they are reached

show rpki caches                        # RPKI cache status
show rpki roa                           # ROA table
show rpki validate <prefix> origin <asn>

show version
```

AFIs accepted in show commands: `ipv4`, `ipv6`, `l2vpn`, `ls`. SAFIs: `unicast`, `multicast`, `evpn`, `link-state`, `link-state-vpn`.

Routes with tunnels ([Tunnel Encapsulation](../bgp/tunnel-encapsulation.md)) show one line per tunnel:

```
ggsh> show bgp routes 10.10.0.0/16
  10.10.0.0/16
    via 192.0.2.1  lp 100  path 65001
        communities: color:10 encap:ip-in-ip(7)
        tunnel: ip-in-ip(7)  endpoint 10.0.0.10  color 10  ds 46
        tunnel: ip-in-ip(7)  endpoint next-hop  protocol mpls
        tunnel: vxlan(8)  endpoint 10.0.0.20  vn-id 100  mac aa:bb:cc:00:00:01  udp-port 4790
        tunnel: mpls-in-gre(11)  endpoint 10.0.0.30  key 42  labels 16/17  prefix-sid index 5 srgb 16000-23999
        tunnel: type 19  sub-tlv 50

Total routes: 1
```

`encap:ip-in-ip(7)` is the Encapsulation extended community: a tunnel of that type to the next hop. `mac:<mac>` is the Router's MAC extended community. Tunnels show their type by name and number, or `type <N>` (`encap:<N>`) for types ggrt doesn't decode. Tunnel parameters show as received, in order. Ones ggrt doesn't read, malformed ones and ones the tunnel type doesn't use show as `sub-tlv <code>`, and so do all parameters of tunnel types ggrt doesn't decode. See [Tunnel Encapsulation](../bgp/tunnel-encapsulation.md) for which parameters count.

EVPN routes show their type by name and number, then the fields that tell them apart. The `evpn` line has the other fields, which can differ between paths:

```
ggsh> show bgp routes l2vpn evpn
  mac-ip(2)  rd 65000:100  tag 0  mac 02:00:00:00:00:01  ip 192.168.1.1
    via 10.0.0.11  lp 100
        evpn: vni 100  l3-vni 5000
        communities: rt:65000:100 encap:vxlan(8)
  inclusive-multicast(3)  rd 65000:100  tag 0  originator 10.0.0.11
    via 10.0.0.11  lp 100
        communities: rt:65000:100 encap:vxlan(8)
  ip-prefix(5)  rd 65000:200  tag 0  prefix 10.1.0.0/16
    via 10.0.0.11  lp 100
        evpn: vni 5000
        communities: rt:65000:200 encap:vxlan(8)

Total routes: 3
```

`vni` is the whole 24-bit label field of the route. With MPLS, the label is its first 20 bits. An ESI (`esi`) and a `gateway` show only if they are set. Policy matches the type and the VNI with [the same names and values](../bgp/policy.md#evpn-routes).

See [krib](../krib/configuration.md#show-routes-and-next-hops) for what the `show krib` commands show.

`show bgp peers <peer>` shows `Tunnel Encap: accept in, send out` (or `filter in`, `filter out`) from the peer's settings.

## Configure Mode

`configure` fetches the daemon's running config, and editing happens against an in-memory candidate copy of it. `commit` sends the services you changed to the daemon, which validates each, writes it to `ggrt.conf`, then applies it. If validation or the write fails, that service doesn't change. See [Commit Constraints](#commit-constraints) for a commit that changes both BGP and krib. `exit` discards the candidate.

There is no lock: several ggsh sessions and gRPC clients can change config at once. If the config changed since `configure`, `commit` fails, ggsh fetches the new config, replays the commands you typed on it and shows the diff. Review it and `commit` again.

```
ggsh> configure
ggsh(config)> service bgp
ggsh(config-bgp)> asn 65000
ggsh(config-bgp)> router-id 1.1.1.1
ggsh(config-bgp)> peer upstream1 addr 192.168.1.1
ggsh(config-bgp)> peer upstream1 remote-as 65001
ggsh(config-bgp)> peer upstream1 family ipv4 unicast import policy customers
ggsh(config-bgp)> commit
ggsh>
```

### Settings

```
asn <ASN>
router-id <IPv4>
listen-addr <host:port>
log-level <error|warn|info|debug|trace>
hold-time <seconds>
connect-retry <seconds>
cluster-id <IPv4>
sys-name <string>
sys-descr <string>
enhanced-rr-stale-ttl <seconds>
```

### Originate

```
originate <prefix> nexthop <addr>
originate <prefix> nexthop <addr> tunnel-encap <tunnel>[,<tunnel>]...
```

### Peer

```
peer <name> addr <ip>[%<interface>]
peer <name> remote-as <ASN>
peer <name> port <u16>
peer <name> md5-key-file <path>
peer <name> ttl-min <u8>
peer <name> multihop <bool>
peer <name> local-addr <ip>
peer <name> next-hop-self <bool>
peer <name> passive <bool>
peer <name> rr-client <bool>
peer <name> rs-client <bool>
peer <name> graceful-shutdown <bool>
peer <name> enforce-first-as <bool>
peer <name> send-rpki-community <bool>
peer <name> extended-next-hop <bool>
peer <name> tunnel-encap-accept <bool>
peer <name> tunnel-encap-send <bool>
peer <name> admin-down <bool>
peer <name> add-path-receive <bool>
peer <name> family <afi> <safi> import policy <policy>
peer <name> family <afi> <safi> export policy <policy>
```

### Policy and Sets

```
policy <name> match <set-name> <accept|reject>
policy <name> default <accept|reject>
prefix-list <name> <prefix> [exact | ge <N> | le <M> | ge <N> le <M>]
```

### Service Blocks

```
bmp-server <host:port> statistics-timeout <seconds>

rpki-cache <host:port> preference <u8>
rpki-cache <host:port> transport <tcp|ssh>
rpki-cache <host:port> ssh-username <user>
rpki-cache <host:port> ssh-private-key-file <path>
rpki-cache <host:port> ssh-known-hosts-file <path>
rpki-cache <host:port> retry-interval <seconds>
rpki-cache <host:port> refresh-interval <seconds>
rpki-cache <host:port> expire-interval <seconds>

bgp-ls instance-id <u64>
bgp-ls max-ls-entries <u32>

graceful-restart selection-deferral-time <seconds>

prefer-current-path ebgp <bool>
prefer-current-path ibgp <bool>

telemetry json                                 # JSON sink (mutually exclusive with cloudwatch-emf)
telemetry cloudwatch-emf namespace <namespace> # CloudWatch EMF sink
telemetry prometheus                           # Prometheus endpoint, default 127.0.0.1:9273
telemetry prometheus listen <host:port>        # Prometheus endpoint, explicit address
```

See [Metrics](metrics.md) for the sink formats and metric reference.

### krib

In `(config-krib)`:

```
metric <u32>
retain-fib <bool>
fib-sync-interval <seconds>
source-ipv4 <ipv4>
source-ipv6 <ipv6>
unset <metric|retain-fib|fib-sync-interval|source-ipv4|source-ipv6>
```

See [krib](../krib/configuration.md) for what they do.

### Removing State

`unset` mirrors the set surface and drops the value, an entry, or a whole block:

```
unset asn                             # Remove a top-level setting
unset originate <prefix>              # Stop originating
unset peer <name>                     # Remove an entire peer
unset peer <name> remote-as           # Clear one peer setting
unset peer <name> family <afi> <safi> # Remove a family block
unset policy <name>                   # Remove a policy
unset prefix-list <name>              # Remove a prefix-list
unset prefix-list <name> <prefix> [exact | ge <N> | le <M> | ge <N> le <M>]  # Remove one entry
unset bmp-server <addr>
unset rpki-cache <addr>
unset bgp-ls
unset graceful-restart
unset telemetry                       # Remove all telemetry sinks
```

### Inspection

```
show diff               # Candidate vs running config
show running-config     # The daemon's running config
show candidate          # The in-memory candidate (in a service)
```

### Commit Constraints

A commit that changes `asn`, `router-id` or `listen-addr` is rejected. So is one that changes krib's `metric`, or adds `service krib`. Stop the daemon, edit `ggrt.conf` and start it again instead.

A commit that changes both BGP and krib checks krib's part, applies BGP's, then applies krib's:

- If either part is rejected, neither changes. For example, a commit that adds a peer and changes `metric` doesn't add the peer.
- If krib's part fails after BGP's was applied, for example because the disk is full and `ggrt.conf` can't be written, BGP's change stays. `commit` shows the error and you stay in configure mode. The next `commit` sends only krib's part.

A commit that changes a peer's settings applies them as follows:

| Setting | Effect on the session |
|---|---|
| name, `admin-down`, `graceful-shutdown`, `next-hop-self`, `send-rpki-community`, `tunnel-encap-send`, a family's import or export policy | Applied without a reset |
| `tunnel-encap-accept`, `enforce-first-as` | Applied without a reset. ggrt asks the peer for its routes again with a ROUTE-REFRESH, and resets the session only if the peer doesn't support it |
| Anything else | Session reset |

## Scripting

ggsh accepts commands as positional arguments or on stdin and exits with a non-zero status on parse or execution errors:

```bash
ggsh show bgp summary
echo show bgp routes | ggsh
ggsh <<EOF
configure
service bgp
peer peer2 addr 10.0.0.2
peer peer2 remote-as 65001
peer peer2 port 179
commit
exit
exit
EOF
```

Errors during interactive sessions print a message and continue; in one-shot mode they exit non-zero.

## Files

See [Configuration / Files and Paths](configuration.md#files-and-paths) for `ggrt.conf`, the daemon's socket, and where ggsh stores its command history.
