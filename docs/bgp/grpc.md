---
title: BGP gRPC API
linkTitle: gRPC API
weight: 13
---

Every call of `ggrt.bgp.BgpService`, defined in [`bgp.proto`](../../proto/bgp.proto). How to connect, generate a client and handle errors is in [gRPC API](../ggrt/grpc.md).

| Area | Calls |
|---|---|
| [Peers](#peers) | `AddPeer`, `RemovePeer`, `EnablePeer`, `DisablePeer`, `ResetPeer`, `SetPeerGracefulShutdown`, `GetPeer`, `ListPeers`, `ListPeersStream` |
| [Routes](#routes) | `AddRoute`, `AddRouteStream`, `RemoveRoute`, `ListRoutes`, `ListRoutesStream` |
| [Policy](#policy) | `AddDefinedSet`, `RemoveDefinedSet`, `ListDefinedSets`, `AddPolicy`, `RemovePolicy`, `ListPolicies`, `SetPolicyAssignment` |
| [RPKI](#rpki) | `AddRpkiCache`, `RemoveRpkiCache`, `ListRpkiCaches`, `GetRpkiValidation` |
| [BMP](#bmp) | `AddBmpServer`, `RemoveBmpServer`, `ListBmpServers` |
| [Server](#server) | `GetServerInfo`, `GetConfig`, `ApplyConfig` |

In all calls:

- A field that can't be parsed, such as a bad address, fails with `INVALID_ARGUMENT`.
- Changes are saved to `ggrt.conf`, except `ResetPeer`, which changes no config.
- `afi` and `safi` are IANA numbers unless noted: AFI 1 is IPv4, 2 IPv6, 25 L2VPN and 16388 BGP-LS. SAFI 1 is unicast, 70 EVPN, 71 BGP-LS and 72 BGP-LS VPN.

## Example

Add a peer, and list all peers with their state:

```python
import grpc
import bgp_pb2
import bgp_pb2_grpc

channel = grpc.insecure_channel("unix:/run/ggrt/ggrtd.sock")
bgp = bgp_pb2_grpc.BgpServiceStub(channel)

reply = bgp.AddPeer(bgp_pb2.AddPeerRequest(
    addr="192.0.2.2",
    name="upstream1",
    config=bgp_pb2.SessionConfig(asn=65001),
))
if not reply.success:
    print("AddPeer failed:", reply.message)

for peer in bgp.ListPeersStream(bgp_pb2.ListPeersRequest()):
    print(peer.name, peer.addr, bgp_pb2.BgpState.Name(peer.state))
```

The other examples on this page use the same `bgp` client.

## Peers

### AddPeer

Adds a peer and starts its session.

| Field | Type | Description |
|---|---|---|
| `addr` | string | Peer address, e.g. `192.0.2.2` |
| `name` | string | Peer name. Empty uses the address |
| `config` | [SessionConfig](#sessionconfig), optional | Session settings. Without it, all defaults |

Returns `success` and `message`. `success` is `false` if a peer with this address exists, or if the config is invalid.

```python
bgp.AddPeer(bgp_pb2.AddPeerRequest(
    addr="192.0.2.2",
    name="upstream1",
    config=bgp_pb2.SessionConfig(
        asn=65001,
        afi_safis=[
            bgp_pb2.AfiSafiConfig(afi=1, safi=1),
            bgp_pb2.AfiSafiConfig(afi=2, safi=1),
        ],
    ),
))
```

An eBGP peer without a policy exchanges no routes, see [Without a Policy](policy.md#without-a-policy). Set one with [SetPolicyAssignment](#setpolicyassignment).

### RemovePeer

Closes the session and removes the peer.

| Field | Type | Description |
|---|---|---|
| `addr` | string | Peer address, e.g. `192.0.2.2` |

Returns `success` and `message`. `success` is `false` if there is no such peer.

### EnablePeer

Starts a peer that was disabled, or that was stopped by its prefix limit.

| Field | Type | Description |
|---|---|---|
| `addr` | string | Peer address, e.g. `192.0.2.2` |

Returns an empty response. Fails with `NOT_FOUND` if there is no such peer.

### DisablePeer

Closes the session and keeps it down until `EnablePeer`, also after a restart of the daemon.

| Field | Type | Description |
|---|---|---|
| `addr` | string | Peer address, e.g. `192.0.2.2` |

Returns an empty response. Fails with `NOT_FOUND` if there is no such peer.

### ResetPeer

Exchanges routes again, or restarts the session.

| Field | Type | Description |
|---|---|---|
| `addr` | string | Peer address, e.g. `192.0.2.2` |
| `reset_type` | ResetType | See below |
| `afi` | Afi, optional | `IPV4` or `IPV6`. Only reset this address family. This is an enum, not the IANA number |
| `safi` | Safi, optional | `UNICAST` |

| `reset_type` | What it does |
|---|---|
| `SOFT_IN` (default) | Asks the peer to send its routes again |
| `SOFT_OUT` | Sends our routes to the peer again |
| `SOFT` | Both |
| `HARD` | Closes the whole session and connects again |

Returns an empty response.

| Error | When |
|---|---|
| `NOT_FOUND` | There is no such peer |
| `FAILED_PRECONDITION` | The session isn't established, or the family wasn't negotiated |

### SetPeerGracefulShutdown

Before maintenance, tags the routes we send to a peer with the GRACEFUL_SHUTDOWN community (RFC 8326), so that it moves traffic away first.

| Field | Type | Description |
|---|---|---|
| `addr` | string | Peer address, e.g. `192.0.2.2` |
| `enabled` | bool | `true` to tag routes, `false` to stop |

Returns `success` and `message`. Fails with `NOT_FOUND` if there is no such peer.

### GetPeer

Returns one peer with its settings and message counters.

| Field | Type | Description |
|---|---|---|
| `addr` | string | Peer address, e.g. `192.0.2.2` |

Returns:

| Field | Type | Description |
|---|---|---|
| `peer` | [Peer](#peer) | The peer, with `session_config` |
| `statistics` | PeerStatistics | OPEN, KEEPALIVE, UPDATE and NOTIFICATION messages sent and received, e.g. `update_received` |

Fails with `NOT_FOUND` if there is no such peer.

### ListPeers

Returns all peers in one message, as `peers`, a list of [Peer](#peer). The request has no fields. `session_config` isn't set: use `GetPeer` for it.

### ListPeersStream

Same as `ListPeers`, as a stream of [Peer](#peer).

### Peer

| Field | Type | Description |
|---|---|---|
| `name` | string | Peer name |
| `addr` | string | Peer address |
| `asn` | uint32 | Peer ASN. 0 if it isn't known yet |
| `state` | BgpState | `IDLE`, `CONNECT`, `ACTIVE`, `OPEN_SENT`, `OPEN_CONFIRM` or `ESTABLISHED` |
| `admin_state` | AdminState | `UP`, `DOWN` (disabled) or `PREFIX_LIMIT_EXCEEDED` |
| `import_policies`, `export_policies` | list of strings | Names of the peer's policies |
| `established_at_ms` | uint64, optional | When the session was established, in Unix milliseconds |
| `session_config` | [SessionConfig](#sessionconfig), optional | Only from `GetPeer` |

### SessionConfig

Every field is optional. Unset fields use the default. The settings are explained in [Peer Block](configuration.md#peer-block).

| Field | Type | Setting in `ggrt.conf` |
|---|---|---|
| `asn` | uint32 | `remote-as` |
| `port` | uint32 | `port` |
| `afi_safis` | list of AfiSafiConfig | `family` blocks. Empty means IPv4 unicast. See below |
| `interface` | string | Interface of a link-local `addr`, e.g. `eth0` |
| `local_addr` | string | `local-addr` |
| `passive_mode` | bool | `passive` |
| `multihop` | bool | `multihop` |
| `ttl_min` | uint32 | `ttl-min`, 1 to 255 |
| `md5_key_file` | string | `md5-key-file`, a path on the router |
| `next_hop_self` | bool | `next-hop-self` |
| `extended_next_hop` | bool | `extended-next-hop` |
| `rr_client` | bool | `rr-client` |
| `rs_client` | bool | `rs-client` |
| `enforce_first_as` | bool | `enforce-first-as` |
| `send_rpki_community` | bool | `send-rpki-community` |
| `tunnel_encap_accept` | bool | `tunnel-encap-accept` |
| `tunnel_encap_send` | bool | `tunnel-encap-send` |
| `graceful_shutdown` | bool | `graceful-shutdown` |
| `max_prefix` | MaxPrefixSetting | `max-prefix`: `limit`, and `action` `TERMINATE` or `DISCARD` |
| `add_path_send` | AddPathSendMode | `add-path-send`: `ADD_PATH_SEND_ALL` or `ADD_PATH_SEND_DISABLED` |
| `add_path_receive` | bool | `add-path-receive` |
| `graceful_restart` | GracefulRestartConfig | `graceful-restart` block: `enabled` and `restart_time_secs`, up to 4095 |
| `llgr` | LlgrConfig | `llgr` block: `enabled`, `stale_time_secs` up to 16777215, and `afi_safis` |
| `idle_hold_time_secs` | uint64 | `idle-hold-time-secs` |
| `delay_open_time_secs` | uint64 | `delay-open-time-secs` |
| `damp_peer_oscillations` | bool | `damp-peer-oscillations` |
| `allow_automatic_stop` | bool | `allow-automatic-stop` |
| `min_route_advertisement_interval_secs` | uint64 | `min-route-advertisement-interval-secs` |
| `send_notification_without_open` | bool | `send-notification-without-open` |

`AfiSafiConfig` is one `family` block. `max_prefix` and `add_path_send` override the peer's for this family.

| Field | Type | Description |
|---|---|---|
| `afi`, `safi` | uint32 | The address family |
| `import_policy`, `export_policy` | list of strings | Policy names, in the order they run |
| `max_prefix` | MaxPrefixSetting, optional | `max-prefix` |
| `add_path_send` | AddPathSendMode, optional | `add-path-send` |

## Routes

### AddRoute

Originates a route, like an [`originate`](configuration.md#originate) line. It replaces the route we already originate for the same prefix. Set one of:

| Field | Type | Description |
|---|---|---|
| `ip` | AddIpRouteRequest | An IPv4 or IPv6 route |
| `ls` | AddLsRouteRequest | A BGP-LS route: `nlri`, and optionally `attribute` and `next_hop`. See [BGP-LS](bgp-ls.md#originate-bgp-ls-routes) |

`AddIpRouteRequest`:

| Field | Type | Description |
|---|---|---|
| `prefix` | string | e.g. `10.0.0.0/24` |
| `next_hop` | string | IPv4 or IPv6 address. An IPv6 prefix needs an IPv6 address. `0.0.0.0` is our own address, for either |
| `origin` | Origin | `IGP` (default), `EGP` or `INCOMPLETE` |
| `as_path` | list of AsPathSegment | Each has `segment_type`, `AS_SEQUENCE` or `AS_SET`, and `asns`. `AS_SET` is the default, so always set the type |
| `local_pref` | uint32, optional | LOCAL_PREF |
| `med` | uint32, optional | MED |
| `atomic_aggregate` | bool | ATOMIC_AGGREGATE |
| `communities` | list of uint32 | The ASN is the upper 16 bits: `65000:100` is `65000 << 16 \| 100` |
| `extended_communities` | list of ExtendedCommunity | One message per kind, e.g. `two_octet_as` for a route target |
| `large_communities` | list of LargeCommunity | `global_admin`, `local_data_1` and `local_data_2` |
| `originator_id` | string, optional | IPv4 address |
| `cluster_list` | list of strings | IPv4 addresses |

`ExtendedCommunity` holds one of these. All have `is_transitive` except `unknown`, so set it to `true` for a normal route target.

| Kind | Fields |
|---|---|
| `two_octet_as` | `sub_type` (2 is a route target, 3 a route origin), `asn` up to 65535, `local_admin` |
| `four_octet_as` | `sub_type`, `asn`, `local_admin` up to 65535 |
| `ipv4_addr` | `sub_type`, `addr`, `local_admin` up to 65535 |
| `link_bandwidth` | `asn` up to 65535, `bandwidth` in bytes per second |
| `color` | `color` |
| `encapsulation` | `tunnel_type`, e.g. 8 for VXLAN |
| `router_mac` | `mac_addr`, 6 bytes |
| `opaque` | `value`, 6 bytes |
| `unknown` | `type_code`, and `value`, 7 bytes |

Returns `success` and `message`.

```python
bgp.AddRoute(bgp_pb2.AddRouteRequest(ip=bgp_pb2.AddIpRouteRequest(
    prefix="10.0.0.0/24",
    next_hop="192.0.2.1",
    communities=[65000 << 16 | 100],
)))
```

### AddRouteStream

Originates many routes in one config change. Takes a stream of `AddRouteRequest`, and adds the routes when the stream ends. BGP-LS routes and invalid routes, e.g. an IPv6 prefix with an IPv4 next hop, are skipped.

Returns:

| Field | Type | Description |
|---|---|---|
| `count` | uint64 | How many routes were added. 0 if adding them failed |
| `message` | string | The reason if it failed |

Compare `count` with the number you sent: a skipped route isn't an error.

### RemoveRoute

Stops originating a route. It doesn't touch routes from peers. Set one of:

| Field | Type | Description |
|---|---|---|
| `prefix` | string | e.g. `10.0.0.0/24` |
| `ls_nlri` | LsNlri | A BGP-LS route |

Returns `success` and `message`. `success` is `true` also if we don't originate the route.

### ListRoutes

Returns the routes of one table in one message, as `routes`, a list of [Route](#route). gRPC clients refuse messages over 4 MiB by default, so use `ListRoutesStream` for big tables.

| Field | Type | Description |
|---|---|---|
| `rib_type` | RibType, optional | `GLOBAL` (default): Loc-RIB, all peers' routes after import policy and ours. `ADJ_IN`: what `peer_addr` sent us. `ADJ_OUT`: what we send to it |
| `peer_addr` | string, optional | Needed for `ADJ_IN` and `ADJ_OUT` |
| `afi` | uint32, optional | Only this address family. Without it, all families |
| `safi` | uint32, optional | Default 1, unicast. Ignored without `afi` |

| Error | When |
|---|---|
| `INVALID_ARGUMENT` | `peer_addr` is missing |
| `NOT_FOUND` | There is no such peer |
| `FAILED_PRECONDITION` | `ADJ_IN` of a peer whose session isn't established, or the session of an `ADJ_IN` or `ADJ_OUT` listing ended meanwhile |

The list isn't a snapshot, because we read a big table in steps and handle peers' updates in between:

- A route that changes meanwhile is listed as it was before or after the change.
- A route withdrawn meanwhile can be missing.
- A route added meanwhile is left out.
- If the peer is removed or its session ends before we have read its whole table, the call fails with `NOT_FOUND` or `FAILED_PRECONDITION`. It also fails if the peer already has a new session when we read on.

### ListRoutesStream

Same as `ListRoutes`, as a stream of [Route](#route). For an unknown peer, or `ADJ_IN` of a peer that isn't established, the stream is empty instead of failing. If that happens after the stream has started, it ends with the error.

```python
request = bgp_pb2.ListRoutesRequest(
    rib_type=bgp_pb2.ADJ_IN,
    peer_addr="192.0.2.2",
    afi=1,
)
for route in bgp.ListRoutesStream(request):
    for path in route.paths:
        print(route.prefix, path.next_hop)
```

### Route

A `Route` has its key, `prefix`, `ls_nlri` or `evpn_nlri`, and one or more `paths`. A `Path` has the attributes of `AddIpRouteRequest`, and:

| Field | Type | Description |
|---|---|---|
| `peer_addr` | string | The peer it came from |
| `link_local_next_hop` | string, optional | Link-local address next to an IPv6 next hop |
| `local_path_id` | uint32, optional | The path ID we gave it. Only in Loc-RIB |
| `remote_path_id` | uint32, optional | The path ID the peer sent (ADD-PATH) |
| `rpki_validation` | RpkiValidation | `RPKI_VALID`, `RPKI_INVALID` or `RPKI_NOT_FOUND` |
| `aggregator` | Aggregator, optional | `asn` and `ip_addr` |
| `ls_attribute` | LsAttribute, optional | BGP-LS attribute |
| `tunnel_encap` | list of TunnelEncapTlv | [Tunnels](tunnel-encapsulation.md) on the route |
| `evpn_attributes` | EvpnAttributes, optional | Label, ESI and gateway of an EVPN route, see below |
| `unknown_attributes` | list of UnknownAttribute | Attributes we don't decode, as bytes |

An `evpn_nlri` has the `route_distinguisher`, and one of `ethernet_ad`, `mac_ip`,
`inclusive_multicast`, `ethernet_segment` or `ip_prefix`, for route types 1 to 5. It holds only
the fields that tell routes apart. The others can differ between the paths of a route, so each
path has them in `evpn_attributes`:

| Field | Type | Description |
|---|---|---|
| `label` | uint32, optional | Types 1, 2 and 5. The 24-bit label field: the VNI with VXLAN. With MPLS, the label is the first 20 bits, `label >> 4` |
| `label2` | uint32, optional | Type 2. The second label field: the L3 VNI with VXLAN |
| `esi` | bytes, optional | Types 2 and 5. Ethernet Segment Identifier, 10 octets. All zeros if there is none |
| `gateway` | string, optional | Type 5. `0.0.0.0` or `::` if there is none |

EVPN routes can't be added with `AddRoute`.

## Policy

[Policy](policy.md) explains sets, policies and how they are evaluated.

### AddDefinedSet

Adds a named set that policies can match against.

| Field | Type | Description |
|---|---|---|
| `set` | DefinedSetConfig | `name`, and one of the sets below |
| `replace` | bool | Not supported yet: adding a set that exists always fails. Remove it first, or use `ApplyConfig` |

| Set | Entries |
|---|---|
| `prefix_set` | `prefixes`: each has `prefix`, and optionally `masklength_range`: `exact` (default), `16..24`, `16..` or `..24` |
| `neighbor_set` | `addrs`: peer addresses |
| `as_path_set` | `patterns`: regular expressions, e.g. `^65001$` |
| `community_set` | `communities`, e.g. `65000:100` |
| `ext_community_set` | `ext_communities`, e.g. `rt:65000:100` |
| `large_community_set` | `large_communities`, e.g. `65000:100:200` |

`set_type` inside `DefinedSetConfig` is ignored here: the kind of set you fill in decides.

Returns `success` and `message`. `success` is `false` if the set exists or an entry is invalid.

```python
bgp.AddDefinedSet(bgp_pb2.AddDefinedSetRequest(set=bgp_pb2.DefinedSetConfig(
    name="customer-prefixes",
    prefix_set=bgp_pb2.PrefixSetData(prefixes=[
        bgp_pb2.PrefixMatch(prefix="10.0.0.0/8", masklength_range="16..24"),
    ]),
)))
```

### RemoveDefinedSet

Removes one set.

| Field | Type | Description |
|---|---|---|
| `set_type` | string | `prefix-set`, `neighbor-set`, `as-path-set`, `community-set`, `ext-community-set` or `large-community-set` |
| `name` | string | Set name |
| `all` | bool | Not supported yet: only the set called `name` is removed |

Returns `success` and `message`. `success` is `false` if a policy uses the set, and `true` if there is no such set.

### ListDefinedSets

Returns `sets`, each with `set_type`, `name` and its entries.

| Field | Type | Description |
|---|---|---|
| `set_type` | string, optional | Only this type |
| `name` | string, optional | Only the set with this name |

Extended and large community sets aren't listed yet. `GetConfig` has them.

### AddPolicy

Adds a policy, or replaces the one with the same name.

| Field | Type | Description |
|---|---|---|
| `name` | string | Policy name. Can't start with `_` |
| `statements` | list of StatementConfig | Run in order. Each has `conditions` and `actions` |
| `default_action` | ActionsConfig, optional | Applies to routes that no statement accepted or rejected. Same fields as `actions` below. If you leave it out, the policy has no default, even if the one it replaces had one |

All `conditions` of a statement must match. Without conditions it matches every route.

| Field | Type | Description |
|---|---|---|
| `match_prefix_set`, `match_neighbor_set`, `match_as_path_set`, `match_community_set`, `match_ext_community_set`, `match_large_community_set` | MatchSetRef | `set_name`, and `match_option`: `any` (default), `all` or `invert` |
| `prefix` | string | Matches this prefix |
| `neighbor` | string | Matches routes from this peer address |
| `rpki_validation` | RpkiValidation | Matches this RPKI state |
| `afi_safi` | string | Matches this address family |
| `ls_nlri_type`, `ls_protocol_id`, `ls_instance_id`, `ls_node_as`, `ls_node_router_id` | - | Match BGP-LS routes, see [Match Clauses](policy.md#match-clauses) |
| `route_distinguisher` | string | Matches EVPN and BGP-LS-VPN routes with this Route Distinguisher, e.g. `65000:100` |
| `evpn_route_type`, `evpn_vni` | string, uint32 | Match EVPN routes, see [EVPN Routes](policy.md#evpn-routes) |

`actions`:

| Field | Type | Description |
|---|---|---|
| `accept`, `reject` | bool | Accept or reject the route |
| `local_pref` | uint32 | Set LOCAL_PREF |
| `med` | uint32 | Set MED |
| `add_communities`, `remove_communities` | list of strings | e.g. `65000:100` |
| `set_rpki_state` | RpkiValidation | Set the RPKI state |

`ggrt.conf` can do more than this call, for example tunnel matches and `set med remove`. Use `ApplyConfig` for policies that need them.

Returns `success` and `message`. `success` is `false` if the policy is invalid, for example if it names a set that doesn't exist.

```python
bgp.AddPolicy(bgp_pb2.AddPolicyRequest(name="from-customer", statements=[
    bgp_pb2.StatementConfig(
        conditions=bgp_pb2.ConditionsConfig(
            match_prefix_set=bgp_pb2.MatchSetRef(set_name="customer-prefixes"),
        ),
        actions=bgp_pb2.ActionsConfig(accept=True, local_pref=200),
    ),
]))
```

### RemovePolicy

| Field | Type | Description |
|---|---|---|
| `name` | string | Policy name |

Returns `success` and `message`. `success` is `false` if a peer uses the policy, and `true` if there is no such policy.

### ListPolicies

Returns `policies`, each with `name`, `statements` and, if the policy has a `default` rule, `default_action`.

| Field | Type | Description |
|---|---|---|
| `name` | string, optional | Only the policy with this name |

### SetPolicyAssignment

Sets a peer's import or export policies for one address family. This replaces the policies it had there.

| Field | Type | Description |
|---|---|---|
| `peer_addr` | string | Peer address |
| `afi`, `safi` | uint32 | The address family. The peer must have it configured |
| `direction` | string | `import` or `export` |
| `policy_names` | list of strings | In the order they run. Empty removes all |

Returns `success` and `message`. `success` is `false` if the peer or a policy doesn't exist, or the peer doesn't have the family.

```python
bgp.SetPolicyAssignment(bgp_pb2.SetPolicyAssignmentRequest(
    peer_addr="192.0.2.2",
    afi=1,
    safi=1,
    direction="import",
    policy_names=["from-customer"],
))
```

## RPKI

[RPKI](rpki.md) explains caches and validation.

### AddRpkiCache

Connects to an RPKI cache.

| Field | Type | Description |
|---|---|---|
| `addr` | string | IP address and port, e.g. `192.0.2.10:3323`. Not a host name |
| `preference` | uint32, optional | Default 0, at most 255 |
| `transport` | string, optional | `tcp` (default) or `ssh` |
| `ssh_username`, `ssh_private_key_file` | string, optional | Required for `ssh`. The key file is a path on the router |
| `ssh_known_hosts_file` | string, optional | Path on the router |
| `retry_interval`, `refresh_interval`, `expire_interval` | uint64, optional | Seconds |

Returns `success` and `message`. `success` is `false` if the cache was already added.

### RemoveRpkiCache

| Field | Type | Description |
|---|---|---|
| `addr` | string | IP address and port of the cache |

Returns `success` and `message`. `success` is `false` if there is no such cache.

### ListRpkiCaches

The request has no fields. Returns `total_vrp_count`, the VRPs we have from all caches, and `caches`:

| Field | Type | Description |
|---|---|---|
| `addr` | string | IP address and port |
| `preference` | uint32 | Preference |
| `transport` | string | `tcp` or `ssh` |
| `session_active` | bool | Whether we are connected |
| `vrp_count` | uint64 | VRPs from this cache |

### GetRpkiValidation

Checks whether an AS may originate a prefix. The route doesn't have to exist.

| Field | Type | Description |
|---|---|---|
| `prefix` | string | e.g. `10.0.0.0/24` |
| `origin_as` | uint32 | The origin ASN |

Returns:

| Field | Type | Description |
|---|---|---|
| `validation` | RpkiValidation | `RPKI_VALID`, `RPKI_INVALID` or `RPKI_NOT_FOUND` |
| `covering_vrps` | list of RpkiVrp | The VRPs that cover the prefix, each with `prefix`, `max_length` and `origin_as` |

## BMP

[BMP](bmp.md) explains what we send to a collector.

### AddBmpServer

| Field | Type | Description |
|---|---|---|
| `addr` | string | IP address and port, e.g. `192.0.2.20:11019` |
| `statistics_timeout` | uint64, optional | Seconds between statistics reports. 0 or unset sends none |

Returns `success` and `message`. `success` is `false` if the server was already added.

### RemoveBmpServer

| Field | Type | Description |
|---|---|---|
| `addr` | string | IP address and port of the server |

Returns `success` and `message`. `success` is `false` if there is no such server.

### ListBmpServers

The request has no fields. Returns `addrs`, the address and port of each server.

## Server

### GetServerInfo

The request has no fields. Returns:

| Field | Type | Description |
|---|---|---|
| `listen_addr` | string | Address we accept BGP connections on |
| `listen_port` | uint32 | Port |
| `num_routes` | uint64 | Routes in Loc-RIB |
| `num_paths` | uint64 | Paths in Loc-RIB. A route can have several |

### GetConfig

Returns the running `service bgp` block. See [GetConfig](../ggrt/grpc.md#getconfig).

### ApplyConfig

Replaces the `service bgp` block. `asn`, `router-id` and `listen-addr` can't change while the daemon runs. See [ApplyConfig](../ggrt/grpc.md#applyconfig).
