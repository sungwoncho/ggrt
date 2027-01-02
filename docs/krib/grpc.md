---
title: krib gRPC API
linkTitle: gRPC API
weight: 3
---

Every call of `ggrt.krib.KribService`, defined in [`krib.proto`](../../proto/krib.proto). How to connect, generate a client and handle errors is in [gRPC API](../ggrt/grpc.md).

## Example

List our routes that failed, and why:

```python
import grpc
import krib_pb2
import krib_pb2_grpc

channel = grpc.insecure_channel("unix:/run/ggrt/ggrtd.sock")
krib = krib_pb2_grpc.KribServiceStub(channel)

request = krib_pb2.ListRoutesRequest(state=krib_pb2.ROUTE_STATE_FAILED)
for route in krib.ListRoutes(request):
    print(route.prefix, route.error)
```

## ListRoutes

Returns our routes and the kernel's other routes as a stream of `Route`, IPv4 first.

| Field | Type | Description |
|---|---|---|
| `prefix` | string, optional | Only this exact prefix, e.g. `10.0.0.0/24` |
| `state` | RouteState, optional | Only routes in this state |

`Route`:

| Field | Type | Description |
|---|---|---|
| `prefix` | string | e.g. `10.0.0.0/24` |
| `protocol` | RouteProtocol, optional | `ROUTE_PROTOCOL_BGP`. Not set for stale routes and the kernel's |
| `metric` | uint32 | Kernel metric |
| `kind` | RouteKind | `ROUTE_KIND_UNICAST`, `ROUTE_KIND_BLACKHOLE`, `ROUTE_KIND_UNREACHABLE` or `ROUTE_KIND_PROHIBIT` |
| `next_hops` | list of [NextHop](#nexthop) | Next hops as BGP gave them |
| `gateways` | list of [Gateway](#gateway) | Where the route sends traffic |
| `state` | RouteState | See below |
| `error` | string, optional | Why it is in `ROUTE_STATE_FAILED` |

| State | Meaning |
|---|---|
| `ROUTE_STATE_INSTALLED` | The kernel has it |
| `ROUTE_STATE_PENDING` | Not written yet, or about to change |
| `ROUTE_STATE_UNREACHABLE` | None of its next hops can be reached |
| `ROUTE_STATE_BLACKHOLE` | The route to its next hop is a `blackhole` route |
| `ROUTE_STATE_FAILED` | The kernel refused it, or it [resolves through itself](configuration.md#routes-through-themselves). See `error` |
| `ROUTE_STATE_STALE` | Ours from before a restart, not sent again yet |
| `ROUTE_STATE_KERNEL` | From the OS or another program |
| `ROUTE_STATE_SKIPPED` | We don't install it, because one of our interfaces is on this subnet. The kernel reaches the subnet directly |

Fails with `INVALID_ARGUMENT` if the prefix can't be parsed.

## ListNextHops

Returns every next hop in use as a stream of `NextHopStatus`. The request has no fields.

| Field | Type | Description |
|---|---|---|
| `next_hop` | [NextHop](#nexthop) | The next hop |
| `state` | NextHopState | See below |
| `route` | string, optional | Prefix of the route it is reached through |
| `metric` | uint32, optional | Metric of that route. 0 if directly connected |
| `gateways` | list of [Gateway](#gateway) | Where traffic to it goes |

| State | Meaning |
|---|---|
| `NEXT_HOP_STATE_PENDING` | Not looked up yet |
| `NEXT_HOP_STATE_REACHABLE` | It can be reached |
| `NEXT_HOP_STATE_UNREACHABLE` | There is no route to it we can use |
| `NEXT_HOP_STATE_BLACKHOLE` | The route to it is a `blackhole` route |
| `NEXT_HOP_STATE_LOOP` | The routes to it need each other |

## GetConfig

Returns the running `service krib` block, or empty text without one. See [GetConfig](../ggrt/grpc.md#getconfig).

## ApplyConfig

Replaces the `service krib` block. Only `retain-fib` and `fib-sync-interval` can change while the daemon runs. See [ApplyConfig](../ggrt/grpc.md#applyconfig).

## Messages

### NextHop

| Field | Type | Description |
|---|---|---|
| `addr` | string | IP address |
| `kind` | NextHopKind | `NEXT_HOP_KIND_DIRECT`: must be on a connected subnet. `NEXT_HOP_KIND_RECURSIVE`: reached through other routes. `NEXT_HOP_KIND_LINK_LOCAL`: on `interface` |
| `interface` | string, optional | For a link-local address |

### Gateway

| Field | Type | Description |
|---|---|---|
| `addr` | string, optional | Not set if traffic goes straight out of the interface |
| `interface` | string | Interface name |
| `weight` | uint32 | Share of the traffic compared to the other gateways |
