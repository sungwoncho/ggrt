---
title: Metrics
weight: 7
---

## Overview

The daemon emits operational metrics through pluggable sinks. The same set of
metrics is rendered in three formats:

- **JSON** - one self-contained JSON line per metric, for platform-side
  extraction (GCP log-based metrics, Datadog, Azure, Loki, ...).
- **CloudWatch EMF** - Embedded Metric Format; CloudWatch Logs extracts the
  metrics server-side.
- **Prometheus** - a pull endpoint scraped over HTTP.

JSON and CloudWatch EMF are push sinks and are mutually exclusive. Prometheus
is a separate pull endpoint and can run alongside either. Enable a sink with a
`telemetry` block.

## Configuration

Emit operational metrics to a sink. `json` and `cloudwatch-emf` are push sinks
and mutually exclusive; `prometheus` is a pull endpoint and can run alongside
either:

```
telemetry {
  cloudwatch-emf {
    namespace Ggrt/Bgp
  }
  prometheus {
    listen 127.0.0.1:9273
  }
}
```

Use `telemetry { json {} }` for plain JSON lines, or `prometheus {}` to default
the listener to `127.0.0.1:9273`. See [Output formats](#output-formats)
for what each sink emits.

The `prometheus` block also limits scrape connections:

| Directive | Default | Meaning |
|---|---|---|
| `max-connections` | 32 | Most connections open at once. New ones beyond that are closed. |
| `idle-timeout` | 10 | Seconds a connection may wait for a request before it is closed. |
| `max-connection-age` | 60 | Seconds after which a connection is closed, once its request is answered. |

## Naming

Metric names are PascalCase (the CloudWatch convention). Names end in their
unit as a full word (`Count`, `Seconds`, `Milliseconds`, `Bytes`), except
cumulative counters which end in `Total`. Names are a public contract:
renames break dashboards.

Every metric carries a `RouterId` dimension (the local router-id). Other
dimensions shape the time series; context fields are logged alongside a metric
but are never turned into series.

## Output formats

The examples below all show the same event: a session to `10.0.0.1` reached
Established on router `1.1.1.1`.

**JSON** - the metric name, value, unit, timestamp, and `router_id` are
top-level fields; dimensions sit under `dim`:

```json
{"dim":{"Peer":"10.0.0.1"},"metric":"SessionEstablishedCount","router_id":"1.1.1.1","ts":"2026-07-25T23:00:00.000Z","unit":"Count","value":1}
```

**CloudWatch EMF** - the `_aws` block declares the dimension sets and unit;
`RouterId` is added to every set:

```json
{"Peer":"10.0.0.1","RouterId":"1.1.1.1","SessionEstablishedCount":1,"_aws":{"CloudWatchMetrics":[{"Dimensions":[["Peer","RouterId"]],"Metrics":[{"Name":"SessionEstablishedCount","Unit":"Count"}],"Namespace":"Ggrt/Bgp"}],"Timestamp":1785024000000}}
```

**Prometheus** - names are converted to snake_case with a `bgpgg_` prefix
(`SessionState` becomes `bgpgg_session_state`), and dimensions become
snake_case labels. Identity comes from the scraper's `instance`/`job` labels,
so there is no `router_id` label:

```
# TYPE bgpgg_session_state gauge
bgpgg_session_state{peer="10.0.0.1"} 6
```

The Prometheus endpoint serves the text format at `/metrics`. Default port is
9273 (loopback, unauthenticated by convention). It limits how many scrape
connections are open and how long they stay open; see
[Configuration](#configuration).

## Event metrics

Emitted once per occurrence, at the event site.

| Metric | Value | Unit | Dimensions | Context |
|---|---|---|---|---|
| `SessionEstablishedCount` | 1 | Count | Peer | |
| `SessionDownCount` | 1 | Count | Peer | Reason |
| `ConnectRetryCount` | 1 | Count | Peer | |
| `TcpConnectionCount` | 1 | Count | Peer, Direction | |
| `CollisionDetectedCount` | 1 | Count | Peer | |
| `CollisionDialedWinsCount` | 1 | Count | Peer | |
| `CollisionAcceptedWinsCount` | 1 | Count | Peer | |
| `CollisionCandidateDroppedCount` | 1 | Count | Peer | |
| `HoldTimerExpiredCount` | 1 | Count | Peer | |
| `NotificationReceivedCount` | 1 | Count | Peer, Code | Subcode |
| `NotificationSentCount` | 1 | Count | Peer, Code | Subcode |
| `BmpConnectionDownCount` | 1 | Count | Destination | |
| `SessionConvergenceMilliseconds` | Established -> EoR elapsed | Milliseconds | Peer, AfiSafi | |
| `InitialAdvertisementMilliseconds` | Full-table send elapsed | Milliseconds | Peer, AfiSafi | |
| `RouteRefreshProcessingMilliseconds` | Adj-rib-out resend elapsed | Milliseconds | Peer, AfiSafi | |
| `ConfigReloadSuccessCount` | 1 | Count | | DurationMs |
| `ConfigReloadFailureCount` | 1 | Count | | DurationMs |
| `KribInstallFailureCount` | Routes that the kernel refused in one batch of writes | Count | Reason | |
| `KribRouteReadCount` | 1 | Count | Result | |
| `KribRouteRepairCount` | Prefixes that one read corrected | Count | | |

The `Krib` metrics need `service krib`.

`KribInstallFailureCount` `Reason` values: `Unreachable` (the kernel
can't reach the gateway, e.g. its interface just went down), `Permission`,
`Unsupported` (the OS can't install routes), `NoSourceAddress` (no interface
has the route's source address) and `Io` (any other kernel error). A route whose next hop can't
be resolved isn't tried, so it doesn't count. We retry a refused route, but count it
again only if the kernel gives another error.

We read all of the kernel's routes at startup, when the kernel dropped changes,
and every [`fib-sync-interval`](../krib/configuration.md#fib-sync). Until a read is
complete, we may still use routes that are gone.

If `KribRouteRepairCount` keeps coming, we keep missing changes to the kernel's
routes: events were lost, or we worked out wrong what the kernel does when
an interface changes.

`KribRouteReadCount` `Result` values: `Complete`, `Incomplete` (a route was
deleted or an interface changed during the read, so routes may be missing from
it) and `Failed`.

## Periodic metrics

Sampled on the server timer every 60 seconds.

| Metric | Value | Unit | Dimensions |
|---|---|---|---|
| `PeerCount` | Configured peer count | Count | |
| `SessionState` | FSM state code (1=Idle, 2=Connect, 3=Active, 4=OpenSent, 5=OpenConfirm, 6=Established) | Count | Peer |
| `SessionUptimeSeconds` | Seconds since Established | Seconds | Peer |
| `LocRibRouteCount` | Loc-rib route count | Count | AfiSafi |
| `AdjRibInRouteCount` | Per-peer route count | Count | Peer |
| `AdjRibInAfiSafiRouteCount` | Per-family route count | Count | Peer, AfiSafi |
| `AdjRibInRouteTotalCount` | Routes received across all peers | Count | |
| `AdjRibOutRouteCount` | Per-peer route count | Count | Peer |
| `AdjRibOutAfiSafiRouteCount` | Per-family route count | Count | Peer, AfiSafi |
| `AdjRibOutRouteTotalCount` | Routes advertised across all peers | Count | |
| `ProcessMemoryBytes` | Resident set size | Bytes | |
| `MessagesReceivedTotal` | Cumulative messages received | Count | Peer, MessageType |
| `MessagesSentTotal` | Cumulative messages sent | Count | Peer, MessageType |
| `KribRoutesInstalled` | Routes we have in the kernel, with `service krib` | Count | |

`MessageType` values: `Open`, `Keepalive`, `Update`, `Notification`,
`RouteRefresh`.

## Prometheus metrics

Prometheus only sees the values at the moment it scrapes, so it would miss event
metrics. We serve it the periodic metrics, and krib's events as counters since
startup. The other event metrics are only in JSON and CloudWatch EMF.

| Metric | Type | Labels | Value |
|---|---|---|---|
| `bgpgg_peer_count` | gauge | | Same as `PeerCount` |
| `bgpgg_session_state` | gauge | `peer` | Same as `SessionState` |
| `bgpgg_session_uptime_seconds` | gauge | `peer` | Same as `SessionUptimeSeconds` |
| `bgpgg_loc_rib_route_count` | gauge | `afi_safi` | Same as `LocRibRouteCount` |
| `bgpgg_adj_rib_in_route_count` | gauge | `peer` | Same as `AdjRibInRouteCount` |
| `bgpgg_adj_rib_in_afi_safi_route_count` | gauge | `peer`, `afi_safi` | Same as `AdjRibInAfiSafiRouteCount` |
| `bgpgg_adj_rib_in_route_total_count` | gauge | | Same as `AdjRibInRouteTotalCount` |
| `bgpgg_adj_rib_out_route_count` | gauge | `peer` | Same as `AdjRibOutRouteCount` |
| `bgpgg_adj_rib_out_afi_safi_route_count` | gauge | `peer`, `afi_safi` | Same as `AdjRibOutAfiSafiRouteCount` |
| `bgpgg_adj_rib_out_route_total_count` | gauge | | Same as `AdjRibOutRouteTotalCount` |
| `bgpgg_process_memory_bytes` | gauge | | Same as `ProcessMemoryBytes` |
| `bgpgg_messages_received_total` | counter | `peer`, `message_type` | Same as `MessagesReceivedTotal` |
| `bgpgg_messages_sent_total` | counter | `peer`, `message_type` | Same as `MessagesSentTotal` |
| `bgpgg_krib_routes_installed` | gauge | | Same as `KribRoutesInstalled` |
| `bgpgg_krib_install_failures_total` | counter | `reason` | Sum of `KribInstallFailureCount` |
| `bgpgg_krib_route_reads_total` | counter | `result` | Sum of `KribRouteReadCount` |
| `bgpgg_krib_route_repairs_total` | counter | | Sum of `KribRouteRepairCount` |

The values of `message_type`, `reason` and `result` are lowercase, e.g. `open`,
`route_refresh` or `unreachable`.
