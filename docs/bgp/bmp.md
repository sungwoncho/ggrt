---
title: BMP
weight: 9
sidebar:
  group: Features
---

With BMP (RFC 7854), we stream what our peers do to monitoring collectors, so that
you can watch many routers from one place:

```mermaid
flowchart LR
  peers["peers"] -->|"sessions, routes"| server["server task"]
  server -->|"BmpOp"| t1["BMP task"]
  server -->|"BmpOp"| t2["BMP task"]
  t1 -->|TCP| c1["collector 1"]
  t2 -->|TCP| c2["collector 2"]
```

```
service bgp {
  bmp-server 127.0.0.1:11019 {
    statistics-timeout 60   # seconds; omit or 0 to disable
  }
}
```

`sys-name` and `sys-descr` in `service bgp` are the names we give the collector.

We connect to the collector and send:

- Peer Up and Peer Down when sessions change.
- Route Monitoring for routes as they are received.
- Statistics, if `statistics-timeout` is set.

A collector added while the daemon runs first gets Peer Up for every
established peer, then each peer's current routes. Messages are batched
(up to 100 messages or 100 ms). Queued messages are sent before each
Statistics Report, so a collector gets a peer's Peer Up before its
statistics. A lost collector is retried with backoff, up to 30 seconds.
