---
title: Embed in Rust
weight: 8
---

The `ggrt` crate runs BGP inside your own program. There is no daemon, config file or gRPC: you start a server and manage it with typed calls.

```toml
[dependencies]
ggrt = { git = "https://github.com/ggrtdev/ggrt" }
tokio = { version = "1", features = ["full"] }
```

## Start a Server

```rust
use ggrt::bgp::{Config, NextHopAddr, PathAttrs, PeerConfig, RouteKey, Server};
use std::net::{IpAddr, Ipv4Addr};

let bgp = Server::start(Config::new(65001, Ipv4Addr::new(1, 1, 1, 1))).await?;
bgp.add_peer(PeerConfig::new("192.0.2.2".parse()?, 65002)).await?;

let next_hop: IpAddr = "192.0.2.1".parse()?;
let prefix = RouteKey::Prefix("10.0.0.0/24".parse()?);
bgp.add_route(prefix, PathAttrs::local(NextHopAddr::from(next_hop))).await?;

bgp.shutdown().await?;
```

`Server::start` uses the current tokio runtime, plus a thread each for route processing and for krib, and returns once the BGP listener is bound. `Config` holds the same settings as `service bgp { ... }` in [`ggrt.conf`](../bgp/configuration.md); `with_listen_addr` and `with_hold_time` set the common ones.

`PeerConfig::new` names the peer after its address. Set `name` to give it another name, and `interface` for a link-local peer.

`Server` is a cheap-to-clone handle. Calls return `ggrt::bgp::Error`.

- `bgp.shutdown()` stops the server. It closes the session with every neighbor by sending a Cease NOTIFICATION, and waits up to 5 seconds until all are sent.
- `bgp.stopped()` waits until the server is gone, also if it ended on its own.
- Once the server is gone, every call fails with `Error::Stopped`.

If a config change is being written to `ggrt.conf` during `bgp.shutdown()`, we wait up to 5 seconds for it. The call that made the change still fails with `Error::Stopped`. If the write succeeds, the change applies at the next start.

eBGP peers send and accept no routes until you assign a policy (RFC 8212). See [`ggrt/examples/add_peer.rs`](../../ggrt/examples/add_peer.rs) for a peer with an export policy:

```bash
cargo run -p ggrt --example add_peer -- <peer-ip> <peer-asn>
```

## What You Can Do

The handle covers what `ggsh` and the gRPC API do:

- Peers: `add_peer`, `remove_peer`, `enable_peer`, `disable_peer`, `reset_peer`, `peers`, `peer`.
- Routes: `add_route`, `add_routes`, `remove_route`, `remove_routes`, `routes`.
- Policy: `add_defined_set`, `add_policy`, `set_policy_assignment`.
- RPKI: `add_rpki_cache`, `rpki_validation`.
- BMP: `add_bmp_server`.
- `server_info`.
- Config: `config` returns the running config text and its hash, `apply_config` replaces it, or only checks a new one.

A server started from code has no config file: config changes apply in memory only. With a config file (`BgpServer::new`), every call that changes config, such as `add_peer`, `add_route` or `add_policy`, saves the `service bgp` block to `ggrt.conf`.

## Tunnel Encapsulation

`PathAttrs::tunnel_encap` holds a route's Tunnel Encapsulation attribute ([RFC 9012](../bgp/tunnel-encapsulation.md)). Attach tunnels to a route you add:

```rust
use ggrt::bgp::{Tunnel, TunnelEncap, TunnelEndpoint};
use std::sync::Arc;

let tunnel = Tunnel::new_ip_in_ip(TunnelEndpoint::Addr("10.0.0.10".parse()?)).with_color(10);
let attrs = PathAttrs {
    tunnel_encap: Some(Arc::new(TunnelEncap { tunnels: vec![tunnel] })),
    ..PathAttrs::local(NextHopAddr::from(next_hop))
};
bgp.add_route(prefix, attrs).await?;
```

Routes from `routes` carry the attribute as received. Each tunnel's `info()` gives the decoded parameters, or `None` for tunnel types ggrt doesn't decode, which are kept as raw bytes. `PeerConfig::tunnel_encap_accept` and `tunnel_encap_send` turn off the per-peer filters (default `false`).

## Metrics

A `telemetry` block in `Config` emits the same [metrics](metrics.md) as the daemon, on whatever runtime runs the server.

## Features

The `bgp` cargo feature is on by default. `default-features = false` builds only the shared networking code.
Add `features = ["bgp"]` to it to get BGP without ggsh and jemalloc.
