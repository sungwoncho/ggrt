---
title: gRPC API
weight: 6
---

The daemon has a gRPC API to manage it from your own programs, in any language with gRPC support. `ggsh` uses the same API.

| Service | Proto file | What it does | Served |
|---|---|---|---|
| `ggrt.bgp.BgpService` | [`bgp.proto`](../../proto/bgp.proto) | Peers, routes, policy, RPKI, BMP and `service bgp` | If `ggrt.conf` has a `service bgp` block |
| `ggrt.krib.KribService` | [`krib.proto`](../../proto/krib.proto) | Kernel routes, next hops and `service krib` | Always |

Every call is documented in [BGP gRPC API](../bgp/grpc.md) and [krib gRPC API](../krib/grpc.md). Both proto files import [`config.proto`](../../proto/config.proto).

## Connect

The API is served on a local socket, without TLS or a password: whoever can open the socket can change the config. The daemon's user and group can. As root the socket is `/run/ggrt/ggrtd.sock` or `/run/ggrt/ggbgpd.sock`, see [Files and Paths](configuration.md#files-and-paths) for other users.

gRPC for Python and Ruby sends the socket's path as the server name, e.g. `%2Frun%2Fggrt%2Fggrtd.sock`. The daemon can't parse a name with a `%`, so every call fails with `INTERNAL` and `RST_STREAM`. Set the channel option `grpc.default_authority` to `localhost`, as the examples do.

To manage a remote router, forward its socket over SSH:

```bash
ssh -N -L /tmp/router1.sock:/run/ggrt/ggrtd.sock router1
```

## Generate a client

For Python, in a checkout of the ggrt repository:

```bash
pip install grpcio-tools
python -m grpc_tools.protoc -I proto --python_out=. --grpc_python_out=. bgp.proto krib.proto config.proto
```

[BGP gRPC API](../bgp/grpc.md) and [krib gRPC API](../krib/grpc.md) start with an example that uses it.

## Change the config

BGP calls that change config, such as `AddPeer` or `AddPolicy`, are saved to `ggrt.conf`. To change many settings at once, replace the whole `service` block with `GetConfig` and `ApplyConfig`. Both services have these two calls, each for its own block.

1. `GetConfig` returns the running block as text, and its hash.
2. Edit the text.
3. `ApplyConfig` replaces the block. Send the hash as `expected_hash`: if someone else changed the config since step 1, the call fails with `ABORTED` and changes nothing.

With the `bgp` client from the [BGP example](../bgp/grpc.md#example):

```python
import config_pb2

chunks = list(bgp.GetConfig(config_pb2.GetConfigRequest()))
text = "".join(chunk.text for chunk in chunks)
text = text.replace("remote-as 65001", "remote-as 65002")

change = config_pb2.ApplyConfigRequest(expected_hash=chunks[0].hash, text=text)
print(bgp.ApplyConfig(iter([change])).hash)
```

### GetConfig

Returns a stream of `ConfigChunk`. Join the `text` of all chunks to get the block.

| Field | Type | Description |
|---|---|---|
| `hash` | string | Hash of the whole block. Only in the first chunk |
| `text` | string | The next part of the block. Empty if there is no block |

### ApplyConfig

Takes a stream of `ApplyConfigRequest`, so you can split a large config over several messages. Keep each under 4 MiB.

| Field | Type | Description |
|---|---|---|
| `expected_hash` | string, optional | Send it in the first message. Without it, the block is replaced whatever it is now |
| `text` | string | The next part of the new block, `service bgp { ... }` or `service krib { ... }` |
| `check_only` | bool | Check the config and change nothing |

Returns `hash`, the hash of the running config.

| Error | When |
|---|---|
| `ABORTED` | The running config doesn't have `expected_hash` |
| `INVALID_ARGUMENT` | The text is not a valid config, or changes a setting that needs a restart |
| `INTERNAL` | `ggrt.conf` can't be written |

## Errors

A call fails in one of two ways, so check both:

- With a gRPC status, for example `INVALID_ARGUMENT` for an address that can't be parsed.
- With the status `OK`, but `success: false` and the reason in `message`. Only responses with a `success` field do this. For example, `AddPeer` does for a peer that already exists.

Any call can fail with `UNAVAILABLE` while the daemon stops.
