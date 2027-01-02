---
title: Testing
weight: 2
---

How to write tests for ggrt. For the commands that run them, see
[AGENTS.md](../../AGENTS.md).

| Where | What | Runs |
|---|---|---|
| `#[cfg(test)]` modules in `src/` | unit tests | `cargo test -p <crate> --lib` |
| `ggrt/tests/` | integration tests: in-process servers over real TCP | `cargo test -p ggrt --test <file>` |
| `ggrt/tests/sh_*.rs` | ggsh end to end: real `ggbgpd` and `ggsh` subprocesses | `cargo test -p ggrt --test sh_bgp` |
| `tests/system/` | pytest: release binaries in `${CARGO_TARGET_DIR:-target}/release`, or `BGPD` / `RTD` / `GGSH` | `make systest`, `make systest-linux` |
| `tests/load/` | load tests | `make loadtest` |

## Rules

- Always add a test with a behavior change. Keep tests simple and
  table-driven. Don't split one test into many functions unless you need to.
- Don't use `sleep()` to wait for something. Use the polling helpers.
- Timeouts must be generous. CI also runs the tests on a FreeBSD VM that is
  much slower than a dev machine.
- `make test` kills a Rust test that runs for 5 minutes, and fails it.
- Use `FakePeer` when you need exact control over the FSM or want to send
  malformed bytes.

## BGP integration tests

Helpers are in `ggrt/tests/utils`: `common.rs` (servers, routes and polling),
`topo.rs` (groups of peered servers), `fake_peer.rs` (`FakePeer`) and
`raw_msg.rs` (raw message builders). Each test file starts with
`mod utils; pub use utils::*;`.

### Server setup

- `start_test_server(BgpConfig)` - one server with its gRPC client
  (`server.client`).
- `setup_two_peered_servers(PeerConfig)` - two servers, already Established.
- `setup_three_meshed_servers`, `setup_four_meshed_servers` - full mesh.
- `chain_servers([...])` - peer servers in a line: s0 - s1 - s2.
- `mesh_servers([...])` - peer servers in a full mesh.
- `setup_server_and_fake_peer()` - a server and a `FakePeer` that has
  finished the handshake.

### Polling

- `poll_until(check, msg)` - wait until `check` is true. Times out after 60s.
- `poll_until_with_timeout(check, msg, Duration)` - same, with your own
  timeout.
- `poll_while(check, Duration, msg)` - check that a condition stays true for
  the whole duration. Fails as soon as it becomes false.

```rust
// Bad
sleep(Duration::from_secs(5)).await;

// Good
poll_until(
    || async {
        let Ok(peers) = server.client.get_peers().await else {
            return false;
        };
        peers.len() == 1 && peers[0].state == BgpState::Established as i32
    },
    "Timeout waiting for peer to establish",
)
.await;
```

### Routes

- `announce_route(server, RouteParams)` - add a route over gRPC.
- `announce_and_verify_route(...)` - announce, then wait until the given
  servers have it.
- `poll_rib(&[(&server, routes)])` - wait until each server's RIB matches
  exactly.
- `poll_route_exists(server, route)` - wait for one route, ignoring others.
- `poll_route_withdrawal(&[&server])` - wait for an empty RIB.
- `build_path(PathParams { .. })` builds an expected path.
  `PathParams::from_peer(&server)` fills in the peer fields. Use
  `as_sequence(...)` and `as_set(...)` for AS_PATH segments.

### Peers

- `verify_peers(server, peers)` - returns a bool, for use in `poll_until`.
  `server.to_peer(BgpState::Established)` builds the expected peer.
- `poll_peer_state`, `poll_peer_established`, `poll_peers`.
- `poll_peer_stats(server, addr, ExpectedStats { .. })` - wait for message
  counters to reach the given values.

### Example

From `ggrt/tests/bgp_basic.rs`:

```rust
#[tokio::test]
async fn test_announce_withdraw() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    announce_and_verify_route(
        &server2,
        &[&server1],
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
        PathParams::from_peer(&server2),
    )
    .await;

    server2
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
        })
        .await
        .expect("Failed to withdraw route");

    poll_route_withdrawal(&[&server1]).await;
}
```

## FakePeer

`FakePeer` is a hand-driven BGP speaker for FSM and error tests.

- Connect to a server: `FakePeer::connect(None, &server)`. Pass
  `Some("127.0.0.2")` to bind a local IP.
- Let the server connect to it: `FakePeer::new("127.0.0.2:0", asn)`, add it as
  a peer using `peer.port()`, then `peer.accept()`.
- Handshake: `handshake_open(...)` (we connected) or
  `accept_handshake_open(...)` (server connected), then
  `handshake_keepalive()`. `connect_and_handshake(...)` does it all.
- Send: `send_open`, `send_keepalive`, `send_raw(&bytes)`. There are
  `send_open_with_*` variants for GR, LLGR and enhanced route refresh.
- Read: `read_open`, `read_keepalive`, `read_update`, `read_notification`
  (skips KEEPALIVEs).

To build malformed messages:

- `build_raw_open(asn, hold_time, router_id, RawOpenOptions { .. })` - override
  version, marker, length, type or capabilities.
- `build_raw_update`, `build_raw_message`, `build_raw_keepalive`,
  `build_raw_notification`, `build_raw_route_refresh`.
- `build_attr_bytes(flags, type_code, len, value)` and ready-made attributes
  such as `attr_origin_igp()`, `attr_as_path_empty()`, `attr_nh(ip)`.

From `ggrt/tests/bgp_errors_header.rs`:

```rust
#[tokio::test]
async fn test_invalid_marker() {
    let (_server, mut peer) = setup_server_and_fake_peer().await;

    let mut corrupted_marker = BGP_MARKER;
    corrupted_marker[0] = 0x00;

    let msg = build_raw_open(
        65002,
        300,
        u32::from(Ipv4Addr::new(2, 2, 2, 2)),
        RawOpenOptions {
            marker_override: Some(corrupted_marker),
            ..Default::default()
        },
    );
    peer.send_raw(&msg).await;

    let notif = peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::MessageHeaderError(MessageHeaderError::ConnectionNotSynchronized)
    );
}
```

## ggsh tests

`ggrt/tests/utils/sh.rs` has the `Ggrt` harness. `Ggrt::new(seed_conf)` writes
`ggrt.conf` into a temp dir, starts a real `ggbgpd` on it, and runs the real
`ggsh` binary against it. Check results with `ggrt.client` (gRPC) or by
reading `ggrt.conf` back.

Cargo builds both binaries before it runs these tests.

## System tests

`tests/system/` runs the release binaries as users do: real daemons,
configured with `ggsh`, and on Linux a real kernel. Write one when a test
needs the kernel or several daemons. Everything else goes in `ggrt/tests/`.

| Files | Needs | Topology |
|---|---|---|
| `test_linux_*.py` | root on Linux | the `topo` fixture: routers in network namespaces, joined with `topo.link()` |
| the others | nothing, they also run on FreeBSD | the `loopback_pair` fixture: two `ggbgpd` on loopback |

`topo.py` has the helpers: `Router` (start and stop a daemon, `ggsh`,
`configure`, the kernel's routes), `bgp_conf`, `peer_conf`, `poll_until` and
`poll_while`. When a test fails, pytest prints each daemon's log.

If a test depends on its addresses or routes, describe them in the docstring:

- Say what the setup is, then list the addresses or routes in a table with real
  names and values. Align the columns with spaces.
- Say who each address belongs to, e.g. `2001:db8:200::1, r1`.
- After the table, say what must happen.

```python
def test_tunnels_with_same_address(topo: Topo) -> None:
    """r1 has two tunnels with the same IPv4 address:

    r1's tunnel    r1's addresses            peer
    to-alice-gre   172.20.0.1, fd42:20::1    alice, 172.20.0.20, fd42:20::2
    to-bob-gre     172.20.0.1, fd42:30::1    bob, 172.20.0.30, fd42:30::2

    r1 sends both an IPv6 route with next-hop-self. alice must install it via
    fd42:20::1, and bob via fd42:30::1.
    """
```

Run one test, after `make systest` has built the binaries:

```bash
python3 -m pytest tests/system -k test_ggsh
sudo CARGO_TARGET_DIR="$CARGO_TARGET_DIR" python3 -m pytest tests/system -k test_multihop
```

## Fuzzing

`tests/fuzz/` holds cargo-fuzz targets, built against this checkout. Change them
with the code they call: `make lint` and `make test` build and lint them
(on the pinned toolchain, sharing `target/`, without running them), so a
change that breaks a target fails CI. They add seconds once `target/` is
warm.

| Target | Input | Checks |
|---|---|---|
| `bgp_message` | format flags, message type, body | no panic; serialize -> parse -> serialize is stable; an UPDATE keeps its routes and attributes; unicast NLRI match an independent decoder; other SAFIs never become unicast routes; no message grows past 4096 bytes |
| `bgp_diff` | same as `bgp_message`, UPDATEs | ggrt against bgpkit-parser: no session reset over an UPDATE both decoders read cleanly; same unicast routes and attributes |
| `rib` | `arbitrary` ops: peer updates, peer down | Loc-RIB against a model: paths, best path (against an RFC 4271 Section 9.1.2.2 elimination model with RFC 5004), path IDs, counts, `RouteDelta`; best path independent of arrival order without `prefer-current-path` |
| `session` | OPEN capability flags, then messages | an in-process server and a raw TCP peer: no task panics; a second peer is never reset and only gets valid UPDATEs (own AS first, no iBGP-only attributes, Partial bit on forwarded unknown attributes); no routes outlive the session |
| `rtr_message` | an RTR PDU | no panic; serialize -> parse round trip |
| `conf_parse` | ggrt.conf text | no panic; print -> parse round trip; the printed config builds when the original does |
| `tunnel_encap` | a Tunnel Encapsulation attribute value | no panic; decode -> encode gives back the input; removing invalid tunnels never adds one and the result decodes the same |

Checks are named, e.g. `[rib-order]` in the panic message.
`FUZZ_KNOWN=rib-order,foreign-safi` switches checks off while their bug is
open, so fuzzing goes on past them; `FUZZ_KNOWN=all` switches them all off,
e.g. for `cargo fuzz coverage`. Shared code (input formats, the
independent UPDATE decoder) is in `tests/fuzz/src/lib.rs`.

Run a target with nightly and cargo-fuzz:

```bash
make fuzz target=bgp_message      # cargo +nightly fuzz run, with its dictionary
cargo +nightly fuzz run --fuzz-dir tests/fuzz rib tests/fuzz/artifacts/rib/crash-...   # reproduce a crash
```

When you add code that parses peer input or changes RIB or session
behavior, extend a target or add one, with a check for what must hold.
