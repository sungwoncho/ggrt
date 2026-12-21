---
title: Configuration
weight: 4
linkTitle: Configuration File
---

## Configuration File

ggrt uses a custom configuration language stored in `ggrt.conf`. The default path is `/etc/ggrt/ggrt.conf`. Override with `--config`:

```bash
ggrtd --config /path/to/ggrt.conf
```

`ggrtd` runs every `service` block in the file. If you only run BGP, `ggbgpd` takes the same file and runs `service bgp` and `service krib`; other services are an error.

The daemon rewrites the file on every config change: a `ggsh` [configure mode](ggsh.md#configure-mode) commit, and gRPC calls that change config such as `AddPeer`, `DisablePeer` or `AddPolicy`. Each write keeps the file it replaced as `ggrt.conf.prev`. Both keep the mode and owner of the file they replace. If `ggrt.conf` is a symlink, the file it points to is rewritten and the link stays.

All daemons share one `ggrt.conf`, one `service` block each. A daemon rewrites only its own block and leaves the rest of the file as it is. Edit the file by hand only while the daemon is stopped: the next config change overwrites the block.

The daemon keeps your lines in their order, with their `#` comments and blank lines.

## Files and Paths

| Path | Purpose |
|---|---|
| `/etc/ggrt/ggrt.conf` | Daemon configuration. Override with `ggrtd --config <path>`. |
| `/etc/ggrt/ggrt.conf.prev` | The file as it was before the last write. |
| `/etc/ggrt/ggrt.conf.lock` | Empty. A daemon locks it while it writes `ggrt.conf`, so daemons sharing the file don't overwrite each other's changes. A write waits up to 5 seconds for the lock, then fails. |
| `/run/ggrt/<daemon>.sock` | gRPC socket when the daemon runs as root: `ggrtd.sock` or `ggbgpd.sock`. As another user it's `$XDG_RUNTIME_DIR/ggrt/<daemon>.sock`, or `/tmp/ggrt-<uid>/<daemon>.sock` without `XDG_RUNTIME_DIR`. Owner and group can use it. Override with `--grpc-socket <path>`. |
| `${XDG_STATE_HOME:-$HOME/.local/state}/ggrt/ggsh_history` | Per-user `ggsh` command history. |

## Syntax

```
# Comments start with '#' and run to end of line.
service <kind> {
  <key> <value>
  <block> <name> { ... }
}
```

- Whitespace and blank lines are insignificant; one statement per line.
- Strings containing spaces or special characters must be double-quoted: `sys-descr "ggrt edge router"`.
- A quoted string ends on the same line. There is no escape for `"`, so a value can't contain one. Control characters other than whitespace are rejected.
- Boolean settings take the literal `true` or `false`.
- Services: `service bgp { ... }` and `service krib { ... }`.

## Services

| Block | What it does | Settings |
|---|---|---|
| `service bgp` | Runs BGP | [BGP configuration](../bgp/configuration.md) |
| `service krib` | Installs the best routes in the kernel | [krib](../krib/configuration.md) |

`telemetry` goes inside `service bgp`, see [Metrics](metrics.md#configuration).
