---
title: Installation
weight: 2
sidebar:
  top: true
---

ggrt runs on Linux and FreeBSD. On FreeBSD it can't install routes in the kernel yet, so leave `service krib` out of `ggrt.conf` there.

To just try ggrt, see [Getting Started](getting-started.md).

## Install the binaries

Pick the file for your platform:

| Platform | File |
|---|---|
| Linux x86_64 | `ggrt-x86_64-linux.tar.gz` |
| Linux arm64 | `ggrt-aarch64-linux.tar.gz` |
| Linux armv7 | `ggrt-armv7-linux.tar.gz` |
| Linux i686 | `ggrt-i686-linux.tar.gz` |
| FreeBSD x86_64 | `ggrt-x86_64-freebsd.tar.gz` |

Download the latest release and install it:

```bash
curl -L https://github.com/ggrtdev/ggrt/releases/latest/download/ggrt-x86_64-linux.tar.gz | tar xz --strip-components=1
sudo install ggrtd ggbgpd ggsh /usr/local/bin/
```

The Linux binaries are static, so they run on any distribution. Older versions are on the [releases page](https://github.com/ggrtdev/ggrt/releases).

## Write a config

`ggrtd` reads `/etc/ggrt/ggrt.conf`. Start with your AS number and router ID, and add the rest later with ggsh:

```bash
sudo mkdir -p /etc/ggrt
sudo tee /etc/ggrt/ggrt.conf <<'EOT'
service bgp {
  asn 65001
  router-id 192.0.2.1
}

service krib {
}
EOT
```

Leave out `service krib` if this router only exchanges routes and doesn't forward traffic, like a route reflector.

## Start at boot

With systemd, write `/etc/systemd/system/ggrtd.service`:

```ini
[Unit]
Description=ggrt routing daemon
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/bin/ggrtd
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Start it, and check that it runs:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ggrtd
sudo ggsh show bgp summary
```

- If the daemon can't start, for example because its `listen-addr` comes from DHCP and isn't there yet, systemd tries again every 5 seconds until it can. Without `RestartSec=5`, systemd tries again after 0.1 seconds and gives up after 5 tries.
- The daemon runs as root, to listen on port 179 and to change the kernel's routes. Only root can use its socket, so ggsh needs `sudo`.
- `ggrtd` is the only daemon you need. If you only want BGP, you can run `ggbgpd` instead, with the same `ggrt.conf`. Don't run both.
- Logs are JSON, one message per line: `journalctl -u ggrtd`. Set how much is logged with [`log-level`](../bgp/configuration.md#server-settings).
- If logs can't be written, for example because the disk is full, those log lines are lost and the daemon keeps routing.

Next, [add a peer](../bgp/configuration.md#peer-block).

## Docker

| Image | Runs |
|---|---|
| `ggrtdev/ggrt` | `ggrtd`. Use this one if you're not sure. |
| `ggrtdev/ggbgpd` | `ggbgpd`, only BGP |

Both have ggsh. `latest` is the latest release, `nightly` is built from master, and each release has its own tag. To run a router with the host's network:

```bash
docker run -d --name ggrt --restart unless-stopped \
  --network host --cap-add NET_ADMIN \
  -v /etc/ggrt:/etc/ggrt \
  ggrtdev/ggrt
docker exec ggrt ggsh show bgp summary
```

- `--network host` and `NET_ADMIN` let it change the host's routes.
- Mount the directory, not just `ggrt.conf`: the daemon replaces the file when the config changes, and keeps the old one next to it.

## Upgrade

Install the new binaries as above, then restart the daemon:

```bash
sudo systemctl restart ggrtd
```

Traffic keeps flowing during the restart:

- Our routes stay in the kernel, unless `retain-fib` is `false`.
- Peers with [graceful restart](../bgp/graceful-restart.md) keep the routes they have from us. Other peers drop them until the session is back.

## Build from source

You need Rust, a C toolchain and `git`. See [Development Setup](../contributing/setup.md).

```bash
git clone https://github.com/ggrtdev/ggrt
cd ggrt
make
```

The binaries are in `target/release`.
