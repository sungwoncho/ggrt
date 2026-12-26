"""Routers for system tests: release binaries, on loopback or in network
namespaces."""

import json
import os
import re
import signal
import socket
import subprocess
import time
from collections.abc import Callable, Iterable, Sequence
from itertools import count
from pathlib import Path
from typing import IO, Any

PROJECT_DIR = Path(__file__).resolve().parents[2]
# Same dir cargo builds into, so a CARGO_TARGET_DIR outside the repo works.
RELEASE_DIR = Path(os.environ.get("CARGO_TARGET_DIR") or PROJECT_DIR / "target") / "release"
BINS = {
    "ggbgpd": os.environ.get("BGPD") or str(RELEASE_DIR / "ggbgpd"),
    "ggrtd": os.environ.get("RTD") or str(RELEASE_DIR / "ggrtd"),
    "ggsh": os.environ.get("GGSH") or str(RELEASE_DIR / "ggsh"),
}

BGP_PORT = 13179
# The kernel's protocol number for our routes.
OUR_PROTO = "210"


def poll_until(check: Callable[[], object], desc: str, timeout: float = 30) -> None:
    """Wait until `check` is true. A failed command counts as false."""
    deadline = time.monotonic() + timeout
    error: subprocess.CalledProcessError | None = None
    while time.monotonic() < deadline:
        try:
            if check():
                return
            error = None
        except subprocess.CalledProcessError as err:
            error = err
        time.sleep(0.2)
    detail = f": {error}\n{error.stderr}" if error else ""
    raise AssertionError(f"timed out: {desc}{detail}")


def poll_while(check: Callable[[], object], desc: str, duration: float) -> None:
    """Check that `check` stays true for `duration` seconds."""
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        assert check(), desc
        time.sleep(0.2)


def free_port(*addrs: str) -> int:
    """A TCP port that is free on all of `addrs`."""
    for _ in range(100):
        socks = [socket.socket() for _ in addrs]
        try:
            port = 0
            for sock, addr in zip(socks, addrs):
                sock.bind((addr, port))
                port = sock.getsockname()[1]
            return port
        except OSError:
            continue
        finally:
            for sock in socks:
                sock.close()
    raise RuntimeError(f"no free port on {addrs}")


def block(header: str, *lines: str) -> str:
    return "\n".join([header + " {", *lines, "}"])


def bgp_conf(
    router_id: str, *lines: str, asn: int = 65001, listen: str = f"0.0.0.0:{BGP_PORT}"
) -> str:
    return block(
        "service bgp",
        f"asn {asn}",
        f"router-id {router_id}",
        f"listen-addr {listen}",
        *lines,
    )


def peer_conf(
    name: str, addr: str, *lines: str, remote_as: int = 65001, port: int = BGP_PORT
) -> str:
    return block(
        f"peer {name}", f"addr {addr}", f"remote-as {remote_as}", f"port {port}", *lines
    )


class Router:
    """A daemon and its ggsh, in network namespace `netns` if it has one."""

    def __init__(self, name: str, tmp_path: Path, netns: str | None = None) -> None:
        self.name = name
        self.netns = netns
        self.conf_path = tmp_path / f"{name}.conf"
        self.sock_path = tmp_path / f"{name}.sock"
        self.log_path = tmp_path / f"{name}.log"
        self.proc: subprocess.Popen[str] | None = None

    def _args(self, args: Iterable[str | Path]) -> list[str]:
        prefix = ["ip", "netns", "exec", self.netns] if self.netns else []
        return prefix + [str(arg) for arg in args]

    def run(
        self, *args: str, stdin: str = "", check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            self._args(args),
            input=stdin,
            check=check,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def popen(
        self, *args: str | Path, stdout: IO[str] | int, stderr: IO[str] | None = None
    ) -> subprocess.Popen[str]:
        return subprocess.Popen(self._args(args), stdout=stdout, stderr=stderr, text=True)

    # Daemon

    def start(self, daemon: str, conf: str | None = None) -> None:
        """Start `daemon` and wait for its gRPC. Without `conf`, it gets the
        config file of the last start."""
        assert self.proc is None, f"{self.name} is already running"
        if conf is not None:
            self.conf_path.write_text(conf + "\n")
        with self.log_path.open("a") as log:
            self.proc = self.popen(
                BINS[daemon],
                "--config",
                self.conf_path,
                "--grpc-socket",
                self.sock_path,
                stdout=log,
                stderr=log,
            )
        poll_until(self._ready, f"{self.name}: {daemon} did not start")

    def _ready(self) -> str:
        assert self.proc is not None
        code = self.proc.poll()
        assert code is None, f"{self.name} exited with {code}"
        return self.ggsh("show bgp summary")

    def stop(self, sig: signal.Signals = signal.SIGTERM) -> None:
        if self.proc is None:
            return
        proc, self.proc = self.proc, None
        proc.send_signal(sig)
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise

    # ggsh

    def run_ggsh(self, cmd: str = "", stdin: str = "") -> subprocess.CompletedProcess[str]:
        """Run ggsh with `cmd` as its arguments, or with commands on stdin."""
        return self.run(
            BINS["ggsh"], "--bgp-addr", f"unix:{self.sock_path}", *cmd.split(),
            stdin=stdin, check=False,
        )

    def ggsh(self, cmd: str = "", stdin: str = "") -> str:
        """Like `run_ggsh`, but it must succeed. Returns stdout."""
        result = self.run_ggsh(cmd, stdin)
        result.check_returncode()
        return result.stdout

    def configure(self, service: str, *lines: str) -> None:
        """Commit `lines` inside the block of `service`."""
        cmds = ["configure", f"service {service}", *lines, "commit", "exit", "exit"]
        self.ggsh(stdin="\n".join(cmds) + "\n")

    def is_established(self) -> bool:
        return "Established" in self.ggsh("show bgp summary")

    def has_bgp_route(self, prefix: str) -> bool:
        return prefix in self.ggsh("show bgp routes")

    def krib_shows(self, cmd: str, pattern: str) -> bool:
        """Whether a line of `show krib <cmd>` matches `pattern`."""
        return bool(re.search(pattern, self.ggsh(f"show krib {cmd}"), re.MULTILINE))

    # Kernel

    def ip(self, cmd: str) -> str:
        return self.run("ip", *cmd.split()).stdout

    def ip_json(self, cmd: str) -> list[dict[str, Any]]:
        objects: list[dict[str, Any]] = json.loads(self.ip(f"-j {cmd}") or "[]")
        return objects

    def link_local(self, iface: str) -> str | None:
        """The usable link-local address of `iface`, if it has one."""
        for link in self.ip_json(f"-6 addr show dev {iface} scope link"):
            for addr in link.get("addr_info", []):
                if not addr.get("tentative"):
                    return str(addr["local"])
        return None

    def our_routes(self, family: int = 4) -> list[dict[str, Any]]:
        return self.ip_json(f"-{family} route show proto {OUR_PROTO}")

    def has_our_route(
        self,
        prefix: str,
        via: str,
        iface: str,
        metric: int | None = None,
        onlink: bool = False,
    ) -> bool:
        """Whether the kernel has our route to `prefix` with this next hop."""
        for route in self.our_routes(6 if ":" in prefix else 4):
            if route["dst"] != prefix or metric not in (None, route.get("metric")):
                continue
            # An IPv6 route lists its next hops, an IPv4 route with one next
            # hop has it inline.
            for nh in route.get("nexthops", [route]):
                # An IPv6 gateway of an IPv4 route is in "via".
                gateway = nh.get("gateway") or nh.get("via", {}).get("host")
                if (
                    gateway == via
                    and nh["dev"] == iface
                    and (not onlink or "onlink" in nh["flags"])
                ):
                    return True
        return False


def netns_name(router_name: str) -> str:
    # The pid keeps test runs of several checkouts apart.
    return f"ggrt-{os.getpid()}-{router_name}"


class Topo:
    """Routers in network namespaces, joined by veth links."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.routers: list[Router] = []
        self.ifindexes = count(100)

    def router(self, name: str) -> Router:
        netns = netns_name(name)
        subprocess.run(["ip", "netns", "add", netns], check=True)
        router = Router(name, self.tmp_path, netns)
        self.routers.append(router)
        router.ip("link set lo up")
        return router

    def link(
        self,
        left: Router,
        right: Router,
        left_addrs: Sequence[str] = (),
        right_addrs: Sequence[str] = (),
    ) -> None:
        """Link two routers. Each one's interface is `to-<other>`. An
        interface with a link-local address in its list gets no other one."""
        ends = [
            (left, f"to-{right.name}", left_addrs),
            (right, f"to-{left.name}", right_addrs),
        ]
        # If both ends have the same index, the kernel reports link up as much as
        # a second late.
        ifindex = str(next(self.ifindexes))
        subprocess.run(
            ["ip", "link", "add", ends[0][1], "index", ifindex,
             "netns", netns_name(left.name), "type", "veth",
             "peer", "name", ends[1][1], "netns", netns_name(right.name)],
            check=True,
        )
        for router, iface, addrs in ends:
            if any(addr.startswith("fe80:") for addr in addrs):
                router.ip(f"link set {iface} addrgenmode none")
            for addr in addrs:
                nodad = "nodad" if ":" in addr else ""
                router.ip(f"addr add {addr} dev {iface} {nodad}")
        for router, iface, _ in ends:
            router.ip(f"link set {iface} up")

    def close(self) -> None:
        close_routers(self.routers)
        for router in self.routers:
            subprocess.run(["ip", "netns", "del", netns_name(router.name)], check=False)


def close_routers(routers: Iterable[Router]) -> None:
    """Kill the daemons and print their logs, which pytest shows for a failed
    test."""
    for router in routers:
        router.stop(signal.SIGKILL)
        if router.log_path.exists():
            print(f"--- {router.name} log ---")
            print(router.log_path.read_text())
