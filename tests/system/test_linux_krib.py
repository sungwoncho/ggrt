"""krib's routes in a real kernel. Needs root on Linux."""

import signal
import subprocess
from typing import Any

import pytest

from topo import (
    BGP_PORT, OUR_PROTO, LinkEnd, Router, Topo, bgp_conf, block, peer_conf, poll_until, poll_while,
)

PREFIX = "10.99.0.0/24"
PREFIX_V6 = "2001:db8:99::/48"


def linked_pair(topo: Topo) -> tuple[Router, Router]:
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.add_link(r1, r2)
    return r1, r2


@pytest.mark.parametrize(
    "daemon, metric, krib_lines", [("ggrtd", 20, []), ("ggbgpd", 30, ["metric 30"])]
)
def test_install(topo: Topo, daemon: str, metric: int, krib_lines: list[str]) -> None:
    """r2 installs the route from r1, and keeps it right when other programs,
    link changes and restarts get in the way."""
    r1, r2 = linked_pair(topo)
    r1_conf = bgp_conf(
        "1.1.1.1",
        f"originate {PREFIX} nexthop 192.168.1.1",
        peer_conf("r2", r2.addr, "next-hop-self true"),
    )
    r2_conf = block("service krib", *krib_lines) + "\n" + bgp_conf(
        "2.2.2.2",
        block("telemetry", "prometheus {}"),
        peer_conf("r1", r1.addr),
    )

    def installed() -> bool:
        return r2.has_our_route(PREFIX, r1.addr, r2.iface, metric)

    def dsts(family: int, proto: str) -> list[str]:
        return [route["dst"] for route in r2.ip_json(f"-{family} route show proto {proto}")]

    def our_nhs() -> list[dict[str, Any]]:
        return r2.ip_json(f"nexthop show proto {OUR_PROTO}")

    def metrics_exported() -> bool:
        out = r2.run("curl", "-s", "http://127.0.0.1:9273/metrics").stdout
        return "bgpgg_krib_routes_installed 1" in out.splitlines()

    # Leftovers from a crash, and routes and next hops that aren't ours.
    r2.ip(f"route add 10.98.0.0/24 via {r1.addr} proto {OUR_PROTO} metric 7")
    r2.ip(f"-6 route add 2001:db8:98::/48 dev {r2.iface} proto {OUR_PROTO}")
    r2.ip(f"route add 10.97.0.0/24 via {r1.addr} proto static")
    r2.ip(f"nexthop add id 210000500 via {r1.addr} dev {r2.iface} proto {OUR_PROTO}")
    r2.ip(f"nexthop add id 210000000 via {r1.addr} dev {r2.iface} proto static")

    r2.start(daemon, r2_conf)
    r1.start("ggrtd", r1_conf)
    poll_until(installed, "route not installed")
    poll_until(metrics_exported, "krib metrics not exported")

    assert dsts(4, OUR_PROTO) == [PREFIX], "leftover IPv4 route not deleted"
    assert dsts(6, OUR_PROTO) == [], "leftover IPv6 route not deleted"
    assert dsts(4, "static") == ["10.97.0.0/24"], "static route deleted"
    nhs = {nh["id"]: nh for nh in r2.ip_json("nexthop show")}
    assert 210000500 not in nhs, "leftover next hop not deleted"
    assert nhs[210000000]["protocol"] == "static", "next hop of another program replaced"

    r2.ip(f"route del {PREFIX} proto {OUR_PROTO} metric {metric}")
    poll_until(installed, "route not installed again after someone deleted it")

    # On link down the kernel deletes our route without a route message.
    r2.ip(f"link set {r2.iface} down")
    poll_until(lambda: not r2.our_routes(), "route not deleted on link down")
    r2.ip(f"link set {r2.iface} up")
    poll_until(installed, "route not installed again after link up")

    # Down and up at once: the interface looks the same when krib reads it.
    for _ in range(20):
        r2.run("ip", "-batch", "-", stdin=f"link set {r2.iface} down\nlink set {r2.iface} up\n")
        poll_until(installed, "route lost after a fast link bounce")

    # Deleting the neighbor deletes its group, so the flush misses that one
    # and fails.
    r2.run("ip", "nexthop", "flush", "proto", OUR_PROTO, check=False)
    poll_until(installed, "route not installed again after its next hop was deleted")

    r1.stop()
    poll_until(lambda: not r2.our_routes(), "route not removed after peer down")
    poll_until(lambda: not our_nhs(), "next hops not removed after peer down")
    r1.start("ggrtd")
    poll_until(installed, "route not installed after peer up")

    # After a crash our routes stay, until r1 has sent its routes again. It
    # doesn't send 10.96.0.0/24.
    r2.stop(signal.SIGKILL)
    r2.ip(f"route add 10.96.0.0/24 via {r1.addr} proto {OUR_PROTO} metric {metric}")
    monitor_path = topo.tmp_path / "monitor"
    with monitor_path.open("w") as out:
        monitor = r2.popen("ip", "monitor", "route", stdout=out)
    try:
        r2.start(daemon)
        poll_until(
            lambda: "Deleted 10.96.0.0/24" in monitor_path.read_text(),
            "stale route not deleted",
            60,
        )
    finally:
        monitor.kill()
        monitor.wait()
    assert installed(), "route deleted after a crash"
    assert PREFIX not in monitor_path.read_text(), "route written again after a crash"

    r2.stop()
    assert installed(), "route deleted on shutdown"

    r2.start(daemon)
    poll_until(metrics_exported, "route not taken over after a restart")
    r2.configure("krib", "retain-fib false")
    r2.stop()
    poll_until(lambda: not r2.our_routes(), "route not removed with retain-fib false")
    poll_until(lambda: not our_nhs(), "next hops not removed with retain-fib false")


def test_link_local_next_hop(topo: Topo) -> None:
    """r1 has next-hop-self and only a link-local address, so it sends both
    routes with next hop fe80::1, the IPv4 one as an extended next hop
    (RFC 8950). r2 installs them through the session's interface."""
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.add_link(r1, r2, link_local_only=True)

    listen = f"[::]:{BGP_PORT}"
    peer_lines = [
        "extended-next-hop true",
        "idle-hold-time-secs 1",
        block("family ipv4 unicast"),
        block("family ipv6 unicast"),
    ]
    r2.start("ggrtd", "service krib {}\n" + bgp_conf(
        "2.2.2.2", peer_conf("r1", f"{r1.addr}%{r2.iface}", *peer_lines), listen=listen,
    ))
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        f"originate {PREFIX_V6} nexthop 2001:db8:ffff::1",
        f"originate {PREFIX} nexthop 192.168.1.1",
        peer_conf("r2", f"{r2.addr}%{r1.iface}", "next-hop-self true", *peer_lines),
        listen=listen,
    ))
    for prefix in [PREFIX_V6, PREFIX]:
        poll_until(
            lambda: r2.has_our_route(prefix, r1.addr, r2.iface), f"{prefix} not installed"
        )

    # The kernel tells route listeners about our own writes, even an IPv6
    # replace that changes nothing. We ignore those, so we write each route
    # once.
    monitor = r2.popen("ip", "monitor", "route", stdout=subprocess.PIPE)
    try:
        monitor.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        monitor.kill()
    writes = monitor.communicate()[0]
    assert PREFIX not in writes and PREFIX_V6 not in writes, "routes written again"

    # Rename r2's interface. The routes must come back.
    r2.ip(f"link set {r2.iface} down")
    r2.ip(f"link set {r2.iface} name renamed")
    r2.ip("link set renamed up")
    poll_until(
        lambda: r2.has_our_route(PREFIX_V6, r1.addr, "renamed"),
        "route not installed via the renamed interface",
    )

    # Delete the link and create it again. The routes must come back.
    r2.ip("link del renamed")
    topo.add_link(r1, r2, link_local_only=True)
    for prefix in [PREFIX_V6, PREFIX]:
        poll_until(
            lambda: r2.has_our_route(prefix, r1.addr, r2.iface),
            f"{prefix} not installed via the interface created again",
            60,
        )


def test_tunnel_deleted(topo: Topo) -> None:
    """r1 has two tunnels with the same IPv4 address:

    r1's tunnel     r1's addresses         peer
    to-alice-gre    172.20.0.1, fe80::1    alice, runs no BGP
    to-bob-gre      172.20.0.1, fe80::1    bob, 172.20.0.30, fe80::30

    bob sends r1 a route with next hop fe80::30. When to-bob-gre is deleted, r1 must
    reset the session and drop the route. It must not move the route to alice's
    tunnel. When to-bob-gre is created again, the route must come back.
    """
    r1, alice, bob = topo.router("r1"), topo.router("alice"), topo.router("bob")
    topo.add_link(r1, alice)
    topo.add_link(r1, bob)
    r1_to_alice, r1_to_bob = r1.links

    def add_tunnel(peer: Router, r1_end: LinkEnd) -> None:
        tunnel = f"to-{peer.name}-gre"
        r1.ip(f"link add {tunnel} type gre local {r1_end.addr} remote {peer.addr}")
        r1.ip(f"link set {tunnel} addrgenmode none")
        r1.ip(f"addr add 172.20.0.1/32 dev {tunnel}")
        r1.ip(f"addr add fe80::1/64 dev {tunnel} nodad")
        r1.ip(f"link set {tunnel} up")

    add_tunnel(alice, r1_to_alice)
    add_tunnel(bob, r1_to_bob)
    r1.ip("route add 172.20.0.30/32 dev to-bob-gre")

    bob.ip(f"link add to-r1-gre type gre local {bob.addr} remote {r1_to_bob.addr}")
    bob.ip("link set to-r1-gre addrgenmode none")
    bob.ip("addr add 172.20.0.30/32 peer 172.20.0.1/32 dev to-r1-gre")
    bob.ip("addr add fe80::30/64 dev to-r1-gre nodad")
    bob.ip("link set to-r1-gre up")

    family_conf = block("family ipv6 unicast")
    r1.start("ggrtd", "service krib {}\n" + bgp_conf(
        "1.1.1.1",
        peer_conf(
            "bob", "172.20.0.30", "local-addr 172.20.0.1", "idle-hold-time-secs 1", family_conf,
        ),
    ))
    bob.start("ggrtd", bgp_conf(
        "2.2.2.2",
        f"originate {PREFIX_V6} nexthop fe80::30",
        peer_conf("r1", "172.20.0.1", family_conf),
    ))

    def installed() -> bool:
        return r1.has_our_route(PREFIX_V6, "fe80::30", "to-bob-gre")

    def dropped() -> bool:
        return not r1.is_established() and not r1.has_bgp_route(PREFIX_V6) and not r1.our_routes(6)

    poll_until(installed, "route not installed")

    r1.ip("link del to-bob-gre")
    poll_until(dropped, "session or route kept without the tunnel")
    poll_while(dropped, "session or route came back without the tunnel", 2)

    add_tunnel(bob, r1_to_bob)
    r1.ip("route add 172.20.0.30/32 dev to-bob-gre")
    poll_until(installed, "route not installed via the tunnel created again", 60)


def test_labelled_address(topo: Topo) -> None:
    """r1 and r2 have a session over one link. r1's address has a label, which
    isn't an interface of its own:

    router    interface    address       label
    r1        to-r2        10.200.0.1    to-r2:1
    r2        to-r1        10.200.0.2    none

    The kernel lists r1's address under its label, with the index of to-r2:

    name       index    address
    to-r2      100      none
    to-r2:1    100      10.200.0.1

    If r1's krib mistakes to-r2:1 for a second interface, r1's BGP looks up index
    100, finds to-r2 without 10.200.0.1, and resets the session. BGP only checks
    this when an interface changes, so the session comes up first.

    The test adds a dummy interface, other, only to make BGP check. The session
    doesn't use it. r1 must still find 10.200.0.1 on to-r2 and keep the session.
    When 10.200.0.1 is removed, r1 must reset the session.
    """
    r1, r2 = linked_pair(topo)
    r1.ip(f"addr del {r1.addr}/24 dev {r1.iface}")
    r1.ip(f"addr add {r1.addr}/24 dev {r1.iface} label {r1.iface}:1")
    r1.start("ggrtd", "service krib {}\n" + bgp_conf("1.1.1.1", peer_conf("r2", r2.addr)))
    r2.start("ggrtd", bgp_conf(
        "2.2.2.2",
        f"originate {PREFIX} nexthop {r2.addr}",
        peer_conf("r1", r1.addr),
    ))

    def installed() -> bool:
        return r1.is_established() and r1.has_our_route(PREFIX, r2.addr, r1.iface)

    poll_until(installed, "route not installed")
    r1.ip("link add other type dummy")
    poll_while(installed, "session or route lost when an unrelated interface was added", 3)

    r1.ip(f"addr del {r1.addr}/24 dev {r1.iface}")
    poll_until(lambda: not r1.is_established(), "session kept without its address")


def test_recursive_next_hop(topo: Topo) -> None:
    """r1 sends an iBGP route whose next hop is not on the link. r2 installs
    it only once a route other than the default reaches the next hop, and
    follows that route as it changes."""
    r1, r2 = linked_pair(topo)
    r2.ip(f"route add default via {r1.addr}")
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        f"originate {PREFIX} nexthop 10.255.0.1",
        peer_conf("r2", r2.addr),
    ))
    r2.start("ggrtd", "service krib {}\n" + bgp_conf(
        "2.2.2.2", peer_conf("r1", r1.addr),
    ))

    def unused() -> bool:
        return not r2.our_routes() and not r2.has_bgp_route(PREFIX)

    def poll_installed(gateway: str, onlink: bool = False) -> None:
        poll_until(
            lambda: r2.has_our_route(PREFIX, gateway, r2.iface, onlink=onlink),
            f"route not installed via {gateway}",
        )

    poll_until(
        lambda: PREFIX in r2.ggsh(f"show bgp peers {r1.addr} in"), "route not received"
    )
    poll_while(unused, "used through the default route", 5)
    poll_until(
        lambda: r2.krib_shows("nexthops", r"^10\.255\.0\.1 +recursive .*unreachable"),
        "next hop not shown as unreachable",
    )

    r2.ip("route add 10.255.0.0/16 via 10.200.0.3")
    poll_installed("10.200.0.3")
    poll_until(
        lambda: r2.krib_shows(
            f"routes {PREFIX}",
            rf"^10\.99\.0\.0/24 +bgp +20 +10\.255\.0\.1 +10\.200\.0\.3 +{r2.iface} +installed",
        ),
        "route not shown as installed",
    )
    poll_until(
        lambda: r2.krib_shows(
            "nexthops", r"^10\.255\.0\.1 +recursive +10\.255\.0\.0/16 .* reachable"
        ),
        "next hop not shown as reachable",
    )

    # A more specific route to the next hop wins.
    r2.ip("route add 10.255.0.1/32 via 10.200.0.4")
    poll_installed("10.200.0.4")

    r2.ip("route del 10.255.0.1/32")
    r2.ip("route del 10.255.0.0/16")
    poll_until(unused, "route still used without a route to its next hop")

    # The route to the next hop comes from BGP itself.
    r1.configure("bgp", "originate 10.255.0.0/16 nexthop 10.200.0.5")
    poll_installed("10.200.0.5")

    # The same subnet on a second interface, without carrier.
    r2.ip("link add nocarrier0 type veth peer name nocarrier1")
    r2.ip("addr add 10.200.0.6/24 dev nocarrier0")
    r2.ip("link set nocarrier0 up")
    poll_while(
        lambda: r2.has_our_route(PREFIX, "10.200.0.5", r2.iface),
        "lost to an interface without carrier",
        5,
    )

    r2.ip(f"route add 10.255.0.1/32 via 198.51.100.1 dev {r2.iface} onlink")
    poll_installed("198.51.100.1", onlink=True)


def test_dead_ecmp_gateway(topo: Topo) -> None:
    """r2 reaches the next hop of r1's iBGP routes, 10.255.0.1, by an ECMP route:

    gateway           r2's address
    10.200.0.1, r1    10.200.0.2
    10.200.1.1, r3    10.200.1.2

    When r2 loses 10.200.1.2, its link to r3 stays up, but the kernel marks
    the gateway 10.200.1.1 dead and refuses routes through it. r2 must move its
    route to r1 alone, and install a new route the same way. Once 10.200.1.2 is
    back, r2 must use both gateways again.
    """
    r1, r2 = linked_pair(topo)
    r3 = topo.router("r3")
    topo.add_link(r3, r2)
    to_r3 = r2.links[1]
    r2.ip(
        f"route add 10.255.0.1/32 nexthop via {r1.addr} dev {r2.iface}"
        f" nexthop via {r3.addr} dev {to_r3.iface}"
    )
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        f"originate {PREFIX} nexthop 10.255.0.1",
        peer_conf("r2", r2.addr),
    ))
    r2.start("ggrtd", "service krib {}\n" + bgp_conf(
        "2.2.2.2", peer_conf("r1", r1.addr),
    ))

    def installed(prefix: str, via_r3: bool) -> bool:
        """Whether r2 has the route via r1, and via r3 only if `via_r3`."""
        return (
            r2.has_our_route(prefix, r1.addr, r2.iface)
            and r2.has_our_route(prefix, r3.addr, to_r3.iface) == via_r3
        )

    poll_until(lambda: installed(PREFIX, via_r3=True), "route not installed via both gateways")
    r2.ip(f"addr del {to_r3.addr}/24 dev {to_r3.iface}")
    poll_until(lambda: installed(PREFIX, via_r3=False), "route not moved off the dead gateway")
    r1.configure("bgp", "originate 10.98.0.0/24 nexthop 10.255.0.1")
    poll_until(
        lambda: installed("10.98.0.0/24", via_r3=False),
        "new route not installed via the live gateway",
    )
    r2.ip(f"addr add {to_r3.addr}/24 dev {to_r3.iface}")
    for prefix in [PREFIX, "10.98.0.0/24"]:
        poll_until(
            lambda: installed(prefix, via_r3=True), f"{prefix} not back on both gateways"
        )


def test_ipv6_off_on_link(topo: Topo) -> None:
    """r1 sends r2 two iBGP routes. r2 has static routes to their next hops, via
    r1, 2001:db8:200::1, and r3, 2001:db8:201::1:

    route               next hop            r2's static route to it
    2001:db8:98::/48    2001:db8:255::1     via r1 and r3
    2001:db8:99::/48    2001:db8:255::2     via r3

    When IPv6 is turned off on r2's link to r3, the link stays up, but the kernel
    marks the gateway r3 dead in the first static route and deletes the second,
    both without a message. r2 must move the first BGP route to r1 alone and delete
    the second. Once IPv6 is back, the first must use both gateways again.
    """
    r1, r2 = linked_pair(topo)
    r3 = topo.router("r3")
    topo.add_link(r3, r2)
    to_r3 = r2.links[1]
    # Otherwise the kernel tells us about the route it deletes.
    r2.run("sysctl", "-w", "net.ipv6.route.skip_notify_on_dev_down=1")
    r2.ip(
        f"-6 route add 2001:db8:255::1/128 nexthop via {r1.addr_v6} dev {r2.iface}"
        f" nexthop via {r3.addr_v6} dev {to_r3.iface}"
    )
    r2.ip(f"-6 route add 2001:db8:255::2/128 via {r3.addr_v6} dev {to_r3.iface}")
    family = block("family ipv6 unicast")
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        "originate 2001:db8:98::/48 nexthop 2001:db8:255::1",
        f"originate {PREFIX_V6} nexthop 2001:db8:255::2",
        peer_conf("r2", r2.addr, family),
    ))
    r2.start("ggrtd", "service krib {}\n" + bgp_conf(
        "2.2.2.2", peer_conf("r1", r1.addr, family),
    ))

    def installed(prefix: str, via_r1: bool, via_r3: bool) -> bool:
        return (
            r2.has_our_route(prefix, r1.addr_v6, r2.iface) == via_r1
            and r2.has_our_route(prefix, r3.addr_v6, to_r3.iface) == via_r3
        )

    poll_until(
        lambda: installed("2001:db8:98::/48", via_r1=True, via_r3=True)
        and installed(PREFIX_V6, via_r1=False, via_r3=True),
        "routes not installed",
    )
    disable_ipv6 = f"net.ipv6.conf.{to_r3.iface}.disable_ipv6"
    r2.run("sysctl", "-w", f"{disable_ipv6}=1")
    poll_until(
        lambda: installed("2001:db8:98::/48", via_r1=True, via_r3=False),
        "route not moved off the dead gateway",
    )
    poll_until(
        lambda: installed(PREFIX_V6, via_r1=False, via_r3=False),
        "route kept without a route to its next hop",
    )
    r2.run("sysctl", "-w", f"{disable_ipv6}=0")
    r2.ip(f"addr add {to_r3.addr_v6}/64 dev {to_r3.iface} nodad")
    poll_until(
        lambda: installed("2001:db8:98::/48", via_r1=True, via_r3=True),
        "route not back on both gateways",
    )


def test_remove_one_of_two_addresses(topo: Topo) -> None:
    """r2 must keep its routes via r1 when it loses one of its two addresses:

    r2's address    r2's route
    10.200.0.2      10.200.0.0/24 dev to-r1 src 10.200.0.2
    10.200.0.7      10.200.0.0/24 dev to-r1 src 10.200.0.7

    The two routes differ only in src, and r2 must not take them for one.

    r2 has the route 10.99.0.0/24 via r1, 10.200.0.1. After we remove
    10.200.0.7, r2 still reaches r1 from 10.200.0.2, so the route must stay.
    """
    r1, r2 = linked_pair(topo)
    r2.ip(f"addr add 10.200.0.7/24 dev {r2.iface} noprefixroute")
    # NetworkManager adds a route to the subnet for each address. The kernel
    # deletes this one together with 10.200.0.7.
    r2.ip(
        f"route append 10.200.0.0/24 dev {r2.iface} proto kernel scope link src 10.200.0.7"
    )
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        f"originate {PREFIX} nexthop {r1.addr}",
        peer_conf("r2", r2.addr),
    ))
    r2.start("ggrtd", "service krib {}\n" + bgp_conf(
        "2.2.2.2", peer_conf("r1", r1.addr),
    ))

    def installed() -> bool:
        return r2.has_our_route(PREFIX, r1.addr, r2.iface)

    poll_until(installed, "route not installed")
    r2.ip(f"addr del 10.200.0.7/24 dev {r2.iface}")
    poll_while(installed, "route lost with 10.200.0.7", 5)


def test_next_hop_behind_gateway(topo: Topo) -> None:
    """r1 sends r2 two iBGP routes. The second covers the first one's next hop:

    route                   next hop
    2001:db8:99::/48        2001:db8:200::13, on their link
    2001:db8:200::13/128    2001:db8:200::1, r1

    With both, r2 installs the first via r1. When r1 withdraws the second, r2
    must move the first to 2001:db8:200::13 without deleting it. The kernel
    refuses that gateway while it still has the second route, so r2 must delete
    the second route first.
    """
    r1, r2 = linked_pair(topo)
    families = [block("family ipv4 unicast"), block("family ipv6 unicast")]
    r2.start("ggrtd", "service krib {}\n" + bgp_conf(
        "2.2.2.2", peer_conf("r1", r1.addr, *families),
    ))
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        f"originate {PREFIX_V6} nexthop 2001:db8:200::13",
        peer_conf("r2", r2.addr, *families),
    ))

    def poll_installed(gateway: str) -> None:
        poll_until(
            lambda: r2.has_our_route(PREFIX_V6, gateway, r2.iface),
            f"route not installed via {gateway}",
        )

    poll_installed("2001:db8:200::13")
    r1.configure("bgp", f"originate 2001:db8:200::13/128 nexthop {r1.addr_v6}")
    poll_installed(r1.addr_v6)

    monitor_path = topo.tmp_path / "monitor"
    with monitor_path.open("w") as out:
        monitor = r2.popen("ip", "-6", "monitor", "route", stdout=out)
    try:
        # It must listen before we withdraw the host route.
        r2.ip("-6 route add 2001:db8:98::/48 dev lo")
        poll_until(
            lambda: "2001:db8:98::/48" in monitor_path.read_text()
            or r2.ip("-6 route replace 2001:db8:98::/48 dev lo"),
            "ip monitor did not start",
        )
        r1.configure("bgp", "unset originate 2001:db8:200::13/128")
        poll_until(
            lambda: "Deleted 2001:db8:200::13" in monitor_path.read_text(),
            "host route not deleted",
        )
        poll_installed("2001:db8:200::13")
    finally:
        monitor.kill()
        monitor.wait()
    assert f"Deleted {PREFIX_V6}" not in monitor_path.read_text(), "route deleted"


def test_refused_route_is_retried(topo: Topo) -> None:
    """r1 sends r2 an eBGP route with itself as the next hop. Someone added a
    static route on r2 that covers this next hop:

    route                   next hop
    2001:db8:99::/48        2001:db8:200::1, r1, from BGP
    2001:db8:200::1/128     2001:db8:200::9, nobody, static

    The kernel refuses the first while it has the second. Once the second is
    deleted, r2 must install the first via r1.
    """
    r1, r2 = linked_pair(topo)
    # An iBGP next hop would resolve through the static route, so they use eBGP.
    # Without a policy, eBGP peers exchange no routes.
    accept_all = block("policy accept-all", "default accept")
    family = block(
        "family ipv6 unicast", "import policy accept-all", "export policy accept-all"
    )
    # An interface event also makes r2 try again, so its addresses must be ready.
    poll_until(lambda: not r2.ip("-6 addr show tentative"), "addresses still tentative")
    r2.ip(f"-6 route add {r1.addr_v6}/128 via 2001:db8:200::9 dev {r2.iface}")
    r2.start("ggrtd", "service krib {}\n" + bgp_conf(
        "2.2.2.2", accept_all, peer_conf("r1", r1.addr, family), asn=65002,
    ))
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        accept_all,
        f"originate {PREFIX_V6} nexthop {r1.addr_v6}",
        peer_conf("r2", r2.addr, family, remote_as=65002),
    ))

    poll_until(
        lambda: r2.krib_shows(f"routes {PREFIX_V6}", r"failed: next hop unreachable$"),
        "route not refused",
    )
    r2.ip(f"-6 route del {r1.addr_v6}/128")
    poll_until(
        lambda: r2.has_our_route(PREFIX_V6, r1.addr_v6, r2.iface),
        "refused route not installed",
    )


def test_connected_subnet(topo: Topo) -> None:
    """We (r1) don't install a BGP route for a subnet that we are on ourselves.

    Our interface gets the address 2001:db8:300::1/64, and r2 sends us a route for
    that same subnet. If we installed it, we would send traffic for our neighbors
    in the subnet, like 2001:db8:300::13, to r2. We must reach them directly.

    r2 sends us:

    route                   next hop
    2001:db8:300::/64       2001:db8:200::2, r2
    2001:db8:99::/48        2001:db8:300::13, a neighbor in the subnet

    Before we have the address, we install both routes via r2. Once we have it, we
    delete our route for 2001:db8:300::/64, and install 2001:db8:99::/48 via the
    neighbor, 2001:db8:300::13. When the address is removed, we install both
    routes via r2 again.
    """
    subnet = "2001:db8:300::/64"
    r1, r2 = linked_pair(topo)
    families = [block("family ipv4 unicast"), block("family ipv6 unicast")]
    r1.start("ggrtd", "service krib {}\n" + bgp_conf(
        "1.1.1.1", peer_conf("r2", r2.addr, *families),
    ))
    r2.start("ggrtd", bgp_conf(
        "2.2.2.2",
        f"originate {PREFIX_V6} nexthop 2001:db8:300::13",
        f"originate {subnet} nexthop {r2.addr_v6}",
        peer_conf("r1", r1.addr, *families),
    ))

    def both_via_r2() -> bool:
        return all(
            r1.has_our_route(prefix, r2.addr_v6, r1.iface) for prefix in [PREFIX_V6, subnet]
        )

    def on_link() -> bool:
        return (
            r1.has_our_route(PREFIX_V6, "2001:db8:300::13", r1.iface)
            and len(r1.our_routes(6)) == 1
        )

    poll_until(both_via_r2, "routes not installed via r2")
    r1.ip(f"-6 addr add 2001:db8:300::1/64 dev {r1.iface} nodad")
    poll_until(on_link, "route for the connected subnet still used")
    assert r1.krib_shows(
        f"routes {subnet}", r"^2001:db8:300::/64 +bgp .* skipped: connected subnet$",
    )
    r1.ip(f"-6 addr del 2001:db8:300::1/64 dev {r1.iface}")
    poll_until(both_via_r2, "routes not back via r2")
