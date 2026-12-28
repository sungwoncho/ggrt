"""BGP between network namespaces. Needs root on Linux."""

from collections.abc import Callable

import pytest

from topo import BGP_PORT, Router, Topo, bgp_conf, block, peer_conf, poll_until, poll_while

PREFIX = "10.99.0.0/24"
LISTEN_V6 = f"[::]:{BGP_PORT}"


def test_link_local_peering(topo: Topo) -> None:
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.add_link(r1, r2, link_local_only=True)

    r1.start("ggbgpd", bgp_conf("1.1.1.1", listen=LISTEN_V6))
    r2.start("ggbgpd", bgp_conf("2.2.2.2", listen=LISTEN_V6))
    for router, peer in [(r1, r2), (r2, r1)]:
        lines = [f"addr {peer.addr}%{router.iface}", "remote-as 65001", f"port {BGP_PORT}"]
        router.configure("bgp", *(f"peer {peer.name} {line}" for line in lines))
    poll_until(r1.is_established, "session did not establish")

    r1.configure("bgp", f"originate {PREFIX} nexthop 192.168.1.1")
    poll_until(lambda: r2.has_bgp_route(PREFIX), "route not received")


@pytest.mark.parametrize("by_index", [False, True])
def test_link_local_listen(topo: Topo, by_index: bool) -> None:
    """r1 listens only on its link-local address and never dials. The config
    names the interface by its name or its index. r1 has the same address on
    another link, where it must not listen.

    r1's link   r1's address   neighbor
    to-r2       fe80::1        r2, fe80::2
    to-r3       fe80::1        r3, fe80::2
    """
    r1, r2, r3 = topo.router("r1"), topo.router("r2"), topo.router("r3")
    topo.add_link(r1, r2, link_local_only=True)
    topo.add_link(r1, r3, link_local_only=True)
    iface = r1.ip_json(f"link show {r1.iface}")[0]["ifindex"] if by_index else r1.iface

    r1.start("ggbgpd", bgp_conf(
        "1.1.1.1",
        peer_conf("r2", f"{r2.addr}%{r1.iface}", "passive true"),
        listen=f"[{r1.addr}%{iface}]:{BGP_PORT}",
    ))
    r2.start("ggbgpd", bgp_conf(
        "2.2.2.2", peer_conf("r1", f"{r1.addr}%{r2.iface}"), listen=LISTEN_V6,
    ))
    poll_until(r1.is_established, "session did not establish")

    def connects(router: Router) -> bool:
        connect = f"import socket; socket.create_connection(('{r1.addr}%{router.iface}', {BGP_PORT}), 5)"
        return router.run("python3", "-c", connect, check=False).returncode == 0

    assert connects(r2), "r1 does not listen on its link to r2"
    assert not connects(r3), "r1 listens on its link to r3"


def test_link_local_other_link(topo: Topo) -> None:
    """r1 peers with r2. r3, on another link, has the same address as r2 and
    dials r1 first. r1 refuses it, then establishes with r2."""
    r1, r2, r3 = topo.router("r1"), topo.router("r2"), topo.router("r3")
    topo.add_link(r1, r2, link_local_only=True)
    topo.add_link(r1, r3, link_local_only=True)
    assert r2.addr == r3.addr

    def neighbor_conf(router: Router, router_id: str, prefix: str) -> str:
        return bgp_conf(
            router_id,
            f"originate {prefix} nexthop 192.168.1.1",
            peer_conf("r1", f"{r1.addr}%{router.iface}"),
            listen=LISTEN_V6,
        )

    r1.start("ggbgpd", bgp_conf(
        "1.1.1.1", peer_conf("r2", f"{r2.addr}%{r1.iface}"), listen=LISTEN_V6,
    ))
    r3.start("ggbgpd", neighbor_conf(r3, "3.3.3.3", "10.99.3.0/24"))
    poll_while(lambda: not r1.is_established(), "r1 accepted r3 as r2", 10)

    r2.start("ggbgpd", neighbor_conf(r2, "2.2.2.2", "10.99.2.0/24"))
    poll_until(lambda: r1.has_bgp_route("10.99.2.0/24"), "r2's route not received")
    assert not r1.has_bgp_route("10.99.3.0/24"), "r1 has a route from r3"


@pytest.mark.parametrize(
    "listen, session_addr, family, prefix, originate_nh",
    [
        pytest.param(
            f"0.0.0.0:{BGP_PORT}", lambda router: router.addr,
            "ipv6", "2001:db8:99::/48", "2001:db8:ffff::1",
            id="ipv6-route-over-ipv4",
        ),
        pytest.param(
            LISTEN_V6, lambda router: router.addr_v6,
            "ipv4", PREFIX, "192.168.1.1",
            id="ipv4-route-over-ipv6",
        ),
        pytest.param(
            LISTEN_V6, lambda router: f"::ffff:{router.addr}",
            "ipv4", PREFIX, "192.168.1.1",
            id="ipv4-peers-on-dual-stack",
        ),
    ],
)
def test_local_next_hop(
    topo: Topo,
    listen: str,
    session_addr: Callable[[Router], str],
    family: str,
    prefix: str,
    originate_nh: str,
) -> None:
    """With next-hop-self, r1 sends its own address in the route's family."""
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.add_link(r1, r2)
    nh = r1.addr_v6 if family == "ipv6" else r1.addr
    family_conf = block(f"family {family} unicast")
    r1.start("ggbgpd", bgp_conf(
        "1.1.1.1",
        f"originate {prefix} nexthop {originate_nh}",
        peer_conf("r2", session_addr(r2), "next-hop-self true", family_conf),
        listen=listen,
    ))
    r2.start("ggbgpd", bgp_conf(
        "2.2.2.2", peer_conf("r1", session_addr(r1), family_conf), listen=listen,
    ))
    poll_until(r1.is_established, "session did not establish")

    def received() -> bool:
        lines = r2.ggsh("show bgp routes").splitlines()
        return any(
            prefix in line and f"via {nh} " in " ".join(lines[idx : idx + 2]) + " "
            for idx, line in enumerate(lines)
        )

    poll_until(received, f"{prefix} not received via {nh}")


def test_tunnels_with_same_address(topo: Topo) -> None:
    """r1 has two tunnels with the same IPv4 address:

    r1's tunnel    r1's addresses            peer
    to-alice-gre   172.20.0.1, fd42:20::1    alice, 172.20.0.20, fd42:20::2
    to-bob-gre     172.20.0.1, fd42:30::1    bob, 172.20.0.30, fd42:30::2

    r1 sends both an IPv6 route with next-hop-self. alice must install it via
    fd42:20::1, and bob via fd42:30::1.
    """
    r1, alice, bob = topo.router("r1"), topo.router("alice"), topo.router("bob")
    # (peer, its address, IPv6 prefix of the tunnel)
    tunnels = [(alice, "172.20.0.20", "fd42:20::"), (bob, "172.20.0.30", "fd42:30::")]
    for peer, peer_addr, net in tunnels:
        topo.add_link(r1, peer)
        r1_end = r1.links[-1]
        r1.ip(f"link add to-{peer.name}-gre type gre local {r1_end.addr} remote {peer.addr}")
        r1.ip(f"addr add 172.20.0.1/32 peer {peer_addr}/32 dev to-{peer.name}-gre")
        r1.ip(f"addr add {net}1/64 dev to-{peer.name}-gre nodad")
        r1.ip(f"link set to-{peer.name}-gre up")
        peer.ip(f"link add to-r1-gre type gre local {peer.addr} remote {r1_end.addr}")
        peer.ip(f"addr add {peer_addr}/32 peer 172.20.0.1/32 dev to-r1-gre")
        peer.ip(f"addr add {net}2/64 dev to-r1-gre nodad")
        peer.ip("link set to-r1-gre up")

    prefix = "2001:db8:99::/48"
    family_conf = block("family ipv6 unicast")
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        f"originate {prefix} nexthop 2001:db8:ffff::1",
        *(
            peer_conf(peer.name, peer_addr, "next-hop-self true", family_conf)
            for peer, peer_addr, _ in tunnels
        ),
    ))
    for peer, peer_addr, net in tunnels:
        peer.start("ggrtd", "service krib {}\n" + bgp_conf(
            peer_addr, peer_conf("r1", "172.20.0.1", family_conf),
        ))
        poll_until(
            lambda: peer.has_our_route(prefix, f"{net}1", "to-r1-gre"),
            f"{peer.name} did not install {prefix} via {net}1",
        )


def test_loopback_address_also_on_tunnel(topo: Topo) -> None:
    """r1 and r2 peer between loopbacks. r1's loopback address is also on a tunnel:

    interface    addresses
    r1's lo      172.20.0.1, fd42:10::1
    r1's gre1    172.20.0.1, fd42:30::1
    r2's lo      172.20.0.2

    r1 sends r2 an IPv6 route with next-hop-self. The next hop must be fd42:10::1.
    r2 has no route to fd42:30::1.
    """
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.add_link(r1, r2)
    r1.ip("addr add 172.20.0.1/32 dev lo")
    r1.ip("addr add fd42:10::1/128 dev lo")
    r1.ip(f"link add gre1 type gre local {r1.addr} remote 192.0.2.1")
    r1.ip("addr add 172.20.0.1/32 dev gre1")
    r1.ip("addr add fd42:30::1/64 dev gre1 nodad")
    r1.ip("link set gre1 up")
    r1.ip(f"route add 172.20.0.2/32 via {r2.addr}")
    r2.ip("addr add 172.20.0.2/32 dev lo")
    r2.ip(f"route add 172.20.0.1/32 via {r1.addr}")
    r2.ip(f"route add fd42:10::1/128 via {r1.addr_v6}")

    prefix = "2001:db8:99::/48"
    family_conf = block("family ipv6 unicast")
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        f"originate {prefix} nexthop 2001:db8:ffff::1",
        peer_conf(
            "r2", "172.20.0.2", "local-addr 172.20.0.1", "next-hop-self true", family_conf,
        ),
    ))
    r2.start("ggrtd", "service krib {}\n" + bgp_conf(
        "2.2.2.2",
        peer_conf("r1", "172.20.0.1", "local-addr 172.20.0.2", family_conf),
    ))
    poll_until(
        lambda: r2.has_our_route(prefix, r1.addr_v6, r2.iface),
        f"r2 did not install {prefix} through r1's loopback",
    )


@pytest.mark.parametrize("multihop", [None, "true"])
def test_multihop(topo: Topo, multihop: str | None) -> None:
    """eBGP through a router in between. Unset, `multihop` is false: we send
    with TTL 1, so the session stays down."""
    r1, r2, mid = topo.router("r1"), topo.router("r2"), topo.router("mid")
    topo.add_link(r1, mid)
    topo.add_link(mid, r2)
    mid_to_r1, mid_to_r2 = mid.links
    mid.run("sysctl", "-qw", "net.ipv4.ip_forward=1")
    r1.ip(f"route add {r2.addr} via {mid_to_r1.addr}")
    r2.ip(f"route add {r1.addr} via {mid_to_r2.addr}")

    lines = [f"multihop {multihop}"] if multihop else []
    r1.start("ggbgpd", bgp_conf(
        "1.1.1.1", peer_conf("r2", r2.addr, *lines, remote_as=65002),
    ))
    r2.start("ggbgpd", bgp_conf(
        "2.2.2.2", peer_conf("r1", r1.addr, *lines), asn=65002,
    ))
    if multihop:
        poll_until(r1.is_established, "session did not establish")
    else:
        poll_while(lambda: not r1.is_established(), "session established", 10)
