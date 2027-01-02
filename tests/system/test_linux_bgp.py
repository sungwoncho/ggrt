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

    poll_until(
        lambda: r2.has_bgp_route_via(prefix, nh), f"{prefix} not received via {nh}",
    )


@pytest.mark.parametrize(
    "state, addrs, nh",
    [
        pytest.param(
            "dadfailed", ["2001:db8:200::1/64 nodad", "2001:db8:200::99/64"],
            "2001:db8:200::1", id="dad-failed",
        ),
        pytest.param(
            "deprecated",
            ["2001:db8:200::1/64 nodad", "2001:db8:200::77/64 nodad preferred_lft 0"],
            "2001:db8:200::1", id="deprecated",
        ),
        pytest.param(
            "tentative", ["2001:db8:200::55/64"], "2001:db8:200::55", id="only-tentative",
        ),
    ],
)
def test_next_hop_by_addr_state(topo: Topo, state: str, addrs: list[str], nh: str) -> None:
    """r1 sends r2 an IPv6 route over an IPv4 session. r2 also has 2001:db8:200::99.

    r1's addresses, oldest first                       next hop
    2001:db8:200::1, 2001:db8:200::99 (DAD-failed)     2001:db8:200::1
    2001:db8:200::1, 2001:db8:200::77 (deprecated)     2001:db8:200::1
    2001:db8:200::55 (tentative)                       2001:db8:200::55

    r2 must receive the route with that next hop.
    """
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.add_link(r1, r2)
    r2.ip(f"addr add 2001:db8:200::99/64 dev {r2.iface} nodad")
    # One probe a second, so that ::55 stays tentative.
    r1.run("sysctl", "-qw", f"net.ipv6.conf.{r1.iface}.dad_transmits=600")
    r1.ip(f"addr del {r1.addr_v6}/64 dev {r1.iface}")
    for addr in addrs:
        r1.ip(f"addr add dev {r1.iface} {addr}")

    def has_state() -> bool:
        links = r1.ip_json(f"addr show dev {r1.iface} scope global")
        return any(addr.get(state) for link in links for addr in link["addr_info"])

    poll_until(has_state, f"r1 has no {state} address")
    prefix = "2001:db8:99::/48"
    family_conf = block("family ipv6 unicast")
    r1.start("ggbgpd", bgp_conf(
        "1.1.1.1",
        f"originate {prefix} nexthop 2001:db8:ffff::1",
        peer_conf("r2", r2.addr, "next-hop-self true", family_conf),
    ))
    r2.start("ggbgpd", bgp_conf("2.2.2.2", peer_conf("r1", r1.addr, family_conf)))
    poll_until(
        lambda: r2.has_bgp_route_via(prefix, nh), f"{prefix} not received via {nh}",
    )
    assert has_state(), f"r1's address is no longer {state}"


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


def add_loopbacks_and_tunnel(topo: Topo, route_to_r2: str) -> tuple[Router, Router]:
    """Add r1 and r2 with loopback addresses, and r1's loopback address on gre1 too.

    r1 reaches r2's loopback through `route_to_r2`, a prefix or `default`.
    """
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.add_link(r1, r2)
    r1.ip("addr add 172.20.0.1/32 dev lo")
    r1.ip("addr add fd42:10::1/128 dev lo")
    r1.ip(f"link add gre1 type gre local {r1.addr} remote 192.0.2.1")
    r1.ip("addr add 172.20.0.1/32 dev gre1")
    r1.ip("addr add fd42:30::1/64 dev gre1 nodad")
    r1.ip("link set gre1 up")
    r1.ip(f"route add {route_to_r2} via {r2.addr}")
    r2.ip("addr add 172.20.0.2/32 dev lo")
    r2.ip(f"route add 172.20.0.1/32 via {r1.addr}")
    r2.ip(f"route add fd42:10::1/128 via {r1.addr_v6}")
    return r1, r2


def test_loopback_address_also_on_tunnel(topo: Topo) -> None:
    """r1 and r2 peer between loopbacks. r1's loopback address is also on a tunnel:

    interface    addresses
    r1's lo      172.20.0.1, fd42:10::1
    r1's gre1    172.20.0.1, fd42:30::1
    r2's lo      172.20.0.2

    r1 sends r2 an IPv6 route with next-hop-self. The next hop must be fd42:10::1.
    r2 has no route to fd42:30::1.
    """
    r1, r2 = add_loopbacks_and_tunnel(topo, "172.20.0.2/32")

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


def test_export_policy_sets_next_hop(topo: Topo) -> None:
    """r1 and r2 peer between loopbacks. r1's loopback address is also on a tunnel,
    and r1 has only a default route to r2:

    interface    addresses
    r1's lo      172.20.0.1, fd42:10::1
    r1's gre1    172.20.0.1, fd42:30::1
    r2's lo      172.20.0.2

    r1 can't tell which of its IPv6 addresses r2 can reach, so its export policy
    sets the next hop fd42:10::1. r2 must install r1's IPv6 route through it.
    """
    r1, r2 = add_loopbacks_and_tunnel(topo, "default")

    prefix = "2001:db8:99::/48"
    r1.start("ggrtd", bgp_conf(
        "1.1.1.1",
        f"originate {prefix} nexthop 2001:db8:ffff::1",
        block("policy to-r2", block("default", "set next-hop fd42:10::1", "accept")),
        peer_conf(
            "r2", "172.20.0.2", "local-addr 172.20.0.1", "next-hop-self true",
            block("family ipv6 unicast", "export policy to-r2"),
        ),
    ))
    r2.start("ggrtd", "service krib {}\n" + bgp_conf(
        "2.2.2.2",
        peer_conf(
            "r1", "172.20.0.1", "local-addr 172.20.0.2", block("family ipv6 unicast"),
        ),
    ))
    poll_until(
        lambda: r2.has_our_route(prefix, r1.addr_v6, r2.iface),
        f"r2 did not install {prefix} with the next hop of r1's policy",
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


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(["unset peer link", "unset peer loopback"], id="removed"),
        pytest.param(
            ["peer link admin-down true", "peer loopback admin-down true"], id="admin-down",
        ),
        pytest.param(["unset peer link", "peer loopback admin-down true"], id="one-of-each"),
    ],
)
def test_commit_stops_session_over_other_peers_route(topo: Topo, changes: list[str]) -> None:
    """r1 and r2 have two BGP sessions, one over the link between them and one
    between their loopbacks:

    peer name    r1's address    r2's address
    link         10.200.0.1      10.200.0.2
    loopback     172.20.0.1      172.20.0.2

    r2 advertises 172.20.0.2/32 to r1 over peer link. r1 has no other route to
    172.20.0.2, so peer loopback needs peer link. r2 has a static route to
    172.20.0.1.

    When one commit on r1 stops both peers, r1 must send both Ceases before it
    deletes that route. Otherwise r2 keeps peer loopback until its hold time of
    180 seconds is over.
    """
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.add_link(r1, r2)
    r1.ip("addr add 172.20.0.1/32 dev lo")
    r2.ip("addr add 172.20.0.2/32 dev lo")
    r2.ip(f"route add 172.20.0.1/32 via {r1.addr}")

    accept_all = block("policy accept-all", "default accept")
    r1.start("ggrtd", "service krib {}\n" + bgp_conf(
        "1.1.1.1",
        accept_all,
        peer_conf(
            "link", r2.addr, block("family ipv4 unicast", "import policy accept-all"),
            remote_as=65002,
        ),
        peer_conf(
            "loopback", "172.20.0.2", "local-addr 172.20.0.1", "multihop true",
            "idle-hold-time-secs 1", remote_as=65002,
        ),
    ))
    r2.start("ggbgpd", bgp_conf(
        "2.2.2.2",
        f"originate 172.20.0.2/32 nexthop {r2.addr}",
        accept_all,
        peer_conf("link", r1.addr, block("family ipv4 unicast", "export policy accept-all")),
        peer_conf(
            "loopback", "172.20.0.1", "local-addr 172.20.0.2", "multihop true",
            "idle-hold-time-secs 1",
        ),
        asn=65002,
    ))
    poll_until(
        lambda: r2.ggsh("show bgp summary").count("Established") == 2,
        "sessions did not establish",
    )

    r1.configure("bgp", *changes)
    poll_until(lambda: not r2.is_established(), "r2 kept a session")
