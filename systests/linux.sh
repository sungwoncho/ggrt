#!/usr/bin/env bash
# Linux-specific system tests. Requires root (uses network namespaces).

set -euo pipefail

if [ "$(uname)" != "Linux" ]; then
    echo "Error: Linux-only tests"
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: requires root (run with sudo)"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
# Same dir cargo builds into, so a CARGO_TARGET_DIR outside the repo works.
RELEASE_DIR="${CARGO_TARGET_DIR:-$PROJECT_DIR/target}/release"
BGPD="${BGPD:-$RELEASE_DIR/ggbgpd}"
RTD="${RTD:-$RELEASE_DIR/ggrtd}"
GGSH="${GGSH:-$RELEASE_DIR/ggsh}"

# Drive ggsh through configure mode inside a netns. Each `cmd` arg is one
# line inside `service bgp`. NS is the netns to exec the ggsh in.
ggsh_configure() {
    local ns=$1 grpc=$2
    shift 2
    {
        echo configure
        echo service bgp
        for line in "$@"; do echo "$line"; done
        echo commit
        echo exit
        echo exit
    } | ip netns exec "$ns" "$GGSH" --bgp-addr "$grpc" >/dev/null
}

PEER1_PID=
PEER2_PID=
PEER3_PID=
NS1=bgpgg-test-ns1
NS2=bgpgg-test-ns2
NS3=bgpgg-test-ns3
VETH1=bgpgg-v1
VETH2=bgpgg-v2
VETH3=bgpgg-v3
VETH4=bgpgg-v4
TMPDIR=$(mktemp -d)

cleanup() {
    [ -n "$PEER1_PID" ] && kill "$PEER1_PID" 2>/dev/null || true
    [ -n "$PEER2_PID" ] && kill "$PEER2_PID" 2>/dev/null || true
    [ -n "$PEER3_PID" ] && kill "$PEER3_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    PEER1_PID=
    PEER2_PID=
    PEER3_PID=
    ip netns del "$NS1" 2>/dev/null || true
    ip netns del "$NS2" 2>/dev/null || true
    ip netns del "$NS3" 2>/dev/null || true
    ip link del "$VETH1" 2>/dev/null || true
    ip link del "$VETH3" 2>/dev/null || true
    rm -rf "$TMPDIR"
}
trap cleanup EXIT INT TERM

poll_until() {
    local desc=$1 timeout=$2
    shift 2
    for _ in $(seq 1 "$timeout"); do
        if eval "$*" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    echo "Timed out: $desc"
    return 1
}

# Fails if the condition turns false within `timeout` seconds.
poll_while() {
    local desc=$1 timeout=$2
    shift 2
    for _ in $(seq 1 "$timeout"); do
        if ! eval "$*" 2>/dev/null; then
            echo "Failed: $desc"
            return 1
        fi
        sleep 1
    done
}

test_link_local_peering() {
    echo "=== Link-local IPv6 peering ==="
    local p1_grpc=unix:$TMPDIR/peer1.sock
    local p2_grpc=unix:$TMPDIR/peer2.sock

    # Create namespaces and veth pair
    ip netns add "$NS1"
    ip netns add "$NS2"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS2" ip link set "$VETH2" up
    ip netns exec "$NS1" ip link set lo up
    ip netns exec "$NS2" ip link set lo up

    # Wait for link-local addresses to be assigned
    sleep 2
    local ll1 ll2
    ll1=$(ip netns exec "$NS1" ip -6 addr show dev "$VETH1" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)
    ll2=$(ip netns exec "$NS2" ip -6 addr show dev "$VETH2" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)

    echo "  NS1 link-local: $ll1 on $VETH1"
    echo "  NS2 link-local: $ll2 on $VETH2"

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr [::]:13179
}
CONF

    cat > "$TMPDIR/peer2.conf" <<CONF
service bgp {
  asn 65001
  router-id 2.2.2.2
  listen-addr [::]:13179
}
CONF

    # Start ggbgpd in each namespace
    echo "Starting peer1 in $NS1..."
    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --grpc-socket "$TMPDIR/peer1.sock" &
    PEER1_PID=$!

    echo "Starting peer2 in $NS2..."
    ip netns exec "$NS2" "$BGPD" --config "$TMPDIR/peer2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!

    echo "Waiting for gRPC..."
    poll_until "peer1 gRPC not ready" 10 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary"
    poll_until "peer2 gRPC not ready" 10 \
        "ip netns exec $NS2 $GGSH --bgp-addr $p2_grpc show bgp summary"

    echo "Adding peers with link-local addresses..."
    ggsh_configure "$NS1" "$p1_grpc" \
        "peer peer2 addr $ll2%$VETH1" \
        "peer peer2 remote-as 65001" \
        "peer peer2 port 13179"
    ggsh_configure "$NS2" "$p2_grpc" \
        "peer peer1 addr $ll1%$VETH2" \
        "peer peer1 remote-as 65001" \
        "peer peer1 port 13179"

    echo "Waiting for BGP session to establish..."
    poll_until "Link-local peering failed to establish" 30 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary | grep -q Established"
    echo "  established"

    echo "Announcing route over link-local session..."
    ggsh_configure "$NS1" "$p1_grpc" \
        "originate 10.99.0.0/24 nexthop 192.168.1.1"
    poll_until "Route did not propagate over link-local" 10 \
        "ip netns exec $NS2 $GGSH --bgp-addr $p2_grpc show bgp routes | grep -q 10.99.0.0/24"
    echo "  propagated"

    cleanup
}

# Peer1 peers fe80::2 on VETH1 (link to NS2). NS3, on another link, has the
# same link-local address and dials peer1 first. Peer1 must refuse it and
# then establish with NS2.
test_link_local_other_link() {
    echo "=== Link-local peer address reused on another link ==="
    local p1_grpc=unix:$TMPDIR/peer1.sock
    local p2_grpc=unix:$TMPDIR/peer2.sock
    local p3_grpc=unix:$TMPDIR/peer3.sock
    mkdir -p "$TMPDIR"

    ip netns add "$NS1"
    ip netns add "$NS2"
    ip netns add "$NS3"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link add "$VETH3" type veth peer name "$VETH4"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH3" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip link set "$VETH4" netns "$NS3"
    # NS2 and NS3 have only fe80::2.
    ip netns exec "$NS2" ip link set "$VETH2" addrgenmode none
    ip netns exec "$NS3" ip link set "$VETH4" addrgenmode none
    ip netns exec "$NS2" ip -6 addr add fe80::2/64 dev "$VETH2" nodad
    ip netns exec "$NS3" ip -6 addr add fe80::2/64 dev "$VETH4" nodad
    local ns peer_ll iface rid grpc prefix
    for ns in "$NS1" "$NS2" "$NS3"; do
        ip netns exec "$ns" ip link set lo up
    done
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS1" ip link set "$VETH3" up
    ip netns exec "$NS2" ip link set "$VETH2" up
    ip netns exec "$NS3" ip link set "$VETH4" up

    local ll1 ll3
    poll_until "no link-local address on $VETH1/$VETH3" 10 \
        "ip netns exec $NS1 ip -6 addr show dev $VETH1 scope link | grep -v tentative | grep -q fe80 &&
         ip netns exec $NS1 ip -6 addr show dev $VETH3 scope link | grep -v tentative | grep -q fe80"
    ll1=$(ip netns exec "$NS1" ip -6 addr show dev "$VETH1" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)
    ll3=$(ip netns exec "$NS1" ip -6 addr show dev "$VETH3" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr [::]:13179
  peer peer2 {
    addr fe80::2%$VETH1
    remote-as 65001
    port 13179
  }
}
CONF

    for ns in "$NS2" "$NS3"; do
        if [ "$ns" = "$NS2" ]; then
            peer_ll=$ll1 iface=$VETH2 rid=2.2.2.2 prefix=10.99.2.0/24
        else
            peer_ll=$ll3 iface=$VETH4 rid=3.3.3.3 prefix=10.99.3.0/24
        fi
        cat > "$TMPDIR/$ns.conf" <<CONF
service bgp {
  asn 65001
  router-id $rid
  listen-addr [::]:13179
  originate $prefix nexthop 192.168.1.1
  peer peer1 {
    addr $peer_ll%$iface
    remote-as 65001
    port 13179
  }
}
CONF
    done

    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --grpc-socket "$TMPDIR/peer1.sock" &
    PEER1_PID=$!
    ip netns exec "$NS3" "$BGPD" --config "$TMPDIR/$NS3.conf" --grpc-socket "$TMPDIR/peer3.sock" &
    PEER3_PID=$!
    poll_until "peer1 gRPC not ready" 10 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary"
    poll_until "peer3 gRPC not ready" 10 \
        "ip netns exec $NS3 $GGSH --bgp-addr $p3_grpc show bgp summary"

    echo "Checking that the router on the other link is refused..."
    poll_while "peer1 accepted the router on $VETH3 as fe80::2" 10 \
        "! ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary | grep -q Established"
    echo "  refused"

    ip netns exec "$NS2" "$BGPD" --config "$TMPDIR/$NS2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!
    poll_until "session with fe80::2 on $VETH1 did not establish" 30 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp routes | grep -q 10.99.2.0/24"
    if ip netns exec "$NS1" "$GGSH" --bgp-addr "$p1_grpc" show bgp routes | grep -q 10.99.3.0/24; then
        echo "Failed: route from the router on $VETH3 installed"
        return 1
    fi
    echo "  established on $VETH1"

    cleanup
}

# Peer1 sends an IPv6 route to peer2 over a link-local eBGP session. VETH1
# also has a global address, which must be the global part of the next hop
# (RFC 2545 Section 3). Peer2 passes the route to its iBGP peer3 without the
# link-local, so peer3 sees the global address.
test_link_local_global_next_hop() {
    echo "=== Global next hop over a link-local session ==="
    local p1_grpc=unix:$TMPDIR/peer1.sock
    local p2_grpc=unix:$TMPDIR/peer2.sock
    local p3_grpc=unix:$TMPDIR/peer3.sock
    mkdir -p "$TMPDIR"

    ip netns add "$NS1"
    ip netns add "$NS2"
    ip netns add "$NS3"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link add "$VETH3" type veth peer name "$VETH4"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip link set "$VETH3" netns "$NS2"
    ip link set "$VETH4" netns "$NS3"
    ip netns exec "$NS1" ip -6 addr add 2001:db8:200::1/64 dev "$VETH1" nodad
    ip netns exec "$NS2" ip -6 addr add 2001:db8:201::2/64 dev "$VETH3" nodad
    ip netns exec "$NS3" ip -6 addr add 2001:db8:201::3/64 dev "$VETH4" nodad
    local ns
    for ns in "$NS1" "$NS2" "$NS3"; do
        ip netns exec "$ns" ip link set lo up
    done
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS2" ip link set "$VETH2" up
    ip netns exec "$NS2" ip link set "$VETH3" up
    ip netns exec "$NS3" ip link set "$VETH4" up

    local ll1 ll2
    poll_until "no link-local address on $VETH1/$VETH2" 10 \
        "ip netns exec $NS1 ip -6 addr show dev $VETH1 scope link | grep -v tentative | grep -q fe80 &&
         ip netns exec $NS2 ip -6 addr show dev $VETH2 scope link | grep -v tentative | grep -q fe80"
    ll1=$(ip netns exec "$NS1" ip -6 addr show dev "$VETH1" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)
    ll2=$(ip netns exec "$NS2" ip -6 addr show dev "$VETH2" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr [::]:13179
  originate 2001:db8:99::/48 nexthop 2001:db8:ffff::1
  policy all {
    default accept
  }
  peer peer2 {
    addr $ll2%$VETH1
    remote-as 65002
    port 13179
    family ipv6 unicast {
      export policy all
    }
  }
}
CONF

    cat > "$TMPDIR/peer2.conf" <<CONF
service bgp {
  asn 65002
  router-id 2.2.2.2
  listen-addr [::]:13179
  policy all {
    default accept
  }
  peer peer1 {
    addr $ll1%$VETH2
    remote-as 65001
    port 13179
    family ipv6 unicast {
      import policy all
    }
  }
  peer peer3 {
    addr 2001:db8:201::3
    remote-as 65002
    port 13179
    family ipv6 unicast {
    }
  }
}
CONF

    cat > "$TMPDIR/peer3.conf" <<CONF
service bgp {
  asn 65002
  router-id 3.3.3.3
  listen-addr [::]:13179
  peer peer2 {
    addr 2001:db8:201::2
    remote-as 65002
    port 13179
    family ipv6 unicast {
    }
  }
}
CONF

    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --grpc-socket "$TMPDIR/peer1.sock" &
    PEER1_PID=$!
    ip netns exec "$NS2" "$BGPD" --config "$TMPDIR/peer2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!
    ip netns exec "$NS3" "$BGPD" --config "$TMPDIR/peer3.conf" --grpc-socket "$TMPDIR/peer3.sock" &
    PEER3_PID=$!

    poll_until "2001:db8:99::/48 not received by peer2 via $ll1" 30 \
        "ip netns exec $NS2 $GGSH --bgp-addr $p2_grpc show bgp routes | grep -A1 -F '2001:db8:99::/48' | grep -qF 'via $ll1 '"
    poll_until "2001:db8:99::/48 not received by peer3 via 2001:db8:200::1" 30 \
        "ip netns exec $NS3 $GGSH --bgp-addr $p3_grpc show bgp routes | grep -A1 -F '2001:db8:99::/48' | grep -qF 'via 2001:db8:200::1 '"
    echo "  peer2 via $ll1, peer3 via 2001:db8:200::1"

    cleanup
}

# Two daemons over a veth link with IPv4 and IPv6 addresses. Peer1 originates
# PREFIX and advertises it with next-hop-self; peer2 must see it via NEXT_HOP.
# A1/A2 are the peer addresses as configured.
test_local_next_hop() {
    local desc=$1 listen=$2 a1=$3 a2=$4 family=$5 prefix=$6 originate_nh=$7 next_hop=$8
    echo "=== Local next hop: $desc ==="
    local p1_grpc=unix:$TMPDIR/peer1.sock
    local p2_grpc=unix:$TMPDIR/peer2.sock
    mkdir -p "$TMPDIR"

    ip netns add "$NS1"
    ip netns add "$NS2"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip netns exec "$NS1" ip addr add 10.200.0.1/24 dev "$VETH1"
    ip netns exec "$NS2" ip addr add 10.200.0.2/24 dev "$VETH2"
    ip netns exec "$NS1" ip -6 addr add 2001:db8:200::1/64 dev "$VETH1" nodad
    ip netns exec "$NS2" ip -6 addr add 2001:db8:200::2/64 dev "$VETH2" nodad
    for ns in "$NS1" "$NS2"; do
        ip netns exec "$ns" ip link set lo up
    done
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS2" ip link set "$VETH2" up

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr $listen
  originate $prefix nexthop $originate_nh
  peer peer2 {
    addr $a2
    remote-as 65001
    port 13179
    next-hop-self true
    family $family unicast {
    }
  }
}
CONF

    cat > "$TMPDIR/peer2.conf" <<CONF
service bgp {
  asn 65001
  router-id 2.2.2.2
  listen-addr $listen
  peer peer1 {
    addr $a1
    remote-as 65001
    port 13179
    family $family unicast {
    }
  }
}
CONF

    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --grpc-socket "$TMPDIR/peer1.sock" &
    PEER1_PID=$!
    ip netns exec "$NS2" "$BGPD" --config "$TMPDIR/peer2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!

    poll_until "session did not establish" 30 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary | grep -q Established"
    poll_until "$prefix not received via $next_hop" 15 \
        "ip netns exec $NS2 $GGSH --bgp-addr $p2_grpc show bgp routes | grep -A1 -F '$prefix' | grep -qF 'via $next_hop '"
    echo "  $prefix via $next_hop"

    cleanup
}

# NS1 and NS2 peer over eBGP through a router in NS3, two hops apart.
# Unset, `multihop` is false for eBGP: we send with TTL 1, the router drops
# it, and the session stays down. With `multihop true` it comes up.
test_multihop() {
    local multihop=$1 established=$2
    echo "=== eBGP two hops away, multihop '$multihop' ==="
    local p1_grpc=unix:$TMPDIR/peer1.sock
    mkdir -p "$TMPDIR"

    ip netns add "$NS1"
    ip netns add "$NS2"
    ip netns add "$NS3"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link add "$VETH3" type veth peer name "$VETH4"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH2" netns "$NS3"
    ip link set "$VETH3" netns "$NS3"
    ip link set "$VETH4" netns "$NS2"
    ip netns exec "$NS1" ip addr add 10.201.1.1/24 dev "$VETH1"
    ip netns exec "$NS3" ip addr add 10.201.1.254/24 dev "$VETH2"
    ip netns exec "$NS3" ip addr add 10.201.2.254/24 dev "$VETH3"
    ip netns exec "$NS2" ip addr add 10.201.2.2/24 dev "$VETH4"
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS3" ip link set "$VETH2" up
    ip netns exec "$NS3" ip link set "$VETH3" up
    ip netns exec "$NS2" ip link set "$VETH4" up
    for ns in "$NS1" "$NS2" "$NS3"; do
        ip netns exec "$ns" ip link set lo up
    done
    ip netns exec "$NS3" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$NS1" ip route add 10.201.2.0/24 via 10.201.1.254
    ip netns exec "$NS2" ip route add 10.201.1.0/24 via 10.201.2.254

    local multihop_line=
    [ -n "$multihop" ] && multihop_line="multihop $multihop"
    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 0.0.0.0:13179
  peer peer2 {
    addr 10.201.2.2
    remote-as 65002
    port 13179
    $multihop_line
  }
}
CONF

    cat > "$TMPDIR/peer2.conf" <<CONF
service bgp {
  asn 65002
  router-id 2.2.2.2
  listen-addr 0.0.0.0:13179
  peer peer1 {
    addr 10.201.1.1
    remote-as 65001
    port 13179
    $multihop_line
  }
}
CONF

    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --grpc-socket "$TMPDIR/peer1.sock" &
    PEER1_PID=$!
    ip netns exec "$NS2" "$BGPD" --config "$TMPDIR/peer2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!

    local summary="ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary"
    poll_until "ggbgpd did not start" 15 "$summary"
    if [ "$established" = yes ]; then
        poll_until "session did not establish" 30 "$summary | grep -q Established"
        echo "  session established"
    else
        poll_while "session established" 10 "! $summary | grep -q Established"
        echo "  session stays down"
    fi

    cleanup
}

# NS2 runs krib with `daemon`: the route from NS1 shows up in NS2's
# kernel with our protocol and metric, and is gone after NS1 stops and after
# NS2 stops.
test_krib_install() {
    local daemon=$1 metric=$2 krib_body=$3
    echo "=== $(basename "$daemon") installs routes (metric $metric) ==="
    local p1_grpc=unix:$TMPDIR/peer1.sock
    local p2_grpc=unix:$TMPDIR/peer2.sock
    mkdir -p "$TMPDIR"

    ip netns add "$NS1"
    ip netns add "$NS2"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip netns exec "$NS1" ip addr add 10.200.0.1/24 dev "$VETH1"
    ip netns exec "$NS2" ip addr add 10.200.0.2/24 dev "$VETH2"
    for ns in "$NS1" "$NS2"; do
        ip netns exec "$ns" ip link set lo up
    done
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS2" ip link set "$VETH2" up

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 0.0.0.0:13179
  originate 10.99.0.0/24 nexthop 192.168.1.1
  peer peer2 {
    addr 10.200.0.2
    remote-as 65001
    port 13179
    next-hop-self true
  }
}
CONF

    cat > "$TMPDIR/peer2.conf" <<CONF
service krib {$krib_body}

service bgp {
  asn 65001
  router-id 2.2.2.2
  listen-addr 0.0.0.0:13179
  telemetry {
    prometheus {}
  }
  peer peer1 {
    addr 10.200.0.1
    remote-as 65001
    port 13179
  }
}
CONF

    local installed="ip netns exec $NS2 ip -o route show proto 210 | grep -qE '^10\\.99\\.0\\.0/24 .*via 10\\.200\\.0\\.1 dev $VETH2 .*metric $metric( |\$)'"
    local ours_empty="[ -z \"\$(ip netns exec $NS2 ip route show proto 210)\" ]"
    local nhs_empty="[ -z \"\$(ip netns exec $NS2 ip nexthop show proto 210)\" ]"

    # Leftovers from a crash, IPv4 and IPv6, and a static route that isn't ours.
    ip netns exec "$NS2" ip route add 10.98.0.0/24 via 10.200.0.1 proto 210 metric 7
    ip netns exec "$NS2" ip -6 route add 2001:db8:98::/48 dev "$VETH2" proto 210
    ip netns exec "$NS2" ip route add 10.97.0.0/24 via 10.200.0.1 proto static
    ip netns exec "$NS2" ip nexthop add id 210000500 via 10.200.0.1 dev "$VETH2" proto 210
    ip netns exec "$NS2" ip nexthop add id 210000000 via 10.200.0.1 dev "$VETH2" proto static

    ip netns exec "$NS2" "$daemon" --config "$TMPDIR/peer2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!
    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --grpc-socket "$TMPDIR/peer1.sock" &
    PEER1_PID=$!

    poll_until "route not installed" 30 "$installed"
    echo "  installed"
    poll_until "krib metrics not exported" 15 \
        "ip netns exec $NS2 curl -s http://127.0.0.1:9273/metrics | grep -qx 'bgpgg_krib_routes_installed 1'"
    echo "  krib metrics exported"
    if ip netns exec "$NS2" ip route show proto 210 | grep -q 10.98.0.0/24 ||
        ip netns exec "$NS2" ip -6 route show proto 210 | grep -q 2001:db8:98::/48; then
        echo "Failed: leftover routes not deleted at startup"
        exit 1
    fi
    if ! ip netns exec "$NS2" ip route show proto static | grep -q 10.97.0.0/24; then
        echo "Failed: static route deleted at startup"
        exit 1
    fi
    if ip netns exec "$NS2" ip nexthop show id 210000500 2>/dev/null | grep -q via; then
        echo "Failed: leftover next hop not deleted at startup"
        exit 1
    fi
    if ! ip netns exec "$NS2" ip nexthop show id 210000000 | grep -q via; then
        echo "Failed: next hop of another program deleted or replaced"
        exit 1
    fi
    echo "  leftovers deleted, others kept"

    # Someone else deletes our route: krib installs it again.
    ip netns exec "$NS2" ip route del 10.99.0.0/24 proto 210 metric "$metric"
    poll_until "route not installed again after someone deleted it" 15 "$installed"
    echo "  installed again after someone deleted it"

    # The kernel deletes our route when the link goes down, without a
    # route message. krib installs it again once the link is back.
    ip netns exec "$NS2" ip link set "$VETH2" down
    poll_until "route not deleted on link down" 15 "$ours_empty"
    ip netns exec "$NS2" ip link set "$VETH2" up
    poll_until "route not installed again after link up" 30 "$installed"
    echo "  installed again after link down and up"

    # Down and up at once: the interface looks the same when krib reads it.
    printf 'link set %s down\nlink set %s up\n' "$VETH2" "$VETH2" > "$TMPDIR/bounce"
    for _ in $(seq 1 20); do
        ip netns exec "$NS2" ip -batch "$TMPDIR/bounce"
        poll_until "route lost after a fast link bounce" 15 "$installed"
    done
    echo "  installed again after fast link bounces"

    # Deleting the neighbor deletes its group, so the flush misses that one.
    ip netns exec "$NS2" ip nexthop flush proto 210 >/dev/null 2>&1 || true
    poll_until "route not installed again after its next hop was deleted" 15 "$installed"
    echo "  installed again after someone deleted its next hop"

    kill "$PEER1_PID"
    wait "$PEER1_PID" 2>/dev/null || true
    PEER1_PID=
    poll_until "route not removed after peer down" 15 "$ours_empty"
    poll_until "next hops not removed after peer down" 15 "$nhs_empty"
    echo "  removed after peer down"

    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --grpc-socket "$TMPDIR/peer1.sock" &
    PEER1_PID=$!
    poll_until "route not installed again" 30 "$installed"

    # After a crash our routes stay, until NS1 has sent its routes again. It
    # doesn't send 10.96.0.0/24.
    kill -9 "$PEER2_PID"
    wait "$PEER2_PID" 2>/dev/null || true
    PEER2_PID=
    ip netns exec "$NS2" ip route add 10.96.0.0/24 via 10.200.0.1 proto 210 metric "$metric"
    ip netns exec "$NS2" ip monitor route > "$TMPDIR/monitor" &
    local monitor_pid=$!
    ip netns exec "$NS2" "$daemon" --config "$TMPDIR/peer2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!
    poll_until "stale route not deleted" 60 \
        "! ip netns exec $NS2 ip route show proto 210 | grep -q 10.96.0.0/24"
    kill "$monitor_pid"
    wait "$monitor_pid" 2>/dev/null || true
    if ! eval "$installed" || grep -q "10.99.0.0/24" "$TMPDIR/monitor"; then
        echo "Failed: route deleted or written again after a crash"
        exit 1
    fi
    echo "  kept after a crash"

    kill "$PEER2_PID"
    wait "$PEER2_PID" 2>/dev/null || true
    PEER2_PID=
    if ! eval "$installed"; then
        echo "Failed: route deleted on shutdown"
        exit 1
    fi
    echo "  kept after shutdown"

    ip netns exec "$NS2" "$daemon" --config "$TMPDIR/peer2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!
    poll_until "daemon not started again" 15 \
        "ip netns exec $NS2 curl -s http://127.0.0.1:9273/metrics | grep -qx 'bgpgg_krib_routes_installed 1'"
    ip netns exec "$NS2" "$GGSH" --bgp-addr "unix:$TMPDIR/peer2.sock" <<'GGSH_COMMANDS'
configure
service krib
retain-fib false
commit
GGSH_COMMANDS
    kill "$PEER2_PID"
    wait "$PEER2_PID" 2>/dev/null || true
    PEER2_PID=
    poll_until "route not removed with retain-fib false" 15 "$ours_empty"
    poll_until "next hops not removed with retain-fib false" 15 "$nhs_empty"
    echo "  removed after shutdown with retain-fib false"

    cleanup
}

# NS1 and NS2 peer over link-local addresses only. NS1 has next-hop-self, so
# it sends both its IPv6 and its IPv4 route with next hop fe80::1, the IPv4
# one as an extended next hop (RFC 8950). NS2's krib installs them through
# the session's interface, the IPv4 one as `via inet6 fe80::1`.
test_krib_link_local_next_hop() {
    echo "=== krib installs a link-local next hop ==="
    local p1_grpc=unix:$TMPDIR/peer1.sock
    mkdir -p "$TMPDIR"

    ip netns add "$NS1"
    ip netns add "$NS2"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip netns exec "$NS1" ip link set "$VETH1" addrgenmode none
    ip netns exec "$NS2" ip link set "$VETH2" addrgenmode none
    ip netns exec "$NS1" ip -6 addr add fe80::1/64 dev "$VETH1" nodad
    ip netns exec "$NS2" ip -6 addr add fe80::2/64 dev "$VETH2" nodad
    for ns in "$NS1" "$NS2"; do
        ip netns exec "$ns" ip link set lo up
    done
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS2" ip link set "$VETH2" up

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr [::]:13179
  originate 2001:db8:99::/48 nexthop 2001:db8:ffff::1
  originate 10.99.0.0/24 nexthop 192.168.1.1
  peer peer2 {
    addr fe80::2%$VETH1
    remote-as 65001
    port 13179
    next-hop-self true
    extended-next-hop true
    family ipv4 unicast {
    }
    family ipv6 unicast {
    }
  }
}
CONF

    cat > "$TMPDIR/peer2.conf" <<CONF
service krib {}

service bgp {
  asn 65001
  router-id 2.2.2.2
  listen-addr [::]:13179
  peer peer1 {
    addr fe80::1%$VETH2
    remote-as 65001
    port 13179
    extended-next-hop true
    family ipv4 unicast {
    }
    family ipv6 unicast {
    }
  }
}
CONF

    ip netns exec "$NS2" "$RTD" --config "$TMPDIR/peer2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!
    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --grpc-socket "$TMPDIR/peer1.sock" &
    PEER1_PID=$!

    poll_until "session did not establish" 30 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary | grep -q Established"
    poll_until "route not installed via fe80::1 dev $VETH2" 15 \
        "ip netns exec $NS2 ip -o -6 route show proto 210 | grep -q '^2001:db8:99::/48 .*via fe80::1 dev $VETH2 '"
    echo "  installed via fe80::1 dev $VETH2"
    poll_until "IPv4 route not installed via inet6 fe80::1 dev $VETH2" 15 \
        "ip netns exec $NS2 ip -o route show proto 210 | grep -q '^10.99.0.0/24 .*via inet6 fe80::1 dev $VETH2 '"
    echo "  IPv4 route installed via inet6 fe80::1 dev $VETH2"

    # The kernel tells route listeners about our own writes, even an IPv6
    # replace that changes nothing. We ignore those, so we write the routes
    # once, not again and again.
    local writes
    writes=$(ip netns exec "$NS2" timeout 2 ip monitor route | grep -cE '2001:db8:99::/48|10\.99\.0\.0/24' || true)
    if [ "$writes" -ne 0 ]; then
        echo "Failed: routes written $writes times in 2s while nothing changed"
        exit 1
    fi
    echo "  not written again"

    # The session's interface is renamed while the session stays up. The
    # link down deletes our routes; they come back through the renamed link.
    local renamed=bgpgg-v2r
    ip netns exec "$NS2" sysctl -qw "net.ipv6.conf.$VETH2.keep_addr_on_down=1"
    ip netns exec "$NS2" ip link set "$VETH2" down
    ip netns exec "$NS2" ip link set "$VETH2" name "$renamed"
    ip netns exec "$NS2" ip link set "$renamed" up
    poll_until "route not installed via the renamed interface" 30 \
        "ip netns exec $NS2 ip -o -6 route show proto 210 | grep -q '^2001:db8:99::/48 .*via fe80::1 dev $renamed '"
    echo "  installed again via the renamed interface"

    cleanup
}

# NS1 sends NS2 an iBGP route whose next hop 10.255.0.1 is not on their
# link. NS2's krib installs it only once a route other than the default
# reaches the next hop, through that route's gateway, and follows the route
# as it changes. Then the route to the next hop comes from BGP itself.
test_krib_recursive_next_hop() {
    echo "=== krib resolves an iBGP next hop ==="
    local p1_grpc=unix:$TMPDIR/peer1.sock
    mkdir -p "$TMPDIR"

    ip netns add "$NS1"
    ip netns add "$NS2"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip netns exec "$NS1" ip addr add 10.200.0.1/24 dev "$VETH1"
    ip netns exec "$NS2" ip addr add 10.200.0.2/24 dev "$VETH2"
    for ns in "$NS1" "$NS2"; do
        ip netns exec "$ns" ip link set lo up
    done
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS2" ip link set "$VETH2" up
    ip netns exec "$NS2" ip route add default via 10.200.0.1

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 0.0.0.0:13179
  originate 10.99.0.0/24 nexthop 10.255.0.1
  peer peer2 {
    addr 10.200.0.2
    remote-as 65001
    port 13179
  }
}
CONF

    cat > "$TMPDIR/peer2.conf" <<CONF
service krib {}

service bgp {
  asn 65001
  router-id 2.2.2.2
  listen-addr 0.0.0.0:13179
  peer peer1 {
    addr 10.200.0.1
    remote-as 65001
    port 13179
  }
}
CONF

    ip netns exec "$NS2" "$RTD" --config "$TMPDIR/peer2.conf" --grpc-socket "$TMPDIR/peer2.sock" &
    PEER2_PID=$!
    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --grpc-socket "$TMPDIR/peer1.sock" &
    PEER1_PID=$!

    local ours="ip netns exec $NS2 ip -o route show proto 210"
    local via="$ours | grep -qE '^10\\.99\\.0\\.0/24 .*via"
    poll_until "session did not establish" 30 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary | grep -q Established"
    local p2_show="ip netns exec $NS2 $GGSH --bgp-addr unix:$TMPDIR/peer2.sock show bgp"
    poll_until "route not received" 15 "$p2_show peers 10.200.0.1 in | grep -q 10.99.0.0/24"
    poll_while "used through the default route" 5 \
        "! $ours | grep -q 10.99.0.0/24 && ! $p2_show routes | grep -q 10.99.0.0/24"
    # Not grep -q: it stops reading early, which fails ggsh with pipefail.
    local krib_show="ip netns exec $NS2 $GGSH --bgp-addr unix:$TMPDIR/peer2.sock show krib"
    poll_until "next hop not shown as unreachable" 15 \
        "$krib_show nexthops | grep -E '^10\\.255\\.0\\.1 +recursive .*unreachable' >/dev/null"
    echo "  not used through the default route"

    ip netns exec "$NS2" ip route add 10.255.0.0/16 via 10.200.0.3
    poll_until "route not installed via 10.200.0.3" 15 "$via 10\\.200\\.0\\.3 dev $VETH2 '"
    poll_until "route not shown as installed" 15 \
        "$krib_show routes 10.99.0.0/24 | grep -E '^10\\.99\\.0\\.0/24 +bgp +20 +10\\.255\\.0\\.1 +10\\.200\\.0\\.3 +$VETH2 +installed' >/dev/null"
    poll_until "next hop not shown as reachable" 15 \
        "$krib_show nexthops | grep -E '^10\\.255\\.0\\.1 +recursive +10\\.255\\.0\\.0/16 .* reachable' >/dev/null"
    echo "  installed via the IGP route's gateway"

    ip netns exec "$NS2" ip route add 10.255.0.1/32 via 10.200.0.4
    poll_until "route did not move to 10.200.0.4" 15 "$via 10\\.200\\.0\\.4 dev $VETH2 '"
    echo "  follows a more specific IGP route"

    ip netns exec "$NS2" ip route del 10.255.0.1/32
    ip netns exec "$NS2" ip route del 10.255.0.0/16
    poll_until "route not deleted" 15 "! $ours | grep -q 10.99.0.0/24"
    poll_until "route still selected" 15 "! $p2_show routes | grep -q 10.99.0.0/24"
    echo "  deleted and not selected when its next hop is gone"

    ggsh_configure "$NS1" "$p1_grpc" "originate 10.255.0.0/16 nexthop 10.200.0.5"
    poll_until "route not installed through a BGP route" 15 "$via 10\\.200\\.0\\.5 dev $VETH2 '"
    echo "  installed through a BGP route"

    # The same subnet on a second interface, without carrier.
    ip netns exec "$NS2" ip link add nocarrier0 type veth peer name nocarrier1
    ip netns exec "$NS2" ip addr add 10.200.0.6/24 dev nocarrier0
    ip netns exec "$NS2" ip link set nocarrier0 up
    # Not grep -q: it stops reading early, which fails `ip` with pipefail.
    poll_while "lost to an interface without carrier" 5 \
        "${via/-qE/-E} 10\\.200\\.0\\.5 dev $VETH2 ' >/dev/null"
    echo "  stays with its subnet on a second interface"

    ip netns exec "$NS2" ip route add 10.255.0.1/32 via 198.51.100.1 dev "$VETH2" onlink
    poll_until "route not installed via an onlink gateway" 15 \
        "$via 198\\.51\\.100\\.1 dev $VETH2 .*onlink'"
    echo "  installed via an onlink gateway"

    cleanup
}

test_link_local_peering
test_link_local_other_link
test_link_local_global_next_hop
test_local_next_hop "IPv6 route over IPv4 session" 0.0.0.0:13179 \
    10.200.0.1 10.200.0.2 ipv6 2001:db8:99::/48 2001:db8:ffff::1 2001:db8:200::1
test_local_next_hop "IPv4 route over IPv6 session" "[::]:13179" \
    2001:db8:200::1 2001:db8:200::2 ipv4 10.99.0.0/24 192.168.1.1 10.200.0.1
test_local_next_hop "IPv4 peers on a dual-stack listener" "[::]:13179" \
    ::ffff:10.200.0.1 ::ffff:10.200.0.2 ipv4 10.99.0.0/24 192.168.1.1 10.200.0.1
test_multihop "" no
test_multihop true yes
test_krib_install "$RTD" 20 ""
test_krib_install "$BGPD" 30 "
  metric 30
"
test_krib_link_local_next_hop
test_krib_recursive_next_hop

echo "All Linux system tests passed"
