// Copyright 2026 ggrt Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use ggrt::bgp::{
    ActionsConfig, Afi, AfiSafi, BgpState, Config, Error, NextHopAddr, PathAttrs, PeerConfig,
    PolicyDirection, RouteKey, RouteSource, Safi, Server, StatementConfig, Table,
};
use ggrt::conf::bgp::{PrometheusConfig, TelemetryConfig};
use ggrt::net::IpNetwork;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{sleep, Instant};

async fn poll_until<F, Fut>(mut check: F, msg: &str)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(30);
    while !check().await {
        assert!(Instant::now() < deadline, "{msg}");
        sleep(Duration::from_millis(50)).await;
    }
}

async fn start(asn: u32, ip: Ipv4Addr) -> Server {
    let mut config = Config::new(asn, ip).with_listen_addr(SocketAddr::new(IpAddr::V4(ip), 0));
    config.connect_retry_secs = 1;
    Server::start(config).await.unwrap()
}

// Two servers built only from the ggrt facade peer with each other, and a
// route one announces reaches the other.
#[tokio::test]
async fn test_peer_and_announce() {
    let ip1 = Ipv4Addr::new(127, 0, 0, 1);
    let ip2 = Ipv4Addr::new(127, 0, 0, 2);
    let bgp1 = start(65001, ip1).await;
    let bgp2 = start(65002, ip2).await;
    let port1 = bgp1.server_info().await.unwrap().listen_port;
    let port2 = bgp2.server_info().await.unwrap().listen_port;

    for (bgp, local_ip, peer_ip, asn, port) in [
        (&bgp1, ip1, ip2, 65002, port2),
        (&bgp2, ip2, ip1, 65001, port1),
    ] {
        bgp.add_peer(PeerConfig {
            port,
            local_addr: Some(IpAddr::V4(local_ip)),
            ..PeerConfig::new(peer_ip.into(), asn)
        })
        .await
        .unwrap();
    }
    // eBGP sends and accepts nothing without a policy (RFC 8212).
    let permit_all = StatementConfig {
        name: None,
        conditions: Default::default(),
        actions: ActionsConfig {
            accept: Some(true),
            ..Default::default()
        },
    };
    let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
    for (bgp, peer_ip, direction) in [
        (&bgp1, ip2, PolicyDirection::Export),
        (&bgp2, ip1, PolicyDirection::Import),
    ] {
        bgp.add_policy("permit-all".into(), vec![permit_all.clone()])
            .await
            .unwrap();
        bgp.set_policy_assignment(
            IpAddr::V4(peer_ip),
            ipv4_unicast,
            direction,
            vec!["permit-all".into()],
        )
        .await
        .unwrap();
    }
    poll_until(
        || async {
            bgp1.peer(IpAddr::V4(ip2))
                .await
                .is_ok_and(|peer| peer.state == BgpState::Established)
        },
        "Timeout waiting for peer to establish",
    )
    .await;

    let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
    let next_hop = NextHopAddr::from(IpAddr::V4(ip1));
    bgp1.add_route(RouteKey::Prefix(prefix), PathAttrs::local(next_hop))
        .await
        .unwrap();

    poll_until(
        || async {
            let routes = bgp2.routes(Table::Loc, None).await.unwrap();
            routes.iter().any(|route| {
                route.key == RouteKey::Prefix(prefix)
                    && route.paths.iter().any(|path| {
                        matches!(path.source(), RouteSource::Ebgp { peer_ip, .. } if peer_ip == IpAddr::V4(ip1))
                            && path.as_path().iter().any(|seg| seg.asn_list == vec![65001])
                    })
            })
        },
        "Timeout waiting for route on server 2",
    )
    .await;

    bgp1.shutdown().await.unwrap();
    bgp2.shutdown().await.unwrap();
    assert_eq!(bgp1.peers().await.unwrap_err(), Error::Stopped);
}

// The BGP and Prometheus addresses are free once shutdown returns.
#[tokio::test(flavor = "multi_thread")]
async fn test_restart_on_same_address() {
    let ip = Ipv4Addr::LOCALHOST;
    let free_addr = || {
        let listener = TcpListener::bind((ip, 0)).unwrap();
        listener.local_addr().unwrap()
    };
    let config = Config::new(65001, ip).with_listen_addr(free_addr());

    // Repeated because a listener closed late is a race.
    for round in 0..300 {
        let bgp = Server::start(config.clone())
            .await
            .unwrap_or_else(|e| panic!("start {round}: {e}"));
        bgp.shutdown().await.unwrap();
    }

    let scrape_addr = free_addr();
    let config = config.with_telemetry(TelemetryConfig {
        sink: None,
        prometheus: Some(PrometheusConfig {
            listen: scrape_addr.to_string(),
            ..Default::default()
        }),
    });
    for round in 0..50 {
        let bgp = Server::start(config.clone()).await.unwrap();
        poll_until(
            || async { TcpStream::connect(scrape_addr).await.is_ok() },
            "Timeout waiting for the Prometheus listener",
        )
        .await;
        bgp.shutdown().await.unwrap();
        if let Err(e) = TcpListener::bind(scrape_addr) {
            panic!("Prometheus address after shutdown {round}: {e}");
        }
    }
}
