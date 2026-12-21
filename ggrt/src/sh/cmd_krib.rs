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

//! `show krib ...` commands.

use std::error::Error;
use std::iter;

use ggrt::krib::grpc::proto::{
    krib_service_client::KribServiceClient, Gateway, ListNextHopsRequest, ListRoutesRequest,
    NextHop, NextHopKind, NextHopState, NextHopStatus, Route, RouteKind, RouteProtocol, RouteState,
};
use tonic::transport::Channel;

const ROUTE_HEADER: [&str; 7] = [
    "Prefix",
    "Proto",
    "Metric",
    "Next hop",
    "Gateway",
    "Interface",
    "State",
];

const NEXT_HOP_HEADER: [&str; 7] = [
    "Next hop",
    "Type",
    "Route",
    "Metric",
    "Gateway",
    "Interface",
    "State",
];

pub async fn show_routes(
    client: &mut KribServiceClient<Channel>,
    prefix: Option<String>,
    state: Option<RouteState>,
) -> Result<(), Box<dyn Error>> {
    let request = ListRoutesRequest {
        prefix,
        state: state.map(i32::from),
    };
    let mut stream = client.list_routes(request).await?.into_inner();
    let mut rows = Vec::new();
    let mut total = 0;
    while let Some(route) = stream.message().await? {
        rows.extend(route_rows(&route));
        total += 1;
    }
    if total == 0 {
        outln!("No routes");
        return Ok(());
    }
    out!("{}", format_table(ROUTE_HEADER, &rows));
    outln!("\nTotal routes: {}", total);
    Ok(())
}

pub async fn show_nhs(client: &mut KribServiceClient<Channel>) -> Result<(), Box<dyn Error>> {
    let mut stream = client
        .list_next_hops(ListNextHopsRequest {})
        .await?
        .into_inner();
    let mut rows = Vec::new();
    let mut total = 0;
    while let Some(status) = stream.message().await? {
        rows.extend(nh_rows(&status));
        total += 1;
    }
    if total == 0 {
        outln!("No next hops");
        return Ok(());
    }
    out!("{}", format_table(NEXT_HOP_HEADER, &rows));
    outln!("\nTotal next hops: {}", total);
    Ok(())
}

/// One row, and one more for each further next hop or gateway.
fn route_rows(route: &Route) -> Vec<[String; 7]> {
    let state = match (route.state(), &route.error) {
        (RouteState::Failed, Some(error)) => format!("failed: {}", error),
        (RouteState::Skipped, _) => "skipped: connected subnet".to_string(),
        (state, _) => route_state_name(state).to_string(),
    };
    let protocol = match route.protocol {
        Some(_) => match route.protocol() {
            RouteProtocol::Bgp => "bgp",
            RouteProtocol::Unspecified => "unknown",
        },
        None if route.state() == RouteState::Kernel => "kernel",
        None => "-",
    };
    let no_gateway = match route.kind() {
        RouteKind::Blackhole => "blackhole",
        RouteKind::Unreachable => "unreachable",
        RouteKind::Prohibit => "prohibit",
        RouteKind::Unicast | RouteKind::Unspecified => "-",
    };
    let mut rows: Vec<[String; 7]> = Vec::new();
    for line in 0..route.next_hops.len().max(route.gateways.len()).max(1) {
        let first = line == 0;
        let nh = route.next_hops.get(line).map(format_nh);
        let gateway = route.gateways.get(line);
        rows.push([
            cell(first, &route.prefix),
            cell(first, protocol),
            cell(first, &route.metric.to_string()),
            nh.unwrap_or_else(|| cell(first, "-")),
            gateway.map_or_else(
                || cell(first, no_gateway),
                |gateway| format_gateway(gateway, &route.gateways),
            ),
            gateway.map_or_else(|| cell(first, "-"), |gateway| gateway.interface.clone()),
            cell(first, &state),
        ]);
    }
    rows
}

/// One row, and one more for each further gateway.
fn nh_rows(status: &NextHopStatus) -> Vec<[String; 7]> {
    let nh = status.next_hop.clone().unwrap_or_default();
    let kind = match nh.kind() {
        NextHopKind::Direct => "direct",
        NextHopKind::Recursive => "recursive",
        NextHopKind::LinkLocal => "link-local",
        NextHopKind::Unspecified => "unknown",
    };
    let state = match status.state() {
        NextHopState::Pending => "pending",
        NextHopState::Reachable => "reachable",
        NextHopState::Unreachable => "unreachable",
        NextHopState::Blackhole => "blackhole",
        NextHopState::Loop => "loop",
        NextHopState::Unspecified => "unknown",
    };
    let metric = status.metric.map(|metric| metric.to_string());
    (0..status.gateways.len().max(1))
        .map(|line| {
            let first = line == 0;
            let gateway = status.gateways.get(line);
            [
                cell(first, &format_nh(&nh)),
                cell(first, kind),
                cell(first, status.route.as_deref().unwrap_or("-")),
                cell(first, metric.as_deref().unwrap_or("-")),
                gateway.map_or("-".to_string(), |gateway| {
                    format_gateway(gateway, &status.gateways)
                }),
                gateway.map_or("-".to_string(), |gateway| gateway.interface.clone()),
                cell(first, state),
            ]
        })
        .collect()
}

/// Only the first row of an entry has the values that it has once.
fn cell(first: bool, value: &str) -> String {
    if first {
        value.to_string()
    } else {
        String::new()
    }
}

/// `fe80::2%eth1` for a link-local address.
fn format_nh(nh: &NextHop) -> String {
    match &nh.interface {
        Some(interface) => format!("{}%{}", nh.addr, interface),
        None => nh.addr.clone(),
    }
}

/// With its weight if the gateways' weights differ.
fn format_gateway(gateway: &Gateway, all: &[Gateway]) -> String {
    let addr = gateway.addr.as_deref().unwrap_or("-");
    if all.iter().any(|other| other.weight != gateway.weight) {
        format!("{} weight {}", addr, gateway.weight)
    } else {
        addr.to_string()
    }
}

pub fn route_state_name(state: RouteState) -> &'static str {
    match state {
        RouteState::Installed => "installed",
        RouteState::Pending => "pending",
        RouteState::Unreachable => "unreachable",
        RouteState::Blackhole => "blackhole",
        RouteState::Failed => "failed",
        RouteState::Stale => "stale",
        RouteState::Kernel => "kernel",
        RouteState::Skipped => "skipped",
        RouteState::Unspecified => "unknown",
    }
}

/// Columns as wide as their longest value, two spaces apart.
fn format_table<const N: usize>(header: [&str; N], rows: &[[String; N]]) -> String {
    let mut widths = header.map(str::len);
    for row in rows {
        for (width, value) in widths.iter_mut().zip(row) {
            *width = (*width).max(value.len());
        }
    }
    let mut table = String::new();
    let header = header.map(str::to_string);
    for row in iter::once(&header).chain(rows) {
        let mut line = String::new();
        for (value, width) in row.iter().zip(widths) {
            line.push_str(&format!("{:<width$}  ", value));
        }
        table.push_str(line.trim_end());
        table.push('\n');
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway(addr: Option<&str>, weight: u32) -> Gateway {
        Gateway {
            addr: addr.map(str::to_string),
            interface: "eth0".to_string(),
            weight,
        }
    }

    fn nh(addr: &str, kind: NextHopKind) -> NextHop {
        NextHop {
            addr: addr.to_string(),
            kind: kind.into(),
            interface: None,
        }
    }

    fn bgp_route(prefix: &str, nhs: &[&str], state: RouteState) -> Route {
        Route {
            prefix: prefix.to_string(),
            protocol: Some(RouteProtocol::Bgp.into()),
            metric: 20,
            kind: RouteKind::Unicast.into(),
            next_hops: nhs
                .iter()
                .map(|addr| nh(addr, NextHopKind::Direct))
                .collect(),
            gateways: Vec::new(),
            state: state.into(),
            error: None,
        }
    }

    fn kernel_route(prefix: &str, kind: RouteKind, gateways: Vec<Gateway>) -> Route {
        Route {
            protocol: None,
            metric: 0,
            kind: kind.into(),
            gateways,
            ..bgp_route(prefix, &[], RouteState::Kernel)
        }
    }

    #[test]
    fn test_route_table() {
        let routes = [
            Route {
                gateways: vec![gateway(Some("192.0.2.1"), 1), gateway(Some("192.0.2.2"), 3)],
                ..bgp_route(
                    "10.0.0.0/24",
                    &["192.0.2.1", "192.0.2.2"],
                    RouteState::Installed,
                )
            },
            bgp_route("10.0.1.0/24", &["10.255.0.9"], RouteState::Unreachable),
            Route {
                gateways: vec![gateway(Some("192.0.2.7"), 1)],
                error: Some("route exists".to_string()),
                ..bgp_route("10.0.2.0/24", &["192.0.2.7"], RouteState::Failed)
            },
            Route {
                gateways: vec![gateway(Some("192.0.2.7"), 1)],
                ..bgp_route("192.0.2.0/24", &["192.0.2.7"], RouteState::Skipped)
            },
            kernel_route("192.0.2.0/24", RouteKind::Unicast, vec![gateway(None, 1)]),
            kernel_route("203.0.113.0/24", RouteKind::Blackhole, Vec::new()),
        ];
        let rows: Vec<_> = routes.iter().flat_map(route_rows).collect();
        let expected = "\
Prefix          Proto   Metric  Next hop    Gateway             Interface  State
10.0.0.0/24     bgp     20      192.0.2.1   192.0.2.1 weight 1  eth0       installed
                                192.0.2.2   192.0.2.2 weight 3  eth0
10.0.1.0/24     bgp     20      10.255.0.9  -                   -          unreachable
10.0.2.0/24     bgp     20      192.0.2.7   192.0.2.7           eth0       failed: route exists
192.0.2.0/24    bgp     20      192.0.2.7   192.0.2.7           eth0       skipped: connected subnet
192.0.2.0/24    kernel  0       -           -                   eth0       kernel
203.0.113.0/24  kernel  0       -           blackhole           -          kernel
";
        assert_eq!(format_table(ROUTE_HEADER, &rows), expected);
    }

    #[test]
    fn test_nh_table() {
        let statuses = [
            NextHopStatus {
                next_hop: Some(nh("10.255.0.1", NextHopKind::Recursive)),
                state: NextHopState::Reachable.into(),
                route: Some("10.255.0.0/16".to_string()),
                metric: Some(10),
                gateways: vec![gateway(Some("192.0.2.1"), 1), gateway(Some("192.0.2.2"), 1)],
            },
            NextHopStatus {
                next_hop: Some(NextHop {
                    interface: Some("eth1".to_string()),
                    ..nh("fe80::2", NextHopKind::LinkLocal)
                }),
                state: NextHopState::Unreachable.into(),
                route: None,
                metric: None,
                gateways: Vec::new(),
            },
        ];
        let rows: Vec<_> = statuses.iter().flat_map(nh_rows).collect();
        let expected = "\
Next hop      Type        Route          Metric  Gateway    Interface  State
10.255.0.1    recursive   10.255.0.0/16  10      192.0.2.1  eth0       reachable
                                                 192.0.2.2  eth0
fe80::2%eth1  link-local  -              -       -          -          unreachable
";
        assert_eq!(format_table(NEXT_HOP_HEADER, &rows), expected);
    }
}
