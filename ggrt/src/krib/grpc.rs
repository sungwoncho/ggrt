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

//! krib's gRPC service: its routes, next hops and config, for ggsh.

use std::collections::HashMap;
use std::net::IpAddr;
use std::vec;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::Iter;
use tonic::{Request, Response, Status, Streaming};

use self::proto::krib_service_server::KribService;
use super::config::{ConfigClient, ConfigError};
use super::{
    IfaceIndex, IfaceName, KribClient, NextHop, NextHopInfo, ObservedNextHop, ObservedRouteKind,
    ResolvedNextHop, RouteInfo, RouteProtocol, RouteState, Via,
};
use crate::conf::grpc::proto::{ApplyConfigRequest, ApplyConfigResponse, GetConfigRequest};
use crate::conf::grpc::{change_from_stream, config_to_stream, ConfigStream};
use crate::net::IpNetwork;

// Include generated protobuf code
#[allow(clippy::result_large_err)]
pub mod proto {
    tonic::include_proto!("ggrt.krib");
}

/// Most prefixes to ask krib for at once. It handles other work between pages.
const PAGE_PREFIXES: usize = 1000;

/// Serves krib's routes, next hops and config.
pub struct KribGrpcService {
    krib: KribClient,
    config: ConfigClient,
}

impl KribGrpcService {
    pub fn new(krib: KribClient, config: ConfigClient) -> Self {
        KribGrpcService { krib, config }
    }

    /// None if krib has stopped.
    async fn iface_names(&self) -> Option<IfaceNames> {
        let ifaces = self.krib.ifaces().await?;
        let names = ifaces.into_iter().map(|iface| (iface.index, iface.name));
        Some(IfaceNames(names.collect()))
    }
}

#[tonic::async_trait]
impl KribService for KribGrpcService {
    type ListRoutesStream = ReceiverStream<Result<proto::Route, Status>>;
    type GetConfigStream = ConfigStream;
    type ListNextHopsStream = Iter<vec::IntoIter<Result<proto::NextHopStatus, Status>>>;

    async fn list_routes(
        &self,
        request: Request<proto::ListRoutesRequest>,
    ) -> Result<Response<Self::ListRoutesStream>, Status> {
        let request = request.into_inner();
        let wanted = match request.state {
            Some(state) => Some(
                proto::RouteState::try_from(state)
                    .map_err(|err| Status::invalid_argument(err.to_string()))?,
            ),
            None => None,
        };
        let prefixes = match request.prefix {
            Some(prefix) => vec![prefix
                .parse::<IpNetwork>()
                .map_err(Status::invalid_argument)?],
            None => {
                let mut prefixes = self.krib.prefixes().await.ok_or_else(krib_stopped)?;
                prefixes.sort_unstable_by_key(addr_and_length);
                prefixes
            }
        };
        let iface_names = self.iface_names().await.ok_or_else(krib_stopped)?;
        let krib = self.krib.clone();
        let (tx, rx) = mpsc::channel(PAGE_PREFIXES);
        tokio::spawn(async move {
            for page in prefixes.chunks(PAGE_PREFIXES) {
                let Some(routes) = krib.routes(page.to_vec()).await else {
                    let _ = tx.send(Err(krib_stopped())).await;
                    return;
                };
                for route in routes {
                    let route = route_to_proto(&route, &iface_names);
                    if wanted.is_some_and(|wanted| wanted != route.state()) {
                        continue;
                    }
                    if tx.send(Ok(route)).await.is_err() {
                        // The client is gone.
                        return;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn list_next_hops(
        &self,
        _request: Request<proto::ListNextHopsRequest>,
    ) -> Result<Response<Self::ListNextHopsStream>, Status> {
        let mut nhs = self.krib.nhs().await.ok_or_else(krib_stopped)?;
        nhs.sort_unstable_by_key(|info| info.nh);
        let iface_names = self.iface_names().await.ok_or_else(krib_stopped)?;
        let statuses: Vec<_> = nhs
            .iter()
            .map(|info| nh_info_to_proto(info, &iface_names))
            .map(Ok)
            .collect();
        Ok(Response::new(tokio_stream::iter(statuses)))
    }

    async fn get_config(
        &self,
        _request: Request<GetConfigRequest>,
    ) -> Result<Response<Self::GetConfigStream>, Status> {
        let config = self.config.get_config().await.map_err(config_status)?;
        Ok(Response::new(config_to_stream(config)))
    }

    async fn apply_config(
        &self,
        request: Request<Streaming<ApplyConfigRequest>>,
    ) -> Result<Response<ApplyConfigResponse>, Status> {
        let change = change_from_stream(request.into_inner()).await?;
        let hash = self.config.apply_config(change).await;
        let hash = hash.map_err(config_status)?;
        Ok(Response::new(ApplyConfigResponse { hash }))
    }
}

fn config_status(err: ConfigError) -> Status {
    let message = err.to_string();
    match err {
        ConfigError::Invalid(_) => Status::invalid_argument(message),
        ConfigError::Conflict(_) => Status::aborted(message),
        ConfigError::Write(_) => Status::internal(message),
        ConfigError::Stopped => Status::unavailable(message),
    }
}

fn krib_stopped() -> Status {
    Status::unavailable("krib has stopped")
}

/// Sorts prefixes by address, IPv4 first, then shortest first.
fn addr_and_length(prefix: &IpNetwork) -> (IpAddr, u8) {
    match prefix {
        IpNetwork::V4(net) => (IpAddr::V4(net.addr), net.prefix_length),
        IpNetwork::V6(net) => (IpAddr::V6(net.addr), net.prefix_length),
    }
}

/// The interfaces' names by index.
struct IfaceNames(HashMap<IfaceIndex, IfaceName>);

impl IfaceNames {
    /// `ifindex 7` if the interface is gone.
    fn name(&self, ifindex: IfaceIndex) -> IfaceName {
        match self.0.get(&ifindex) {
            Some(name) => name.clone(),
            None => format!("ifindex {}", ifindex.get()),
        }
    }
}

fn route_to_proto(route: &RouteInfo, iface_names: &IfaceNames) -> proto::Route {
    let (state, error) = match &route.state {
        RouteState::Installed => (proto::RouteState::Installed, None),
        RouteState::Pending => (proto::RouteState::Pending, None),
        RouteState::Unreachable => (proto::RouteState::Unreachable, None),
        RouteState::Blackhole => (proto::RouteState::Blackhole, None),
        RouteState::Failed(err) => (proto::RouteState::Failed, Some(err.to_string())),
        RouteState::Stale => (proto::RouteState::Stale, None),
        RouteState::Kernel => (proto::RouteState::Kernel, None),
        RouteState::Skipped => (proto::RouteState::Skipped, None),
    };
    let kind = match route.kind {
        ObservedRouteKind::Unicast => proto::RouteKind::Unicast,
        ObservedRouteKind::Blackhole => proto::RouteKind::Blackhole,
        ObservedRouteKind::Unreachable => proto::RouteKind::Unreachable,
        ObservedRouteKind::Prohibit => proto::RouteKind::Prohibit,
    };
    let protocol = route.protocol.map(|protocol| match protocol {
        RouteProtocol::Bgp => proto::RouteProtocol::Bgp,
    });
    let nhs = route.nhs.iter();
    let gateways = route.gateways.iter();
    proto::Route {
        prefix: route.prefix.to_string(),
        protocol: protocol.map(i32::from),
        metric: route.metric,
        kind: kind.into(),
        next_hops: nhs.map(|nh| nh_to_proto(nh, iface_names)).collect(),
        gateways: gateways
            .map(|gateway| gateway_to_proto(gateway, iface_names))
            .collect(),
        state: state.into(),
        error,
    }
}

fn nh_to_proto(nh: &NextHop, iface_names: &IfaceNames) -> proto::NextHop {
    let (addr, kind, interface) = match nh {
        NextHop::Direct(addr) => (*addr, proto::NextHopKind::Direct, None),
        NextHop::Recursive(addr) => (*addr, proto::NextHopKind::Recursive, None),
        NextHop::LinkLocal(addr, ifindex) => (
            IpAddr::V6(*addr),
            proto::NextHopKind::LinkLocal,
            Some(iface_names.name(*ifindex)),
        ),
    };
    proto::NextHop {
        addr: addr.to_string(),
        kind: kind.into(),
        interface,
    }
}

fn gateway_to_proto(nh: &ObservedNextHop, iface_names: &IfaceNames) -> proto::Gateway {
    let addr = match nh.via {
        Via::Gateway(gateway) => Some(gateway.addr.to_string()),
        Via::Iface(_) => None,
    };
    proto::Gateway {
        addr,
        interface: iface_names.name(nh.via.ifindex()),
        weight: nh.weight.get().into(),
    }
}

fn nh_info_to_proto(info: &NextHopInfo, iface_names: &IfaceNames) -> proto::NextHopStatus {
    let (state, metric, lookup) = match &info.resolved {
        None => (proto::NextHopState::Pending, None, None),
        Some(ResolvedNextHop::Reachable {
            metric, lookups, ..
        }) => (
            proto::NextHopState::Reachable,
            Some(*metric),
            lookups.first(),
        ),
        Some(ResolvedNextHop::Blackhole { metric, lookups }) => (
            proto::NextHopState::Blackhole,
            Some(*metric),
            lookups.first(),
        ),
        Some(ResolvedNextHop::Unreachable) => (proto::NextHopState::Unreachable, None, None),
        Some(ResolvedNextHop::Loop) => (proto::NextHopState::Loop, None, None),
    };
    let gateways = info.resolved.as_ref().and_then(ResolvedNextHop::gateways);
    let gateways = gateways.into_iter().flatten().map(|(gateway, weight)| {
        let nh = ObservedNextHop::new(Via::Gateway(*gateway), *weight);
        gateway_to_proto(&nh, iface_names)
    });
    proto::NextHopStatus {
        next_hop: Some(nh_to_proto(&info.nh, iface_names)),
        state: state.into(),
        route: lookup.map(|lookup| lookup.prefix.to_string()),
        metric,
        gateways: gateways.collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::RouteState;
    use std::path::PathBuf;

    use tokio_stream::StreamExt;

    use crate::krib::iface::iface_index;
    use crate::krib::{
        self, IfaceInfo, KernelError, KribChange, MemoryKernel, ObservedRoute, ProtocolRoute,
        RouteInstall, Weight,
    };
    use crate::telemetry::Telemetry;

    fn net(prefix: &str) -> IpNetwork {
        prefix.parse().unwrap()
    }

    fn addr(addr: &str) -> IpAddr {
        addr.parse().unwrap()
    }

    /// A route of another program, straight out of eth0 without a gateway.
    fn other_route(prefix: &str, metric: u32, kind: ObservedRouteKind) -> ObservedRoute {
        let nhs = match kind {
            ObservedRouteKind::Unicast => {
                vec![ObservedNextHop::new(
                    Via::Iface(iface_index(2)),
                    Weight::ONE,
                )]
            }
            _ => Vec::new(),
        };
        ObservedRoute {
            prefix: net(prefix),
            metric,
            ours: false,
            connected: kind == ObservedRouteKind::Unicast,
            kind,
            nhs,
            nh_id: None,
            other_attrs: Box::default(),
        }
    }

    fn bgp_route(prefix: &str, nhs: &[NextHop]) -> KribChange {
        KribChange::Set(ProtocolRoute {
            protocol: RouteProtocol::Bgp,
            prefix: net(prefix),
            nhs: nhs.iter().map(|nh| (*nh, Weight::ONE)).collect(),
        })
    }

    fn with_krib(krib: KribClient) -> KribGrpcService {
        let config = ConfigClient::start(PathBuf::new(), None, krib.clone());
        KribGrpcService::new(krib, config)
    }

    /// krib with eth0 on 192.0.2.0/24, and routes in several states.
    async fn service() -> KribGrpcService {
        let kernel = MemoryKernel::new();
        kernel.set_ifaces(vec![IfaceInfo {
            index: iface_index(2),
            name: "eth0".to_string(),
            addrs: vec![addr("192.0.2.10")],
            up: true,
        }]);
        for route in [
            other_route("192.0.2.0/24", 0, ObservedRouteKind::Unicast),
            other_route("203.0.113.0/24", 5, ObservedRouteKind::Blackhole),
        ] {
            kernel.add_other_route(route, false);
        }
        kernel.set_error(net("10.0.2.0/24"), Some(KernelError::Exists));
        let install = RouteInstall::On {
            metric: 20,
            retain_fib: false,
            fib_sync_interval: None,
        };
        let krib = krib::start(kernel, install, Telemetry::default())
            .await
            .unwrap();
        krib.update(vec![
            bgp_route(
                "10.0.0.0/24",
                &[
                    NextHop::Direct(addr("192.0.2.1")),
                    NextHop::Direct(addr("192.0.2.2")),
                ],
            ),
            bgp_route("10.0.1.0/24", &[NextHop::Recursive(addr("10.255.0.9"))]),
            bgp_route("10.0.2.0/24", &[NextHop::Direct(addr("192.0.2.1"))]),
            bgp_route("10.0.3.0/24", &[NextHop::Recursive(addr("203.0.113.1"))]),
            bgp_route("10.0.4.0/24", &[NextHop::Recursive(addr("10.0.0.1"))]),
            bgp_route("192.0.2.0/24", &[NextHop::Direct(addr("192.0.2.1"))]),
        ]);
        // Handled only once everything before it is written.
        krib.converged();
        with_krib(krib)
    }

    /// `prefix state: gateways` for each route.
    async fn routes(
        service: &KribGrpcService,
        prefix: Option<&str>,
        state: Option<RouteState>,
    ) -> Vec<String> {
        let request = proto::ListRoutesRequest {
            prefix: prefix.map(str::to_string),
            state: state.map(i32::from),
        };
        let response = service.list_routes(Request::new(request)).await.unwrap();
        let routes: Vec<_> = response.into_inner().collect().await;
        routes
            .into_iter()
            .map(|route| {
                let route = route.unwrap();
                format!(
                    "{} {:?} {}: {}",
                    route.prefix,
                    route.state(),
                    route.error.as_deref().unwrap_or("-"),
                    gateways(&route.gateways)
                )
            })
            .collect()
    }

    fn gateways(gateways: &[proto::Gateway]) -> String {
        let gateways = gateways.iter().map(|gateway| {
            let addr = gateway.addr.as_deref().unwrap_or("-");
            format!("{} {}", addr, gateway.interface)
        });
        gateways.collect::<Vec<_>>().join(", ")
    }

    #[tokio::test]
    async fn test_list_routes() {
        let service = service().await;
        let all = [
            "10.0.0.0/24 Installed -: 192.0.2.1 eth0, 192.0.2.2 eth0",
            "10.0.1.0/24 Unreachable -: ",
            "10.0.2.0/24 Failed route exists: 192.0.2.1 eth0",
            "10.0.3.0/24 Blackhole -: ",
            "10.0.4.0/24 Installed -: 192.0.2.1 eth0, 192.0.2.2 eth0",
            "192.0.2.0/24 Skipped -: 192.0.2.1 eth0",
            "192.0.2.0/24 Kernel -: - eth0",
            "203.0.113.0/24 Kernel -: ",
        ];
        // (prefix, state, expected routes)
        let cases: [(Option<&str>, Option<RouteState>, &[&str]); 7] = [
            (None, None, &all),
            (None, Some(RouteState::Failed), &all[2..3]),
            (None, Some(RouteState::Skipped), &all[5..6]),
            (None, Some(RouteState::Kernel), &all[6..]),
            (Some("10.0.1.0/24"), None, &all[1..2]),
            (Some("10.0.1.0/24"), Some(RouteState::Installed), &[]),
            (Some("10.0.9.0/24"), None, &[]),
        ];
        for (prefix, state, expected) in cases {
            let found = routes(&service, prefix, state).await;
            assert_eq!(found, expected, "{:?} {:?}", prefix, state);
        }

        let request = proto::ListRoutesRequest {
            prefix: Some("10.0.0.0".to_string()),
            state: None,
        };
        assert!(service.list_routes(Request::new(request)).await.is_err());
    }

    #[tokio::test]
    async fn test_list_next_hops() {
        let service = service().await;
        let request = Request::new(proto::ListNextHopsRequest {});
        let response = service.list_next_hops(request).await.unwrap();
        let statuses: Vec<_> = response.into_inner().collect().await;
        let found: Vec<String> = statuses
            .into_iter()
            .map(|status| {
                let status = status.unwrap();
                let nh = status.next_hop.clone().unwrap();
                format!(
                    "{} {:?} {:?} {} {:?}: {}",
                    nh.addr,
                    nh.kind(),
                    status.state(),
                    status.route.as_deref().unwrap_or("-"),
                    status.metric,
                    gateways(&status.gateways)
                )
            })
            .collect();
        let expected = [
            "192.0.2.1 Direct Reachable - Some(0): 192.0.2.1 eth0",
            "192.0.2.2 Direct Reachable - Some(0): 192.0.2.2 eth0",
            "10.0.0.1 Recursive Reachable 10.0.0.0/24 Some(0): 192.0.2.1 eth0, 192.0.2.2 eth0",
            "10.255.0.9 Recursive Unreachable - None: ",
            "203.0.113.1 Recursive Blackhole 203.0.113.0/24 Some(5): ",
        ];
        assert_eq!(found, expected);
    }

    #[tokio::test]
    async fn test_stale_route() {
        let kernel = MemoryKernel::new();
        let stale = ObservedRoute {
            ours: true,
            ..other_route("10.0.5.0/24", 20, ObservedRouteKind::Unicast)
        };
        kernel.add_other_route(stale, false);
        let install = RouteInstall::On {
            metric: 20,
            retain_fib: true,
            fib_sync_interval: None,
        };
        let krib = krib::start(kernel, install, Telemetry::default())
            .await
            .unwrap();
        let service = with_krib(krib);
        assert_eq!(
            routes(&service, None, None).await,
            ["10.0.5.0/24 Stale -: - ifindex 2"]
        );
    }
}
