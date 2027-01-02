// Copyright 2025 bgpgg Authors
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

use crate::bgp::policy::DefinedSetType;
use crate::bgp::rpki::vrp::RpkiValidation;
use crate::bgp::server::{Error, PolicyDirection, ResetType, Server, Table};
use crate::bgp::table::RouteKey;
use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{Asn, PeerAddr, RpkiCacheConfig, TransportType};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, SocketAddr};
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status};

use super::proto::{
    self, bgp_service_server::BgpService, AddBmpServerRequest, AddBmpServerResponse,
    AddDefinedSetRequest, AddDefinedSetResponse, AddPeerRequest, AddPeerResponse, AddPolicyRequest,
    AddPolicyResponse, AddRouteRequest, AddRouteResponse, AddRouteStreamResponse,
    AddRpkiCacheRequest, AddRpkiCacheResponse, DisablePeerRequest, DisablePeerResponse,
    EnablePeerRequest, EnablePeerResponse, GetPeerRequest, GetPeerResponse,
    GetRpkiValidationRequest, GetRpkiValidationResponse, GetServerInfoRequest,
    GetServerInfoResponse, ListBmpServersRequest, ListBmpServersResponse, ListDefinedSetsRequest,
    ListDefinedSetsResponse, ListPeersRequest, ListPeersResponse, ListPoliciesRequest,
    ListPoliciesResponse, ListRoutesRequest, ListRoutesResponse, ListRpkiCachesRequest,
    ListRpkiCachesResponse, Peer as ProtoPeer, PeerStatistics as ProtoPeerStatistics,
    RemoveBmpServerRequest, RemoveBmpServerResponse, RemoveDefinedSetRequest,
    RemoveDefinedSetResponse, RemovePeerRequest, RemovePeerResponse, RemovePolicyRequest,
    RemovePolicyResponse, RemoveRouteRequest, RemoveRouteResponse, RemoveRpkiCacheRequest,
    RemoveRpkiCacheResponse, ResetPeerRequest, ResetPeerResponse, Route as ProtoRoute,
    RpkiCacheInfo, RpkiVrp, SetPeerGracefulShutdownRequest, SetPeerGracefulShutdownResponse,
    SetPolicyAssignmentRequest, SetPolicyAssignmentResponse,
};
use super::proto_peer::{
    peer_config_to_proto, peer_to_proto, proto_to_peer_config, to_proto_admin_state,
    to_proto_state, unix_ms,
};
use super::proto_route::{ip_route_from_proto, ls_route_from_proto, route_to_proto};

// Proto conversion functions from sibling modules
use super::proto_ls;
use super::proto_policy::{
    defined_set_config_to_proto, policy_info_to_proto, proto_to_actions_config,
    proto_to_defined_set_config, proto_to_statement_config,
};
use crate::conf::grpc::proto::{ApplyConfigRequest, ApplyConfigResponse, GetConfigRequest};
use crate::conf::grpc::{change_from_stream, config_to_stream, ConfigStream};

type PeerStream =
    std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<ProtoPeer, Status>> + Send>>;
type RouteStream =
    std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<ProtoRoute, Status>> + Send>>;

impl From<Error> for Status {
    fn from(err: Error) -> Status {
        let message = err.to_string();
        match err {
            Error::PeerNotFound(_) | Error::NotFound(_) => Status::not_found(message),
            Error::PeerExists(_) | Error::AlreadyExists(_) => Status::already_exists(message),
            Error::InvalidArgument(_) | Error::InvalidConfig(_) => {
                Status::invalid_argument(message)
            }
            Error::PeerNotEstablished(_) | Error::FailedPrecondition(_) => {
                Status::failed_precondition(message)
            }
            Error::Conflict(_) => Status::aborted(message),
            Error::Internal(_) | Error::Bind(..) => Status::internal(message),
            Error::Stopped => Status::unavailable(message),
        }
    }
}

/// For RPCs that report errors in the response body: `(success, message)`,
/// with `ok_message` on success.
fn reply(result: Result<(), Error>, ok_message: impl FnOnce() -> String) -> (bool, String) {
    match result {
        Ok(()) => (true, ok_message()),
        Err(err) => (false, err.to_string()),
    }
}

fn parse_peer_addr(addr: &str) -> Result<IpAddr, String> {
    addr.parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
        .map_err(|_| format!("invalid peer address: {}", addr))
}

fn rib_from_proto(rib_type: Option<i32>, peer_addr: Option<String>) -> Result<Table, String> {
    let rib_type = rib_type
        .and_then(|t| proto::RibType::try_from(t).ok())
        .unwrap_or(proto::RibType::Global);
    let peer = |name: &str| {
        let addr = peer_addr
            .as_deref()
            .ok_or_else(|| format!("peer_address required for {}", name))?;
        parse_peer_addr(addr)
    };
    match rib_type {
        proto::RibType::Global => Ok(Table::Loc),
        proto::RibType::AdjIn => Ok(Table::AdjIn(peer("ADJ_IN")?)),
        proto::RibType::AdjOut => Ok(Table::AdjOut(peer("ADJ_OUT")?)),
    }
}

fn ls_description(key: &RouteKey) -> String {
    match key {
        RouteKey::LinkState(nlri) => format!("LS {:?}", nlri.nlri_type),
        RouteKey::Prefix(prefix) => prefix.to_string(),
        RouteKey::Evpn(nlri) => nlri.to_string(),
    }
}

#[derive(Clone)]
pub struct BgpGrpcService {
    server: Server,
}

impl BgpGrpcService {
    pub fn new(server: Server) -> Self {
        Self { server }
    }
}

#[tonic::async_trait]
impl BgpService for BgpGrpcService {
    type ListPeersStreamStream = PeerStream;
    type ListRoutesStreamStream = RouteStream;
    type GetConfigStream = ConfigStream;

    async fn add_peer(
        &self,
        request: Request<AddPeerRequest>,
    ) -> Result<Response<AddPeerResponse>, Status> {
        let inner = request.into_inner();

        if let Some(ref cfg) = inner.config {
            if let Some(ttl) = cfg.ttl_min {
                if ttl == 0 || ttl > 255 {
                    return Err(Status::invalid_argument(
                        "ttl_min must be between 1 and 255",
                    ));
                }
            }
        }

        let ip = parse_peer_addr(&inner.addr).map_err(Status::invalid_argument)?;
        let interface = inner
            .config
            .as_ref()
            .and_then(|config| config.interface.clone());
        let addr = PeerAddr::new(ip, interface).map_err(Status::invalid_argument)?;
        let mut config = proto_to_peer_config(inner.config).map_err(Status::invalid_argument)?;
        config.addr = Some(addr.clone());
        config.name = inner.name;
        let (success, message) = reply(self.server.add_peer(config).await, || {
            format!("Peer {} added", addr)
        });
        Ok(Response::new(AddPeerResponse { success, message }))
    }

    async fn remove_peer(
        &self,
        request: Request<RemovePeerRequest>,
    ) -> Result<Response<RemovePeerResponse>, Status> {
        let addr = parse_peer_addr(&request.into_inner().addr).map_err(Status::invalid_argument)?;
        let (success, message) = reply(self.server.remove_peer(addr).await, || {
            format!("Peer {} removed", addr)
        });
        Ok(Response::new(RemovePeerResponse { success, message }))
    }

    async fn disable_peer(
        &self,
        request: Request<DisablePeerRequest>,
    ) -> Result<Response<DisablePeerResponse>, Status> {
        let addr = parse_peer_addr(&request.into_inner().addr).map_err(Status::invalid_argument)?;
        self.server.disable_peer(addr).await?;
        Ok(Response::new(DisablePeerResponse {}))
    }

    async fn enable_peer(
        &self,
        request: Request<EnablePeerRequest>,
    ) -> Result<Response<EnablePeerResponse>, Status> {
        let addr = parse_peer_addr(&request.into_inner().addr).map_err(Status::invalid_argument)?;
        self.server.enable_peer(addr).await?;
        Ok(Response::new(EnablePeerResponse {}))
    }

    async fn reset_peer(
        &self,
        request: Request<ResetPeerRequest>,
    ) -> Result<Response<ResetPeerResponse>, Status> {
        let req = request.into_inner();
        let addr = parse_peer_addr(&req.addr).map_err(Status::invalid_argument)?;

        let reset_type = match proto::ResetType::try_from(req.reset_type) {
            Ok(proto::ResetType::SoftIn) => ResetType::SoftIn,
            Ok(proto::ResetType::SoftOut) => ResetType::SoftOut,
            Ok(proto::ResetType::Soft) => ResetType::Soft,
            Ok(proto::ResetType::Hard) => ResetType::Hard,
            Err(_) => return Err(Status::invalid_argument("invalid reset type")),
        };

        let afi = req.afi.and_then(|a| match proto::Afi::try_from(a) {
            Ok(proto::Afi::Ipv4) => Some(Afi::Ipv4),
            Ok(proto::Afi::Ipv6) => Some(Afi::Ipv6),
            Err(_) => None,
        });

        let safi = req.safi.and_then(|s| match proto::Safi::try_from(s) {
            Ok(proto::Safi::Unicast) => Some(Safi::Unicast),
            Err(_) => None,
        });

        self.server.reset_peer(addr, reset_type, afi, safi).await?;
        Ok(Response::new(ResetPeerResponse {}))
    }

    async fn list_peers(
        &self,
        _request: Request<ListPeersRequest>,
    ) -> Result<Response<ListPeersResponse>, Status> {
        let peers = self.server.peers().await?;
        Ok(Response::new(ListPeersResponse {
            peers: peers.into_iter().map(peer_to_proto).collect(),
        }))
    }

    async fn list_peers_stream(
        &self,
        _request: Request<ListPeersRequest>,
    ) -> Result<Response<Self::ListPeersStreamStream>, Status> {
        let peers = self.server.peers_stream().await?;
        Ok(Response::new(Box::pin(peers.map(peer_to_proto).map(Ok))))
    }

    async fn get_peer(
        &self,
        request: Request<GetPeerRequest>,
    ) -> Result<Response<GetPeerResponse>, Status> {
        let addr = parse_peer_addr(&request.into_inner().addr).map_err(Status::invalid_argument)?;
        let peer = self.server.peer(addr).await?;

        let proto_peer = ProtoPeer {
            name: peer.name.clone(),
            addr: peer.addr.clone(),
            asn: peer.asn.map_or(0, Asn::get), // 0 for peers still in handshake
            state: to_proto_state(peer.state),
            admin_state: to_proto_admin_state(peer.admin_state),
            import_policies: peer.import_policies.clone(),
            export_policies: peer.export_policies.clone(),
            session_config: Some(peer_config_to_proto(&peer.config)),
            established_at_ms: peer.established_at.map(unix_ms),
        };

        let proto_statistics = ProtoPeerStatistics {
            open_sent: peer.statistics.open_sent,
            keepalive_sent: peer.statistics.keepalive_sent,
            update_sent: peer.statistics.update_sent,
            notification_sent: peer.statistics.notification_sent,
            open_received: peer.statistics.open_received,
            keepalive_received: peer.statistics.keepalive_received,
            update_received: peer.statistics.update_received,
            notification_received: peer.statistics.notification_received,
        };

        Ok(Response::new(GetPeerResponse {
            peer: Some(proto_peer),
            statistics: Some(proto_statistics),
        }))
    }

    async fn add_route(
        &self,
        request: Request<AddRouteRequest>,
    ) -> Result<Response<AddRouteResponse>, Status> {
        let (key, attrs, description) = match request.into_inner().route {
            Some(proto::add_route_request::Route::Ls(ls)) => {
                let (key, attrs) = ls_route_from_proto(*ls).map_err(Status::invalid_argument)?;
                let description = ls_description(&key);
                (key, attrs, description)
            }
            Some(proto::add_route_request::Route::Ip(ip)) => {
                let description = ip.prefix.clone();
                let (key, attrs) = ip_route_from_proto(*ip).map_err(Status::invalid_argument)?;
                (key, attrs, description)
            }
            None => {
                return Ok(Response::new(AddRouteResponse {
                    success: false,
                    message: "request must contain either ip or ls route".to_string(),
                }));
            }
        };

        let (success, message) = reply(self.server.add_route(key, attrs).await, || {
            format!("Route {} added", description)
        });
        Ok(Response::new(AddRouteResponse { success, message }))
    }

    async fn add_route_stream(
        &self,
        request: Request<tonic::Streaming<AddRouteRequest>>,
    ) -> Result<Response<AddRouteStreamResponse>, Status> {
        let mut stream = request.into_inner();
        let mut routes = Vec::new();

        while let Some(req) = stream.next().await {
            // Stream only supports IP routes. Invalid ones are skipped.
            let Some(proto::add_route_request::Route::Ip(ip)) = req?.route else {
                continue;
            };
            if let Ok(route) = ip_route_from_proto(*ip) {
                routes.push(route);
            }
        }

        let count = routes.len() as u64;
        let response = match self.server.add_routes(routes).await {
            Ok(()) => AddRouteStreamResponse {
                count,
                message: format!("{} routes added", count),
            },
            Err(err) => AddRouteStreamResponse {
                count: 0,
                message: err.to_string(),
            },
        };
        Ok(Response::new(response))
    }

    async fn remove_route(
        &self,
        request: Request<RemoveRouteRequest>,
    ) -> Result<Response<RemoveRouteResponse>, Status> {
        let req = request.into_inner();

        let (key, description) = match req.key {
            Some(proto::remove_route_request::Key::LsNlri(ref proto_nlri)) => {
                let nlri = proto_ls::proto_to_ls_nlri(proto_nlri)
                    .map_err(|e| Status::invalid_argument(format!("invalid ls_nlri: {e}")))?;
                let key = RouteKey::LinkState(Box::new(nlri));
                let description = ls_description(&key);
                (key, description)
            }
            Some(proto::remove_route_request::Key::Prefix(ref prefix_str)) => {
                let parts: Vec<&str> = prefix_str.split('/').collect();
                if parts.len() != 2 {
                    return Ok(Response::new(RemoveRouteResponse {
                        success: false,
                        message: "Invalid prefix format, expected CIDR".to_string(),
                    }));
                }
                let addr: IpAddr = parts[0]
                    .parse()
                    .map_err(|_| Status::invalid_argument("Invalid IP address"))?;
                let prefix_length: u8 = parts[1]
                    .parse()
                    .map_err(|_| Status::invalid_argument("Invalid prefix length"))?;
                let prefix = match addr {
                    IpAddr::V4(ipv4) => IpNetwork::V4(Ipv4Net {
                        addr: ipv4,
                        prefix_length,
                    }),
                    IpAddr::V6(ipv6) => IpNetwork::V6(Ipv6Net {
                        addr: ipv6,
                        prefix_length,
                    }),
                };
                (RouteKey::Prefix(prefix), prefix_str.clone())
            }
            None => {
                return Ok(Response::new(RemoveRouteResponse {
                    success: false,
                    message: "request must contain either prefix or ls_nlri".to_string(),
                }));
            }
        };

        let (success, message) = reply(self.server.remove_route(key).await, || {
            format!("Route {} removed", description)
        });
        Ok(Response::new(RemoveRouteResponse { success, message }))
    }

    async fn list_routes(
        &self,
        request: Request<ListRoutesRequest>,
    ) -> Result<Response<ListRoutesResponse>, Status> {
        let req = request.into_inner();
        let table =
            rib_from_proto(req.rib_type, req.peer_addr).map_err(Status::invalid_argument)?;
        let routes = self
            .server
            .routes(table, AfiSafi::from_raw(req.afi, req.safi))
            .await?;
        Ok(Response::new(ListRoutesResponse {
            routes: routes.into_iter().map(route_to_proto).collect(),
        }))
    }

    async fn list_routes_stream(
        &self,
        request: Request<ListRoutesRequest>,
    ) -> Result<Response<Self::ListRoutesStreamStream>, Status> {
        let req = request.into_inner();
        let table =
            rib_from_proto(req.rib_type, req.peer_addr).map_err(Status::invalid_argument)?;
        let routes = self
            .server
            .routes_stream(table, AfiSafi::from_raw(req.afi, req.safi))
            .await?;
        Ok(Response::new(Box::pin(routes.map(route_to_proto).map(Ok))))
    }

    async fn get_server_info(
        &self,
        _request: Request<GetServerInfoRequest>,
    ) -> Result<Response<GetServerInfoResponse>, Status> {
        let info = self.server.server_info().await?;
        Ok(Response::new(GetServerInfoResponse {
            listen_addr: info.listen_addr.to_string(),
            listen_port: info.listen_port as u32,
            num_routes: info.num_routes,
            num_paths: info.num_paths,
        }))
    }

    async fn get_config(
        &self,
        _request: Request<GetConfigRequest>,
    ) -> Result<Response<Self::GetConfigStream>, Status> {
        let config = self.server.config().await?;
        Ok(Response::new(config_to_stream(config)))
    }

    async fn apply_config(
        &self,
        request: Request<tonic::Streaming<ApplyConfigRequest>>,
    ) -> Result<Response<ApplyConfigResponse>, Status> {
        let change = change_from_stream(request.into_inner()).await?;
        let hash = self.server.apply_config(change).await?;
        Ok(Response::new(ApplyConfigResponse { hash }))
    }

    async fn add_bmp_server(
        &self,
        request: Request<AddBmpServerRequest>,
    ) -> Result<Response<AddBmpServerResponse>, Status> {
        let inner = request.into_inner();
        let addr: SocketAddr = inner
            .addr
            .parse()
            .map_err(|e| Status::invalid_argument(format!("invalid BMP server address: {}", e)))?;
        let (success, message) = reply(
            self.server
                .add_bmp_server(addr, inner.statistics_timeout)
                .await,
            || format!("BMP server {} added", addr),
        );
        Ok(Response::new(AddBmpServerResponse { success, message }))
    }

    async fn remove_bmp_server(
        &self,
        request: Request<RemoveBmpServerRequest>,
    ) -> Result<Response<RemoveBmpServerResponse>, Status> {
        let addr: SocketAddr =
            request.into_inner().addr.parse().map_err(|e| {
                Status::invalid_argument(format!("invalid BMP server address: {}", e))
            })?;
        let (success, message) = reply(self.server.remove_bmp_server(addr).await, || {
            format!("BMP server {} removed", addr)
        });
        Ok(Response::new(RemoveBmpServerResponse { success, message }))
    }

    async fn list_bmp_servers(
        &self,
        _request: Request<ListBmpServersRequest>,
    ) -> Result<Response<ListBmpServersResponse>, Status> {
        let addrs = self.server.bmp_servers().await?;
        Ok(Response::new(ListBmpServersResponse { addrs }))
    }

    async fn add_rpki_cache(
        &self,
        request: Request<AddRpkiCacheRequest>,
    ) -> Result<Response<AddRpkiCacheResponse>, Status> {
        let inner = request.into_inner();
        let addr: SocketAddr = inner
            .addr
            .parse()
            .map_err(|e| Status::invalid_argument(format!("invalid address: {}", e)))?;

        let transport = inner
            .transport
            .as_deref()
            .map(str::parse::<TransportType>)
            .transpose()
            .map_err(|e| Status::invalid_argument(format!("invalid transport: {}", e)))?
            .unwrap_or_default();
        if matches!(transport, TransportType::Ssh) {
            if inner.ssh_username.is_none() {
                return Err(Status::invalid_argument(
                    "ssh_username required for SSH transport",
                ));
            }
            if inner.ssh_private_key_file.is_none() {
                return Err(Status::invalid_argument(
                    "ssh_private_key_file required for SSH transport",
                ));
            }
        }

        let config = RpkiCacheConfig {
            addr: addr.to_string(),
            preference: inner.preference.map(|p| p as u8).unwrap_or(0),
            transport,
            ssh_username: inner.ssh_username,
            ssh_private_key_file: inner.ssh_private_key_file,
            ssh_known_hosts_file: inner.ssh_known_hosts_file,
            retry_interval: inner.retry_interval,
            refresh_interval: inner.refresh_interval,
            expire_interval: inner.expire_interval,
        };

        let (success, message) = reply(self.server.add_rpki_cache(config).await, || {
            format!("RPKI cache {} added", addr)
        });
        Ok(Response::new(AddRpkiCacheResponse { success, message }))
    }

    async fn remove_rpki_cache(
        &self,
        request: Request<RemoveRpkiCacheRequest>,
    ) -> Result<Response<RemoveRpkiCacheResponse>, Status> {
        let addr: SocketAddr = request
            .into_inner()
            .addr
            .parse()
            .map_err(|e| Status::invalid_argument(format!("invalid address: {}", e)))?;
        let (success, message) = reply(self.server.remove_rpki_cache(addr).await, || {
            format!("RPKI cache {} removed", addr)
        });
        Ok(Response::new(RemoveRpkiCacheResponse { success, message }))
    }

    async fn list_rpki_caches(
        &self,
        _request: Request<ListRpkiCachesRequest>,
    ) -> Result<Response<ListRpkiCachesResponse>, Status> {
        let (caches, total_vrp_count) = self.server.rpki_caches().await?;

        let proto_caches = caches
            .into_iter()
            .map(|cache| RpkiCacheInfo {
                addr: cache.addr.to_string(),
                preference: cache.preference as u32,
                transport: cache.transport_name.to_string(),
                session_active: cache.session_active,
                vrp_count: cache.vrp_count as u64,
            })
            .collect();

        Ok(Response::new(ListRpkiCachesResponse {
            caches: proto_caches,
            total_vrp_count: total_vrp_count as u64,
        }))
    }

    async fn get_rpki_validation(
        &self,
        request: Request<GetRpkiValidationRequest>,
    ) -> Result<Response<GetRpkiValidationResponse>, Status> {
        let inner = request.into_inner();
        let prefix: IpNetwork = inner
            .prefix
            .parse()
            .map_err(|e| Status::invalid_argument(format!("invalid prefix: {}", e)))?;

        let (validation, covering) = self.server.rpki_validation(prefix, inner.origin_as).await?;

        let proto_validation = match validation {
            RpkiValidation::Valid => proto::RpkiValidation::RpkiValid,
            RpkiValidation::Invalid => proto::RpkiValidation::RpkiInvalid,
            RpkiValidation::NotFound => proto::RpkiValidation::RpkiNotFound,
        };

        let covering_vrps = covering
            .into_iter()
            .map(|vrp| RpkiVrp {
                prefix: vrp.prefix.to_string(),
                max_length: vrp.max_length as u32,
                origin_as: vrp.origin_as,
            })
            .collect();

        Ok(Response::new(GetRpkiValidationResponse {
            validation: proto_validation.into(),
            covering_vrps,
        }))
    }

    async fn add_defined_set(
        &self,
        request: Request<AddDefinedSetRequest>,
    ) -> Result<Response<AddDefinedSetResponse>, Status> {
        let set_config = request
            .into_inner()
            .set
            .ok_or_else(|| Status::invalid_argument("set config required"))?;
        let set = proto_to_defined_set_config(&set_config)
            .map_err(|e| Status::invalid_argument(format!("invalid set config: {}", e)))?;
        let (success, message) = reply(self.server.add_defined_set(set).await, || {
            "defined set added".to_string()
        });
        Ok(Response::new(AddDefinedSetResponse { success, message }))
    }

    async fn remove_defined_set(
        &self,
        request: Request<RemoveDefinedSetRequest>,
    ) -> Result<Response<RemoveDefinedSetResponse>, Status> {
        let inner = request.into_inner();
        let set_type = DefinedSetType::parse(&inner.set_type).map_err(Status::invalid_argument)?;
        let (success, message) = reply(
            self.server.remove_defined_set(set_type, inner.name).await,
            || "defined set removed".to_string(),
        );
        Ok(Response::new(RemoveDefinedSetResponse { success, message }))
    }

    async fn list_defined_sets(
        &self,
        request: Request<ListDefinedSetsRequest>,
    ) -> Result<Response<ListDefinedSetsResponse>, Status> {
        let inner = request.into_inner();
        let set_type = inner
            .set_type
            .as_deref()
            .map(DefinedSetType::parse)
            .transpose()
            .map_err(Status::invalid_argument)?;
        let sets = self.server.defined_sets(set_type, inner.name).await?;
        Ok(Response::new(ListDefinedSetsResponse {
            sets: sets.into_iter().map(defined_set_config_to_proto).collect(),
        }))
    }

    async fn add_policy(
        &self,
        request: Request<AddPolicyRequest>,
    ) -> Result<Response<AddPolicyResponse>, Status> {
        let inner = request.into_inner();
        let statements = inner
            .statements
            .into_iter()
            .map(proto_to_statement_config)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Status::invalid_argument(format!("invalid statement config: {}", e)))?;
        let default_action = inner
            .default_action
            .map(proto_to_actions_config)
            .transpose()
            .map_err(|e| Status::invalid_argument(format!("invalid default action: {}", e)))?;
        let result = self
            .server
            .add_policy(inner.name, statements, default_action)
            .await;
        let (success, message) = reply(result, || "policy added".to_string());
        Ok(Response::new(AddPolicyResponse { success, message }))
    }

    async fn remove_policy(
        &self,
        request: Request<RemovePolicyRequest>,
    ) -> Result<Response<RemovePolicyResponse>, Status> {
        let name = request.into_inner().name;
        let (success, message) = reply(self.server.remove_policy(name).await, || {
            "policy removed".to_string()
        });
        Ok(Response::new(RemovePolicyResponse { success, message }))
    }

    async fn list_policies(
        &self,
        request: Request<ListPoliciesRequest>,
    ) -> Result<Response<ListPoliciesResponse>, Status> {
        let policies = self.server.policies(request.into_inner().name).await?;
        Ok(Response::new(ListPoliciesResponse {
            policies: policies.into_iter().map(policy_info_to_proto).collect(),
        }))
    }

    async fn set_policy_assignment(
        &self,
        request: Request<SetPolicyAssignmentRequest>,
    ) -> Result<Response<SetPolicyAssignmentResponse>, Status> {
        let inner = request.into_inner();

        let peer_addr = parse_peer_addr(&inner.peer_addr).map_err(Status::invalid_argument)?;

        let direction = match inner.direction.as_str() {
            "import" => PolicyDirection::Import,
            "export" => PolicyDirection::Export,
            _ => {
                return Err(Status::invalid_argument(
                    "direction must be 'import' or 'export'",
                ))
            }
        };

        let afi = Afi::try_from(inner.afi as u16)
            .map_err(|_| Status::invalid_argument(format!("unknown AFI {}", inner.afi)))?;
        let safi = Safi::try_from(inner.safi as u8)
            .map_err(|_| Status::invalid_argument(format!("unknown SAFI {}", inner.safi)))?;
        let family = AfiSafi::new(afi, safi);

        let (success, message) = reply(
            self.server
                .set_policy_assignment(peer_addr, family, direction, inner.policy_names)
                .await,
            || "policy assignment set".to_string(),
        );
        Ok(Response::new(SetPolicyAssignmentResponse {
            success,
            message,
        }))
    }

    async fn set_peer_graceful_shutdown(
        &self,
        request: Request<SetPeerGracefulShutdownRequest>,
    ) -> Result<Response<SetPeerGracefulShutdownResponse>, Status> {
        let inner = request.into_inner();
        let addr = parse_peer_addr(&inner.addr).map_err(Status::invalid_argument)?;
        self.server
            .set_peer_graceful_shutdown(addr, inner.enabled)
            .await?;
        Ok(Response::new(SetPeerGracefulShutdownResponse {
            success: true,
            message: String::new(),
        }))
    }
}
