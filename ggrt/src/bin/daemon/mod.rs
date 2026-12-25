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

//! Shared by ggrtd and ggbgpd: krib, BGP, gRPC and shutdown.

use ggrt::bgp::grpc::proto::bgp_service_server::BgpServiceServer;
use ggrt::bgp::grpc::BgpGrpcService;
use ggrt::bgp::server::BgpServer;
use ggrt::bgp::Server as Bgp;
use ggrt::conf::fs as conf_fs;
use ggrt::conf::language::parse;
use ggrt::conf::language_krib::KribServiceBody;
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
use ggrt::krib::BsdKernel;
#[cfg(target_os = "linux")]
use ggrt::krib::LinuxKernel;
use ggrt::krib::{self, KribClient, RouteInstall};
use std::error::Error;
use std::ffi::c_char;
use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tikv_jemallocator::Jemalloc;
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Builder;
use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::time::{sleep, timeout, Sleep};
use tokio_stream::Stream;
use tonic::transport::Server;
use tracing::{error, info, warn};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

/// jemalloc's `malloc_conf`: return freed memory to the OS within a
/// second, from a background thread.
#[repr(transparent)]
struct MallocConf(*const c_char);

// SAFETY: points to a static string that is never written.
unsafe impl Sync for MallocConf {}

#[unsafe(export_name = "_rjem_malloc_conf")]
static MALLOC_CONF: MallocConf =
    MallocConf(c"background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:1000".as_ptr());

/// How long shutdown waits for krib, which may have to delete our routes.
const KRIB_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs krib with `service krib` and BGP with `service bgp` until SIGTERM
/// or SIGINT. SIGHUP is ignored. With `need_bgp`, a config without
/// `service bgp` is an error.
pub fn run(config: PathBuf, grpc_socket: PathBuf, need_bgp: bool) -> Result<(), Box<dyn Error>> {
    let krib_body = read_krib_config(&config)?;
    let has_bgp = need_bgp
        || conf_fs::read_service_block(&config, "bgp")
            .map_err(|e| format!("{}: {}", config.display(), e))?
            .is_some();
    let server = has_bgp.then(|| {
        BgpServer::new(config.clone()).unwrap_or_else(|err| {
            eprintln!(
                "Error: failed to start BGP server from {}: {}",
                config.display(),
                err
            );
            process::exit(1);
        })
    });
    if server.is_none() && krib_body.is_none() {
        return Err(format!("{}: no service blocks", config.display()).into());
    }

    let level = match server
        .as_ref()
        .map(|server| server.config.log_level.to_lowercase())
    {
        Some(level) => match level.as_str() {
            "error" => LevelFilter::ERROR,
            "warn" => LevelFilter::WARN,
            "debug" => LevelFilter::DEBUG,
            "trace" => LevelFilter::TRACE,
            _ => LevelFilter::INFO,
        },
        None => LevelFilter::INFO,
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .json()
        .with_current_span(false)
        .with_span_events(FmtSpan::NONE)
        // A failed log write is reported with eprintln!, which panics when
        // stderr fails too.
        .log_internal_errors(false)
        .init();

    let runtime = Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(serve(grpc_socket, server, krib_body))
}

async fn serve(
    grpc_socket: PathBuf,
    server: Option<BgpServer>,
    krib_body: Option<KribServiceBody>,
) -> Result<(), Box<dyn Error>> {
    let route_install = match &krib_body {
        Some(body) => RouteInstall::On {
            metric: body.metric(),
            retain_fib: body.retain_fib(),
        },
        None => RouteInstall::Off,
    };
    let krib = start_krib(route_install).await?;
    info!(?route_install, "krib started");

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let sighup = signal(SignalKind::hangup())?;
    tokio::spawn(ignore_sighup(sighup));

    let mut result = Ok(());
    let bgp = match server {
        Some(mut server) => {
            server.set_krib(krib.clone());
            let (bgp, grpc_ended) =
                serve_bgp(&grpc_socket, server, &mut sigterm, &mut sigint).await?;
            if let Some(reason) = grpc_ended {
                result = Err(format!("gRPC server ended: {reason}").into());
            }
            Some(bgp)
        }
        None => {
            // No protocol has routes to send.
            krib.converged();
            wait_for_signal(&mut sigterm, &mut sigint).await;
            None
        }
    };

    if let Some(bgp) = bgp {
        if let Err(e) = bgp.shutdown().await {
            error!(error = %e, "BGP server shutdown failed");
        }
        if let Err(e) = fs::remove_file(&grpc_socket) {
            error!(error = %e, grpc_socket = %grpc_socket.display(), "failed to remove gRPC socket");
        }
    }
    if timeout(KRIB_SHUTDOWN_TIMEOUT, krib.shutdown())
        .await
        .is_err()
    {
        error!("krib shutdown timed out");
    }
    result
}

/// Starts BGP and its gRPC service, and serves until a signal or the gRPC
/// server ends. Returns why the gRPC server ended, if it did.
async fn serve_bgp(
    grpc_socket: &Path,
    server: BgpServer,
    sigterm: &mut Signal,
    sigint: &mut Signal,
) -> Result<(Bgp, Option<String>), Box<dyn Error>> {
    let socket = conf_fs::bind_socket(grpc_socket).map_err(|e| {
        format!(
            "gRPC socket {}: {}; pick another path with --grpc-socket <path>",
            grpc_socket.display(),
            e
        )
    })?;
    socket.set_nonblocking(true)?;
    let socket = UnixListener::from_std(socket)?;

    info!(
        bgp_addr = %server.config.listen_addr,
        grpc_socket = %grpc_socket.display(),
        asn = server.config.asn,
        router_id = %server.config.router_id,
        "BGP starting"
    );

    let bgp = server.start().await?;
    let grpc_service = BgpGrpcService::new(bgp.clone());

    let mut grpc_ended = None;
    tokio::select! {
        served = Server::builder()
            .add_service(BgpServiceServer::new(grpc_service))
            .serve_with_incoming(UnixListenerStream::new(socket)) => {
            let reason = match served {
                Ok(()) => "stopped".to_string(),
                Err(e) => e.to_string(),
            };
            error!(error = %reason, "gRPC server ended; shutting down");
            grpc_ended = Some(reason);
        },
        _ = wait_for_signal(sigterm, sigint) => {},
    }
    Ok((bgp, grpc_ended))
}

/// Pause before accepting again after a failed accept.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// gRPC clients accepted on a Unix socket, for `serve_with_incoming`.
/// Accept errors such as running out of file descriptors are logged and
/// retried, never passed on: tonic stops serving on most of them.
struct UnixListenerStream {
    listener: UnixListener,
    retry: Option<Pin<Box<Sleep>>>,
    failing: bool,
}

impl UnixListenerStream {
    fn new(listener: UnixListener) -> Self {
        Self {
            listener,
            retry: None,
            failing: false,
        }
    }
}

impl Stream for UnixListenerStream {
    type Item = io::Result<UnixStream>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if let Some(retry) = this.retry.as_mut() {
                ready!(retry.as_mut().poll(cx));
                this.retry = None;
            }
            match ready!(this.listener.poll_accept(cx)) {
                Ok((stream, _)) => {
                    if this.failing {
                        this.failing = false;
                        info!("accepting gRPC clients again");
                    }
                    return Poll::Ready(Some(Ok(stream)));
                }
                Err(e) => {
                    if !this.failing {
                        this.failing = true;
                        warn!(error = %e, "failed to accept gRPC client; retrying");
                    }
                    this.retry = Some(Box::pin(sleep(ACCEPT_RETRY)));
                }
            }
        }
    }
}

async fn wait_for_signal(sigterm: &mut Signal, sigint: &mut Signal) {
    tokio::select! {
        _ = sigterm.recv() => info!("received SIGTERM; shutting down"),
        _ = sigint.recv() => info!("received SIGINT; shutting down"),
    }
}

/// Keeps SIGHUP from ending the daemon, e.g. when its terminal closes.
async fn ignore_sighup(mut sighup: Signal) {
    while sighup.recv().await.is_some() {
        info!("received SIGHUP; ignoring it");
    }
}

/// The `service krib` block of ggrt.conf, if any.
fn read_krib_config(path: &Path) -> Result<Option<KribServiceBody>, String> {
    let text = conf_fs::read_service_block(path, "krib")
        .map_err(|e| format!("{}: {}", path.display(), e))?;
    let Some(text) = text else {
        return Ok(None);
    };
    let root = parse(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
    Ok(root.krib().cloned())
}

#[cfg(target_os = "linux")]
async fn start_krib(route_install: RouteInstall) -> Result<KribClient, String> {
    let krib_error = |e| format!("krib: {}", e);
    let kernel = LinuxKernel::new().map_err(krib_error)?;
    krib::start(kernel, route_install).await.map_err(krib_error)
}

/// Starts krib. Installing routes isn't supported here yet.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
async fn start_krib(route_install: RouteInstall) -> Result<KribClient, String> {
    if route_install != RouteInstall::Off {
        return Err("krib: installing routes is only supported on Linux for now".to_string());
    }
    let krib_error = |e| format!("krib: {}", e);
    let kernel = BsdKernel::new().map_err(krib_error)?;
    krib::start(kernel, route_install).await.map_err(krib_error)
}
