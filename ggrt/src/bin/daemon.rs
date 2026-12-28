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
use ggrt::conf::lang::parse;
use ggrt::conf::lang_krib::KribServiceBody;
use ggrt::consts::CONN_ACCEPT_RETRY_DELAY_MS;
use ggrt::krib::config::ConfigClient;
use ggrt::krib::grpc::proto::krib_service_server::KribServiceServer;
use ggrt::krib::grpc::KribGrpcService;
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
use ggrt::krib::BsdKernel;
#[cfg(target_os = "linux")]
use ggrt::krib::LinuxKernel;
use ggrt::krib::{self, KribClient, RouteInstall};
use ggrt::telemetry::Telemetry;
use std::error::Error;
use std::ffi::c_char;
use std::fs;
use std::future::{pending, Future};
use std::io::{self, Write};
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
const KRIB_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(300);

/// Runs krib with `service krib` and BGP with `service bgp` until SIGTERM
/// or SIGINT. SIGHUP is ignored. With `need_bgp`, a config without
/// `service bgp` is an error.
pub fn run(config: PathBuf, grpc_socket: PathBuf, need_bgp: bool) -> Result<(), Box<dyn Error>> {
    let krib_body = read_krib_config(&config)?;
    let has_bgp = need_bgp
        || conf_fs::read_service_block(&config, "bgp")
            .map_err(|e| format!("{}: {}", config.display(), e))?
            .is_some();
    let runtime = Builder::new_multi_thread().enable_all().build()?;
    let runtime_guard = runtime.enter();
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
        .with_writer(|| LogWriter {
            out: io::stdout(),
            err: io::stderr(),
        })
        .init();

    drop(runtime_guard);
    runtime.block_on(serve(config, grpc_socket, server, krib_body))
}

/// Writes the log to `out`. A failed write is reported on `err` and not
/// returned: the logger would print it with eprintln!, which panics when stderr
/// fails too.
struct LogWriter<O, E> {
    out: O,
    err: E,
}

impl<O: Write, E: Write> Write for LogWriter<O, E> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Err(e) = self.out.write_all(buf) {
            let _ = writeln!(self.err, "failed to write log: {e}");
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Err(e) = self.out.flush() {
            let _ = writeln!(self.err, "failed to flush log: {e}");
        }
        Ok(())
    }
}

async fn serve(
    config: PathBuf,
    grpc_socket: PathBuf,
    server: Option<BgpServer>,
    krib_body: Option<KribServiceBody>,
) -> Result<(), Box<dyn Error>> {
    let route_install = match &krib_body {
        Some(body) => RouteInstall::On {
            metric: body.metric(),
            retain_fib: body.retain_fib(),
            fib_sync_interval: body.fib_sync_interval(),
            source_addrs: body.into(),
        },
        None => RouteInstall::Off,
    };
    let telemetry = server.as_ref().map(|server| server.telemetry.clone());
    let krib = start_krib(route_install, telemetry.unwrap_or_default()).await?;
    info!(?route_install, "krib started");

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let sighup = signal(SignalKind::hangup())?;
    tokio::spawn(ignore_sighup(sighup));

    // Before BGP starts, so that a bad path fails before any session is up.
    let socket = bind_grpc_socket(&grpc_socket)?;
    let bgp = match server {
        Some(mut server) => {
            info!(
                bgp_addr = %server.config.listen_addr,
                asn = %server.config.asn,
                router_id = %server.config.router_id,
                "BGP starting"
            );
            server.set_krib(krib.clone());
            Some(server.start().await?)
        }
        None => {
            // No protocol has routes to send.
            krib.converged();
            None
        }
    };

    info!(grpc_socket = %grpc_socket.display(), "serving gRPC");
    let krib_config = ConfigClient::start(config, krib_body, krib.clone());
    let krib_service = KribGrpcService::new(krib.clone(), krib_config);
    let result = tokio::select! {
        reason = serve_grpc(socket, krib_service, bgp.clone()) => {
            error!(error = %reason, "gRPC server ended; shutting down");
            Err(format!("gRPC server ended: {reason}").into())
        }
        _ = bgp_stopped(bgp.as_ref()) => {
            error!("BGP server ended; shutting down");
            Err("BGP server ended".into())
        }
        _ = wait_for_signal(&mut sigterm, &mut sigint) => Ok(()),
    };

    if let Some(bgp) = bgp {
        if let Err(e) = bgp.shutdown().await {
            error!(error = %e, "BGP server shutdown failed");
        }
    }
    if let Err(e) = fs::remove_file(&grpc_socket) {
        error!(error = %e, grpc_socket = %grpc_socket.display(), "failed to remove gRPC socket");
    }
    if timeout(KRIB_SHUTDOWN_TIMEOUT, krib.shutdown())
        .await
        .is_err()
    {
        error!("krib shutdown timed out");
    }
    result
}

fn bind_grpc_socket(path: &Path) -> Result<UnixListener, Box<dyn Error>> {
    let socket = conf_fs::bind_socket(path).map_err(|e| {
        format!(
            "gRPC socket {}: {}; pick another path with --grpc-socket <path>",
            path.display(),
            e
        )
    })?;
    socket.set_nonblocking(true)?;
    Ok(UnixListener::from_std(socket)?)
}

/// Serves krib's gRPC service, and BGP's if it runs. Returns only if the gRPC
/// server ends, with the reason.
async fn serve_grpc(socket: UnixListener, krib: KribGrpcService, bgp: Option<Bgp>) -> String {
    let krib_service = KribServiceServer::new(krib);
    let bgp_service = bgp.map(|bgp| BgpServiceServer::new(BgpGrpcService::new(bgp)));
    let served = Server::builder()
        .add_service(krib_service)
        .add_optional_service(bgp_service)
        .serve_with_incoming(UnixListenerStream::new(socket))
        .await;
    match served {
        Ok(()) => "stopped".to_string(),
        Err(e) => e.to_string(),
    }
}

/// Waits until the BGP server is gone. Never returns without BGP.
async fn bgp_stopped(bgp: Option<&Bgp>) {
    match bgp {
        Some(bgp) => bgp.stopped().await,
        None => pending().await,
    }
}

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
                    this.retry = Some(Box::pin(sleep(CONN_ACCEPT_RETRY_DELAY_MS)));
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
async fn start_krib(
    route_install: RouteInstall,
    telemetry: Telemetry,
) -> Result<KribClient, String> {
    let krib_error = |e| format!("krib: {}", e);
    let kernel = LinuxKernel::new().await.map_err(krib_error)?;
    krib::start(kernel, route_install, telemetry)
        .await
        .map_err(krib_error)
}

/// Starts krib. Installing routes isn't supported here yet.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
async fn start_krib(
    route_install: RouteInstall,
    telemetry: Telemetry,
) -> Result<KribClient, String> {
    if route_install != RouteInstall::Off {
        return Err("krib: installing routes is only supported on Linux for now".to_string());
    }
    let krib_error = |e| format!("krib: {}", e);
    let kernel = BsdKernel::new().await.map_err(krib_error)?;
    krib::start(kernel, route_install, telemetry)
        .await
        .map_err(krib_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenWriter;

    impl Write for BrokenWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn test_log_writer_failed_write() {
        let mut err = Vec::new();
        let mut log = LogWriter {
            out: BrokenWriter,
            err: &mut err,
        };
        log.write_all(b"line\n").unwrap();
        let reported = String::from_utf8(err).unwrap();
        assert!(reported.contains("failed to write log"), "{reported}");

        let mut log = LogWriter {
            out: BrokenWriter,
            err: BrokenWriter,
        };
        log.write_all(b"line\n").unwrap();
        log.flush().unwrap();
    }
}
