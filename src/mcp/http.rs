//! Localhost Streamable HTTP MCP transport (`POST /mcp`, `GET /healthz`).
//!
//! Strictly binds to loopback interfaces (`127.0.0.1` / `::1`) and enforces DNS-rebinding
//! (`Host` + absent `Origin`), content-type, bounded body/response size, connection/idle
//! timeouts, and optional constant-time `Authorization: Bearer` authentication.

use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::Request;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::accounts::AccountManager;
use crate::error::{FolioError, Result};
use crate::mcp::http_handler::handle_http_request;

pub use crate::mcp::http_config::{
    DEFAULT_HTTP_BIND, DEFAULT_HTTP_PATH, HEALTHZ_PATH, HTTP_TOKEN_ENV, HttpConfig,
    HttpServerConfig, load_token_file, normalize_allowed_hosts, parse_loopback_bind,
    resolve_bearer_token, validate_http_path,
};

/// Maximum concurrent active HTTP connections.
const MAX_HTTP_CONNECTIONS: usize = 64;
/// Maximum time allowed to receive HTTP request headers.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum idle time between HTTP/1.1 keep-alive requests before graceful close.
const IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum time to drain active HTTP connections on shutdown.
const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum HTTP/1.1 read buffer size per connection (64 KiB).
const MAX_HTTP_BUF_BYTES: usize = 64 * 1024;
/// Maximum number of HTTP headers accepted per request.
const MAX_HTTP_HEADERS: usize = 64;

struct HttpState {
    manager: Arc<AccountManager>,
    config: HttpServerConfig,
}

struct InFlightGuard {
    counter: Arc<AtomicUsize>,
    activity: Arc<Notify>,
}

impl InFlightGuard {
    fn enter(counter: Arc<AtomicUsize>, activity: Arc<Notify>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        activity.notify_one();
        Self { counter, activity }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        self.activity.notify_one();
    }
}

/// Binds a loopback TCP listener and serves Streamable HTTP MCP requests until Ctrl-C / SIGTERM.
pub async fn serve_http(manager: Arc<AccountManager>, config: HttpServerConfig) -> Result<()> {
    if !config.bind.ip().is_loopback() {
        return Err(FolioError::Config(format!(
            "refusing to bind non-loopback address '{}'",
            config.bind
        )));
    }
    let listener = TcpListener::bind(config.bind).await.map_err(|err| {
        FolioError::Protocol(format!(
            "failed to bind HTTP listener {}: {err}",
            config.bind
        ))
    })?;
    let local_addr = listener.local_addr().map_err(|err| {
        FolioError::Protocol(format!("failed to read HTTP listener address: {err}"))
    })?;
    let auth_state = if config.bearer_token.is_some() {
        "bearer-token"
    } else {
        "loopback-only (no bearer token)"
    };
    info!(
        addr = %local_addr,
        path = %config.path,
        auth = auth_state,
        "folio-mcp Streamable HTTP server listening"
    );
    eprintln!(
        "folio-mcp Streamable HTTP listening on http://{local_addr}{} (auth: {auth_state})",
        config.path
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    serve_http_with_listener(manager, listener, config, shutdown_rx).await
}

/// Serves Streamable HTTP MCP requests on a caller-supplied loopback `TcpListener` until
/// `shutdown` transitions to `true` (or its sender is dropped).
pub async fn serve_http_with_listener(
    manager: Arc<AccountManager>,
    listener: TcpListener,
    config: HttpServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let local_addr = listener.local_addr().map_err(|err| {
        FolioError::Protocol(format!("failed to inspect HTTP listener address: {err}"))
    })?;
    if !local_addr.ip().is_loopback() {
        return Err(FolioError::Config(format!(
            "refusing to serve MCP HTTP on non-loopback socket '{local_addr}'"
        )));
    }

    let state = Arc::new(HttpState { manager, config });
    let semaphore = Arc::new(Semaphore::new(MAX_HTTP_CONNECTIONS));
    let mut connections = JoinSet::new();

    loop {
        while connections.try_join_next().is_some() {}

        let permit = tokio::select! {
            biased;
            res = wait_shutdown(&mut shutdown) => {
                if res {
                    break;
                }
                continue;
            }
            acquired = Arc::clone(&semaphore).acquire_owned() => {
                match acquired {
                    Ok(permit) => permit,
                    Err(_) => break,
                }
            }
        };

        let accepted = tokio::select! {
            biased;
            res = wait_shutdown(&mut shutdown) => {
                drop(permit);
                if res {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        match accepted {
            Ok((stream, _peer)) => {
                let conn_state = Arc::clone(&state);
                let conn_shutdown = shutdown.clone();
                connections.spawn(async move {
                    serve_connection(stream, conn_state, conn_shutdown, permit).await;
                });
            }
            Err(err) => {
                drop(permit);
                warn!(error = %err, "HTTP accept error");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }

    let _ = tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.abort_all();
    Ok(())
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) -> bool {
    if *rx.borrow() {
        return true;
    }
    match rx.changed().await {
        Ok(()) => *rx.borrow(),
        Err(_) => true,
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn serve_connection(
    stream: TcpStream,
    state: Arc<HttpState>,
    mut shutdown: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
) {
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let activity = Arc::new(Notify::new());
    let svc_in_flight = Arc::clone(&in_flight);
    let svc_activity = Arc::clone(&activity);

    let svc = service_fn(move |req: Request<Incoming>| {
        let state = Arc::clone(&state);
        let in_flight = Arc::clone(&svc_in_flight);
        let activity = Arc::clone(&svc_activity);
        async move {
            let _guard = InFlightGuard::enter(in_flight, activity);
            Ok::<_, std::convert::Infallible>(
                Box::pin(handle_http_request(req, &state.manager, &state.config)).await,
            )
        }
    });

    let mut builder = http1::Builder::new();
    builder
        .half_close(true)
        .keep_alive(true)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_buf_size(MAX_HTTP_BUF_BYTES)
        .max_headers(MAX_HTTP_HEADERS);

    let mut conn = pin!(builder.serve_connection(io, svc));

    loop {
        let idle = in_flight.load(Ordering::Acquire) == 0;
        tokio::select! {
            res = &mut conn => {
                if let Err(err) = res {
                    debug!(error = %err, "HTTP connection closed with error");
                }
                break;
            }
            triggered = wait_shutdown(&mut shutdown) => {
                if triggered {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, &mut conn).await;
                    break;
                }
            }
            () = tokio::time::sleep(IDLE_KEEPALIVE_TIMEOUT), if idle => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, &mut conn).await;
                break;
            }
            () = activity.notified() => {}
        }
    }
}
