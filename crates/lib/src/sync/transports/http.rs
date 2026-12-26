//! HTTP transport implementation for sync communication.
//!
//! This module provides HTTP-based sync communication using a single
//! JSON endpoint (/api/v0) with axum for the server and reqwest for the client.

use std::{
    io::{self, IoSlice},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    Extension, Router,
    body::Body,
    extract::{ConnectInfo, Json as ExtractJson, Request, State},
    middleware,
    response::Json,
    routing::post,
    serve::Listener,
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use reqwest::{Client, ClientBuilder, StatusCode, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Mutex, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::{Sleep, sleep, timeout},
};
use tower_http::timeout::TimeoutBody;

use super::{SyncTransport, TransportBuilder, TransportConfig, shared::*};
use crate::{
    Result,
    crdt::Doc,
    store::Registered,
    sync::{
        error::{SyncError, TimeoutPhase},
        handler::SyncHandler,
        peer_types::Address,
        protocol::{RequestContext, SyncRequest, SyncResponse},
    },
};

/// Maximum time spent establishing a TCP connection to a peer.
///
/// A peer that is down or firewalled is detected within this bound rather than
/// at the operating system's connect timeout, which can run into minutes.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time an outbound request may spend waiting for the peer to send
/// something, reset by every byte that arrives.
///
/// reqwest applies no timeout by default, so without this a peer that accepts
/// the connection and never answers holds the request open forever. Requests
/// are awaited inline by the background sync engine, so an unbounded one stalls
/// every other thing that engine does.
///
/// This bounds silence rather than the whole exchange, because the two are not
/// the same request. A bootstrap response carries an entire database, so a
/// deadline on the exchange would fail a transfer that is making progress on a
/// slow link or against a large tree, while adding nothing against the peer
/// that has stopped sending.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const MAX_CONNECTIONS: usize = 128;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const IO_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

fn client_builder() -> ClientBuilder {
    Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(REQUEST_TIMEOUT)
        // A sync body must stay with the configured peer and scheme.
        .redirect(Policy::none())
}

/// Build the outbound HTTP client with both deadlines applied.
fn build_client() -> Result<Client> {
    client_builder()
        .build()
        .map_err(|e| SyncError::Network(format!("Failed to build HTTP client: {e}")).into())
}

fn sync_endpoint(address: &str) -> Result<Url> {
    let invalid = || SyncError::InvalidAddress("expected an HTTP(S) origin or host:port".into());
    let (scheme, authority) = match address.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
        {
            (scheme, rest.strip_suffix('/').unwrap_or(rest))
        }
        Some(_) => return Err(invalid().into()),
        None if address.rsplit_once(':').is_some_and(|(_, port)| {
            !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
        }) =>
        {
            ("http", address)
        }
        None => return Err(invalid().into()),
    };

    // Check the raw authority before URL parsing can erase empty userinfo,
    // normalize a path, or repair a malformed separator.
    if authority.is_empty()
        || authority.ends_with(':')
        || authority.contains(['/', '\\', '@', '?', '#'])
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid().into());
    }

    let mut url = Url::parse(&format!("{scheme}://{authority}")).map_err(|_| invalid())?;
    url.set_path("/api/v0");
    Ok(url)
}

/// The timeout a failed request represents, or `None` if it failed some other
/// way.
///
/// Which deadline expired says what the peer proved about itself: one that
/// never completed the connection may not be there, while one that accepted it
/// and then went quiet is reachable. Both are timeouts, so both carry the phase
/// rather than being sorted into different variants.
fn timeout_error(error: &reqwest::Error, address: &str) -> Option<SyncError> {
    if !error.is_timeout() {
        return None;
    }

    let (phase, elapsed) = if error.is_connect() {
        (TimeoutPhase::Connect, CONNECT_TIMEOUT)
    } else {
        (TimeoutPhase::Request, REQUEST_TIMEOUT)
    };

    Some(SyncError::Timeout {
        address: address.to_string(),
        phase,
        elapsed,
    })
}

/// Persistable configuration for the HTTP transport.
///
/// Stores HTTP-specific configuration such as the bind address for listening.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HttpTransportConfig {
    /// Bind address for HTTP server (e.g., "127.0.0.1:8080").
    /// If None, HTTP server won't be started by accept_connections().
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_address: Option<String>,
}

impl Registered for HttpTransportConfig {
    fn type_id() -> &'static str {
        "http:v0"
    }
}

impl TransportConfig for HttpTransportConfig {}

/// Builder for configuring HTTP transport.
///
/// # Example
///
/// ```ignore
/// use eidetica::sync::transports::http::HttpTransport;
///
/// // Create transport with specific bind address
/// let builder = HttpTransport::builder()
///     .bind("127.0.0.1:8080");
///
/// // Register with sync system
/// sync.register_transport("http-local", builder).await?;
/// ```
#[derive(Debug, Clone, Default)]
pub struct HttpTransportBuilder {
    bind_address: Option<String>,
    max_response_bytes: Option<usize>,
}

impl HttpTransportBuilder {
    /// Create a new builder with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the bind address for the HTTP server.
    ///
    /// # Arguments
    /// * `addr` - The address to bind to (e.g., "127.0.0.1:8080" or "0.0.0.0:80")
    ///
    /// # Example
    ///
    /// ```ignore
    /// let builder = HttpTransport::builder()
    ///     .bind("0.0.0.0:8080");
    /// ```
    pub fn bind(mut self, addr: impl Into<String>) -> Self {
        self.bind_address = Some(addr.into());
        self
    }

    /// Limit each successful HTTP response body before JSON decoding (default: 64 MiB).
    ///
    /// Bootstrap and recovery can return the entire authorized history in one
    /// response. Size this for the largest expected JSON payload and available
    /// memory across concurrent requests. Oversize responses fail without retry.
    pub fn max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = Some(limit);
        self
    }

    /// Build the transport synchronously (for backwards compatibility).
    ///
    /// Note: The bind address is stored but the server is not started.
    /// Call `start_server()` on the transport to actually bind.
    pub fn build_sync(self) -> Result<HttpTransport> {
        Ok(HttpTransport {
            server_state: ServerState::new(),
            server_task: Mutex::new(None),
            bind_address: self.bind_address,
            client: build_client()?,
            max_response_bytes: self
                .max_response_bytes
                .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES),
        })
    }
}

#[async_trait]
impl TransportBuilder for HttpTransportBuilder {
    type Transport = HttpTransport;

    /// Build the HTTP transport.
    ///
    /// HTTP transport doesn't require persisted state for identity.
    async fn build(self, _persisted: Doc) -> Result<(Self::Transport, Option<Doc>)> {
        Ok((self.build_sync()?, None))
    }
}

/// HTTP transport implementation using axum and reqwest.
pub struct HttpTransport {
    /// Shared server state management.
    server_state: ServerState,
    /// Serializes start/stop and retains the join handle if a stop waiter is cancelled.
    server_task: Mutex<Option<JoinHandle<Result<()>>>>,
    /// Configured bind address (used when start_server is called with empty addr)
    bind_address: Option<String>,
    /// Outbound HTTP client, shared across requests so its connection pool
    /// survives between sends rather than being rebuilt per request.
    client: Client,
    max_response_bytes: usize,
}

impl HttpTransport {
    /// Transport type identifier for HTTP
    pub const TRANSPORT_TYPE: &'static str = "http";

    /// Create a new HTTP transport instance.
    pub fn new() -> Result<Self> {
        Self::builder().build_sync()
    }

    /// Create a builder for configuring the transport.
    pub fn builder() -> HttpTransportBuilder {
        HttpTransportBuilder::new()
    }

    /// Create an axum router serving HTTP peer sync at `POST /api/v0`.
    ///
    /// Requests require `ConnectInfo<SocketAddr>` for the peer address. When
    /// serving this router (including after merging it into another router),
    /// use [`Self::serve_router`] or `Router::into_make_service_with_connect_info::<SocketAddr>()`.
    pub fn create_router(handler: Arc<dyn SyncHandler>) -> Router {
        Router::new()
            .route("/api/v0", post(handle_sync_request))
            .with_state(handler)
    }

    /// Serve a standalone or shared router with the HTTP transport's connection
    /// and I/O limits, supplying `ConnectInfo<SocketAddr>` to each request.
    ///
    /// Sending or dropping `shutdown` closes admission. If `shutdown_grace`
    /// expires, remaining connections are cancelled and joined before an error
    /// is returned. Signal shutdown and await this future rather than aborting it.
    pub async fn serve_router(
        listener: TcpListener,
        router: Router,
        shutdown: oneshot::Receiver<()>,
        shutdown_grace: Duration,
    ) -> Result<()> {
        serve_http(
            listener,
            router,
            shutdown,
            MAX_CONNECTIONS,
            IO_IDLE_TIMEOUT,
            shutdown_grace,
        )
        .await
    }
}

/// Enforce a deadline only when TCP cannot accept response bytes. Hyper can
/// poll reads just to detect a disconnect while a handler is still running,
/// so request-body timeouts must be applied at the body consumer instead.
struct WriteDeadline {
    stream: TcpStream,
    idle_timeout: Duration,
    blocked: Option<Pin<Box<Sleep>>>,
}

impl WriteDeadline {
    fn check_progress(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if result.is_ready() {
            self.blocked = None;
            return result;
        }
        let deadline = self
            .blocked
            .get_or_insert_with(|| Box::pin(sleep(self.idle_timeout)));
        deadline.as_mut().poll(cx).map(|()| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP response write stalled",
            ))
        })
    }
}

impl AsyncRead for WriteDeadline {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for WriteDeadline {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.check_progress(cx, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.check_progress(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn serve_http(
    mut listener: TcpListener,
    router: Router,
    mut shutdown: oneshot::Receiver<()>,
    max_connections: usize,
    io_idle_timeout: Duration,
    shutdown_grace: Duration,
) -> Result<()> {
    let router = router.layer(middleware::map_request(
        move |request: Request| async move {
            request.map(|body| Body::new(TimeoutBody::new(io_idle_timeout, body)))
        },
    ));
    let (drain, _) = watch::channel(());
    let mut connections = JoinSet::new();
    let mut connection_failure = None;
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(result) = connections.join_next() => {
                if let Err(error) = result {
                    tracing::error!(%error, "HTTP connection task failed");
                    connection_failure.get_or_insert(error);
                }
            }
            // Leave excess connections in the TCP backlog, without spawning
            // tasks to wait for capacity. Completed tasks are reaped above.
            (stream, addr) = Listener::accept(&mut listener), if connections.len() < max_connections => {
                let service = router.clone().layer(Extension(ConnectInfo(addr)));
                let mut stop = drain.subscribe();
                connections.spawn(async move {
                    let connection = http1::Builder::new()
                        .timer(TokioTimer::new())
                        // This also bounds waiting for the next request on keep-alive.
                        .header_read_timeout(HEADER_READ_TIMEOUT)
                        .serve_connection(
                            TokioIo::new(WriteDeadline {
                                stream,
                                idle_timeout: io_idle_timeout,
                                blocked: None,
                            }),
                            TowerToHyperService::new(service),
                        );
                    let mut connection = std::pin::pin!(connection);
                    let result = tokio::select! {
                        biased;
                        _ = stop.changed() => {
                            connection.as_mut().graceful_shutdown();
                            connection.await
                        }
                        result = &mut connection => result,
                    };
                    if let Err(error) = result {
                        tracing::debug!(%error, "HTTP connection closed with an error");
                    }
                });
            }
        }
    }
    // Stop accepting and disable keep-alive before waiting for active requests.
    drop(listener);
    drop(drain);
    let drained = timeout(shutdown_grace, async {
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                connection_failure.get_or_insert(error);
            }
        }
    })
    .await;
    if drained.is_err() {
        // A graceful drain alone cannot stop a request that never yields a response.
        connections.shutdown().await;
        return Err(SyncError::Network(format!(
            "HTTP shutdown timed out after {shutdown_grace:?}"
        ))
        .into());
    }
    if let Some(error) = connection_failure {
        return Err(SyncError::Network(format!("HTTP connection task failed: {error}")).into());
    }
    Ok(())
}

#[async_trait]
impl SyncTransport for HttpTransport {
    fn transport_type(&self) -> &'static str {
        Self::TRANSPORT_TYPE
    }

    fn can_handle_address(&self, address: &Address) -> bool {
        address.transport_type == Self::TRANSPORT_TYPE
    }

    async fn start_server(&self, handler: Arc<dyn SyncHandler>) -> Result<()> {
        // No bind address configured = client-only transport, nothing to start
        let Some(effective_addr) = self.bind_address.as_deref() else {
            return Ok(());
        };

        let mut task = self.server_task.lock().await;
        let start = self.server_state.begin_start(effective_addr)?;

        let socket_addr: SocketAddr =
            effective_addr.parse().map_err(|e| SyncError::ServerBind {
                address: effective_addr.to_string(),
                reason: format!("Invalid address: {e}"),
            })?;

        let listener = match TcpListener::bind(socket_addr).await {
            Ok(listener) => listener,
            Err(error) => {
                return Err(SyncError::ServerBind {
                    address: effective_addr.to_string(),
                    reason: error.to_string(),
                }
                .into());
            }
        };
        let actual_addr = match listener.local_addr() {
            Ok(address) => address,
            Err(error) => {
                return Err(SyncError::ServerBind {
                    address: effective_addr.to_string(),
                    reason: error.to_string(),
                }
                .into());
            }
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let router = Self::create_router(handler);
        *task = Some(tokio::spawn(Self::serve_router(
            listener,
            router,
            shutdown_rx,
            SHUTDOWN_GRACE,
        )));
        start.complete(actual_addr.to_string(), shutdown_tx);

        Ok(())
    }

    async fn stop_server(&self) -> Result<()> {
        let mut task = self.server_task.lock().await;
        let Some(join) = task.as_mut() else {
            return Err(SyncError::ServerNotRunning.into());
        };
        self.server_state.signal_shutdown();
        let result = join.await;
        *task = None;
        self.server_state.stop_server();
        result
            .map_err(|error| SyncError::Network(format!("HTTP sync server task failed: {error}")))?
    }

    async fn send_request(&self, address: &Address, request: &SyncRequest) -> Result<SyncResponse> {
        if !self.can_handle_address(address) {
            return Err(SyncError::UnsupportedTransport {
                transport_type: address.transport_type.clone(),
            }
            .into());
        }

        let url = sync_endpoint(&address.address)?;
        if url.scheme() == "http" {
            tracing::warn!(
                "Attempting plaintext HTTP sync request; configure an HTTPS peer origin to encrypt traffic"
            );
        }

        let mut response = self
            .client
            .post(url)
            .json(&request) // Send SyncRequest as JSON body
            .send()
            .await
            .map_err(|e| {
                timeout_error(&e, &address.address).unwrap_or_else(|| SyncError::ConnectionFailed {
                    address: address.address.clone(),
                    reason: e.to_string(),
                })
            })?;

        let status = response.status();
        if !status.is_success() {
            // Most 5xx responses can be transient (including gateway failures).
            // Retrying cannot fix an unsupported operation or HTTP version.
            let retryable = matches!(
                status,
                StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
            ) || (status.is_server_error()
                && !matches!(
                    status,
                    StatusCode::NOT_IMPLEMENTED | StatusCode::HTTP_VERSION_NOT_SUPPORTED
                ));
            return Err(if retryable {
                SyncError::Network(format!("Server returned error: {status}"))
            } else {
                SyncError::HttpResponseRejected {
                    status: status.as_u16(),
                }
            }
            .into());
        }

        // Only decode once the body has arrived in full. A truncated or stalled
        // transfer is still a network failure, even if its prefix is invalid JSON.
        let limit = self.max_response_bytes;
        if response
            .content_length()
            .is_some_and(|len| len > limit as u64)
        {
            return Err(SyncError::HttpResponseTooLarge { limit }.into());
        }
        // Content-Length is only an early rejection hint. Count the actual
        // payload even for chunked or close-delimited responses.
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            timeout_error(&e, &address.address)
                .unwrap_or_else(|| SyncError::Network(format!("Failed to read response: {e}")))
        })? {
            if chunk.len() > limit - bytes.len() {
                return Err(SyncError::HttpResponseTooLarge { limit }.into());
            }
            bytes.extend_from_slice(&chunk);
        }
        JsonHandler::deserialize_response(&bytes).map_err(Into::into)
    }

    fn is_server_running(&self) -> bool {
        self.server_state.is_running()
    }

    fn get_server_address(&self) -> Result<String> {
        self.server_state.get_address().map_err(|e| e.into())
    }
}

/// Handler for the /api/v0 endpoint - accepts JSON SyncRequest and returns JSON SyncResponse.
async fn handle_sync_request(
    State(handler): State<Arc<dyn SyncHandler>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ExtractJson(request): ExtractJson<SyncRequest>,
) -> Json<SyncResponse> {
    // Extract peer_pubkey from SyncTreeRequest if present
    let peer_pubkey = match &request {
        SyncRequest::SyncTree(sync_tree_request) => sync_tree_request.peer_pubkey.clone(),
        _ => None,
    };

    // Create request context with remote address and peer pubkey
    let context = RequestContext {
        remote_address: Some(Address {
            transport_type: HttpTransport::TRANSPORT_TYPE.to_string(),
            address: addr.to_string(),
        }),
        peer_pubkey,
    };

    // Call handler directly (Transaction is now Send since it uses Arc<Mutex>)
    let response = handler.handle_request(&request, &context).await;

    Json(response)
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use axum::response::Redirect;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpSocket, TcpStream},
        sync::Notify,
        time::{sleep, timeout},
    };

    use super::*;
    use crate::sync::operation_tests::Trace;

    const TEST_WAIT: Duration = Duration::from_secs(5);
    const TEST_IDLE: Duration = Duration::from_millis(500);
    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    async fn standalone_listener(
        router: Router,
        max_connections: usize,
    ) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(serve_http(
            listener,
            router,
            shutdown,
            max_connections,
            TEST_IDLE,
            SHUTDOWN_GRACE,
        ));
        (addr, stop, server)
    }

    async fn read_to_close(mut stream: TcpStream) -> Vec<u8> {
        let mut response = Vec::new();
        timeout(TEST_WAIT, stream.read_to_end(&mut response))
            .await
            .expect("connection did not close")
            .unwrap();
        response
    }

    #[tokio::test]
    async fn standalone_http_reaps_and_shuts_down_at_connection_capacity() {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let router = Router::new().route(
            "/",
            axum::routing::get({
                let (entered, release) = (entered.clone(), release.clone());
                move || async move {
                    entered.notify_one();
                    release.notified().await;
                    "finished"
                }
            }),
        );
        let (addr, stop, server) = standalone_listener(router, 1).await;
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(GET).await.unwrap();
        timeout(TEST_WAIT, entered.notified()).await.unwrap();

        let mut second = TcpStream::connect(addr).await.unwrap();
        second.write_all(GET).await.unwrap();
        assert!(
            timeout(Duration::from_millis(150), entered.notified())
                .await
                .is_err(),
            "admitted a second handler before the first connection closed"
        );
        release.notify_one();
        assert!(read_to_close(first).await.ends_with(b"finished"));
        timeout(TEST_WAIT, entered.notified()).await.unwrap();

        stop.send(()).unwrap();
        // A saturated listener must close before the in-flight handler drains.
        timeout(TEST_WAIT, async {
            while TcpStream::connect(addr).await.is_ok() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        TcpListener::bind(addr).await.unwrap();
        release.notify_one();
        assert!(read_to_close(second).await.ends_with(b"finished"));
        timeout(TEST_WAIT, server).await.unwrap().unwrap().unwrap();
    }

    async fn begin_json_request(addr: SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
                Content-Type: application/json\r\nContent-Length: 8\r\nExpect: 100-continue\r\n\r\n")
            .await
            .unwrap();
        let mut interim = [0; 25];
        timeout(TEST_WAIT, stream.read_exact(&mut interim))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        stream
    }

    #[tokio::test]
    async fn standalone_http_expires_stalled_body_reads() {
        let router = Router::new().route(
            "/",
            post(|ExtractJson(n): ExtractJson<u64>| async move { Json(n) }),
        );
        let (addr, stop, server) = standalone_listener(router, 1).await;
        let mut stream = begin_json_request(addr).await;
        stream.write_all(b"1234").await.unwrap();
        let response = read_to_close(stream).await;
        assert!(!response.starts_with(b"HTTP/1.1 200"));

        let mut next = begin_json_request(addr).await;
        next.write_all(b"12345678").await.unwrap();
        assert!(read_to_close(next).await.ends_with(b"12345678"));
        stop.send(()).unwrap();
        timeout(TEST_WAIT, server).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn standalone_http_allows_progressing_body_and_slow_handler() {
        let router = Router::new().route(
            "/",
            post(|ExtractJson(n): ExtractJson<u64>| async move {
                sleep(TEST_IDLE * 2).await;
                Json(n)
            }),
        );
        let (addr, stop, server) = standalone_listener(router, 1).await;
        let mut stream = begin_json_request(addr).await;
        for part in [b"12", b"34", b"56", b"78"] {
            sleep(TEST_IDLE / 3).await;
            stream.write_all(part).await.unwrap();
        }
        assert!(read_to_close(stream).await.ends_with(b"12345678"));
        stop.send(()).unwrap();
        timeout(TEST_WAIT, server).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn standalone_http_expires_blocked_socket_writes() {
        const RESPONSE_SIZE: usize = 16 * 1024 * 1024;
        let router = Router::new().route(
            "/",
            axum::routing::get(|| async { vec![b'x'; RESPONSE_SIZE] }),
        );
        let (addr, stop, server) = standalone_listener(router, 1).await;
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let mut stream = socket.connect(addr).await.unwrap();
        stream.write_all(GET).await.unwrap();
        let mut status = [0; 12];
        timeout(TEST_WAIT, stream.read_exact(&mut status))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&status, b"HTTP/1.1 200");
        sleep(TEST_IDLE * 3).await;
        let response = read_to_close(stream).await;
        assert!(
            response.len() < RESPONSE_SIZE,
            "the blocked write completed"
        );
        stop.send(()).unwrap();
        timeout(TEST_WAIT, server).await.unwrap().unwrap().unwrap();
    }

    #[test]
    fn sync_endpoint_accepts_only_http_origins_and_legacy_host_ports() {
        for (address, expected) in [
            ("localhost:8080", "http://localhost:8080/api/v0"),
            ("[::1]:80", "http://[::1]/api/v0"),
            ("http://peer.example/", "http://peer.example/api/v0"),
            ("https://peer.example", "https://peer.example/api/v0"),
            ("HTTPS://[::1]:8443/", "https://[::1]:8443/api/v0"),
        ] {
            assert_eq!(sync_endpoint(address).unwrap().as_str(), expected);
        }

        for address in [
            "",
            "peer.example",
            "peer.example:65536",
            "ftp://peer.example",
            "https:/peer.example",
            "https:///peer.example",
            "https://",
            "https://peer.example:",
            "https://peer.example//",
            "https://peer.example/a/..",
            "https://peer.example/%2e",
            "https://peer.example?",
            "https://peer.example#",
            "https://@peer.example",
            "https://user:password@peer.example",
            "http://peer.example\\",
            "ht\ttps://peer.example",
            "https://peer.example\n",
        ] {
            assert!(
                matches!(sync_endpoint(address), Err(crate::Error::Sync(e)) if matches!(*e, SyncError::InvalidAddress(_))),
                "accepted or misclassified {address:?}"
            );
        }
    }

    fn loopback_transport() -> HttpTransport {
        HttpTransport {
            server_state: ServerState::new(),
            server_task: Mutex::new(None),
            bind_address: None,
            client: client_builder().no_proxy().build().unwrap(),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    struct HeldRequest {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
        dropped: tokio::sync::Notify,
    }

    #[async_trait]
    impl SyncHandler for HeldRequest {
        async fn handle_request(&self, _: &SyncRequest, _: &RequestContext) -> SyncResponse {
            struct NotifyOnDrop<'a>(&'a tokio::sync::Notify);
            impl Drop for NotifyOnDrop<'_> {
                fn drop(&mut self) {
                    self.0.notify_one();
                }
            }

            let _active = NotifyOnDrop(&self.dropped);
            self.entered.notify_one();
            self.release.notified().await;
            SyncResponse::Error("released".into())
        }
    }

    #[tokio::test]
    async fn http_stop_drains_active_request_and_allows_immediate_rebind() {
        check_http_stop(false).await;
    }

    #[tokio::test]
    async fn http_stop_reports_stalled_request_and_joins_it_before_rebind() {
        check_http_stop(true).await;
    }

    async fn check_http_stop(stall: bool) {
        let handler = Arc::new(HeldRequest {
            entered: Default::default(),
            release: Default::default(),
            dropped: Default::default(),
        });
        let server = HttpTransport::builder()
            .bind("127.0.0.1:0")
            .build_sync()
            .unwrap();
        server.start_server(handler.clone()).await.unwrap();
        let address = Address::http(server.get_server_address().unwrap());
        let client_address = address.clone();
        let request = tokio::spawn(async move {
            loopback_transport()
                .send_request(&client_address, &SyncRequest::SendEntries(Vec::new()))
                .await
        });
        timeout(Duration::from_secs(5), handler.entered.notified())
            .await
            .unwrap();

        let stop = async {
            let mut stop = std::pin::pin!(server.stop_server());
            std::future::poll_fn(|cx| {
                assert!(
                    stop.as_mut().poll(cx).is_pending(),
                    "request is still active"
                );
                std::task::Poll::Ready(())
            })
            .await;
            if !stall {
                handler.release.notify_one();
            }
            stop.await
        };
        let result = timeout(Duration::from_secs(6), stop).await.unwrap();
        if stall {
            assert!(
                matches!(result, Err(crate::Error::Sync(e)) if matches!(*e, SyncError::Network(ref reason) if reason.contains("shutdown timed out")))
            );
        } else {
            result.unwrap();
        }
        assert!(!server.is_server_running());
        let rebound = TcpListener::bind(&address.address).await.unwrap();
        std::future::poll_fn(|cx| {
            let mut dropped = std::pin::pin!(handler.dropped.notified());
            assert!(dropped.as_mut().poll(cx).is_ready(), "handler still alive");
            std::task::Poll::Ready(())
        })
        .await;
        drop(rebound);
        let response = timeout(Duration::from_secs(5), request)
            .await
            .unwrap()
            .unwrap();
        if stall {
            assert!(response.is_err());
        } else {
            assert_eq!(response.unwrap(), SyncResponse::Error("released".into()));
        }
        server.start_server(handler).await.unwrap();
        server.stop_server().await.unwrap();
    }

    #[tokio::test]
    async fn plaintext_send_warns_and_does_not_follow_a_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address {
            transport_type: HttpTransport::TRANSPORT_TYPE.into(),
            address: listener.local_addr().unwrap().to_string(),
        };
        let router = Router::new().route(
            "/api/v0",
            post(async |ExtractJson(request): ExtractJson<SyncRequest>| {
                assert_eq!(request, SyncRequest::SendEntries(Vec::new()));
                Redirect::temporary("/other")
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let trace = Trace::default();
        let _capture = trace.capture();
        let transport = loopback_transport();
        let request = SyncRequest::SendEntries(Vec::new());
        let result = timeout(
            Duration::from_secs(5),
            transport.send_request(&address, &request),
        )
        .await;
        server.abort();
        let error = result.unwrap().unwrap_err();
        assert!(
            matches!(&error, crate::Error::Sync(e) if matches!(e.as_ref(), SyncError::HttpResponseRejected { status: 307 })),
            "expected the original redirect status, got {error:?}"
        );
        assert!(trace.output().lines().any(|line| {
            line.contains("WARN") && line.contains("Attempting plaintext HTTP sync request")
        }));
    }

    #[tokio::test]
    async fn https_send_starts_tls_without_a_plaintext_warning() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address {
            transport_type: HttpTransport::TRANSPORT_TYPE.into(),
            address: format!("https://{}", listener.local_addr().unwrap()),
        };
        let receive = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            // Observe a TLS handshake record, then close without negotiating TLS.
            let mut header = [0; 2];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [0x16, 0x03]);
        };

        let trace = Trace::default();
        let _capture = trace.capture();
        let transport = loopback_transport();
        let request = SyncRequest::SendEntries(Vec::new());
        let (_, result) = timeout(Duration::from_secs(5), async {
            tokio::join!(receive, transport.send_request(&address, &request))
        })
        .await
        .unwrap();
        assert!(
            matches!(result, Err(crate::Error::Sync(e)) if matches!(*e, SyncError::ConnectionFailed { .. }))
        );
        assert!(
            !trace
                .output()
                .contains("Attempting plaintext HTTP sync request")
        );
    }

    /// A peer that accepts the connection and then says nothing is reported as
    /// a timeout, in the phase that records it was reachable. This is the
    /// classification the tree walk and every log reader act on, and it rests
    /// on how the HTTP client reports a deadline, so it is pinned here rather
    /// than assumed.
    #[tokio::test]
    async fn a_peer_that_accepts_and_says_nothing_times_out_in_the_request_phase() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();

        // Accept the connection and hold it open without answering.
        tokio::spawn(async move {
            let _accepted = listener.accept().await;
            pending::<()>().await;
        });

        let client = reqwest::Client::builder()
            .read_timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let error = client
            .post(format!("http://{address}/api/v0"))
            .send()
            .await
            .expect_err("a peer that never answers cannot produce a response");

        match timeout_error(&error, &address) {
            Some(SyncError::Timeout { phase, .. }) => assert_eq!(phase, TimeoutPhase::Request),
            other => panic!("expected a request-phase timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn incomplete_http_body_preserves_network_errors_and_request_timeout() {
        for stall in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = Address::http(listener.local_addr().unwrap().to_string());
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 1024];
                assert_ne!(socket.read(&mut request).await.unwrap(), 0);
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{")
                    .await
                    .unwrap();
                if !stall {
                    socket.shutdown().await.unwrap();
                }
                // Keep the read half alive so unread request bytes cannot turn
                // the write-side EOF into a TCP reset.
                pending::<()>().await;
            });
            let mut transport = loopback_transport();
            transport.client = client_builder()
                .read_timeout(Duration::from_millis(200))
                .build()
                .unwrap();
            let result = timeout(
                Duration::from_secs(5),
                transport.send_request(&address, &SyncRequest::SendEntries(Vec::new())),
            )
            .await
            .unwrap();
            server.abort();
            let Err(crate::Error::Sync(error)) = result else {
                panic!("expected a sync error, got {result:?}");
            };
            if stall {
                assert_eq!(error.timeout_phase(), Some(TimeoutPhase::Request));
            } else {
                assert!(matches!(*error, SyncError::Network(_)), "{error}");
            }
        }
    }

    async fn send_raw_response(response: Vec<u8>, limit: usize) -> Result<SyncResponse> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address::http(listener.local_addr().unwrap().to_string());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            assert_ne!(socket.read(&mut request).await.unwrap(), 0);
            socket.write_all(&response).await.unwrap();
            // The client must finish without relying on the peer closing the socket.
            pending::<()>().await;
        });
        let mut transport = HttpTransport::builder()
            .max_response_bytes(limit)
            .build_sync()
            .unwrap();
        transport.client = client_builder().no_proxy().build().unwrap();
        let request = SyncRequest::SendEntries(Vec::new());
        let result = timeout(TEST_WAIT, transport.send_request(&address, &request)).await;
        server.abort();
        result.expect("HTTP response did not finish while the peer held the socket open")
    }

    fn assert_response_too_large(result: Result<SyncResponse>, limit: usize) {
        let Err(crate::Error::Sync(error)) = result else {
            panic!("expected a sync error, got {result:?}");
        };
        assert!(
            matches!(*error, SyncError::HttpResponseTooLarge { limit: actual } if actual == limit),
            "expected HTTP response limit of {limit} bytes, got {error:?}"
        );
        assert!(!error.is_network_error());
    }

    #[tokio::test]
    async fn http_response_limit_accepts_valid_json_at_exact_boundary() {
        let expected = SyncResponse::Error("test".into());
        let body = JsonHandler::serialize_response(&expected).unwrap();
        let limit = body.len();
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {limit}\r\n\r\n").into_bytes();
        response.extend_from_slice(&body);

        assert_eq!(send_raw_response(response, limit).await.unwrap(), expected);
    }

    #[tokio::test]
    async fn http_response_limit_rejects_declared_overflow_from_headers_alone() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        assert_response_too_large(send_raw_response(response.to_vec(), 4).await, 4);
    }

    #[tokio::test]
    async fn http_response_limit_rejects_cumulative_chunked_overflow() {
        // Four payload bytes reach the limit; the next chunk exceeds it by one.
        // There is no terminating chunk and neither chunk exceeds the limit alone.
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n1\r\ne\r\n";
        assert_response_too_large(send_raw_response(response.to_vec(), 4).await, 4);
    }

    #[tokio::test]
    async fn http_response_limit_rejects_overflow_without_length_or_chunking() {
        let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabcde";
        assert_response_too_large(send_raw_response(response.to_vec(), 4).await, 4);
    }

    /// A refusal is not a timeout: nothing is listening, so the connection is
    /// rejected rather than left waiting, and a caller must be able to tell the
    /// two apart without reading the message.
    #[tokio::test]
    async fn a_refused_connection_is_not_reported_as_a_timeout() {
        // Bind and drop, so the port is known to have no listener on it.
        let address = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().to_string()
        };

        let client = build_client().unwrap();
        let error = client
            .post(format!("http://{address}/api/v0"))
            .send()
            .await
            .expect_err("nothing is listening on that port");

        assert!(timeout_error(&error, &address).is_none());
    }
}
