//! HTTP transport implementation for sync communication.
//!
//! This module provides HTTP-based sync communication using a single
//! JSON sync endpoint (`/api/v0`) and separate named-blob endpoints, using axum
//! for the server and a shared reqwest client for outbound requests.

use std::{net::SocketAddr, ops::Range, sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{
    Router,
    body::Bytes,
    extract::{ConnectInfo, Json as ExtractJson, Request, State, connect_info::Connected},
    http::{StatusCode, header::CONTENT_TYPE},
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::post,
    serve::IncomingStream,
};
use reqwest::{Client, ClientBuilder, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, oneshot, watch};

use super::{SyncTransport, TransportBuilder, TransportConfig, shared::*};
use crate::{
    Result,
    crdt::Doc,
    entry::ID,
    store::Registered,
    sync::{
        error::{SyncError, TimeoutPhase},
        handler::SyncHandler,
        peer_types::Address,
        protocol::{
            BlobAvailabilityRequest, BlobAvailabilityResponse, BlobRangeRequest, RequestContext,
            SyncRequest, SyncResponse,
        },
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
/// run outside the background engine's command loop; the silence deadline
/// prevents an unresponsive peer from holding those tasks indefinitely.
///
/// This bounds silence rather than the whole exchange, because the two are not
/// the same request. A bootstrap response carries an entire database, so a
/// deadline on the exchange would fail a transfer that is making progress on a
/// slow link or against a large tree, while adding nothing against the peer
/// that has stopped sending.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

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

fn http_endpoint(address: &str, path: &str) -> Result<Url> {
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
    url.set_path(path);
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

/// Slack added to the requested range length when bounding the blob-range
/// response read: the bao stream adds a small size prefix plus parent hashes
/// (≈0.4% of the range + a per-request path overhead). 1 MiB dwarfs the path
/// overhead for any realistic blob, so a response larger than this is a
/// misbehaving peer and is rejected rather than buffered unbounded.
const BAO_STREAM_SLACK: u64 = 1024 * 1024;
const BLOB_AVAILABILITY_RESPONSE_BUDGET: u64 = 64 * 1024;
pub(super) const MAX_BLOB_RESPONSE_BYTES: u64 =
    crate::backend::DEFAULT_MAX_BLOB_BYTES as u64 + BAO_STREAM_SLACK;

// Distinguish a blob miss from an older peer's missing HTTP endpoint.
const BLOB_PROTOCOL_HEADER: &str = "x-eidetica-blob";

/// Most bytes a verified stream for `range` may occupy on the wire: the range
/// (capped at the blob limit) plus bao overhead. Shared by every transport so
/// none of them buffers an unbounded response.
pub(super) fn blob_stream_budget(range: &Range<u64>) -> u64 {
    range
        .end
        .saturating_sub(range.start)
        .min(crate::backend::DEFAULT_MAX_BLOB_BYTES as u64)
        .saturating_add(BAO_STREAM_SLACK)
}

#[derive(Debug)]
enum BlobBodyError {
    OverBudget,
    Read(reqwest::Error),
}

/// Read the body under its cumulative wire limit, before decoding any payload.
async fn read_blob_body(
    mut response: reqwest::Response,
    budget: u64,
) -> std::result::Result<Vec<u8>, BlobBodyError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(BlobBodyError::Read)? {
        if (body.len() as u64).saturating_add(chunk.len() as u64) > budget {
            return Err(BlobBodyError::OverBudget);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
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

    /// Build the transport synchronously (for backwards compatibility).
    ///
    /// Note: The bind address is stored but the server is not started.
    /// Call `start_server()` on the transport to actually bind.
    pub fn build_sync(self) -> Result<HttpTransport> {
        Ok(HttpTransport {
            server_state: ServerState::new(),
            bind_address: self.bind_address,
            client: build_client()?,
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
        let transport = HttpTransport {
            server_state: ServerState::new(),
            bind_address: self.bind_address,
            client: build_client()?,
        };
        Ok((transport, None))
    }
}

/// HTTP transport implementation using axum and reqwest.
pub struct HttpTransport {
    /// Shared server state management.
    server_state: ServerState,
    /// Configured bind address (used when start_server is called with empty addr)
    bind_address: Option<String>,
    /// Outbound HTTP client, shared across requests so its connection pool
    /// survives between sends rather than being rebuilt per request.
    client: Client,
}

impl HttpTransport {
    /// Transport type identifier for HTTP
    pub const TRANSPORT_TYPE: &'static str = "http";

    /// Create a new HTTP transport instance.
    pub fn new() -> Result<Self> {
        Ok(Self {
            server_state: ServerState::new(),
            bind_address: None,
            client: build_client()?,
        })
    }

    /// Create a builder for configuring the transport.
    pub fn builder() -> HttpTransportBuilder {
        HttpTransportBuilder::new()
    }

    /// Create an axum router serving HTTP peer sync at `POST /api/v0`.
    ///
    /// Serve this router (including after merging it into another router)
    /// with [`Self::serve`] to support blob writes. `ConnectInfo<SocketAddr>`
    /// alone still supports ordinary sync but cannot cancel a stalled write.
    pub fn create_router(handler: Arc<dyn SyncHandler>) -> Router {
        Router::new()
            .route("/api/v0/blob", post(handle_blob_request))
            .route("/api/v0/blob/has", post(handle_blob_availability))
            .route_layer(middleware::from_fn(blob_request_deadline))
            .route("/api/v0", post(handle_sync_request))
            .with_state(ServerHandler::new(handler))
    }

    /// Serve the sync router, optionally merged with other routes. Keep Axum's
    /// graceful drain for ordinary requests, but interrupt outstanding blob
    /// writes when shutdown begins. The router still gets the peer address.
    pub async fn serve(
        listener: tokio::net::TcpListener,
        router: Router,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let (stop, stopping) = watch::channel(());
        let app = router.layer(middleware::map_request(
            move |ConnectInfo(peer): ConnectInfo<HttpPeer>, mut request: Request| {
                let stopping = stopping.clone();
                async move {
                    if let Some(socket) = peer.socket {
                        request
                            .extensions_mut()
                            .insert(BlobWriter { socket, stopping });
                    }
                    request.extensions_mut().insert(ConnectInfo(peer.addr));
                    request
                }
            },
        ));
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<HttpPeer>(),
        )
        .with_graceful_shutdown(async move {
            shutdown.await;
            drop(stop);
        })
        .await
    }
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

        let start = self.server_state.begin_start(effective_addr)?;

        let socket_addr: SocketAddr =
            effective_addr.parse().map_err(|e| SyncError::ServerBind {
                address: effective_addr.to_string(),
                reason: format!("Invalid address: {e}"),
            })?;

        let router = Self::create_router(handler);

        // Create server coordination channels
        let (ready_tx, ready_rx) = oneshot::channel();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        // Create a channel to get the actual bound address back
        let (addr_tx, addr_rx) = oneshot::channel::<SocketAddr>();

        let listener = match tokio::net::TcpListener::bind(socket_addr).await {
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

        // Spawn server task
        tokio::spawn(async move {
            // Send the actual address back
            let _ = addr_tx.send(actual_addr);

            // Signal that server is ready
            let _ = ready_tx.send(());

            if let Err(error) = Self::serve(listener, router, async move {
                let _ = shutdown_rx.await;
            })
            .await
            {
                tracing::error!(%error, "HTTP sync server failed");
            }
        });

        // Confirm the server task published the address it bound.
        let actual_addr = match addr_rx.await {
            Ok(address) => address,
            Err(_) => {
                return Err(SyncError::ServerBind {
                    address: effective_addr.to_string(),
                    reason: "Failed to get actual server address".to_string(),
                }
                .into());
            }
        };

        // Wait for server to be ready
        wait_for_ready(ready_rx, effective_addr).await?;

        // Start server state with address and shutdown sender
        start.complete(actual_addr.to_string(), shutdown_tx);

        Ok(())
    }

    async fn stop_server(&self) -> Result<()> {
        if !self.server_state.is_running() {
            return Err(SyncError::ServerNotRunning.into());
        }

        // Stop server using combined method
        self.server_state.stop_server();

        Ok(())
    }

    async fn send_request(&self, address: &Address, request: &SyncRequest) -> Result<SyncResponse> {
        if !self.can_handle_address(address) {
            return Err(SyncError::UnsupportedTransport {
                transport_type: address.transport_type.clone(),
            }
            .into());
        }

        let url = http_endpoint(&address.address, "/api/v0")?;
        if url.scheme() == "http" {
            tracing::warn!(
                "Attempting plaintext HTTP sync request; configure an HTTPS peer origin to encrypt traffic"
            );
        }

        let response = self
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

        if !response.status().is_success() {
            return Err(SyncError::Network(format!(
                "Server returned error: {}",
                response.status()
            ))
            .into());
        }

        // The response body is read here rather than above, so a peer that
        // stops sending partway through one runs out of time here too. Without
        // this the stall would be reported as a malformed response, which is a
        // different fault with a different remedy.
        let sync_response: SyncResponse = response.json().await.map_err(|e| {
            timeout_error(&e, &address.address)
                .unwrap_or_else(|| SyncError::Network(format!("Failed to parse response: {e}")))
        })?;

        Ok(sync_response)
    }

    async fn fetch_blob_range(
        &self,
        address: &Address,
        cid: &ID,
        range: Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_cid(cid)?;
        if !self.can_handle_address(address) {
            return Err(SyncError::UnsupportedTransport {
                transport_type: address.transport_type.clone(),
            }
            .into());
        }

        let url = http_endpoint(&address.address, "/api/v0/blob")?;
        let req = BlobRangeRequest {
            cid: cid.clone(),
            start: range.start,
            end: range.end,
        };

        let response = self.client.post(url).json(&req).send().await.map_err(|e| {
            timeout_error(&e, &address.address).unwrap_or_else(|| SyncError::ConnectionFailed {
                address: address.address.clone(),
                reason: e.to_string(),
            })
        })?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return if response
                .headers()
                .get(BLOB_PROTOCOL_HEADER)
                .and_then(|v| v.to_str().ok())
                == Some("0")
            {
                Ok(None)
            } else {
                Err(SyncError::UnsupportedTransport {
                    transport_type: "http blob/v0".into(),
                }
                .into())
            };
        }
        if !response.status().is_success() {
            return Err(SyncError::Network(format!(
                "Server returned error: {}",
                response.status()
            ))
            .into());
        }

        let buf = read_blob_body(response, blob_stream_budget(&range))
            .await
            .map_err(|error| -> crate::Error {
                match error {
                    BlobBodyError::OverBudget => {
                        crate::backend::errors::BackendError::BlobStreamInvalid { cid: cid.clone() }
                            .into()
                    }
                    BlobBodyError::Read(e) => timeout_error(&e, &address.address)
                        .unwrap_or_else(|| {
                            SyncError::Network(format!("Failed to read blob stream: {e}"))
                        })
                        .into(),
                }
            })?;

        // Decode + verify against the CID; tampered/wrong bytes are rejected.
        let bytes = crate::blob::bao::decode_range(cid, range, &buf)?;
        Ok(Some(bytes))
    }

    async fn query_blobs(&self, address: &Address, cids: &[ID]) -> Result<Vec<bool>> {
        if !self.can_handle_address(address) {
            return Err(SyncError::UnsupportedTransport {
                transport_type: address.transport_type.clone(),
            }
            .into());
        }
        crate::sync::handler::check_blob_availability_request(cids)?;
        let url = http_endpoint(&address.address, "/api/v0/blob/has")?;
        let response = self
            .client
            .post(url)
            .json(&BlobAvailabilityRequest {
                cids: cids.to_vec(),
            })
            .send()
            .await
            .map_err(|e| {
                timeout_error(&e, &address.address).unwrap_or_else(|| SyncError::ConnectionFailed {
                    address: address.address.clone(),
                    reason: e.to_string(),
                })
            })?;
        if !response.status().is_success() {
            return Err(SyncError::Network(format!(
                "Server returned error: {}",
                response.status()
            ))
            .into());
        }
        let payload = read_blob_body(response, BLOB_AVAILABILITY_RESPONSE_BUDGET)
            .await
            .map_err(|error| match error {
                BlobBodyError::OverBudget => SyncError::InvalidData(
                    "blob availability response exceeded its receive budget".into(),
                ),
                BlobBodyError::Read(e) => timeout_error(&e, &address.address)
                    .unwrap_or_else(|| SyncError::Network(e.to_string())),
            })?;
        let answer: BlobAvailabilityResponse = serde_json::from_slice(&payload)
            .map_err(|e| SyncError::SerializationError(e.to_string()))?;
        check_availability_answer(cids, answer)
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
    State(server): State<ServerHandler>,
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
    let response = server.handler.handle_request(&request, &context).await;

    Json(response)
}

// Keep a handle to this exact socket, not an address that can be reused.
// If duplication fails ordinary sync still works, but never start a blob
// response we cannot interrupt after Hyper has taken ownership of its bytes.
#[derive(Clone)]
struct HttpPeer {
    addr: SocketAddr,
    socket: Option<Arc<socket2::Socket>>,
}

impl Connected<IncomingStream<'_, tokio::net::TcpListener>> for HttpPeer {
    fn connect_info(stream: IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        let socket = socket2::SockRef::from(stream.io())
            .try_clone()
            .inspect_err(|error| tracing::warn!(%error, "Cannot arm HTTP blob write deadline"))
            .ok()
            .map(Arc::new);
        Self {
            addr: *stream.remote_addr(),
            socket,
        }
    }
}

#[derive(Clone)]
struct BlobWriter {
    socket: Arc<socket2::Socket>,
    stopping: watch::Receiver<()>,
}

#[derive(Clone)]
struct BlobWrite(watch::Sender<()>);

async fn blob_request_deadline(request: Request, next: Next) -> Response {
    let Some(mut writer) = request.extensions().get::<BlobWriter>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
    let mut response = tokio::select! {
        _ = writer.stopping.changed() => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        _ = tokio::time::sleep_until(deadline) => return StatusCode::GATEWAY_TIMEOUT.into_response(),
        response = next.run(request) => response,
    };
    if let Some(BlobWrite(write)) = response.extensions_mut().remove() {
        tokio::spawn(async move {
            tokio::select! {
                biased;
                () = write.closed() => return,
                _ = writer.stopping.changed() => {},
                () = tokio::time::sleep_until(deadline) => {},
            }
            // Interrupt the actual transport write. Only dropping the final
            // backing Bytes, never the timer itself, releases the permit.
            if !write.is_closed()
                && let Err(error) = writer.socket.shutdown(std::net::Shutdown::Both)
            {
                tracing::warn!(%error, "Failed to interrupt HTTP blob write");
            }
        });
    }
    response
}

/// The HTTP stack may retain or slice these bytes after the handler returns.
/// Keep the slot until the last reference drops, not until the body yields
/// its frame. Copies already made into transport or socket buffers are outside
/// the application payload budget; no acknowledgement from the peer is implied.
struct BlobResponseBytes {
    payload: Vec<u8>,
    _slot: OwnedSemaphorePermit,
    _writing: watch::Receiver<()>,
}

impl AsRef<[u8]> for BlobResponseBytes {
    fn as_ref(&self) -> &[u8] {
        &self.payload
    }
}

fn blob_response(
    content_type: &'static str,
    payload: Vec<u8>,
    slot: OwnedSemaphorePermit,
) -> Response {
    if payload.len() as u64 > MAX_BLOB_RESPONSE_BYTES {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let (write, writing) = watch::channel(());
    let bytes = Bytes::from_owner(BlobResponseBytes {
        payload,
        _slot: slot,
        _writing: writing,
    });
    let mut response = ([(CONTENT_TYPE, content_type)], bytes).into_response();
    response.extensions_mut().insert(BlobWrite(write));
    response
}

/// Handler for `/api/v0/blob` — serves a verified bao stream of a blob range as
/// `application/octet-stream`. `404` when absent and `503` when overloaded.
/// Blob reads are global and deliberately unauthorized.
async fn handle_blob_request(
    State(server): State<ServerHandler>,
    ExtractJson(req): ExtractJson<BlobRangeRequest>,
) -> Response {
    let Ok(slot) = server.blob_slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match server
        .handler
        .serve_blob_range(&req.cid, req.start..req.end)
        .await
    {
        Ok(Some(stream)) => blob_response("application/octet-stream", stream, slot),
        Ok(None) => (StatusCode::NOT_FOUND, [(BLOB_PROTOCOL_HEADER, "0")]).into_response(),
        Err(e) => {
            tracing::warn!(cid = %req.cid, error = %e, "Failed to serve blob range");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Handler for `/api/v0/blob/has` — a blind availability answer covering
/// exactly the requested CIDs. `400` for an oversized or non-blob query.
async fn handle_blob_availability(
    State(server): State<ServerHandler>,
    ExtractJson(req): ExtractJson<BlobAvailabilityRequest>,
) -> Response {
    if crate::sync::handler::check_blob_availability_request(&req.cids).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(slot) = server.blob_slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match server.handler.blob_availability(&req.cids).await {
        Ok(available) => match serde_json::to_vec(&BlobAvailabilityResponse { available }) {
            Ok(payload) => blob_response("application/json", payload, slot),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        },
        Err(e) => {
            tracing::warn!(error = %e, "Failed to answer blob availability");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Accept an availability answer only if it covers exactly the request.
pub(super) fn check_availability_answer(
    cids: &[ID],
    answer: BlobAvailabilityResponse,
) -> Result<Vec<bool>> {
    if answer.available.len() != cids.len() {
        return Err(SyncError::UnexpectedResponse {
            expected: "one availability answer per requested CID",
            actual: format!("{} answers for {} CIDs", answer.available.len(), cids.len()),
        }
        .into());
    }
    Ok(answer.available)
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use axum::response::Redirect;
    use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

    use super::*;
    use crate::sync::operation_tests::Trace;

    #[test]
    fn sync_endpoint_accepts_only_http_origins_and_legacy_host_ports() {
        for (address, expected) in [
            ("localhost:8080", "http://localhost:8080/api/v0"),
            ("[::1]:80", "http://[::1]/api/v0"),
            ("http://peer.example/", "http://peer.example/api/v0"),
            ("https://peer.example", "https://peer.example/api/v0"),
            ("HTTPS://[::1]:8443/", "https://[::1]:8443/api/v0"),
        ] {
            assert_eq!(
                http_endpoint(address, "/api/v0").unwrap().as_str(),
                expected
            );
            for suffix in ["/blob", "/blob/has"] {
                assert_eq!(
                    http_endpoint(address, &format!("/api/v0{suffix}"))
                        .unwrap()
                        .as_str(),
                    format!("{expected}{suffix}")
                );
            }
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
                matches!(http_endpoint(address, "/api/v0"), Err(crate::Error::Sync(e)) if matches!(*e, SyncError::InvalidAddress(_))),
                "accepted or misclassified {address:?}"
            );
        }
    }

    fn loopback_transport() -> HttpTransport {
        HttpTransport {
            server_state: ServerState::new(),
            bind_address: None,
            client: client_builder().no_proxy().build().unwrap(),
        }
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
            matches!(&error, crate::Error::Sync(e) if matches!(e.as_ref(), SyncError::Network(reason) if reason.contains("307"))),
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

    /// A blob-range fetch rides the transport's shared client, so a peer that
    /// starts a blob stream and then goes quiet is reported as a request-phase
    /// timeout rather than as a malformed stream.
    #[tokio::test]
    async fn a_peer_that_stalls_mid_blob_stream_times_out_in_the_request_phase() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();

        // Answer with headers and a partial body, then hold the connection.
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1024\r\n\r\npartial")
                .await
                .unwrap();
            pending::<()>().await;
        });

        let transport = HttpTransport {
            server_state: ServerState::new(),
            bind_address: None,
            client: reqwest::Client::builder()
                .read_timeout(Duration::from_millis(200))
                .build()
                .unwrap(),
        };
        let cid = ID::from_bytes(b"blob");
        let error = transport
            .fetch_blob_range(&Address::http(address), &cid, 0..4)
            .await
            .expect_err("a stalled blob stream cannot complete");

        match error {
            crate::Error::Sync(sync) => match *sync {
                SyncError::Timeout { phase, .. } => assert_eq!(phase, TimeoutPhase::Request),
                other => panic!("expected a request-phase timeout, got {other:?}"),
            },
            other => panic!("expected a sync error, got {other:?}"),
        }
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

#[cfg(test)]
mod blob_budget_tests {
    use super::*;
    use crate::{
        Instance, NewAccount,
        backend::database::{InMemory, ReadEvent},
        sync::{handler::SyncHandlerImpl, transports::iroh::IrohTransport},
    };
    use futures_util::StreamExt;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
        sync::Notify,
        time::timeout,
    };

    #[tokio::test]
    async fn blob_http_backing_bytes_hold_shared_slot_before_inmemory_preparation() {
        timeout(Duration::from_secs(10), async {
            let (instance, _) = Instance::create_backend(
                Box::new(InMemory::new()),
                NewAccount::passwordless("source"),
            )
            .await
            .unwrap();
            let engine = instance.backend().local_engine().unwrap();
            let backend = engine.as_any().downcast_ref::<InMemory>().unwrap();
            let payload = vec![23; 16 * 1024];
            let cid = instance.put_blob(payload.clone()).await.unwrap();
            let missing = ID::from_bytes(b"missing");
            instance.enable_sync().await.unwrap();
            let sync = instance.sync().unwrap();
            sync.register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
                .await
                .unwrap();
            sync.accept_connections_on("iroh").await.unwrap();
            let address = Address::iroh(sync.get_server_address_for("iroh").await.unwrap());
            let iroh = IrohTransport::builder().loopback_for_tests(0).build().unwrap();
            // Independently constructed handler, as with a separate listener start.
            let http = ServerHandler::new(Arc::new(SyncHandlerImpl::new(
                instance.clone(),
                sync.sync_tree_root_id().clone(),
            )));
            assert_eq!(http.blob_slots.available_permits(), 4);
            let _reserved = http.blob_slots.clone().try_acquire_many_owned(3).unwrap();
            let range = 111..122;
            let headers_read = || backend.take_read_trace().into_iter()
                .filter(|event| *event == ReadEvent::General("get_blob_header"))
                .count();
            backend.start_read_trace();
            let request = |cid| ExtractJson(BlobRangeRequest {
                cid,
                start: range.start,
                end: range.end,
            });
            let names = || ExtractJson(BlobAvailabilityRequest { cids: vec![cid.clone()] });
            let reply = handle_blob_request(State(http.clone()), request(cid.clone())).await;
            assert_eq!(reply.status(), StatusCode::OK);
            let mut body = reply.into_body().into_data_stream();
            let bytes = body.next().await.unwrap().unwrap();
            assert!(body.next().await.is_none());
            drop(body);
            let slice = bytes.slice(..);
            drop(bytes);
            assert_eq!(
                crate::blob::bao::decode_range(&cid, range.clone(), &slice).unwrap(),
                payload[111..122],
            );

            let overloaded = handle_blob_request(State(http.clone()), request(cid.clone())).await;
            assert_eq!(overloaded.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                handle_blob_request(State(http.clone()), request(missing.clone())).await.status(),
                StatusCode::SERVICE_UNAVAILABLE,
            );
            assert_eq!(
                handle_blob_availability(State(http.clone()), names()).await.status(),
                StatusCode::SERVICE_UNAVAILABLE,
            );
            for name in [&cid, &missing] {
                let error = iroh.fetch_blob_range(&address, name, range.clone()).await.unwrap_err();
                let crate::Error::Sync(error) = error else { panic!("{error:?}") };
                assert!(matches!(*error, SyncError::Network(ref reason) if reason == "peer failed the blob request (status 3)"));
            }
            let error = iroh.query_blobs(&address, std::slice::from_ref(&cid)).await.unwrap_err();
            let crate::Error::Sync(error) = error else { panic!("{error:?}") };
            assert!(matches!(*error, SyncError::Network(ref reason) if reason == "peer failed the blob request (status 3)"));
            assert_eq!(headers_read(), 1, "overload must skip outboard preparation");
            backend.start_read_trace();

            drop(slice);
            let availability = handle_blob_availability(State(http.clone()), names()).await;
            assert_eq!(availability.status(), StatusCode::OK);
            assert_eq!(http.blob_slots.available_permits(), 0);
            drop(availability);

            let failed = handle_blob_request(State(http.clone()), request(sync.sync_tree_root_id().clone())).await;
            assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let absent = handle_blob_request(State(http.clone()), request(missing.clone())).await;
            assert_eq!(absent.status(), StatusCode::NOT_FOUND);
            assert_eq!(absent.headers()[BLOB_PROTOCOL_HEADER], "0");
            assert!(iroh.fetch_blob_range(&address, &missing, range.clone()).await.unwrap().is_none());
            // A QUIC acknowledgement can follow the client's read, not precede it.
            drop(http.blob_slots.acquire().await.unwrap());
            assert_eq!(iroh.fetch_blob_range(&address, &cid, range).await.unwrap().unwrap(), payload[111..122]);
            assert_eq!(headers_read(), 3);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn blob_http_deadline_drops_backpressured_response_bytes() {
        use tokio::io::AsyncReadExt;

        let (instance, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("source"),
        )
        .await
        .unwrap();
        let len = 8 * 1024 * 1024;
        let cid = instance.put_blob(vec![7; len]).await.unwrap();
        instance.enable_sync().await.unwrap();
        let handler = Arc::new(SyncHandlerImpl::new(
            instance.clone(),
            instance.sync().unwrap().sync_tree_root_id().clone(),
        ));
        let slots = handler.inbound_blob_slots().unwrap();
        let server = HttpTransport::builder()
            .bind("127.0.0.1:0")
            .build_sync()
            .unwrap();
        server.start_server(handler.clone()).await.unwrap();
        let addr = server.get_server_address().unwrap().parse().unwrap();
        let request = serde_json::to_string(&BlobRangeRequest {
            cid,
            start: 0,
            end: len as u64,
        })
        .unwrap();
        let stall = async |addr| {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(8192).unwrap();
            let mut peer = socket.connect(addr).await.unwrap();
            let post = format!(
                "POST /api/v0/blob HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{request}",
                request.len()
            );
            peer.write_all(post.as_bytes()).await.unwrap();
            let mut peer = BufReader::new(peer);
            let mut status = String::new();
            timeout(REQUEST_TIMEOUT, peer.read_line(&mut status))
                .await
                .unwrap()
                .unwrap();
            assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
            peer
        };
        let peer = stall(addr).await;
        let shared = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shared_addr = shared.local_addr().unwrap();
        let app = Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .merge(HttpTransport::create_router(handler));
        let (stop, stopped) = oneshot::channel();
        let serving = tokio::spawn(HttpTransport::serve(shared, app, async move {
            stopped.await.unwrap();
        }));
        let shared_peer = stall(shared_addr).await;
        assert_eq!(slots.available_permits(), 2);
        // Draining the shared listener must release only its own response.
        stop.send(()).unwrap();
        timeout(Duration::from_secs(5), serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(slots.available_permits(), 3);
        // Leave the receive window closed across the production write deadline.
        tokio::time::pause();
        tokio::time::advance(REQUEST_TIMEOUT).await;
        tokio::time::resume();
        let _all = timeout(Duration::from_secs(5), slots.acquire_many(4))
            .await
            .expect("the backing allocation must be released without the peer reading")
            .unwrap();
        for mut reader in [peer, shared_peer] {
            let mut remaining = Vec::new();
            timeout(Duration::from_secs(5), reader.read_to_end(&mut remaining))
                .await
                .expect("the stalled connection must close")
                .unwrap();
            assert!(
                remaining.len() < len,
                "the transfer must have been cancelled"
            );
        }
        server.stop_server().await.unwrap();
    }

    struct PendingBlobHandler {
        entered: Notify,
        stalled: ID,
    }

    #[async_trait]
    impl SyncHandler for PendingBlobHandler {
        async fn handle_request(&self, _: &SyncRequest, _: &RequestContext) -> SyncResponse {
            SyncResponse::Ack
        }

        async fn serve_blob_range(&self, cid: &ID, _: Range<u64>) -> Result<Option<Vec<u8>>> {
            if cid == &self.stalled {
                self.entered.notify_one();
                std::future::pending().await
            } else {
                Ok(None)
            }
        }
    }

    #[tokio::test]
    async fn blob_http_deadline_covers_body_and_handler_and_releases_custom_slots() {
        timeout(REQUEST_TIMEOUT + Duration::from_secs(10), async {
            let handler = Arc::new(PendingBlobHandler {
                entered: Notify::new(),
                stalled: ID::from_bytes(b"stalled"),
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let url = format!("http://{addr}/api/v0");
            let reading = Arc::new(Notify::new());
            let started = reading.clone();
            let router = HttpTransport::create_router(handler.clone()).layer(middleware::from_fn(
                move |request: Request, next: Next| {
                    let started = started.clone();
                    async move {
                        if request.uri().path() == "/api/v0/blob/has" {
                            started.notify_one();
                        }
                        next.run(request).await
                    }
                },
            ));
            let server = tokio::spawn(async move {
                HttpTransport::serve(listener, router, std::future::pending())
                    .await.unwrap()
            });
            let client = Client::builder()
                .timeout(Duration::from_secs(90))
                .build()
                .unwrap();
            let send = |cid| {
                client
                    .post(format!("{url}/blob"))
                    .json(&BlobRangeRequest {
                        cid,
                        start: 0,
                        end: 4,
                    })
                    .send()
            };
            let mut pending = tokio::task::JoinSet::new();
            for _ in 0..4 {
                pending.spawn(send(handler.stalled.clone()));
                handler.entered.notified().await;
            }
            let missing = ID::from_bytes(b"missing");
            assert_eq!(
                send(missing.clone()).await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            let sync = client.post(&url).json(&SyncRequest::SendEntries(vec![])).send().await.unwrap();
            assert_eq!(sync.json::<SyncResponse>().await.unwrap(), SyncResponse::Ack);
            let mut partial = TcpStream::connect(addr).await.unwrap();
            partial.write_all(b"POST /api/v0/blob/has HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{").await.unwrap();
            reading.notified().await;
            tokio::time::pause();
            tokio::time::advance(REQUEST_TIMEOUT).await;
            tokio::time::resume();
            while let Some(reply) = pending.join_next().await {
                assert_eq!(
                    reply.unwrap().unwrap().status(),
                    StatusCode::GATEWAY_TIMEOUT
                );
            }
            let mut status_line = String::new();
            BufReader::new(partial).read_line(&mut status_line).await.unwrap();
            assert!(status_line.starts_with("HTTP/1.1 504 "), "{status_line:?}");
            assert_eq!(send(missing).await.unwrap().status(), StatusCode::NOT_FOUND);
            server.abort();
        })
        .await
        .unwrap();
    }

    #[test]
    fn blob_range_with_unbounded_end_still_has_a_receive_cap() {
        let cap = crate::backend::DEFAULT_MAX_BLOB_BYTES as u64;
        assert_eq!(blob_stream_budget(&(100..107)), 7 + BAO_STREAM_SLACK);
        assert_eq!(blob_stream_budget(&(100..u64::MAX)), cap + BAO_STREAM_SLACK);
    }

    #[tokio::test]
    async fn blob_body_limit_is_cumulative_and_checked_before_decoding() {
        use axum::body::{Body, Bytes};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api/v0/blob", listener.local_addr().unwrap());
        let router = Router::new().route(
            "/api/v0/blob",
            post(|| async {
                Body::from_stream(futures_util::stream::iter(
                    [b"abc", b"def"]
                        .map(|chunk| Ok::<_, std::io::Error>(Bytes::from_static(chunk))),
                ))
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let client = build_client().unwrap();
        let read = |budget| {
            let (client, url) = (&client, &url);
            async move {
                let response = client.post(url).send().await.unwrap();
                read_blob_body(response, budget).await
            }
        };
        let (exact, over) = tokio::time::timeout(Duration::from_secs(5), async {
            (read(6).await, read(5).await)
        })
        .await
        .unwrap();
        server.abort();
        assert_eq!(exact.unwrap(), b"abcdef");
        assert!(
            matches!(over, Err(BlobBodyError::OverBudget)),
            "expected cumulative over-budget rejection, got {over:?}"
        );
    }

    #[tokio::test]
    async fn blob_availability_budget_is_distinct_from_json_and_cardinality() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address::http(listener.local_addr().unwrap().to_string());
        let exact_cid = ID::from_bytes(b"exact");
        let exact = exact_cid.clone();
        let router = Router::new().route(
            "/api/v0/blob/has",
            post(
                move |ExtractJson(req): ExtractJson<BlobAvailabilityRequest>| async move {
                    // Valid JSON with one answer in both cases; only the wire size differs.
                    let len = 64 * 1024 + usize::from(req.cids != [exact]);
                    let mut body = br#"{"available":[true]}"#.to_vec();
                    body.resize(len, b' ');
                    body
                },
            ),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let transport = HttpTransport {
            server_state: ServerState::new(),
            bind_address: None,
            client: build_client().unwrap(),
        };
        let (exact, over) = tokio::time::timeout(Duration::from_secs(5), async {
            (
                transport.query_blobs(&address, &[exact_cid]).await,
                transport
                    .query_blobs(&address, &[ID::from_bytes(b"over")])
                    .await,
            )
        })
        .await
        .unwrap();
        server.abort();
        assert_eq!(exact.unwrap(), [true]);
        assert!(
            matches!(&over, Err(crate::Error::Sync(e)) if matches!(e.as_ref(), SyncError::InvalidData(reason) if reason == "blob availability response exceeded its receive budget")),
            "{over:?}"
        );
    }
}
