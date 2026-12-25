//! HTTP transport implementation for sync communication.
//!
//! This module provides HTTP-based sync communication using a single
//! JSON endpoint (/api/v0) with axum for the server and reqwest for the client.

use std::{future::IntoFuture, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{
    Router,
    extract::{ConnectInfo, Json as ExtractJson, State},
    response::Json,
    routing::post,
};
use reqwest::{Client, ClientBuilder, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex, oneshot, watch},
    task::JoinHandle,
};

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

/// Limit shutdown only, never the duration of an ordinary peer transfer.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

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
            server_task: Mutex::new(None),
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
        Ok((self.build_sync()?, None))
    }
}

/// HTTP transport implementation using axum and reqwest.
pub struct HttpTransport {
    /// Shared server state management.
    server_state: ServerState,
    /// Serialize listener generations through graceful shutdown.
    server_task: Mutex<Option<JoinHandle<Result<()>>>>,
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
    /// use `Router::into_make_service_with_connect_info::<SocketAddr>()`.
    pub fn create_router(handler: Arc<dyn SyncHandler>) -> Router {
        Router::new()
            .route("/api/v0", post(handle_sync_request))
            .with_state(handler)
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

        let mut task = self.server_task.lock().await;
        let start = self.server_state.begin_start(effective_addr)?;

        let socket_addr: SocketAddr =
            effective_addr.parse().map_err(|e| SyncError::ServerBind {
                address: effective_addr.to_string(),
                reason: format!("Invalid address: {e}"),
            })?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();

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

        // Axum spawns per-connection tasks. Dropping the serve future alone
        // would let a delayed body reach the handler after a drain timeout.
        let (cancel, cancelled) = watch::channel(());
        let router = Self::create_router(handler).layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let mut cancelled = cancelled.clone();
                async move {
                    tokio::select! {
                        biased;
                        _ = cancelled.changed() => Err(axum::http::StatusCode::SERVICE_UNAVAILABLE),
                        response = next.run(request) => Ok(response),
                    }
                }
            },
        ));
        *task = Some(tokio::spawn(async move {
            let _cancel_on_drop = cancel;
            // Own the deadline here so even transport drop or cancellation
            // of the stop caller cannot leave a draining server indefinitely.
            let (close, closing) = oneshot::channel::<()>();
            let server = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = closing.await;
            })
            .into_future();
            tokio::pin!(server);
            tokio::select! {
                result = &mut server => result,
                _ = shutdown_rx => {
                    let _ = close.send(());
                    tokio::time::timeout(DRAIN_TIMEOUT, server).await
                        .map_err(|_| SyncError::Network("Timed out draining HTTP sync requests".into()))?
                }
            }
            .map_err(|error| SyncError::Network(format!("HTTP sync server failed: {error}")).into())
        }));
        start.complete(actual_addr.to_string(), shutdown_tx);

        Ok(())
    }

    async fn stop_server(&self) -> Result<()> {
        let mut task = self.server_task.lock().await;
        let server = task.take().ok_or(SyncError::ServerNotRunning)?;
        self.server_state.stop_server();
        server
            .await
            .map_err(|error| SyncError::Network(format!("HTTP sync task failed: {error}")))?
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
    use tokio::{io::AsyncReadExt, net::TcpListener, sync::Notify, time::timeout};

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
        }
    }

    #[tokio::test]
    async fn stop_server_waits_for_an_admitted_http_request() {
        #[derive(Default)]
        struct GatedHandler {
            admitted: Notify,
            release: Notify,
        }

        #[async_trait]
        impl SyncHandler for GatedHandler {
            async fn handle_request(
                &self,
                request: &SyncRequest,
                _: &RequestContext,
            ) -> SyncResponse {
                assert_eq!(request, &SyncRequest::SendEntries(Vec::new()));
                self.admitted.notify_one();
                self.release.notified().await;
                SyncResponse::Ack
            }
        }

        let bound = Duration::from_secs(5);
        let handler = Arc::new(GatedHandler::default());
        let transport = HttpTransport {
            bind_address: Some("127.0.0.1:0".into()),
            ..loopback_transport()
        };
        timeout(bound, transport.start_server(handler.clone()))
            .await
            .expect("HTTP server did not start in time")
            .unwrap();
        let address = Address::http(transport.get_server_address().unwrap());
        let request = SyncRequest::SendEntries(Vec::new());

        let stop = async {
            handler.admitted.notified().await;
            let stopping = transport.stop_server();
            tokio::pin!(stopping);
            assert!(
                timeout(Duration::from_millis(100), &mut stopping)
                    .await
                    .is_err(),
                "stop_server returned while the admitted HTTP request was still gated"
            );
            handler.release.notify_one();
            stopping.await
        };
        let (response, stopped) = timeout(bound, async {
            tokio::join!(transport.send_request(&address, &request), stop)
        })
        .await
        .expect("HTTP request and shutdown did not complete in time");
        assert_eq!(response.unwrap(), SyncResponse::Ack);
        stopped.unwrap();

        // Restart and never release this request. The deadline must fail
        // shutdown and cancel the handler rather than leave it running.
        transport.start_server(handler.clone()).await.unwrap();
        let address = Address::http(transport.get_server_address().unwrap());
        let stop = async {
            handler.admitted.notified().await;
            transport.stop_server().await
        };
        let (response, stopped) = timeout(DRAIN_TIMEOUT + bound, async {
            tokio::join!(transport.send_request(&address, &request), stop)
        })
        .await
        .expect("shutdown failed to cancel a stalled request");
        assert!(
            stopped
                .unwrap_err()
                .to_string()
                .contains("Timed out draining")
        );
        assert!(response.unwrap_err().to_string().contains("503"));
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
