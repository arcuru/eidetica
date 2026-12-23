//! Iroh transport implementation for sync communication.
//!
//! This module provides peer-to-peer sync communication using
//! Iroh's QUIC-based networking with hole punching and relay servers.

#[cfg(any(test, feature = "testing"))]
use std::net::{Ipv4Addr, SocketAddr};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::Mutex,
    time::{Instant, timeout, timeout_at},
};

use async_trait::async_trait;
use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{
        Builder as EndpointBuilder, Connection, PortmapperConfig, RecvStream, SendStream, presets,
    },
};
#[cfg(any(test, feature = "testing"))]
use iroh::{NetReportConfig, TransportAddr, endpoint::BindOpts};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use iroh_tickets::{Ticket, endpoint::EndpointTicket};
use serde::{Deserialize, Serialize};
#[allow(unused_imports)] // Used by write_all method on streams
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;

use super::{
    SyncTransport, TransportBuilder, TransportConfig, http::MAX_BLOB_RESPONSE_BYTES, shared::*,
};
use crate::{
    Result,
    crdt::Doc,
    store::Registered,
    sync::{
        error::{SyncError, TimeoutPhase},
        handler::SyncHandler,
        peer_types::Address,
        protocol::{
            BlobAvailabilityRequest, BlobAvailabilityResponse, BlobRangeRequest, BlobWireRequest,
            RequestContext, SyncRequest, SyncResponse,
        },
    },
};

const SYNC_ALPN: &[u8] = b"eidetica/v0";

/// Separate protocol for blob availability and verified range transfer.
///
/// Blob responses are raw bao streams rather than JSON, so they ride their
/// own ALPN instead of the JSON request/response stream.
const BLOB_ALPN: &[u8] = b"eidetica/blob/v0";

/// Largest blob-protocol request accepted: a bounded availability batch.
const MAX_BLOB_REQUEST_BYTES: usize = 64 * 1024;

/// Error message for a blob response larger than its receive budget.
const BLOB_RESPONSE_OVER_BUDGET: &str = "blob response exceeded its receive budget";

/// Status byte that prefixes every blob-protocol response.
mod blob_status {
    /// The payload follows.
    pub const OK: u8 = 1;
    /// The peer does not hold the requested blob.
    pub const ABSENT: u8 = 0;
    /// The request was malformed or out of bounds.
    pub const INVALID_REQUEST: u8 = 2;
    /// The peer failed while answering.
    pub const FAILED: u8 = 3;
}

/// Maximum time spent establishing a connection to a peer.
///
/// Looser than the HTTP transport's equivalent, because it bounds something
/// larger: hole punching and relay fallback, not a TCP handshake. Against a
/// live but awkwardly-NATed peer that work can legitimately run past ten
/// seconds, and cutting it short would report a reachable peer as unreachable
/// rather than merely slow.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum time for the request/response exchange once connected, covering
/// opening the stream, writing the request and reading the response.
///
/// Without it, a peer that completes the QUIC handshake and then stops
/// answering holds the request open forever. Requests are awaited inline by the
/// background sync engine, so an unbounded one stalls every other thing that
/// engine does.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Serializable relay mode setting for transport configuration.
///
/// This is a simplified version of Iroh's `RelayMode` that can be
/// persisted to storage. Custom relay configurations are not supported
/// in the persisted config (use the builder API for custom relays).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub enum RelayModeSetting {
    /// Use n0's production relay servers (recommended for most deployments)
    #[default]
    Default,
    /// Use n0's staging relay infrastructure (for testing)
    Staging,
    /// Disable relay servers entirely (local/direct connections only)
    Disabled,
}

impl From<RelayModeSetting> for RelayMode {
    fn from(setting: RelayModeSetting) -> Self {
        match setting {
            RelayModeSetting::Default => RelayMode::Default,
            RelayModeSetting::Staging => RelayMode::Staging,
            RelayModeSetting::Disabled => RelayMode::Disabled,
        }
    }
}

/// Persistable configuration for the Iroh transport.
///
/// This configuration is stored in the `_sync` database's `transport_configs`
/// subtree and is automatically loaded when `enable_iroh_transport()` is called.
///
/// The most important field is `secret_key_hex`, which stores the node's
/// cryptographic identity. When this is persisted, the node will have the
/// same address across restarts.
///
/// # Example
///
/// ```ignore
/// use eidetica::sync::transports::iroh::IrohTransportConfig;
///
/// // Create a default config (secret key will be generated on first use)
/// let config = IrohTransportConfig::default();
///
/// // Or create with specific settings
/// let config = IrohTransportConfig {
///     relay_mode: RelayModeSetting::Disabled,
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrohTransportConfig {
    /// Secret key bytes (hex encoded for JSON storage).
    ///
    /// When `None`, a new secret key will be generated on first use
    /// and stored back to the config. Once set, this ensures the node
    /// maintains the same identity (and thus address) across restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key_hex: Option<String>,

    /// Relay mode setting for NAT traversal.
    #[serde(default)]
    pub relay_mode: RelayModeSetting,
}

impl Default for IrohTransportConfig {
    fn default() -> Self {
        Self {
            secret_key_hex: None,
            relay_mode: RelayModeSetting::Default,
        }
    }
}

impl Registered for IrohTransportConfig {
    fn type_id() -> &'static str {
        "iroh:v0"
    }
}

impl TransportConfig for IrohTransportConfig {}

impl IrohTransportConfig {
    /// Get the secret key from config, or generate a new one.
    ///
    /// If a secret key is already stored in the config, it will be decoded
    /// and returned. Otherwise, a new random secret key is generated,
    /// stored in the config (as hex), and returned.
    ///
    /// This method mutates the config to store the newly generated key,
    /// so the caller should persist the config after calling this.
    pub fn get_or_create_secret_key(&mut self) -> SecretKey {
        if let Some(hex) = &self.secret_key_hex {
            let bytes = hex::decode(hex).expect("valid hex in stored secret key");
            let bytes: [u8; 32] = bytes.try_into().expect("secret key should be 32 bytes");
            SecretKey::from_bytes(&bytes)
        } else {
            // Generate new secret key
            use rand::RngCore;
            let mut secret_bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
            let key = SecretKey::from_bytes(&secret_bytes);
            self.secret_key_hex = Some(hex::encode(key.to_bytes()));
            key
        }
    }

    /// Check if a secret key has been set in this config.
    pub fn has_secret_key(&self) -> bool {
        self.secret_key_hex.is_some()
    }
}

/// Builder for configuring IrohTransport with different relay modes and options.
///
/// # Examples
///
/// ## Production deployment (default)
/// ```no_run
/// use eidetica::sync::transports::iroh::IrohTransport;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let transport = IrohTransport::builder()
///     .build()?;
/// // Uses n0's production relay servers by default
/// # Ok(())
/// # }
/// ```
///
/// ## Local testing without internet
/// ```no_run
/// use eidetica::sync::transports::iroh::IrohTransport;
/// use iroh::RelayMode;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let transport = IrohTransport::builder()
///     .relay_mode(RelayMode::Disabled)
///     .n0_dns(false)
///     .build()?;
/// // Local mDNS discovery and direct P2P, no public services
/// # Ok(())
/// # }
/// ```
///
/// ## Enterprise deployment with custom relay
/// ```no_run
/// use eidetica::sync::transports::iroh::IrohTransport;
/// use iroh::{RelayConfig, RelayMode, RelayMap, RelayUrl};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let relay_url: RelayUrl = "https://relay.example.com".parse()?;
/// let relay_config: RelayConfig = relay_url.into();
/// let transport = IrohTransport::builder()
///     .relay_mode(RelayMode::Custom(RelayMap::from_iter([relay_config])))
///     .build()?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct IrohTransportBuilder {
    // None inherits N0's relay selection; Some(RelayMode::Disabled) opts out.
    relay_mode: Option<RelayMode>,
    secret_key: Option<SecretKey>,
    // None inherits iroh's port mapping; Some(PortmapperConfig::Disabled) opts out.
    portmapper_config: Option<PortmapperConfig>,
    mdns: bool,
    n0_dns: bool,
    #[cfg(any(test, feature = "testing"))]
    loopback_test_port: Option<u16>,
}

impl IrohTransportBuilder {
    /// Create a builder with iroh's public services and local mDNS enabled.
    ///
    /// Relay selection and router port mapping inherit `presets::N0` unless
    /// explicitly overridden. Their stored `None` values mean "inherit", not
    /// "disabled"; effective settings are resolved when the endpoint is built.
    /// This preserves iroh's `IROH_FORCE_STAGING_RELAYS` environment switch.
    ///
    /// n0 address publication and DNS/HTTPS resolution remain enabled, with
    /// best-effort mDNS adding local lookup alongside those public services.
    pub fn new() -> Self {
        Self {
            relay_mode: None,
            secret_key: None,
            portmapper_config: None,
            mdns: true,
            n0_dns: true,
            #[cfg(any(test, feature = "testing"))]
            loopback_test_port: None,
        }
    }

    /// Set the relay mode for the transport.
    ///
    /// # Relay Modes
    ///
    /// - `RelayMode::Default` - Use n0's production relay servers (recommended)
    /// - `RelayMode::Staging` - Use n0's staging infrastructure for testing
    /// - `RelayMode::Disabled` - No relay servers, direct P2P only (local testing)
    /// - `RelayMode::Custom(RelayMap)` - Use custom relay servers (enterprise deployments)
    ///
    /// # Example
    ///
    /// ```no_run
    /// use eidetica::sync::transports::iroh::IrohTransport;
    /// use iroh::RelayMode;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let transport = IrohTransport::builder()
    ///     .relay_mode(RelayMode::Disabled)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn relay_mode(mut self, mode: RelayMode) -> Self {
        self.relay_mode = Some(mode);
        self
    }

    /// Override iroh's router port mapping configuration (UPnP, PCP, NAT-PMP).
    ///
    /// When unset, iroh's own default applies. Use `PortmapperConfig::Disabled`
    /// to skip router discovery and mapping, even if another dependency enables
    /// iroh's `portmapper` Cargo feature.
    ///
    /// This is a runtime-only override, not persisted with the node identity.
    /// Supply it each time the transport is constructed or registered, including
    /// after a restart.
    ///
    /// ```no_run
    /// use eidetica::sync::transports::iroh::IrohTransport;
    /// use iroh::endpoint::PortmapperConfig;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let transport = IrohTransport::builder()
    ///     .portmapper_config(PortmapperConfig::Disabled)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn portmapper_config(mut self, config: PortmapperConfig) -> Self {
        self.portmapper_config = Some(config);
        self
    }

    /// Enable or disable local-network mDNS address lookup (enabled by default).
    ///
    /// Advertises this endpoint's addresses to peers on the same host or LAN.
    /// Disable it on networks where multicast is unavailable or unwanted.
    pub fn mdns(mut self, enabled: bool) -> Self {
        self.mdns = enabled;
        self
    }

    /// Enable or disable n0 DNS address lookup (enabled by default).
    ///
    /// Controls publication to n0's DNS service and resolution via DNS and HTTPS.
    /// Set this to false, along with [`Self::relay_mode`] set to
    /// [`RelayMode::Disabled`], for local-only connections without public services.
    /// To also skip router discovery and mapping, set [`Self::portmapper_config`]
    /// to [`PortmapperConfig::Disabled`]. Like [`Self::mdns`], this is not persisted.
    pub fn n0_dns(mut self, enabled: bool) -> Self {
        self.n0_dns = enabled;
        self
    }

    /// Bind only `127.0.0.1:port` for direct-address tests, with no fallback.
    ///
    /// Disables relays, all address lookup, router port mapping, and network probes
    /// regardless of other networking options. Use the advertised ticket to dial.
    /// A port of `0` advertises the port assigned by the OS. For stable tickets
    /// across restarts, keep the same identity and resupply the same nonzero port:
    /// this setting is not persisted.
    ///
    /// Available with the `testing` feature.
    #[cfg(any(test, feature = "testing"))]
    pub fn loopback_for_tests(mut self, port: u16) -> Self {
        self.loopback_test_port = Some(port);
        self
    }

    /// Set the secret key for persistent node identity.
    ///
    /// When a secret key is provided, the node will have the same
    /// cryptographic identity (and thus the same address) across restarts.
    /// This is essential for maintaining stable peer connections.
    ///
    /// If not set, a random secret key will be generated on each startup,
    /// resulting in a different node address each time.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use eidetica::sync::transports::iroh::IrohTransport;
    /// use iroh::SecretKey;
    /// use rand::RngCore;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// // Generate or load secret key from storage
    /// let mut secret_bytes = [0u8; 32];
    /// rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    /// let secret_key = SecretKey::from_bytes(&secret_bytes);
    ///
    /// let transport = IrohTransport::builder()
    ///     .secret_key(secret_key)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn secret_key(mut self, key: SecretKey) -> Self {
        self.secret_key = Some(key);
        self
    }

    /// Build the IrohTransport with the configured options.
    ///
    /// Returns a configured `IrohTransport` ready to be used with
    /// `SyncEngine::enable_iroh_transport_with_config()`.
    pub fn build(self) -> Result<IrohTransport> {
        Ok(IrohTransport {
            endpoint: Arc::new(Mutex::new(None)),
            server_state: ServerState::new(),
            runtime_config: IrohRuntimeConfig {
                relay_mode: self.relay_mode,
                secret_key: self.secret_key,
                portmapper_config: self.portmapper_config,
                mdns: self.mdns,
                n0_dns: self.n0_dns,
                #[cfg(any(test, feature = "testing"))]
                loopback_test_port: self.loopback_test_port,
            },
        })
    }
}

impl Default for IrohTransportBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Key for storing secret key in persisted Doc
const SECRET_KEY_FIELD: &str = "secret_key";

#[async_trait]
impl TransportBuilder for IrohTransportBuilder {
    type Transport = IrohTransport;

    /// Build the transport using persisted state for identity.
    ///
    /// The secret key (node identity) is loaded from the persisted Doc.
    /// If no secret key exists, a new one is generated and the Doc is returned
    /// for persistence. Any secret_key set via the builder is ignored -
    /// persisted state takes precedence.
    async fn build(self, mut persisted: Doc) -> Result<(Self::Transport, Option<Doc>)> {
        use crate::crdt::doc::Value;

        // Load or generate secret key from persisted state
        let (secret_key, updated) = match persisted.get(SECRET_KEY_FIELD) {
            Some(Value::Text(hex_str)) => {
                // Decode existing secret key
                let bytes = hex::decode(hex_str).map_err(|e| {
                    SyncError::TransportInit(format!("Invalid secret key hex: {}", e))
                })?;
                let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
                    SyncError::TransportInit("Secret key must be 32 bytes".to_string())
                })?;
                (SecretKey::from_bytes(&bytes), None)
            }
            Some(_) => {
                return Err(SyncError::TransportInit(
                    "Secret key must be a text value".to_string(),
                )
                .into());
            }
            None => {
                // Generate new secret key and store it
                // FIXME: Use SecretKey::generate() here (and elsewhere)
                // Waiting on a rand_core version mismatch to be resolved.
                use rand::RngCore;
                let mut secret_bytes = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
                let key = SecretKey::from_bytes(&secret_bytes);
                persisted.set(SECRET_KEY_FIELD, hex::encode(key.to_bytes()));
                (key, Some(persisted))
            }
        };

        Ok((self.secret_key(secret_key).build()?, updated))
    }
}

/// Runtime configuration for IrohTransport (internal, not persisted).
///
/// This holds the decoded secret key and optional networking overrides.
/// Unset overrides are resolved by iroh when the endpoint is built.
#[derive(Debug, Clone)]
struct IrohRuntimeConfig {
    // None inherits N0's relay selection; Some(RelayMode::Disabled) opts out.
    relay_mode: Option<RelayMode>,
    secret_key: Option<SecretKey>,
    // None inherits iroh's port mapping; Some(PortmapperConfig::Disabled) opts out.
    portmapper_config: Option<PortmapperConfig>,
    mdns: bool,
    n0_dns: bool,
    #[cfg(any(test, feature = "testing"))]
    loopback_test_port: Option<u16>,
}

/// Iroh transport implementation using QUIC peer-to-peer networking.
///
/// Provides NAT traversal and direct peer-to-peer connectivity using the Iroh
/// protocol. Supports both relay-assisted and direct connections.
///
/// # How It Works
///
/// 1. **Discovery**: Resolve peer addresses via local mDNS or n0 DNS lookup
/// 2. **Connection**: Attempts direct connection through NAT hole-punching
/// 3. **Fallback**: Uses relay servers if direct connection fails
/// 4. **Upgrade**: Automatically upgrades to direct connection when possible
///
/// # Networking Defaults
///
/// Eidetica enables iroh's default Cargo features and uses its `presets::N0`
/// endpoint defaults, including router port mapping (UPnP, PCP, NAT-PMP),
/// with best-effort local mDNS address lookup added. Both local mDNS and n0
/// publication/DNS/HTTPS resolution can be disabled via the builder.
/// Applications can opt out at construction with
/// [`IrohTransportBuilder::portmapper_config`]. This setting is not persisted.
///
/// # Server Addresses
///
/// Addresses use iroh's standard `EndpointTicket` format (postcard + base32-lower
/// with `endpoint` prefix) for both `get_server_address()` and `DatabaseTicket` URLs.
///
/// # Example
///
/// ```no_run
/// use eidetica::sync::transports::iroh::IrohTransport;
/// use iroh::RelayMode;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Create with defaults (production relay servers)
/// let transport = IrohTransport::new()?;
///
/// // Or use the builder for custom configuration
/// let transport = IrohTransport::builder()
///     .relay_mode(RelayMode::Staging)
///     .build()?;
/// # Ok(())
/// # }
/// ```
pub struct IrohTransport {
    /// The Iroh endpoint for P2P communication (lazily initialized).
    endpoint: Arc<Mutex<Option<Endpoint>>>,
    /// Shared server state management.
    server_state: ServerState,
    /// Runtime configuration (relay mode, secret key, etc.)
    runtime_config: IrohRuntimeConfig,
}

impl IrohTransport {
    /// Transport type identifier for Iroh
    pub const TRANSPORT_TYPE: &'static str = "iroh";

    /// Create a new Iroh transport instance with production defaults.
    ///
    /// Uses iroh's `presets::N0` defaults (normally n0's production relays).
    /// For explicit overrides, use `IrohTransport::builder()`.
    ///
    /// The endpoint will be lazily initialized on first use.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use eidetica::sync::transports::iroh::IrohTransport;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let transport = IrohTransport::new()?;
    /// // Use with: sync.enable_iroh_transport_with_config(transport)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new() -> Result<Self> {
        IrohTransportBuilder::new().build()
    }

    /// Create a builder for configuring the transport.
    ///
    /// Allows customization of relay modes and other transport options.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use eidetica::sync::transports::iroh::IrohTransport;
    /// use iroh::RelayMode;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let transport = IrohTransport::builder()
    ///     .relay_mode(RelayMode::Disabled)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> IrohTransportBuilder {
        IrohTransportBuilder::new()
    }

    /// Configure the endpoint without binding sockets or starting discovery.
    fn endpoint_builder(&self) -> Result<EndpointBuilder> {
        let production_builder = || {
            let mut builder = Endpoint::builder(presets::N0);
            if let Some(relay_mode) = &self.runtime_config.relay_mode {
                builder = builder.relay_mode(relay_mode.clone());
            }
            if let Some(config) = &self.runtime_config.portmapper_config {
                builder = builder.portmapper_config(config.clone());
            }
            if !self.runtime_config.n0_dns {
                builder = builder.clear_address_lookup();
            }
            builder
        };
        #[cfg(any(test, feature = "testing"))]
        let mut builder = if let Some(port) = self.runtime_config.loopback_test_port {
            // Minimal installs crypto but no relays or lookup. Clear both wildcard
            // sockets and give the required loopback bind no non-loopback default route.
            Endpoint::builder(presets::Minimal)
                .clear_ip_transports()
                .portmapper_config(PortmapperConfig::Disabled)
                .net_report_config(NetReportConfig::minimal())
                .bind_addr_with_opts(
                    (Ipv4Addr::LOCALHOST, port),
                    BindOpts::default().set_prefix_len(8),
                )
                .map_err(|e| SyncError::TransportInit(format!("Invalid Iroh loopback bind: {e}")))?
        } else {
            production_builder()
        };
        #[cfg(not(any(test, feature = "testing")))]
        let mut builder = production_builder();

        if let Some(secret_key) = &self.runtime_config.secret_key {
            builder = builder.secret_key(secret_key.clone());
        }

        Ok(builder.alpns(vec![SYNC_ALPN.to_vec(), BLOB_ALPN.to_vec()]))
    }

    /// Initialize the Iroh endpoint if not already done.
    async fn ensure_endpoint(&self) -> Result<Endpoint> {
        let mut endpoint_lock = self.endpoint.lock().await;

        if endpoint_lock.is_none() {
            let endpoint = self.endpoint_builder()?.bind().await.map_err(|e| {
                SyncError::TransportInit(format!("Failed to create Iroh endpoint: {e}"))
            })?;

            let mdns = self.runtime_config.mdns;
            #[cfg(any(test, feature = "testing"))]
            let mdns = if let Some(port) = self.runtime_config.loopback_test_port {
                let bound = endpoint.bound_sockets();
                if !matches!(bound.as_slice(), [SocketAddr::V4(addr)]
                    if *addr.ip() == Ipv4Addr::LOCALHOST
                        && addr.port() != 0 && (port == 0 || port == addr.port()))
                {
                    endpoint.close().await;
                    return Err(SyncError::TransportInit(format!(
                        "Expected one Iroh loopback socket on 127.0.0.1:{port}, bound {bound:?}"
                    ))
                    .into());
                }
                false
            } else {
                mdns
            };
            if mdns {
                // Multicast can be unavailable in sandboxes and restricted networks.
                // Register after binding to use the actual identity without changing N0 defaults.
                match MdnsAddressLookup::builder().build(endpoint.id()) {
                    Ok(mdns) => endpoint
                        .address_lookup()
                        .expect("just created the endpoint")
                        .add(mdns),
                    Err(error) => tracing::warn!(?error, "Local mDNS address lookup unavailable"),
                }
            }

            *endpoint_lock = Some(endpoint);
        }

        Ok(endpoint_lock.as_ref().unwrap().clone())
    }

    fn advertised_endpoint_addr(&self, endpoint: &Endpoint) -> EndpointAddr {
        #[cfg(any(test, feature = "testing"))]
        if self.runtime_config.loopback_test_port.is_some() {
            // The bound socket is ready even before Iroh's address watcher reports it.
            return EndpointAddr::from_parts(
                endpoint.id(),
                endpoint.bound_sockets().into_iter().map(TransportAddr::Ip),
            );
        }
        // Don't wait for online(): relays connect asynchronously.
        endpoint.addr()
    }

    /// Start the server request handling loop.
    async fn start_server_loop(
        &self,
        endpoint: Endpoint,
        ready_tx: oneshot::Sender<()>,
        shutdown_rx: oneshot::Receiver<()>,
        handler: Arc<dyn SyncHandler>,
    ) -> Result<()> {
        let mut shutdown_rx = shutdown_rx;
        let server = ServerHandler::new(handler);

        // Signal that we're ready
        let _ = ready_tx.send(());

        // Accept incoming connections
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    // Check for shutdown signal
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    // Accept incoming connections
                    connection_result = endpoint.accept() => {
                        match connection_result {
                            Some(connecting) => {
                                let server = server.clone();
                                tokio::spawn(async move {
                                    if let Ok(conn) = connecting.await {
                                        Self::handle_connection(conn, server).await;
                                    }
                                });
                            }
                            None => break, // Endpoint closed
                        }
                    }
                }
            }
            // Server loop has exited - the shutdown was triggered by stop_server()
            // which already marked the server as stopped, so no additional cleanup needed here
        });

        Ok(())
    }

    /// Handle an incoming connection.
    async fn handle_connection(conn: Connection, server: ServerHandler) {
        // Get the remote peer node ID for context
        let remote_endpoint_id = conn.remote_id();
        if conn.alpn() == BLOB_ALPN {
            while let Ok((send_stream, recv_stream)) = conn.accept_bi().await {
                Self::handle_blob_stream(send_stream, recv_stream, &server, REQUEST_TIMEOUT).await;
            }
            return;
        }
        let remote_address = Address {
            transport_type: Self::TRANSPORT_TYPE.to_string(),
            address: remote_endpoint_id.to_string(),
        };

        // Accept incoming streams and process sequentially
        // Note: We process streams sequentially because SyncHandler::handle_request
        // returns non-Send futures (internal types use Rc/RefCell).
        while let Ok((send_stream, recv_stream)) = conn.accept_bi().await {
            Self::handle_stream(
                send_stream,
                recv_stream,
                server.handler.clone(),
                remote_address.clone(),
            )
            .await;
        }
    }

    /// Answer one blob-protocol request from local storage only.
    async fn handle_blob_stream(
        mut send_stream: SendStream,
        mut recv_stream: RecvStream,
        server: &ServerHandler,
        limit: Duration,
    ) {
        // Keep an admitted slot outside the timeout future so it remains
        // held while a timed-out stream's queued data is reset.
        let mut slot = None;
        let deadline = Instant::now() + limit;
        let exchange = timeout_at(deadline, async {
            let request: Option<BlobWireRequest> = match recv_stream.read_to_end(MAX_BLOB_REQUEST_BYTES).await {
                Err(e) => {
                    tracing::debug!("Failed to read blob request: {e}");
                    None
                }
                Ok(buffer) => serde_json::from_slice(&buffer).ok(),
            };
            let (status, payload) = match request {
                None => (blob_status::INVALID_REQUEST, Vec::new()),
                Some(BlobWireRequest::Availability(ref req))
                    if crate::sync::handler::check_blob_availability_request(&req.cids).is_err() =>
                {
                    (blob_status::INVALID_REQUEST, Vec::new())
                }
                Some(request) => match server.blob_slots.clone().try_acquire_owned() {
                    Err(_) => (blob_status::FAILED, Vec::new()),
                    Ok(permit) => {
                        slot = Some(permit);
                        tokio::select! {
                            biased;
                            _ = send_stream.stopped() => return None,
                            response = Self::prepare_blob_response(server.handler.as_ref(), request) => response,
                        }
                    }
                },
            };
            let (status, payload) = if payload.len() as u64 <= MAX_BLOB_RESPONSE_BYTES {
                (status, payload)
            } else {
                (blob_status::FAILED, Vec::new())
            };
            // Local encoding may involve synchronous work within one poll.
            if Instant::now() >= deadline {
                return None;
            }
            Self::send_blob_response(&mut send_stream, status, payload).await
        })
        .await;
        if !matches!(exchange, Ok(Some(()))) {
            let _ = send_stream.reset(0u32.into());
            let _ = recv_stream.stop(0u32.into());
        }
    }

    /// Resolve successfully only when QUIC has acknowledged the full response.
    async fn send_blob_response(send: &mut SendStream, status: u8, payload: Vec<u8>) -> Option<()> {
        send.write_all(&[status]).await.ok()?;
        // Don't let a transport buffer retain the application allocation
        // after reset (QUIC may still need to acknowledge that reset).
        send.write_all(&payload).await.ok()?;
        drop(payload);
        send.finish().ok()?;
        // `finish` only queues the FIN. The caller resets a stopped stream
        // before returning the response allowance.
        send.stopped().await.ok()?.is_none().then_some(())
    }

    async fn prepare_blob_response(
        handler: &dyn SyncHandler,
        request: BlobWireRequest,
    ) -> (u8, Vec<u8>) {
        match request {
            BlobWireRequest::Availability(req) => {
                match handler.blob_availability(&req.cids).await {
                    Ok(available) => {
                        match serde_json::to_vec(&BlobAvailabilityResponse { available }) {
                            Ok(bytes) => (blob_status::OK, bytes),
                            Err(_) => (blob_status::FAILED, Vec::new()),
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Failed to answer blob availability");
                        (blob_status::FAILED, Vec::new())
                    }
                }
            }
            BlobWireRequest::Range(req) => {
                match handler.serve_blob_range(&req.cid, req.start..req.end).await {
                    Ok(Some(stream)) => (blob_status::OK, stream),
                    Ok(None) => (blob_status::ABSENT, Vec::new()),
                    Err(e) => {
                        tracing::warn!(cid = %req.cid, error = %e, "Failed to serve blob range");
                        (blob_status::FAILED, Vec::new())
                    }
                }
            }
        }
    }

    /// Connect to a peer's endpoint over `alpn`, bounded by [`CONNECT_TIMEOUT`].
    async fn connect(&self, address: &Address, alpn: &[u8]) -> Result<Connection> {
        if !self.can_handle_address(address) {
            return Err(SyncError::UnsupportedTransport {
                transport_type: address.transport_type.clone(),
            }
            .into());
        }
        let endpoint = self.ensure_endpoint().await?;
        let endpoint_ticket =
            <EndpointTicket as Ticket>::decode_string(&address.address).map_err(|e| {
                SyncError::SerializationError(format!(
                    "Failed to parse EndpointTicket '{}': {e}",
                    address.address
                ))
            })?;
        let endpoint_addr = endpoint_ticket.endpoint_addr().clone();
        Ok(
            timeout(CONNECT_TIMEOUT, endpoint.connect(endpoint_addr, alpn))
                .await
                .map_err(|_| SyncError::Timeout {
                    address: address.address.clone(),
                    phase: TimeoutPhase::Connect,
                    elapsed: CONNECT_TIMEOUT,
                })?
                .map_err(|e| SyncError::ConnectionFailed {
                    address: address.address.clone(),
                    reason: e.to_string(),
                })?,
        )
    }

    /// Send one blob-protocol request and read at most `limit` payload bytes.
    ///
    /// Returns the status-prefixed payload. One deadline covers the exchange,
    /// so a peer that stalls mid-stream is reported as a request timeout.
    async fn blob_exchange(
        &self,
        address: &Address,
        request: &BlobWireRequest,
        limit: u64,
    ) -> Result<Vec<u8>> {
        let conn = self.connect(address, BLOB_ALPN).await?;
        let request_bytes = serde_json::to_vec(request)
            .map_err(|e| SyncError::SerializationError(e.to_string()))?;
        let read_limit = usize::try_from(limit.saturating_add(1)).unwrap_or(usize::MAX);
        let exchange = timeout(REQUEST_TIMEOUT, async {
            let (mut send_stream, mut recv_stream) = conn
                .open_bi()
                .await
                .map_err(|e| SyncError::Network(format!("Failed to open stream: {e}")))?;
            send_stream
                .write_all(&request_bytes)
                .await
                .map_err(|e| SyncError::Network(format!("Failed to write request: {e}")))?;
            send_stream
                .finish()
                .map_err(|e| SyncError::Network(format!("Failed to finish send stream: {e}")))?;
            recv_stream
                .read_to_end(read_limit)
                .await
                .map_err(|e| match e {
                    iroh::endpoint::ReadToEndError::TooLong => {
                        SyncError::Network(BLOB_RESPONSE_OVER_BUDGET.to_string())
                    }
                    e => SyncError::Network(format!("Failed to read blob response: {e}")),
                })
        })
        .await;
        conn.close(0u32.into(), b"done");
        exchange
            .map_err(|_| SyncError::Timeout {
                address: address.address.clone(),
                phase: TimeoutPhase::Request,
                elapsed: REQUEST_TIMEOUT,
            })?
            .map_err(Into::into)
    }

    /// Handle an incoming bidirectional stream.
    async fn handle_stream(
        mut send_stream: SendStream,
        mut recv_stream: RecvStream,
        handler: Arc<dyn SyncHandler>,
        remote_address: Address,
    ) {
        // Read the request with size limit (1MB)
        let buffer: Vec<u8> = match recv_stream.read_to_end(1024 * 1024).await {
            Ok(buffer) => buffer,
            Err(e) => {
                tracing::error!("Failed to read stream: {e}");
                return;
            }
        };

        // Deserialize the request using JsonHandler
        let request: SyncRequest = match JsonHandler::deserialize_request(&buffer) {
            Ok(req) => req,
            Err(e) => {
                tracing::error!("Failed to deserialize request: {e}");
                return;
            }
        };

        // Extract peer_pubkey from SyncTreeRequest if present
        let peer_pubkey = match &request {
            SyncRequest::SyncTree(sync_tree_request) => sync_tree_request.peer_pubkey.clone(),
            _ => None,
        };

        // Create request context with remote address and peer pubkey
        let context = RequestContext {
            remote_address: Some(remote_address),
            peer_pubkey,
        };

        // Handle the request using the SyncHandler
        let response = handler.handle_request(&request, &context).await;

        // Serialize and send response using JsonHandler
        match JsonHandler::serialize_response(&response) {
            Ok(response_bytes) => {
                if let Err(e) = send_stream.write_all(&response_bytes).await {
                    tracing::error!("Failed to write response: {e}");
                    return;
                }
                if let Err(e) = send_stream.finish() {
                    tracing::error!("Failed to finish stream: {e}");
                }
            }
            Err(e) => {
                tracing::error!("Failed to serialize response: {e}");
            }
        }
    }
}

#[async_trait]
impl SyncTransport for IrohTransport {
    fn transport_type(&self) -> &'static str {
        Self::TRANSPORT_TYPE
    }

    fn can_handle_address(&self, address: &Address) -> bool {
        address.transport_type == Self::TRANSPORT_TYPE
    }

    async fn start_server(&self, handler: Arc<dyn SyncHandler>) -> Result<()> {
        let start = self.server_state.begin_start("iroh-endpoint")?;

        let endpoint = self.ensure_endpoint().await?;
        let endpoint_addr = self.advertised_endpoint_addr(&endpoint);
        let endpoint_addr_str = EndpointTicket::new(endpoint_addr).encode_string();

        // Create server coordination channels
        let (ready_tx, ready_rx) = oneshot::channel();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        // Start server loop
        self.start_server_loop(endpoint, ready_tx, shutdown_rx, handler)
            .await?;

        // Wait for server to be ready using shared utility
        wait_for_ready(ready_rx, "iroh-endpoint").await?;

        // Start server state with EndpointAddr string and shutdown sender
        start.complete(endpoint_addr_str, shutdown_tx);

        Ok(())
    }

    async fn stop_server(&self) -> Result<()> {
        if !self.server_state.is_running() {
            return Err(SyncError::ServerNotRunning.into());
        }

        self.server_state.stop_server();
        if let Some(endpoint) = self.endpoint.lock().await.take() {
            endpoint.close().await;
        }

        Ok(())
    }

    async fn send_request(&self, address: &Address, request: &SyncRequest) -> Result<SyncResponse> {
        let conn = self.connect(address, SYNC_ALPN).await?;

        // Serialize the request before starting the exchange clock.
        let request_bytes = JsonHandler::serialize_request(request)?;

        // One deadline covers the whole exchange: a peer can otherwise stall
        // any single step of it indefinitely.
        let response_bytes: Vec<u8> = timeout(REQUEST_TIMEOUT, async {
            // Open a bidirectional stream
            let (mut send_stream, mut recv_stream) = conn
                .open_bi()
                .await
                .map_err(|e| SyncError::Network(format!("Failed to open stream: {e}")))?;

            send_stream
                .write_all(&request_bytes)
                .await
                .map_err(|e| SyncError::Network(format!("Failed to write request: {e}")))?;

            send_stream
                .finish()
                .map_err(|e| SyncError::Network(format!("Failed to finish send stream: {e}")))?;

            // Read the response with size limit (1MB)
            recv_stream
                .read_to_end(1024 * 1024)
                .await
                .map_err(|e| SyncError::Network(format!("Failed to read response: {e}")))
        })
        .await
        .map_err(|_| {
            // The peer answered the connection attempt, so it is reachable:
            // the phase records that, rather than the peer being reported as
            // unreachable.
            SyncError::Timeout {
                address: address.address.clone(),
                phase: TimeoutPhase::Request,
                elapsed: REQUEST_TIMEOUT,
            }
        })??;

        // Deserialize the response using JsonHandler
        let response: SyncResponse = JsonHandler::deserialize_response(&response_bytes)?;

        Ok(response)
    }

    async fn fetch_blob_range(
        &self,
        address: &Address,
        cid: &crate::entry::ID,
        range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_cid(cid)?;
        let budget = super::http::blob_stream_budget(&range);
        let request = BlobWireRequest::Range(BlobRangeRequest {
            cid: cid.clone(),
            start: range.start,
            end: range.end,
        });
        // An over-budget stream fails the bounded read, which is reported the
        // same way as a stream that does not verify.
        let response = match self.blob_exchange(address, &request, budget).await {
            Err(crate::Error::Sync(e)) if matches!(*e, SyncError::Network(ref m) if *m == BLOB_RESPONSE_OVER_BUDGET) =>
            {
                return Err(crate::backend::errors::BackendError::BlobStreamInvalid {
                    cid: cid.clone(),
                }
                .into());
            }
            other => other?,
        };
        let (status, stream) = split_blob_response(&response)?;
        match status {
            blob_status::OK => Ok(Some(crate::blob::bao::decode_range(cid, range, stream)?)),
            blob_status::ABSENT => Ok(None),
            other => Err(blob_status_error(other)),
        }
    }

    async fn query_blobs(&self, address: &Address, cids: &[crate::entry::ID]) -> Result<Vec<bool>> {
        crate::sync::handler::check_blob_availability_request(cids)?;
        let request = BlobWireRequest::Availability(BlobAvailabilityRequest {
            cids: cids.to_vec(),
        });
        let response = self
            .blob_exchange(address, &request, MAX_BLOB_REQUEST_BYTES as u64)
            .await?;
        let (status, payload) = split_blob_response(&response)?;
        if status != blob_status::OK {
            return Err(blob_status_error(status));
        }
        let answer: BlobAvailabilityResponse = serde_json::from_slice(payload)
            .map_err(|e| SyncError::SerializationError(e.to_string()))?;
        super::http::check_availability_answer(cids, answer)
    }

    fn is_server_running(&self) -> bool {
        self.server_state.is_running()
    }

    fn get_server_address(&self) -> Result<String> {
        self.server_state.get_address().map_err(|e| e.into())
    }
}

/// Borrow the payload in place rather than shifting it past the status byte.
fn split_blob_response(response: &[u8]) -> Result<(u8, &[u8])> {
    let (&status, payload) = response
        .split_first()
        .ok_or_else(|| SyncError::Network("empty blob response".to_string()))?;
    if status == blob_status::ABSENT && !payload.is_empty() {
        return Err(
            SyncError::InvalidData("unexpected payload in absent blob response".into()).into(),
        );
    }
    Ok((status, payload))
}

/// The error for a non-success blob-protocol status byte.
fn blob_status_error(status: u8) -> crate::Error {
    match status {
        blob_status::INVALID_REQUEST => {
            SyncError::InvalidData("peer rejected the blob request".to_string()).into()
        }
        _ => SyncError::Network(format!("peer failed the blob request (status {status})")).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Instance, NewAccount,
        backend::database::{InMemory, ReadEvent},
        entry::ID,
        sync::{handler::SyncHandlerImpl, transports::http::HttpTransport},
    };
    use iroh::endpoint::{QuicTransportConfig, ReadError};

    #[test]
    fn blob_iroh_absence_response_has_no_payload() {
        assert_eq!(
            split_blob_response(&[blob_status::ABSENT]).unwrap(),
            (blob_status::ABSENT, &[][..])
        );
        assert!(split_blob_response(&[blob_status::ABSENT, 0]).is_err());
    }

    async fn flow_controlled_blob_client() -> Endpoint {
        IrohTransport::builder()
            .loopback_for_tests(0)
            .build()
            .unwrap()
            .endpoint_builder()
            .unwrap()
            // The server can queue the full response and its FIN, but the
            // receiver can't acknowledge it all without reading more data.
            .transport_config(
                QuicTransportConfig::builder()
                    .stream_receive_window(1024u32.into())
                    .build(),
            )
            .bind()
            .await
            .unwrap()
    }

    async fn start_blob_range(conn: &Connection, cid: &ID, end: u64) -> (SendStream, RecvStream) {
        let (mut send, recv) = conn.open_bi().await.unwrap();
        let request = BlobWireRequest::Range(BlobRangeRequest {
            cid: cid.clone(),
            start: 0,
            end,
        });
        send.write_all(&serde_json::to_vec(&request).unwrap())
            .await
            .unwrap();
        (send, recv)
    }

    #[tokio::test]
    async fn blob_iroh_fin_is_not_stream_completion() {
        timeout(Duration::from_secs(10), async {
            let (peer, address) = blob_budget_peer().await;
            let ticket = EndpointTicket::decode_string(&address.address).unwrap();
            let client = flow_controlled_blob_client().await;
            let acknowledged = tokio::sync::Notify::new();
            let serve = async {
                let conn = peer.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                recv.read_to_end(MAX_BLOB_REQUEST_BYTES).await.unwrap();
                let mut response = std::pin::pin!(IrohTransport::send_blob_response(
                    &mut send,
                    blob_status::OK,
                    vec![23],
                ));
                // Two bytes fit the initial window. On the current-thread
                // runtime the peer cannot acknowledge within this first poll.
                let first_poll =
                    std::future::poll_fn(|cx| std::task::Poll::Ready(response.as_mut().poll(cx)))
                        .await;
                assert!(
                    first_poll.is_pending(),
                    "response completed before its FIN could be acknowledged"
                );
                assert_eq!(response.await, Some(()));
                acknowledged.notify_one();
                conn.closed().await;
            };
            let request = async {
                let conn = client
                    .connect(ticket.endpoint_addr().clone(), BLOB_ALPN)
                    .await
                    .unwrap();
                let (mut send, mut recv) =
                    start_blob_range(&conn, &ID::from_bytes(b"blob"), 1).await;
                send.finish().unwrap();
                assert_eq!(recv.read_to_end(2).await.unwrap(), [blob_status::OK, 23]);
                acknowledged.notified().await;
                conn.close(0u32.into(), b"finished");
            };
            tokio::join!(serve, request);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn blob_iroh_holds_shared_slot_until_completion_or_peer_stop() {
        timeout(Duration::from_secs(10), async {
            let (instance, _) = Instance::create_backend(
                Box::new(InMemory::new()),
                NewAccount::passwordless("source"),
            )
            .await
            .unwrap();
            let engine = instance.backend().local_engine().unwrap();
            let backend = engine.as_any().downcast_ref::<InMemory>().unwrap();
            let data = vec![17; 16 * 1024];
            let cid = instance.put_blob(data.clone()).await.unwrap();
            instance.enable_sync().await.unwrap();
            let sync = instance.sync().unwrap();
            sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
                .await
                .unwrap();
            sync.register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
                .await
                .unwrap();
            sync.accept_connections_on("http").await.unwrap();
            sync.accept_connections_on("iroh").await.unwrap();
            let http = HttpTransport::new().unwrap();
            let http_addr = Address::http(sync.get_server_address_for("http").await.unwrap());
            let ticket =
                EndpointTicket::decode_string(&sync.get_server_address_for("iroh").await.unwrap())
                    .unwrap();
            let client = flow_controlled_blob_client().await;
            let conn = client
                .connect(ticket.endpoint_addr().clone(), BLOB_ALPN)
                .await
                .unwrap();
            let slots = instance.inbound_blob_slots();
            let _reserved = slots.clone().try_acquire_many_owned(3).unwrap();
            for stop in [false, true] {
                backend.start_read_trace();
                let (mut send, mut recv) = start_blob_range(&conn, &cid, data.len() as u64).await;
                send.finish().unwrap();
                let mut status = [0];
                recv.read_exact(&mut status).await.unwrap();
                assert_eq!(status, [blob_status::OK]);
                let error = http
                    .fetch_blob_range(&http_addr, &cid, 0..4)
                    .await
                    .unwrap_err();
                let crate::Error::Sync(error) = error else {
                    panic!("{error:?}")
                };
                assert!(matches!(*error, SyncError::Network(ref reason) if reason.contains("503")));
                let headers_read = backend
                    .take_read_trace()
                    .into_iter()
                    .filter(|event| *event == ReadEvent::General("get_blob_header"))
                    .count();
                assert_eq!(
                    headers_read, 1,
                    "only the admitted Iroh response may prepare an outboard"
                );
                if stop {
                    // Drop is QUIC STOP_SENDING; the server must release without
                    // closing the connection or waiting for the deadline.
                    drop(recv);
                } else {
                    let proof = recv
                        .read_to_end(MAX_BLOB_RESPONSE_BYTES as usize)
                        .await
                        .unwrap();
                    assert_eq!(
                        crate::blob::bao::decode_range(&cid, 0..data.len() as u64, &proof).unwrap(),
                        data
                    );
                }
                drop(slots.acquire().await.unwrap());
                assert_eq!(
                    http.fetch_blob_range(&http_addr, &cid, 0..4)
                        .await
                        .unwrap()
                        .unwrap(),
                    data[..4]
                );
            }

            // Bypass the client's CID validation to exercise a server handler error.
            let (mut send, mut recv) = start_blob_range(&conn, sync.sync_tree_root_id(), 4).await;
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(1).await.unwrap(), [blob_status::FAILED]);
            drop(slots.acquire().await.unwrap());
            assert_eq!(
                http.fetch_blob_range(&http_addr, &cid, 0..4)
                    .await
                    .unwrap()
                    .unwrap(),
                data[..4]
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn blob_iroh_deadline_resets_unfinished_read_and_backpressured_response() {
        timeout(Duration::from_secs(10), async {
            let (instance, _) = Instance::create_backend(
                Box::new(InMemory::new()),
                NewAccount::passwordless("source"),
            )
            .await
            .unwrap();
            let data = vec![17; 16 * 1024];
            let cid = instance.put_blob(data.clone()).await.unwrap();
            let server = ServerHandler::new(Arc::new(SyncHandlerImpl::new(
                instance.clone(),
                ID::default(),
            )));
            let _reserved = server.blob_slots.clone().try_acquire_many_owned(3).unwrap();
            let (peer, addr) = blob_budget_peer().await;
            let ticket = EndpointTicket::decode_string(&addr.address).unwrap();
            let client = flow_controlled_blob_client().await;
            let serve = async {
                let conn = peer.accept().await.unwrap().await.unwrap();
                for _ in 0..2 {
                    let (send, recv) = conn.accept_bi().await.unwrap();
                    IrohTransport::handle_blob_stream(send, recv, &server, Duration::from_secs(1))
                        .await;
                }
                // Keep the connection alive until the client observes the stream reset.
                conn.closed().await;
            };
            let request = async {
                let conn = client
                    .connect(ticket.endpoint_addr().clone(), BLOB_ALPN)
                    .await
                    .unwrap();
                let (send, mut recv) = start_blob_range(&conn, &cid, 4).await;
                // Without a request FIN, preparation must never be entered.
                assert!(matches!(
                    recv.read(&mut [0]).await,
                    Err(ReadError::Reset(_))
                ));
                assert_eq!(server.blob_slots.available_permits(), 1);
                drop(send);

                let (mut send, mut recv) = start_blob_range(&conn, &cid, data.len() as u64).await;
                send.finish().unwrap();
                let mut status = [0];
                recv.read_exact(&mut status).await.unwrap();
                assert_eq!(status, [blob_status::OK]);
                assert_eq!(server.blob_slots.available_permits(), 0);
                // Don't read more until the server releases. The receive
                // window prevents the response from completing on its own.
                drop(server.blob_slots.acquire().await.unwrap());
                let mut buffer = [0; 1024];
                let end = loop {
                    match recv.read(&mut buffer).await {
                        Ok(Some(_)) => continue,
                        end => break end,
                    }
                };
                assert!(matches!(end, Err(ReadError::Reset(_))), "{end:?}");
                conn.close(0u32.into(), b"finished");
            };
            tokio::join!(serve, request);
        })
        .await
        .unwrap();
    }

    /// Pair one real client exchange with a loopback reply under the blob ALPN.
    async fn with_blob_reply<T>(
        endpoint: &Endpoint,
        reply: &[u8],
        client: impl Future<Output = T>,
    ) -> T {
        let peer = async {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            recv.read_to_end(MAX_BLOB_REQUEST_BYTES).await.unwrap();
            send.write_all(reply).await.unwrap();
            send.finish().unwrap();
            // Keep the connection alive until the client has read or refused the reply.
            let _ = send.stopped().await;
        };
        let ((), result) = timeout(Duration::from_secs(10), async {
            tokio::join!(peer, client)
        })
        .await
        .unwrap();
        result
    }

    async fn blob_budget_peer() -> (Endpoint, Address) {
        let peer = IrohTransport::builder()
            .loopback_for_tests(0)
            .build()
            .unwrap();
        let endpoint = peer.ensure_endpoint().await.unwrap();
        let ticket = EndpointTicket::new(peer.advertised_endpoint_addr(&endpoint));
        (endpoint, Address::iroh(ticket.encode_string()))
    }

    #[tokio::test]
    async fn blob_range_budget_excludes_status_and_precedes_bao() {
        let (peer, address) = blob_budget_peer().await;
        let client = IrohTransport::builder()
            .loopback_for_tests(0)
            .build()
            .unwrap();
        let request = BlobWireRequest::Range(BlobRangeRequest {
            cid: ID::from_bytes(b"blob"),
            start: 0,
            end: 4,
        });
        let exchange =
            |reply| with_blob_reply(&peer, reply, client.blob_exchange(&address, &request, 4));
        let exact = exchange(&[blob_status::OK, 1, 2, 3, 4]).await.unwrap();
        let (status, payload) = split_blob_response(&exact).unwrap();
        assert_eq!(status, blob_status::OK);
        assert_eq!(payload, [1, 2, 3, 4]);
        assert_eq!(payload.as_ptr(), exact[1..].as_ptr());

        let over = exchange(&[blob_status::OK, 1, 2, 3, 4, 5]).await;
        assert!(
            matches!(&over, Err(crate::Error::Sync(e)) if matches!(e.as_ref(), SyncError::Network(reason) if reason == BLOB_RESPONSE_OVER_BUDGET)),
            "{over:?}"
        );
        let absent = exchange(&[blob_status::ABSENT]).await.unwrap();
        assert_eq!(
            split_blob_response(&absent).unwrap(),
            (blob_status::ABSENT, &[][..])
        );
        let empty = exchange(&[]).await.unwrap();
        let error = split_blob_response(&empty).unwrap_err();
        assert!(
            matches!(&error, crate::Error::Sync(e) if matches!(e.as_ref(), SyncError::Network(reason) if reason == "empty blob response")),
            "{error:?}"
        );
        peer.close().await;
    }

    #[tokio::test]
    async fn blob_availability_budget_is_distinct_from_json_and_cardinality() {
        let (peer, address) = blob_budget_peer().await;
        let client = IrohTransport::builder()
            .loopback_for_tests(0)
            .build()
            .unwrap();
        let cids = [ID::from_bytes(b"blob")];
        let mut reply = vec![blob_status::OK];
        reply.extend_from_slice(br#"{"available":[true]}"#);
        // Valid JSON with one answer in both cases; only the wire size differs.
        reply.resize(1 + 64 * 1024, b' ');
        let exact = with_blob_reply(&peer, &reply, client.query_blobs(&address, &cids)).await;
        assert_eq!(exact.unwrap(), [true]);
        reply.push(b' ');
        let over = with_blob_reply(&peer, &reply, client.query_blobs(&address, &cids)).await;
        assert!(
            matches!(&over, Err(crate::Error::Sync(e)) if matches!(e.as_ref(), SyncError::Network(reason) if reason == BLOB_RESPONSE_OVER_BUDGET)),
            "{over:?}"
        );
        peer.close().await;
    }

    // Iroh exposes these settings through Builder's Debug, but has no getters.
    // Inspect only configuration markers, without binding or printing key material.
    fn assert_endpoint_portmapper(transport: &IrohTransport, expected: PortmapperConfig) {
        let config = format!("{:?}", transport.endpoint_builder().unwrap());
        assert!(config.contains(&format!("portmapper_config: {expected:?}")));
        assert!(config.contains(&format!(
            "alpn_protocols: {:?}",
            vec![SYNC_ALPN.to_vec(), BLOB_ALPN.to_vec()]
        )));
    }

    #[tokio::test]
    async fn test_default_networking_defers_to_iroh() {
        let (persisted_transport, _) =
            TransportBuilder::build(IrohTransport::builder(), Doc::new())
                .await
                .unwrap();
        for transport in [
            IrohTransport::new().unwrap(),
            IrohTransportBuilder::new().build().unwrap(),
            IrohTransportBuilder::default().build().unwrap(),
            IrohTransport::builder().build().unwrap(),
            persisted_transport,
        ] {
            assert!(transport.runtime_config.portmapper_config.is_none());
            assert!(transport.runtime_config.relay_mode.is_none());
            assert!(transport.runtime_config.mdns);
            assert!(transport.runtime_config.n0_dns);
            assert!(transport.runtime_config.loopback_test_port.is_none());
            assert_endpoint_portmapper(&transport, PortmapperConfig::default());
            let config = format!("{:?}", transport.endpoint_builder().unwrap());
            let default_relays = iroh::endpoint::default_relay_mode().relay_map();
            assert!(config.contains(&format!("relay_map: {default_relays:?}")));
        }
    }

    #[tokio::test]
    async fn test_portmapper_disabled_survives_all_build_paths() {
        let key = SecretKey::from_bytes(&[42; 32]);
        let builder = IrohTransport::builder()
            .relay_mode(RelayMode::Disabled)
            .secret_key(key.clone())
            .portmapper_config(PortmapperConfig::Disabled)
            .mdns(false)
            .n0_dns(false);
        let direct = builder.clone().build().unwrap();
        let (generated, updated) = TransportBuilder::build(builder.clone(), Doc::new())
            .await
            .unwrap();
        let persisted = updated.unwrap();
        let mut expected = Doc::new();
        expected.set(
            SECRET_KEY_FIELD,
            hex::encode(
                generated
                    .runtime_config
                    .secret_key
                    .as_ref()
                    .unwrap()
                    .to_bytes(),
            ),
        );
        assert_eq!(persisted, expected, "only node identity is persisted");
        let (restored, updated) = TransportBuilder::build(builder, persisted).await.unwrap();
        assert!(updated.is_none());
        assert_eq!(
            restored
                .runtime_config
                .secret_key
                .as_ref()
                .unwrap()
                .public(),
            generated
                .runtime_config
                .secret_key
                .as_ref()
                .unwrap()
                .public()
        );
        assert_eq!(
            direct.runtime_config.secret_key.as_ref().unwrap().public(),
            key.public()
        );

        for transport in [direct, generated, restored] {
            assert!(matches!(
                transport.runtime_config.portmapper_config,
                Some(PortmapperConfig::Disabled)
            ));
            assert_endpoint_portmapper(&transport, PortmapperConfig::Disabled);
            assert!(matches!(
                transport.runtime_config.relay_mode,
                Some(RelayMode::Disabled)
            ));
            let config = format!("{:?}", transport.endpoint_builder().unwrap());
            assert!(
                !config.contains("Relay {"),
                "explicit disabled relay reaches endpoint setup"
            );

            // Bind only with both mappings and relays disabled.
            let endpoint = transport.ensure_endpoint().await.unwrap();
            assert!(endpoint.address_lookup().unwrap().is_empty());
            assert_eq!(
                endpoint.id(),
                transport
                    .runtime_config
                    .secret_key
                    .as_ref()
                    .unwrap()
                    .public()
            );
            endpoint.close().await;
        }
    }

    #[tokio::test]
    async fn lookup_selection_reaches_endpoint_in_both_build_paths() {
        // Inspect the actual registered services: the public transport API hides them.
        for n0_dns in [false, true] {
            let builder = IrohTransport::builder()
                .relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled)
                .mdns(false)
                .n0_dns(n0_dns);
            let ephemeral = builder.clone().build().unwrap();
            let (persistent, updated) = TransportBuilder::build(builder.clone(), Doc::new())
                .await
                .unwrap();
            let (restored, updated) = TransportBuilder::build(builder, updated.unwrap())
                .await
                .unwrap();
            assert!(updated.is_none());

            for transport in [ephemeral, persistent, restored] {
                let endpoint = transport.ensure_endpoint().await.unwrap();
                assert_eq!(
                    endpoint.address_lookup().unwrap().len(),
                    if n0_dns { 3 } else { 0 },
                    "mDNS must be disabled and n0 selection must reach the endpoint",
                );
                endpoint.close().await;
            }
        }
    }

    #[tokio::test]
    async fn test_iroh_loopback_required_bind_and_networking() {
        let occupied = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let requested = occupied.local_addr().unwrap();
        let transport = IrohTransport::builder()
            .loopback_for_tests(requested.port())
            .relay_mode(RelayMode::Default)
            .portmapper_config(PortmapperConfig::default())
            .mdns(true)
            .n0_dns(true)
            .build()
            .unwrap();

        assert_endpoint_portmapper(&transport, PortmapperConfig::Disabled);
        // Check configuration as well as runtime state: no home relay yet does
        // not on its own prove no relay is configured.
        let config = format!("{:?}", transport.endpoint_builder().unwrap());
        assert!(!config.contains("Relay {"));
        assert!(config.contains("https_probes: false"));
        assert!(config.contains("captive_portal_check: false"));

        assert!(matches!(transport.ensure_endpoint().await,
            Err(crate::Error::Sync(error)) if matches!(*error, SyncError::TransportInit(_))));
        drop(occupied);

        let endpoint = transport.ensure_endpoint().await.unwrap();
        assert_eq!(endpoint.bound_sockets(), [requested]);
        assert!(endpoint.address_lookup().unwrap().is_empty());
        assert_eq!(endpoint.addr().relay_urls().count(), 0);
        endpoint.close().await;
    }

    /// Round-trip: EndpointAddr → EndpointTicket string → EndpointAddr
    #[test]
    fn endpoint_ticket_round_trip() {
        let secret_key = SecretKey::from_bytes(&[1u8; 32]);
        let endpoint_addr = EndpointAddr::from_parts(
            secret_key.public(),
            vec![
                TransportAddr::Ip("127.0.0.1:1234".parse().unwrap()),
                TransportAddr::Ip("192.168.1.1:5678".parse().unwrap()),
            ],
        );

        // Serialize to EndpointTicket string
        let ticket_str = EndpointTicket::new(endpoint_addr.clone()).encode_string();
        assert!(
            ticket_str.starts_with("endpoint"),
            "EndpointTicket should start with 'endpoint' prefix: {ticket_str}"
        );

        // Deserialize back
        let ticket = <EndpointTicket as Ticket>::decode_string(&ticket_str).unwrap();
        let round_tripped = ticket.endpoint_addr();

        assert_eq!(endpoint_addr.id, round_tripped.id);
        assert_eq!(
            endpoint_addr.ip_addrs().collect::<Vec<_>>(),
            round_tripped.ip_addrs().collect::<Vec<_>>()
        );
    }
}
