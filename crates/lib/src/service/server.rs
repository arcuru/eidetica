//! Service server: accepts Unix socket connections and dispatches `BackendImpl` operations.
//!
//! The server wraps an `Instance` (not just a backend) so it can handle write
//! notifications through the Instance's callback system.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::account::system_databases::lookup_account_record;
use crate::auth::crypto::{PublicKey, generate_challenge, verify_challenge_response};
use crate::auth::errors::AuthError;
use crate::auth::types::{Permission, SigKey};
use crate::auth::validation::permissions::resolve_identity_permission;
use crate::backend::{
    BackendError, CacheScope, StagingToken, StoreStateLifecycle, StoreStateRequest,
    VerificationStatus, private_cache::SIGNER_SCOPE_PREFIX, validate_blob_size, verify_blob_size,
};
use crate::database::{Database, store_tips::StoreTipObservation};
use crate::entry::ID;
use crate::instance::{
    WriteCallback, WriteSource,
    wanted_blobs::{BlobAccess, BlobOwner},
};
use crate::service::error::ServiceError;
use crate::service::protocol::{
    AuthenticatedDbRequest, DatabaseOp, EncodedFrame, HandshakeAck, IncomingRequest,
    MAX_BLOB_ARRAY_BYTES, MAX_FRAME_SIZE, MergeState, Notification, PROTOCOL_REVISION,
    PROTOCOL_VERSION, ReadScope, ServerFrame, ServiceRequest, ServiceResponse,
    TicketBootstrapOutcome, TicketBootstrapRequest, blob_array_size, read_frame,
    validate_blob_put_frame, write_frame,
};
use crate::state::{StateAdmission, StateError, StateReader};
use crate::sync::{SyncError, protocol::SyncTreeRequest};
use crate::{Error, Instance};

mod notifications;
use notifications::{NotificationLane, Registration};

/// Connection identifier. Monotonic per server-run; reused only after
/// `AtomicU64` wraps (effectively never on a real daemon). Purely
/// diagnostic now — registry-based routing went away in the per-db
/// callback refactor.
type ConnectionId = u64;

/// How long idle session tokens survive.
const TOKEN_IDLE_TTL: Duration = Duration::from_secs(5 * 60);
/// Bound retry bookkeeping even for empty chunks, which cost no record bytes.
const MAX_STAGING_CHUNKS: usize = 4096;
/// The request loop waits for space without holding a tree lock.
const RESPONSE_QUEUE_CAPACITY: usize = 1;

/// One server-issued Store-state capability, bound to the session that minted
/// it. `published` distinguishes a readable view from a staging namespace that
/// still owes an abort if the session goes away.
struct SessionStaging {
    backend: StagingToken,
    login_id: String,
    database: ID,
    published: bool,
    chunks: HashMap<u64, blake3::Hash>,
    last_used: Instant,
}

struct Subscription {
    tree: ID,
    identity: SigKey,
    scope: ReadScope,
    // Release the transport slot before cancelling the core watch. A callback
    // that is already offering a frame cannot reinsert it after this drop.
    _registration: Registration,
    _callback: WriteCallback,
}

/// Per-connection notification lane and session capabilities.
struct ConnectionContext {
    conn_id: ConnectionId,
    notifications: Arc<NotificationLane>,
    instance: Instance,
    subscribed: std::sync::Mutex<HashMap<u64, Subscription>>,
    staging: std::sync::Mutex<HashMap<String, SessionStaging>>,
    staging_idle_ttl: Duration,
    published_view_idle_ttl: Duration,
    capabilities: Capabilities,
}

impl ConnectionContext {
    fn subscribed_lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Subscription>> {
        self.subscribed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn next_staging_expiry(&self) -> Option<Instant> {
        self.staging
            .lock()
            .unwrap()
            .values()
            .filter(|value| !value.published)
            .map(|value| value.last_used + self.staging_idle_ttl)
            .min()
    }

    /// Service private-build expiry while waiting for socket input or for
    /// response capacity, without restarting a partial read or pending send.
    async fn with_staging_expiry<F: Future>(&self, operation: F) -> F::Output {
        tokio::pin!(operation);
        while let Some(deadline) = self.next_staging_expiry() {
            tokio::select! {
                result = &mut operation => return result,
                _ = tokio::time::sleep_until(deadline.into()) => self.cleanup_expired().await,
            }
        }
        operation.await
    }

    async fn send_response(
        &self,
        responses: &mpsc::Sender<Box<ServiceResponse>>,
        response: ServiceResponse,
    ) -> bool {
        self.with_staging_expiry(responses.send(Box::new(response)))
            .await
            .is_ok()
    }

    /// Drop idle capabilities and reclaim their underlying private builds.
    async fn cleanup_expired(&self) {
        let now = Instant::now();
        let mut expired = Vec::new();
        self.staging.lock().unwrap().retain(|_, value| {
            let ttl = if value.published {
                self.published_view_idle_ttl
            } else {
                self.staging_idle_ttl
            };
            let keep = now.duration_since(value.last_used) < ttl;
            if !keep && !value.published {
                expired.push(value.backend.clone());
            }
            keep
        });
        for token in expired {
            let _ = self.instance.backend().abort_store_state(token).await;
        }
    }
}

/// RAII cleanup: on connection drop (clean EOF, error, or panic), drop every
/// subscription, releasing its pending frames and cancelling its watch.
/// Holds an `Arc<ConnectionContext>` rather than borrowing so the cleanup path
/// is identical for every exit case.
struct ConnectionGuard {
    ctx: Arc<ConnectionContext>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let subs = std::mem::take(&mut *self.ctx.subscribed_lock());
        if !subs.is_empty() {
            tracing::debug!(
                conn_id = self.ctx.conn_id,
                "Unregistering {} subscriptions on disconnect",
                subs.len()
            );
        }
        drop(subs);
        let staging = std::mem::take(&mut *self.ctx.staging.lock().unwrap())
            .into_values()
            .filter(|value| !value.published)
            .map(|value| value.backend)
            .collect::<Vec<_>>();
        if !staging.is_empty() {
            let backend = self.ctx.instance.backend().clone();
            tokio::spawn(async move {
                for token in staging {
                    let _ = backend.abort_store_state(token).await;
                }
            });
        }
    }
}

/// Per-connection authentication state.
///
/// A connection moves `PreAuth → AwaitingProof → Authenticated` on a successful
/// `TrustedLoginAccount` / `TrustedLoginProve` exchange. A failed proof drops the
/// connection back to `PreAuth` so the client can retry without reconnecting.
/// Any other request while in `AwaitingProof` also resets the state so a
/// half-finished login can't be exploited mid-flight.
///
/// "Trusted" means every process that can reach the socket is authorised for
/// the full service API. The socket directory is the trust boundary; see the
/// service architecture documentation.
#[derive(Debug, Clone)]
enum ConnectionState {
    /// No login attempt yet, or last attempt failed/abandoned.
    PreAuth,
    /// `TrustedLoginAccount` succeeded; waiting for the client's `TrustedLoginProve`.
    AwaitingProof {
        account_id: Option<ID>,
        username: String,
        login_id: String,
        challenge: Vec<u8>,
        expected_pubkey: PublicKey,
    },
    /// Login completed. `login_pubkey` is the verified root pubkey for the
    /// user, established at `TrustedLoginProve` time. `session_keyset` is the
    /// set of pubkeys the client has further proven possession of via
    /// `SessionKeyChallenge`/`SessionKeyRegister`; it always contains
    /// `login_pubkey` and may include additional per-DB keys the user owns.
    /// The dispatch path for `Authenticated`/`AuthenticatedDb` requests
    /// validates the identity hint against this set and gates against the
    /// resulting *acting* pubkey, so a single connection can drive ops on
    /// databases authored by any key the user has proven they hold.
    /// `login_id` is the per-user scope key for the unified CRDT-state
    /// cache (see [`crate::backend::CacheScope::Login`]).
    /// `pending_key_challenges` holds outstanding registration challenges,
    /// keyed by the pubkey the challenge was issued for. Each challenge is
    /// single-use: the matching `SessionKeyRegister` consumes it whether
    /// verification succeeds or fails.
    Authenticated {
        account_id: Option<ID>,
        username: String,
        login_id: String,
        login_pubkey: PublicKey,
        session_keyset: HashSet<PublicKey>,
        pending_key_challenges: HashMap<PublicKey, Vec<u8>>,
    },
}

/// Eidetica service server that listens on a Unix domain socket.
///
/// The server wraps a full `Instance` so it can dispatch both storage operations
/// (via the backend) and write callbacks (via `Instance::put_entry()`'s notification path).
///
/// CRDT-state caching lives in the underlying `BackendImpl` (scope-keyed
/// via [`crate::backend::CacheScope`]); wire handlers route through
/// `instance.backend()` directly rather than keeping a separate
/// service-layer cache.
pub struct ServiceServer {
    instance: Instance,
    socket: BoundSocket,
    staging_idle_ttl: Duration,
    published_view_idle_ttl: Duration,
    capabilities: Capabilities,
}

pub(super) struct BoundSocket {
    path: PathBuf,
    pub(super) listener: UnixListener,
    identity: SocketIdentity,
    _lock_file: File,
}

#[derive(Clone)]
struct Capabilities {
    credentials: bool,
    state_admission: Option<Arc<StateAdmission>>,
}

#[derive(Clone, Copy)]
struct SocketIdentity {
    device: u64,
    inode: u64,
}

impl SocketIdentity {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }

    fn matches(self, metadata: &std::fs::Metadata) -> bool {
        self.device == metadata.dev() && self.inode == metadata.ino()
    }
}

impl ServiceServer {
    /// Bind the service socket and return a server ready to accept clients.
    ///
    /// # Arguments
    /// * `instance` - The Instance to serve. The server holds a strong reference.
    /// * `socket_path` - Path for the Unix domain socket.
    pub async fn bind(instance: Instance, socket_path: impl Into<PathBuf>) -> crate::Result<Self> {
        Self::bind_inner(instance, socket_path.into(), TOKEN_IDLE_TTL, TOKEN_IDLE_TTL).await
    }

    /// Bind with independent staging-token and published-view lifetimes for expiry tests.
    #[cfg(feature = "testing")]
    pub async fn bind_with_token_idle_ttl_for_test(
        instance: Instance,
        socket_path: impl Into<PathBuf>,
        staging_ttl: Duration,
        published_view_ttl: Duration,
    ) -> crate::Result<Self> {
        Self::bind_inner(
            instance,
            socket_path.into(),
            staging_ttl,
            published_view_ttl,
        )
        .await
    }

    async fn bind_inner(
        instance: Instance,
        socket_path: PathBuf,
        staging_idle_ttl: Duration,
        published_view_idle_ttl: Duration,
    ) -> crate::Result<Self> {
        Ok(Self {
            instance,
            socket: BoundSocket::bind(socket_path).await?,
            staging_idle_ttl,
            published_view_idle_ttl,
            capabilities: Capabilities {
                credentials: true,
                state_admission: None,
            },
        })
    }

    /// Disable the installation-local credential and login-record commands.
    /// Signer challenge/response, database Auth, and ordinary State eligibility
    /// remain available. This is not a change to the local socket trust model.
    pub fn without_credentials(mut self) -> Self {
        self.capabilities.credentials = false;
        self
    }

    /// Install a nonblocking State admission predicate. Returning false is
    /// a typed refusal, independent of possession proof and database Auth.
    pub fn with_state_admission(mut self, admission: Arc<StateAdmission>) -> Self {
        self.capabilities.state_admission = Some(admission);
        self
    }

    /// Get the socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket.path
    }

    /// Accept client connections until the shutdown signal is received.
    ///
    /// # Arguments
    /// * `shutdown` - A watch receiver; the server stops when the sender is dropped.
    pub async fn run(self, mut shutdown: watch::Receiver<()>) -> crate::Result<()> {
        tracing::info!("Service server listening on {}", self.socket.path.display());

        // Diagnostic per-connection counter — purely for logging. No
        // registry-based routing needed; each connection's subscriptions
        // live as per-db callbacks on the Instance, dispatched by the
        // selected-frontier publication path.
        let next_conn_id = Arc::new(AtomicU64::new(1));

        // Track active per-connection tasks so shutdown actually
        // disconnects them. Without this the shutdown signal only stops
        // the accept loop; live handlers keep running until the client
        // closes its end, which means "shutdown" is half-done — clients
        // hang on response reads from a daemon they were told had stopped.
        let mut handlers = JoinSet::new();

        let result = loop {
            tokio::select! {
                accept_result = self.socket.listener.accept() => {
                    match accept_result {
                        Ok((stream, _addr)) => {
                            let instance = self.instance.clone();
                            let staging_idle_ttl = self.staging_idle_ttl;
                            let published_view_idle_ttl = self.published_view_idle_ttl;
                            let capabilities = self.capabilities.clone();
                            let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                            handlers.spawn(async move {
                                if let Err(e) = handle_connection(stream, instance, conn_id, staging_idle_ttl, published_view_idle_ttl, capabilities).await {
                                    tracing::debug!(conn_id, "Connection handler error: {e}");
                                }
                            });
                        }
                        Err(e) => break Err(e.into()),
                    }
                }
                // Reap finished handlers as they complete. Without this arm
                // the JoinSet only drains at shutdown, so every connection the
                // daemon has ever served keeps its task entry alive for the
                // daemon's lifetime.
                _ = handlers.join_next(), if !handlers.is_empty() => {}
                _ = shutdown.changed() => {
                    tracing::info!("Service server shutting down");
                    break Ok(());
                }
            }
        };

        // Abort live handlers. Each aborted task drops its `UnixStream`
        // halves, which the client observes as a clean EOF on its read
        // side — the reader task exits, sets `closed`, and any in-flight
        // or subsequent `request()` surfaces `ConnectionAborted`.
        handlers.abort_all();
        // Drain to completion so the tempdir-owned socket file isn't
        // pulled out from under any handler that hasn't yet observed
        // the abort.
        while handlers.join_next().await.is_some() {}

        result
    }
}

const PARENT_MODE: u32 = 0o700;
const SOCKET_MODE: u32 = 0o660;
const STALE_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn absolute_socket_path(path: PathBuf) -> std::io::Result<PathBuf> {
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    if path.file_name().is_none() || path.parent().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "service endpoint {} has no parent or file name",
                path.display()
            ),
        ));
    }
    Ok(path)
}

async fn prepare_parent(socket_path: &Path) -> crate::Result<()> {
    let parent = socket_path
        .parent()
        .expect("absolute socket path has a parent");
    let mut current = PathBuf::new();

    for component in parent.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => {
                current.push(component.as_os_str());
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("service endpoint parent {} contains '..'", parent.display()),
                )
                .into());
            }
            Component::Normal(name) => current.push(name),
        }

        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => validate_directory_component(&current, &metadata)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = tokio::fs::DirBuilder::new();
                builder.mode(PARENT_MODE);
                match builder.create(&current).await {
                    Ok(()) => {
                        tokio::fs::set_permissions(
                            &current,
                            std::fs::Permissions::from_mode(PARENT_MODE),
                        )
                        .await?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error.into()),
                }
                let metadata = std::fs::symlink_metadata(&current)?;
                validate_directory_component(&current, &metadata)?;
            }
            Err(error) => return Err(error.into()),
        }
    }

    let metadata = std::fs::symlink_metadata(parent)?;
    let mode = metadata.permissions().mode();
    if metadata.uid() != effective_uid() || mode & 0o022 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "service endpoint parent {} must be owned by the daemon user and not writable by group or others",
                parent.display()
            ),
        )
        .into());
    }
    Ok(())
}

fn validate_directory_component(path: &Path, metadata: &std::fs::Metadata) -> crate::Result<()> {
    if !metadata.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "service endpoint path component {} must be a directory, not a symlink or file",
                path.display()
            ),
        )
        .into());
    }
    Ok(())
}

fn lock_path(socket_path: &Path) -> PathBuf {
    let mut path = socket_path.as_os_str().to_owned();
    path.push(".lock");
    PathBuf::from(path)
}

fn acquire_endpoint_lock(socket_path: &Path) -> crate::Result<File> {
    let path = lock_path(socket_path);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)?;
    if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!(
                "service endpoint {} is already owned",
                socket_path.display()
            ),
        ),
        TryLockError::Error(error) => error,
    })?;
    Ok(file)
}

async fn recover_stale_socket(socket_path: &Path) -> crate::Result<()> {
    let metadata = match tokio::fs::symlink_metadata(socket_path).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_socket() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!(
                "refusing to replace non-socket service endpoint {}",
                socket_path.display()
            ),
        )
        .into());
    }

    match tokio::time::timeout(
        STALE_PROBE_TIMEOUT,
        tokio::net::UnixStream::connect(socket_path),
    )
    .await
    {
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "timed out probing service endpoint {}",
                socket_path.display()
            ),
        )
        .into()),
        Ok(Ok(_)) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!("service endpoint {} is live", socket_path.display()),
        )
        .into()),
        Ok(Err(error))
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            tokio::fs::remove_file(socket_path).await?;
            Ok(())
        }
        Ok(Err(error)) => Err(error.into()),
    }
}

fn prepare_bound_socket(socket_path: &Path) -> crate::Result<SocketIdentity> {
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    let metadata = std::fs::symlink_metadata(socket_path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != effective_uid()
        || metadata.permissions().mode() & 0o777 != SOCKET_MODE
    {
        return Err(std::io::Error::other(format!(
            "bound service endpoint has incorrect type, owner, or permissions: {}",
            socket_path.display()
        ))
        .into());
    }
    Ok(SocketIdentity::from_metadata(&metadata))
}

fn remove_socket_if_owned(socket_path: &Path, identity: Option<SocketIdentity>) {
    let Ok(metadata) = std::fs::symlink_metadata(socket_path) else {
        return;
    };
    if metadata.file_type().is_socket()
        && identity.is_none_or(|expected| expected.matches(&metadata))
    {
        let _ = std::fs::remove_file(socket_path);
    }
}

impl BoundSocket {
    pub(super) async fn bind(path: PathBuf) -> crate::Result<Self> {
        let path = absolute_socket_path(path)?;
        prepare_parent(&path).await?;
        let lock_file = acquire_endpoint_lock(&path)?;
        recover_stale_socket(&path).await?;
        let listener = UnixListener::bind(&path)?;
        let identity = match prepare_bound_socket(&path) {
            Ok(identity) => identity,
            Err(error) => {
                remove_socket_if_owned(&path, None);
                return Err(error);
            }
        };
        Ok(Self {
            path,
            listener,
            identity,
            _lock_file: lock_file,
        })
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        remove_socket_if_owned(&self.path, Some(self.identity));
    }
}

/// Handle a single client connection.
///
/// The request loop and writer run concurrently within this handler. The
/// request loop owns the subscriptions; the writer interleaves FIFO responses
/// with coalesced notifications, writing each frame completely before the next.
///
/// Handshake I/O runs inline before either loop starts, including when the
/// peer's version does not match.
async fn handle_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    instance: Instance,
    conn_id: ConnectionId,
    staging_idle_ttl: Duration,
    published_view_idle_ttl: Duration,
    capabilities: Capabilities,
) -> crate::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);

    // 1. Read and validate handshake (inline writer, no channel yet).
    let handshake: crate::service::protocol::Handshake = match read_frame(&mut reader).await? {
        Some(h) => h,
        None => return Ok(()), // Client disconnected before handshake
    };

    if handshake.protocol_version != PROTOCOL_VERSION
        || handshake.protocol_revision != PROTOCOL_REVISION
    {
        // Send error ack and close
        let ack = HandshakeAck {
            protocol_version: PROTOCOL_VERSION,
            protocol_revision: crate::service::protocol::PROTOCOL_REVISION,
        };
        write_frame(&mut writer, &ack).await?;
        return Err(crate::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "Protocol version mismatch: client={}.{}, server={}.{}",
                handshake.protocol_version,
                handshake.protocol_revision,
                PROTOCOL_VERSION,
                PROTOCOL_REVISION
            ),
        )));
    }

    // Send handshake ack
    let ack = HandshakeAck {
        protocol_version: PROTOCOL_VERSION,
        protocol_revision: crate::service::protocol::PROTOCOL_REVISION,
    };
    write_frame(&mut writer, &ack).await?;

    let (response_tx, response_rx) = mpsc::channel(RESPONSE_QUEUE_CAPACITY);
    let notifications = Arc::new(NotificationLane::default());
    let ctx = Arc::new(ConnectionContext {
        conn_id,
        notifications: notifications.clone(),
        instance: instance.clone(),
        subscribed: std::sync::Mutex::new(HashMap::new()),
        staging: std::sync::Mutex::new(HashMap::new()),
        staging_idle_ttl,
        published_view_idle_ttl,
        capabilities,
    });
    let guard = ConnectionGuard { ctx: ctx.clone() };

    let requests = async move {
        let mut state = ConnectionState::PreAuth;
        let result: crate::Result<()> = async {
            loop {
                // A writer failure may end an idle read, but not cancel a
                // dispatched request or interrupt an expiry cleanup.
                let frame = ctx
                    .with_staging_expiry(async {
                        tokio::select! {
                            biased;
                            _ = response_tx.closed() => Ok(None),
                            frame = read_frame(&mut reader) => frame,
                        }
                    })
                    .await?;
                let request: IncomingRequest = match frame {
                    Some(req) => req,
                    None => break, // Clean EOF or writer exited.
                };
                let response = match request {
                    IncomingRequest::Known(request) => {
                        dispatch(&instance, &mut state, &ctx, *request).await
                    }
                    IncomingRequest::Unsupported => ServiceResponse::Unsupported,
                };
                if !ctx.send_response(&response_tx, response).await {
                    break; // Writer exited.
                }
            }
            Ok(())
        }
        .await;
        // Release every watch before draining responses on a peer half-close.
        drop(guard);
        drop(response_tx);
        result
    };

    let (requests, written) = tokio::join!(
        requests,
        write_connection(&mut writer, response_rx, &notifications),
    );
    requests.and(written)
}

async fn write_connection(
    writer: &mut (impl AsyncWrite + Unpin),
    mut responses: mpsc::Receiver<Box<ServiceResponse>>,
    notifications: &NotificationLane,
) -> crate::Result<()> {
    let mut last_was_response = false;
    loop {
        // Prefer a waiting response unless we just sent one and there's a
        // pending notification. Neither lane can starve the other.
        let notice = if last_was_response {
            notifications.pop()
        } else {
            None
        };
        let frame = if let Some(notice) = notice {
            ServerFrame::Notification(notice)
        } else {
            tokio::select! {
                biased;
                response = responses.recv() => match response {
                    Some(response) => ServerFrame::Response(response),
                    None => return Ok(()),
                },
                notice = notifications.recv() => ServerFrame::Notification(notice),
            }
        };
        last_was_response = matches!(frame, ServerFrame::Response(_));
        if let Err(error) = write_server_frame(writer, frame).await {
            responses.close();
            // Dispatch can keep the read half alive. Signal EOF to the SDK now.
            let _ = writer.shutdown().await;
            return Err(error);
        }
    }
}

async fn write_server_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    frame: ServerFrame,
) -> crate::Result<()> {
    let is_entries = matches!(&frame, ServerFrame::Response(response) if matches!(**response, ServiceResponse::Entries(_)));
    let payload = serde_json::to_vec(&frame)?;
    drop(frame);
    let encoded_bytes = payload.len();
    if is_entries && encoded_bytes > MAX_FRAME_SIZE as usize {
        // No bytes have been written: reply in the same FIFO slot instead of
        // retiring the connection for a history response that cannot fit.
        drop(payload);
        let error = BackendError::RecordTooLarge { encoded_bytes }.into();
        let response = ServiceResponse::Error(ServiceError::from(&error));
        return write_frame(writer, &ServerFrame::Response(Box::new(response))).await;
    }
    EncodedFrame::from_payload(payload)?.write(writer).await
}

/// Dispatch a service request to the appropriate Instance/Backend method.
async fn dispatch(
    instance: &Instance,
    state: &mut ConnectionState,
    ctx: &ConnectionContext,
    request: ServiceRequest,
) -> ServiceResponse {
    match dispatch_inner(instance, state, ctx, request).await {
        Ok(resp) => resp,
        Err(e) => ServiceResponse::Error(ServiceError::from(&e)),
    }
}

async fn gate_local_login_admin(instance: &Instance, state: &ConnectionState) -> crate::Result<()> {
    let pubkey = match state {
        ConnectionState::Authenticated { login_pubkey, .. } => login_pubkey,
        _ => return Err(crate::account::AccountError::InsufficientPermissions.into()),
    };
    gate_tree_permission(
        instance,
        pubkey,
        &SigKey::from_pubkey(pubkey),
        instance.users_db_id(),
        Permission::Admin(0),
        true,
    )
    .await
}

fn require_local_login(state: &ConnectionState, requested: &str) -> crate::Result<()> {
    match state {
        ConnectionState::Authenticated { login_id, .. }
            if login_id == requested && !login_id.starts_with(SIGNER_SCOPE_PREFIX) =>
        {
            Ok(())
        }
        _ => Err(crate::account::AccountError::InsufficientPermissions.into()),
    }
}

async fn local_login_account_id(
    instance: &Instance,
    state: &ConnectionState,
    login_id: &str,
) -> crate::Result<ID> {
    require_local_login(state, login_id)?;
    let ConnectionState::Authenticated {
        username,
        account_id: Some(account_id),
        login_pubkey,
        ..
    } = state
    else {
        return Err(crate::account::AccountError::InsufficientPermissions.into());
    };
    // Directory ownership survives deactivation. Authentication and target
    // Read still require an active login; inspecting or releasing pins does not.
    let (recorded, info) = crate::account::local_logins::lookup_record(instance, username)
        .await?
        .ok_or_else(|| crate::account::AccountError::AccountNotFound {
            username: username.clone(),
        })?;
    if recorded != login_id
        || info.account_id != *account_id
        || info.credentials.root_key_id != *login_pubkey
    {
        return Err(crate::account::AccountError::InsufficientPermissions.into());
    }
    Ok(info.account_id)
}

/// The registration owner for the authenticated login's wanted blob sets.
async fn local_blob_owner(
    instance: &Instance,
    state: &ConnectionState,
    login_id: &str,
) -> crate::Result<BlobOwner> {
    let account_id = local_login_account_id(instance, state, login_id).await?;
    BlobOwner::new(login_id, &account_id)
}

fn blob_access<'a>(
    state: &'a ConnectionState,
    expected: Option<&'a PublicKey>,
) -> crate::Result<BlobAccess<'a>> {
    match state {
        ConnectionState::Authenticated { session_keyset, .. } => Ok(BlobAccess::Session {
            proven: session_keyset,
            expected,
        }),
        _ => Err(crate::account::AccountError::InsufficientPermissions.into()),
    }
}

/// A v1 challenge's server-selected principal. Never send the credential
/// record or carry authentication across RPCs.
#[cfg(feature = "service-read-v1")]
#[derive(PartialEq, Eq)]
pub(super) struct WantedLogin {
    username: String,
    login_id: String,
    pub(super) account: ID,
    pub(super) root: PublicKey,
}

#[cfg(feature = "service-read-v1")]
impl WantedLogin {
    pub(super) async fn lookup(instance: &Instance, username: &str) -> crate::Result<Self> {
        let (login_id, info) = crate::account::local_logins::lookup(instance, username).await?;
        Ok(Self {
            username: info.username,
            login_id,
            account: info.account_id,
            root: info.credentials.root_key_id,
        })
    }

    /// Verify the challenge with the native proof and exact-login gate.
    pub(super) fn prove(
        &self,
        requested: &str,
        transcript: Vec<u8>,
        signature: &[u8],
    ) -> crate::Result<(BlobOwner, HashSet<PublicKey>)> {
        let mut state = ConnectionState::AwaitingProof {
            username: self.username.clone(),
            login_id: self.login_id.clone(),
            expected_pubkey: self.root.clone(),
            account_id: Some(self.account.clone()),
            challenge: transcript,
        };
        handle_trusted_login_prove(&mut state, signature)?;
        require_local_login(&state, requested)?;
        let ConnectionState::Authenticated { session_keyset, .. } = state else {
            return Err(crate::account::AccountError::InsufficientPermissions.into());
        };
        Ok((
            BlobOwner::new(&self.login_id, &self.account)?,
            session_keyset,
        ))
    }

    /// Recheck the proved principal before using its registration under the blob lock.
    pub(super) async fn revalidate(&self, instance: &Instance) -> crate::Result<()> {
        if Self::lookup(instance, &self.username).await? != *self {
            return Err(crate::account::AccountError::InsufficientPermissions.into());
        }
        Ok(())
    }
}

/// Inner dispatch that returns Result for ergonomic error handling.
async fn dispatch_inner(
    instance: &Instance,
    state: &mut ConnectionState,
    ctx: &ConnectionContext,
    request: ServiceRequest,
) -> crate::Result<ServiceResponse> {
    ctx.cleanup_expired().await;
    if !ctx.capabilities.credentials
        && matches!(
            request,
            ServiceRequest::TrustedLoginAccount { .. }
                | ServiceRequest::RegisterLocalAccount { .. }
                | ServiceRequest::ListLocalAccounts
                | ServiceRequest::LocalAccountState { .. }
                | ServiceRequest::ProbeLoginDatabase { .. }
                | ServiceRequest::ExchangeLocalAccountState { .. }
        )
    {
        // TrustedLoginProve completes signer proof too. Disable the hosted
        // challenge (and bundle lookup) rather than the shared proof step.
        return Ok(ServiceResponse::Unsupported);
    }
    match request {
        // === Pre-auth: login handshake ===
        ServiceRequest::TrustedLoginAccount { username } => {
            handle_trusted_login_account(instance, state, username).await
        }
        ServiceRequest::TrustedLoginProve { signature } => {
            handle_trusted_login_prove(state, &signature)
        }

        ServiceRequest::SignerChallenge { pubkey } => {
            let challenge = generate_challenge();
            *state = ConnectionState::AwaitingProof {
                account_id: None,
                username: String::new(),
                // Cache scope only, never a daemon login record. UUID login
                // records and this prefix occupy distinct namespaces.
                login_id: format!("{SIGNER_SCOPE_PREFIX}{}", uuid::Uuid::new_v4()),
                challenge: challenge.clone(),
                expected_pubkey: pubkey,
            };
            Ok(ServiceResponse::SignerChallenge { challenge })
        }

        // === Pre-auth: server identity ===
        ServiceRequest::GetInstanceMetadata => {
            let metadata = instance.backend().get_instance_metadata().await?;
            Ok(ServiceResponse::InstanceMetadata(metadata))
        }

        // === Post-auth: extend the session keyset ===
        ServiceRequest::SessionKeyChallenge { pubkey } => {
            handle_session_key_challenge(state, pubkey)
        }
        ServiceRequest::SessionKeyRegister { pubkey, signature } => {
            handle_session_key_register(state, pubkey, &signature)
        }

        ServiceRequest::PassiveReadPrepare {
            ticket,
            peer,
            agent,
            key,
        } => {
            proven_acting_key(state, &SigKey::from_pubkey(&key))?;
            let sync = instance.sync().ok_or(SyncError::SyncNotEnabled)?;
            let (address, tips) = sync
                .prepare_passive_read(&ticket, &peer, &agent, &key)
                .await?;
            Ok(ServiceResponse::PassiveReadRoute { address, tips })
        }
        ServiceRequest::PassiveRead(request) => {
            proven_acting_key(state, &SigKey::from_pubkey(&request.auth.key))?;
            let sync = instance.sync().ok_or(SyncError::SyncNotEnabled)?;
            let snapshot = sync.passive_read(*request).await?;
            Ok(ServiceResponse::PassiveReadSnapshot(snapshot))
        }
        // === Post-auth: ticket bootstrap ===
        ServiceRequest::TicketBootstrapPrepare { ticket } => {
            require_authenticated(state, "TicketBootstrapPrepare")?;
            let sync = instance.sync().ok_or(SyncError::SyncNotEnabled)?;
            let (address, peer, tips) = sync.prepare_ticket_bootstrap(&ticket).await?;
            Ok(ServiceResponse::TicketBootstrapRoute {
                address,
                peer,
                tips,
            })
        }
        ServiceRequest::TicketBootstrap(request) => {
            handle_ticket_bootstrap(instance, state, *request).await
        }
        ServiceRequest::AccessRequests { root_id, identity } => {
            let key = proven_acting_key(state, &identity)?;
            let sync = instance.sync().ok_or(SyncError::SyncNotEnabled)?;
            let requests = sync
                .pending_access_requests_for(&root_id, &key, &identity)
                .await?;
            Ok(ServiceResponse::AccessRequests(requests))
        }
        ServiceRequest::FinishAccessRequest {
            root_id,
            request_id,
            identity,
            reject,
        } => {
            let key = proven_acting_key(state, &identity)?;
            let sync = instance.sync().ok_or(SyncError::SyncNotEnabled)?;
            sync.finish_access_request(&root_id, &request_id, &key, &identity, reject)
                .await?;
            Ok(ServiceResponse::Ok)
        }
        ServiceRequest::RegisterLocalAccount {
            login_id,
            account_info,
        } => {
            gate_local_login_admin(instance, state).await?;
            if login_id.is_empty() || login_id.starts_with(SIGNER_SCOPE_PREFIX) {
                return Err(crate::account::AccountError::InvalidLocalState.into());
            }
            crate::account::local_logins::register(instance, &login_id, &account_info).await?;
            Ok(ServiceResponse::Ok)
        }
        ServiceRequest::ListLocalAccounts => {
            gate_local_login_admin(instance, state).await?;
            Ok(ServiceResponse::LocalAccounts(
                crate::account::local_logins::list(&instance.users_db().await?).await?,
            ))
        }
        ServiceRequest::ProbeLoginDatabase {
            login_id,
            database,
            signer,
        } => {
            require_local_login(state, &login_id)?;
            let local = crate::account::local_state::read(instance, &login_id).await?;
            let Some(tracked) = local.databases.get(&database.to_string()) else {
                return Ok(ServiceResponse::LoginDatabaseProbed(false));
            };
            let identity = local.tracked_identity_for_database(tracked, &database)?;
            if tracked.key_id != signer || identity != SigKey::from_pubkey(&signer) {
                return Ok(ServiceResponse::LoginDatabaseProbed(false));
            }
            // Same possession and owning-tree Read gates as GetEntry.
            let acting = proven_acting_key(state, &identity)?;
            let entry = instance.backend().get(&database).await?;
            gate_entry_read(instance, &acting, &identity, &entry).await?;
            Ok(ServiceResponse::LoginDatabaseProbed(true))
        }
        ServiceRequest::LocalAccountState { login_id } => {
            require_local_login(state, &login_id)?;
            Ok(ServiceResponse::LocalAccountState(
                crate::account::local_state::read_raw(instance, &login_id).await?,
            ))
        }
        ServiceRequest::ExchangeLocalAccountState {
            login_id,
            expected,
            value,
        } => {
            let account_id = local_login_account_id(instance, state, &login_id).await?;
            let ConnectionState::Authenticated {
                login_pubkey,
                session_keyset,
                ..
            } = state
            else {
                unreachable!("validated local login");
            };
            let removed = crate::account::local_state::exchange_raw(
                instance,
                &login_id,
                expected.as_deref(),
                &value,
                Some(crate::account::local_state::SessionProofs {
                    owner: BlobOwner::new(&login_id, &account_id)?,
                    login_key: login_pubkey,
                    proven: session_keyset,
                }),
            )
            .await?;
            let Some(removed) = removed else {
                return Ok(ServiceResponse::LocalAccountStateExchanged(false));
            };
            if !removed.is_empty() || instance.sync().is_some() {
                crate::account::local_state::finish_exchange(
                    instance,
                    &login_id,
                    &account_id,
                    &removed,
                )
                .await?;
            }
            Ok(ServiceResponse::LocalAccountStateExchanged(true))
        }

        // === Post-auth: global content-addressed blobs ===
        //
        // Gate: an authenticated connection, nothing more. Blobs are global and
        // unscoped — no per-tree permission gate, no acting identity — and
        // strictly by-CID. Blob reads are deliberately unauthorized: the daemon
        // serves any blob the caller names and never enumerates what it holds.
        ServiceRequest::GetBlob { cid } => {
            require_authenticated(state, "GetBlob")?;
            let blob = instance
                .get_blob_local_checked(&cid, ensure_blob_fits)
                .await?;
            Ok(ServiceResponse::Blob(blob))
        }
        ServiceRequest::GetBlobRef { cid, expected_size } => {
            require_authenticated(state, "GetBlobRef")?;
            validate_blob_size(usize::try_from(expected_size).unwrap_or(usize::MAX))?;
            let mut mismatch = None;
            let result = instance
                .get_blob_local_checked(&cid, |bytes| {
                    let actual = bytes.len() as u64;
                    // Only translate a verified reference mismatch, not a
                    // storage error that prevented verification in the first place.
                    verify_blob_size(&cid, expected_size, actual)
                        .inspect_err(|_| mismatch = Some(actual))?;
                    ensure_blob_fits(bytes)
                })
                .await;
            if let Some(actual) = mismatch {
                return Ok(ServiceResponse::BlobRefSizeMismatch { actual });
            }
            result.map(ServiceResponse::Blob)
        }
        ServiceRequest::PutBlob { cid, data } => {
            require_authenticated(state, "PutBlob")?;
            validate_blob_put_frame(&data)?;
            // `persist_blob` re-verifies `cid == hash(data)` (a client that lies
            // about the address is rejected, never trusted) and stamps
            // `last_accessed` so the daemon's LRU/GC sees a fresh blob.
            instance.persist_blob(&cid, data).await?;
            Ok(ServiceResponse::Ok)
        }
        ServiceRequest::GetBlobRange { cid, start, end } => {
            require_authenticated(state, "GetBlobRange")?;
            // Local windowed serve: read only `[start, end)` from the daemon's
            // store (codec-gated, no peer fetch — same local-only semantics as
            // `GetBlob`), never whole-loading a large blob.
            let blob = instance
                .get_blob_range_local_checked(&cid, start..end, ensure_blob_fits)
                .await?;
            Ok(ServiceResponse::Blob(blob))
        }
        ServiceRequest::GcBlobs { opts } => {
            require_authenticated(state, "GcBlobs")?;
            let report = instance.gc_blobs(opts).await?;
            Ok(ServiceResponse::GcReport(report))
        }

        // === Post-auth: the authenticated login's wanted blob sets ===
        //
        // A wanted set is part of a login's Database registration, so these
        // carry the same login scope as `LocalAccountState`: a connection can
        // only read or change its own login's registrations.
        ServiceRequest::SetWantedBlobsAs {
            signer,
            login_id,
            database,
            cids,
        } => {
            let owner = local_blob_owner(instance, state, &login_id).await?;
            instance
                .set_wanted_blobs_local(
                    &owner,
                    &database,
                    crate::instance::wanted_blobs::normalize_wanted(cids)?,
                    blob_access(state, Some(&signer))?,
                )
                .await?;
            Ok(ServiceResponse::Ok)
        }
        ServiceRequest::FetchWantedBlobsAs {
            login_id,
            database,
            signer,
        } => {
            let owner = local_blob_owner(instance, state, &login_id).await?;
            instance
                .fetch_registration_blobs(&owner, &database, blob_access(state, Some(&signer))?)
                .await?;
            Ok(ServiceResponse::Ok)
        }
        ServiceRequest::SetWantedBlobs {
            login_id,
            database,
            cids,
        } => {
            let owner = local_blob_owner(instance, state, &login_id).await?;
            instance
                .set_wanted_blobs_local(
                    &owner,
                    &database,
                    crate::instance::wanted_blobs::normalize_wanted(cids)?,
                    blob_access(state, None)?,
                )
                .await?;
            Ok(ServiceResponse::Ok)
        }
        ServiceRequest::WantedBlobs { login_id, database } => {
            let owner = local_blob_owner(instance, state, &login_id).await?;
            Ok(ServiceResponse::Cids(
                instance.wanted_blobs_local(&owner, &database).await?,
            ))
        }
        ServiceRequest::FetchWantedBlobs { login_id, database } => {
            let owner = local_blob_owner(instance, state, &login_id).await?;
            instance
                .fetch_registration_blobs(&owner, &database, blob_access(state, None)?)
                .await?;
            Ok(ServiceResponse::Ok)
        }
        ServiceRequest::ReleaseUntrackedBlobs { login_id, database } => {
            // Retain the idempotent request for older wanted-aware clients.
            let owner = local_blob_owner(instance, state, &login_id).await?;
            instance.release_if_unregistered(&owner, &database).await?;
            Ok(ServiceResponse::Ok)
        }
        ServiceRequest::BlobStatus { cids } => {
            require_authenticated(state, "BlobStatus")?;
            Ok(ServiceResponse::BlobStatus(
                instance.blob_status_local(&cids).await?,
            ))
        }

        // === Authenticated storage operations ===
        //
        // Require possession proof, then apply the operation's authorization.
        // Native login commands above are separate from both checks.
        ServiceRequest::AuthenticatedDb(inner) => {
            let has_own_read_gate = matches!(
                inner.op,
                DatabaseOp::GetStoreState { .. } | DatabaseOp::TryVerifiedStoreTips { .. }
            );
            let (login_pubkey, keyset_snapshot, session_user_uuid) = match state {
                ConnectionState::Authenticated {
                    login_pubkey,
                    session_keyset,
                    login_id,
                    ..
                } => (
                    login_pubkey.clone(),
                    session_keyset.clone(),
                    login_id.clone(),
                ),
                _ if has_own_read_gate => return Err(StateError::Denied.into()),
                _ => {
                    return Err(crate::Error::Auth(Box::new(
                        AuthError::InvalidAuthConfiguration {
                            reason: format!(
                                "database operation requires an authenticated connection; complete TrustedLogin* first (op: {:?})",
                                inner.op
                            ),
                        },
                    )));
                }
            };

            let AuthenticatedDbRequest {
                root_id,
                identity,
                op,
            } = *inner;

            // Submit is verification-gated, not session-gated.
            //
            // Reads are session-gated (confidentiality boundary); submits
            // are verification-gated (integrity boundary). `SubmitSignedEntry`
            // requires only an *authenticated* connection (gate 1, the
            // `ConnectionState::Authenticated` match above, still applies).
            // Which tree the entry belongs to, and whether its signer may
            // write that tree, is decided by the server's own verification
            // pass in the handler (store `Unverified`, then
            // `Database::open(...).verify_with_source(...)`) against the tree's *real*
            // pinned auth lineage — not by who holds the socket. An attacker
            // without a key the tree's auth grants cannot produce a
            // `Verified` entry, and unverified junk is excluded from every
            // default read by the frontier cut, so the per-tree session gate
            // adds no correctness or isolation property here; it only blocks
            // a legitimate transporter (e.g. an admin session carrying a
            // user-signed genesis). See the verification-gated-submit design
            // doc for the full threat analysis.
            let is_submit = matches!(op, DatabaseOp::SubmitSignedEntry { .. });

            // `SetInstanceMetadata` rewrites the daemon's pointers to its own
            // system DBs. It is gated against `_databases` (a server-known
            // tree), not the request's `root_id`, so an instance admin — by
            // construction a user with Admin on `_databases` via the
            // first-user bootstrap — is required. Fail closed (require_existing
            // = true): `_databases` always exists on an initialized daemon and
            // this is never a creation flow, so the create-flow passthrough
            // must not apply (it would let any authenticated user rewrite
            // system-DB pointers if `_databases` were ever unreadable).
            let is_set_metadata = matches!(op, DatabaseOp::SetInstanceMetadata { .. });

            // Submit accepts any identity hint (admin transports user-signed
            // entries); every other op resolves an acting pubkey from the
            // keyset and gates per-tree against it.
            let acting_pubkey = if is_submit {
                // Use the hint if it parses as a pubkey (for submit metadata),
                // otherwise fall back to login_pubkey — submit doesn't gate
                // on this value.
                identity
                    .hint()
                    .pubkey
                    .clone()
                    .unwrap_or_else(|| login_pubkey.clone())
            } else {
                match resolve_acting_pubkey(&identity, &login_pubkey, &keyset_snapshot) {
                    Err(_) if has_own_read_gate => return Err(StateError::Denied.into()),
                    result => result?,
                }
            };

            // Signed submits, computed State and tip observation have their own gates. Watch
            // cancellation drops a connection-, root- and identity-bound handle
            // without needing an active Read grant. Private cache staging and
            // indexed Store reads and Database blob fetches require an
            // existing root and Read, not create-flow passthrough.
            if is_set_metadata {
                gate_tree_permission(
                    instance,
                    &acting_pubkey,
                    &identity,
                    instance.databases_db_id(),
                    Permission::Admin(0),
                    true,
                )
                .await?;
            } else if !is_submit
                && !has_own_read_gate
                && !matches!(op, DatabaseOp::UnsubscribeWrites { .. })
            {
                let require_existing = matches!(
                    &op,
                    DatabaseOp::BeginStoreStateStaging { .. }
                        | DatabaseOp::StageStoreStateRecords { .. }
                        | DatabaseOp::PublishStoreState { .. }
                        | DatabaseOp::AbortStoreState { .. }
                        | DatabaseOp::TryVerifiedStoreSnapshot { .. }
                        | DatabaseOp::VerifiedIndexParents { .. }
                        | DatabaseOp::FetchBlobRange { .. }
                );
                gate_tree_permission(
                    instance,
                    &acting_pubkey,
                    &identity,
                    &root_id,
                    op.required_permission(),
                    require_existing,
                )
                .await?;
            }

            dispatch_database_op(
                instance,
                ctx,
                &acting_pubkey,
                &identity,
                &session_user_uuid,
                root_id,
                op,
            )
            .await
        }
    }
}

fn proven_acting_key(state: &ConnectionState, identity: &SigKey) -> crate::Result<PublicKey> {
    match state {
        ConnectionState::Authenticated {
            login_pubkey,
            session_keyset,
            ..
        } => resolve_acting_pubkey(identity, login_pubkey, session_keyset),
        _ => Err(AuthError::InvalidAuthConfiguration {
            reason: "access request management requires an authenticated signer".to_owned(),
        }
        .into()),
    }
}

/// Resolve the *acting* pubkey for a session-gated op.
///
/// The identity hint, when present, must be in the connection's session
/// keyset (proof of possession registered via `SessionKeyChallenge` /
/// `SessionKeyRegister`, or established at login time). Returning the hint
/// as the acting pubkey lets the per-tree gate check the actual key the
/// caller wants to act as, not the connection-wide login key.
///
/// An absent hint defaults to the login pubkey — matches the pre-keyset
/// behavior where every op acted as the login identity.
fn resolve_acting_pubkey(
    identity: &SigKey,
    login_pubkey: &PublicKey,
    session_keyset: &HashSet<PublicKey>,
) -> crate::Result<PublicKey> {
    match &identity.hint().pubkey {
        Some(claimed) if session_keyset.contains(claimed) => Ok(claimed.clone()),
        Some(claimed) => Err(crate::Error::Auth(Box::new(
            AuthError::SigningKeyMismatch {
                reason: format!(
                    "request identity claims pubkey '{claimed}' but it is not in the session keyset; \
                     register it first via SessionKeyChallenge/SessionKeyRegister"
                ),
            },
        ))),
        None => Ok(login_pubkey.clone()),
    }
}

/// Dispatch a Database-level op against the server's local `Database`.
///
/// The caller verified the session identity and applied the operation's gate,
/// except where submit verification or computed State authorization runs here.
async fn dispatch_database_op(
    instance: &Instance,
    ctx: &ConnectionContext,
    acting_pubkey: &PublicKey,
    identity: &SigKey,
    login_id: &str,
    root_id: ID,
    op: DatabaseOp,
) -> crate::Result<ServiceResponse> {
    match op {
        DatabaseOp::ResolveStoreState { request } => {
            let request = session_store_state_request(request, login_id, &root_id)?;
            let view = match instance.backend().resolve_store_state(&request).await? {
                Some(view) => Some(view),
                // A client asks with its own scope; the daemon's own
                // materialized state is shared, so fall back to it rather than
                // rebuilding per user.
                None => {
                    let shared = StoreStateRequest {
                        scope: CacheScope::Shared,
                        ..request.clone()
                    };
                    instance.backend().resolve_store_state(&shared).await?
                }
            };
            let token = view.map(|view| {
                let token = random_token();
                ctx.staging.lock().unwrap().insert(
                    token.clone(),
                    SessionStaging {
                        backend: StagingToken {
                            namespace_id: view.namespace_id,
                            target: request.clone(),
                        },
                        login_id: login_id.to_string(),
                        database: request.database.clone(),
                        published: true,
                        chunks: HashMap::new(),
                        last_used: Instant::now(),
                    },
                );
                token
            });
            Ok(ServiceResponse::RecordView(token))
        }
        DatabaseOp::BeginStoreStateStaging { request } => {
            let request = session_store_state_request(request, login_id, &root_id)?;
            if !instance
                .backend()
                .local_engine()
                .is_some_and(|engine| engine.supports_private_cache_admission())
            {
                return Err(BackendError::StoreStateStorageUnsupported.into());
            }
            let backend = instance
                .backend()
                .begin_store_state_staging(request.clone())
                .await?;
            let token = random_token();
            ctx.staging.lock().unwrap().insert(
                token.clone(),
                SessionStaging {
                    backend,
                    login_id: login_id.to_string(),
                    database: request.database,
                    published: false,
                    chunks: HashMap::new(),
                    last_used: Instant::now(),
                },
            );
            Ok(ServiceResponse::Token(token))
        }
        DatabaseOp::StageStoreStateRecords {
            token,
            chunk_id,
            records,
        } => {
            let encoded = serde_json::to_vec(&records)?;
            if encoded.len() > crate::service::protocol::MAX_RECORD_CHUNK_BYTES as usize {
                return Err(crate::backend::BackendError::RecordTooLarge {
                    encoded_bytes: encoded.len(),
                }
                .into());
            }
            let digest = blake3::hash(&encoded);
            drop(encoded);
            let records = records
                .into_iter()
                .collect::<crate::backend::RecordMutations>();
            let (backend, duplicate) =
                session_staging(ctx, login_id, &root_id, &token, chunk_id, digest)?;
            if duplicate {
                return Ok(ServiceResponse::Ok);
            }
            if let Err(error) = instance
                .backend()
                .stage_store_state_records(&backend, records)
                .await
            {
                if let Some(value) = ctx.staging.lock().unwrap().get_mut(&token) {
                    value.chunks.remove(&chunk_id);
                }
                return Err(error);
            }
            Ok(ServiceResponse::Ok)
        }
        DatabaseOp::PublishStoreState { token } => {
            let staged = take_staging(ctx, login_id, &root_id, &token)?
                .ok_or(BackendError::InvalidStoreStateStagingToken)?;
            let backend_token = staged.backend;
            let view = match instance
                .backend()
                .publish_store_state(backend_token.clone())
                .await
            {
                Ok(view) => view,
                Err(error) => {
                    let _ = instance.backend().abort_store_state(backend_token).await;
                    return Err(error);
                }
            };
            let view_token = random_token();
            let database = root_id.clone();
            ctx.staging.lock().unwrap().insert(
                view_token.clone(),
                SessionStaging {
                    backend: StagingToken {
                        namespace_id: view.namespace_id,
                        target: StoreStateRequest {
                            database: database.clone(),
                            store: String::new(),
                            lifecycle: StoreStateLifecycle::Derived,
                            scope: CacheScope::Login(login_id.to_string()),
                            projection: crate::backend::ProjectionDescriptor {
                                name: String::new(),
                                version: 0,
                            },
                            source_key: Vec::new(),
                        },
                    },
                    login_id: login_id.to_string(),
                    database,
                    published: true,
                    chunks: HashMap::new(),
                    last_used: Instant::now(),
                },
            );
            Ok(ServiceResponse::RecordView(Some(view_token)))
        }
        DatabaseOp::AbortStoreState { token } => {
            if let Some(staged) = take_staging(ctx, login_id, &root_id, &token)? {
                instance.backend().abort_store_state(staged.backend).await?;
            }
            Ok(ServiceResponse::Ok)
        }
        DatabaseOp::StoreStateRecordGet { view, key } => {
            let namespace_id = {
                let mut staged = ctx.staging.lock().unwrap();
                staged
                    .get_mut(&view)
                    .filter(|value| {
                        value.login_id == login_id && value.database == root_id && value.published
                    })
                    .map(|value| {
                        value.last_used = Instant::now();
                        value.backend.namespace_id.clone()
                    })
                    .ok_or(crate::backend::BackendError::InvalidStoreStateView)?
            };
            let record = instance
                .backend()
                .store_state_record_get(&crate::backend::RecordView { namespace_id }, &key)
                .await?;
            ensure_record_fits(record.as_ref())?;
            Ok(ServiceResponse::Record(record))
        }
        DatabaseOp::StoreStateRecordScan {
            view,
            range,
            after,
            max_records,
            max_encoded_bytes,
        } => {
            let backend = {
                let mut staged = ctx.staging.lock().unwrap();
                staged
                    .get_mut(&view)
                    .filter(|value| {
                        value.login_id == login_id && value.database == root_id && value.published
                    })
                    .map(|value| {
                        value.last_used = Instant::now();
                        value.backend.clone()
                    })
                    .ok_or(crate::backend::BackendError::InvalidStoreStateView)?
            };
            let page = bounded_page(
                instance
                    .backend()
                    .store_state_record_scan(
                        &crate::backend::RecordView {
                            namespace_id: backend.namespace_id,
                        },
                        &range,
                        after.as_deref(),
                        max_records as usize,
                    )
                    .await?,
                max_encoded_bytes,
            )?;
            Ok(ServiceResponse::RecordPage(page))
        }

        DatabaseOp::GetEntry { id } => {
            let entry = instance.backend().get(&id).await?;
            // Post-fetch owning-tree Read gate: a raw entry id carries no
            // inline tree, so the pre-dispatch gate (which keys on `root_id`)
            // could not cover the entry's real owning tree.
            gate_entry_read(instance, acting_pubkey, identity, &entry).await?;
            Ok(ServiceResponse::Entry(entry))
        }

        DatabaseOp::VerifiedIndexParents { id } => {
            // The backend only returns IDs for a Verified entry in `root_id`.
            // The pre-dispatch Read gate therefore covers the owning tree;
            // unlike GetEntry, this query never returns a foreign entry.
            let parents = instance
                .backend()
                .verified_index_parents(&root_id, &id)
                .await?;
            Ok(ServiceResponse::VerifiedIndexParents(parents))
        }

        DatabaseOp::VerifyEntrySignature { id } => {
            let db = Database::open(instance, &root_id).await?;
            // Membership is checked before inspecting any signature dependencies;
            // an authorized envelope must not query a foreign entry's verdict.
            let entry = db.get_entry(&id).await?;
            if let SigKey::Delegation { path, .. } = &entry.auth().key {
                use crate::auth::validation::delegation::{
                    MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS,
                };
                // Match the native limits before amplifying a supplied path
                // into permission queries, which can themselves traverse DAGs.
                if path.len() > MAX_DELEGATION_STEPS
                    || path
                        .iter()
                        .any(|step| step.tips.len() > MAX_DELEGATION_TIPS)
                {
                    return Ok(ServiceResponse::EntrySignatureValid(false));
                }
                for step in path {
                    gate_tree_permission(
                        instance,
                        acting_pubkey,
                        identity,
                        &step.tree,
                        Permission::Read,
                        false,
                    )
                    .await?;
                }
            }
            Ok(ServiceResponse::EntrySignatureValid(
                db.verify_entry_signature(id).await?,
            ))
        }

        DatabaseOp::GetSnapshot { scope } => {
            // Verification and selected-view reads stay on the daemon.
            // ReadScope never lets a client assert a verification status.
            let mut db = Database::open(instance, &root_id).await?;
            if scope == ReadScope::AllowUnverified {
                db = db.allow_unverified();
            }
            let snapshot = db.snapshot().await?;
            Ok(ServiceResponse::Ids(snapshot))
        }

        DatabaseOp::SubmitSignedEntry { entry } => {
            let entry_id = entry.id();
            // The client signed this entry; the server does NOT trust its
            // claimed validity. Store it `Unverified`, then run our OWN
            // verification pass against the entry's pinned settings. A
            // poisoned entry never reaches `Verified` and is excluded from
            // every default read by the frontier cut — D1 is closed by
            // construction here, not by gate-hardening a raw `Put`.
            //
            // Opt-in watches can observe ingestion; default watches observe
            // only promotion. Failure can move the non-Failed frontier back.
            instance
                .put_entry(
                    &root_id,
                    VerificationStatus::Unverified,
                    *entry,
                    WriteSource::Local,
                )
                .await?;
            Database::open(instance, &root_id)
                .await?
                .verify_with_source(WriteSource::Local)
                .await?;
            if instance
                .require_local_engine()?
                .get_verification_status(&entry_id)
                .await?
                != VerificationStatus::Verified
            {
                return Err(crate::transaction::TransactionError::EntryValidationFailed.into());
            }
            Ok(ServiceResponse::Ok)
        }

        DatabaseOp::BeginTransaction { stores, scope } => {
            // Single-sourced: both this handler and the Phase-3 remote seam
            // call `Database::transaction_context`, so `Transaction::commit`'s
            // build-sign path has one source of truth.
            let db = Database::open(instance, &root_id).await?;
            let ctx = db.transaction_context(&stores, scope).await?;
            Ok(ServiceResponse::TransactionContext(ctx))
        }

        DatabaseOp::GetStoreState { store } => {
            // The legacy response omits context; the State domain result does
            // not. This is not the snapshot-explicit State transport.
            let state = StateReader::from_proven_signer(instance, acting_pubkey.clone(), identity)
                .with_admission(ctx.capabilities.state_admission.as_deref())
                .read_current_doc(&root_id, &store)
                .await?;
            Ok(ServiceResponse::CrdtValue(serde_json::to_value(
                state.value,
            )?))
        }

        DatabaseOp::GetStoreEntries { store, tips, scope } => {
            // Universal primitive (encrypted + unencrypted): returns raw
            // Entry records with opaque data in canonical CRDT replay order.
            // For encrypted stores the client decrypts+merges locally.
            let db = Database::open(instance, &root_id).await?;
            let entries = db.get_store_entries(&store, &tips, scope).await?;
            Ok(ServiceResponse::Entries(entries))
        }

        DatabaseOp::GetStoreTipsUpToEntries { store, up_to } => {
            let db = Database::open(instance, &root_id).await?;
            let boundary = crate::Snapshot::from(up_to);
            let snapshot = db
                .ops()
                .store_snapshot_at(&root_id, &store, &boundary)
                .await?;
            Ok(ServiceResponse::Ids(snapshot))
        }

        DatabaseOp::TryVerifiedStoreSnapshot { store } => {
            let db = Database::open(instance, &root_id).await?;
            let tips = db.try_verified_store_snapshot(&store).await?;
            Ok(tips.map_or(ServiceResponse::Ok, ServiceResponse::Ids))
        }

        DatabaseOp::TryVerifiedStoreTips { store } => {
            let tips =
                StoreTipObservation::read(instance, acting_pubkey, identity, &root_id, &store)
                    .await?;
            Ok(ServiceResponse::VerifiedStoreTips(tips))
        }

        DatabaseOp::ComputeMergeState { store, entry_ids } => {
            let db = Database::open(instance, &root_id).await?;
            let slice = db
                .ops()
                .compute_merge_state(&root_id, &store, &entry_ids)
                .await?;
            Ok(ServiceResponse::MergeState(MergeState {
                merge_base: slice.merge_base,
                path: slice.path,
            }))
        }

        DatabaseOp::SetInstanceMetadata { metadata } => {
            // Admin-on-`_databases` gate already ran in the dispatcher (against
            // the server-known system tree, not `root_id`).
            instance.backend().set_instance_metadata(&metadata).await?;
            Ok(ServiceResponse::Ok)
        }

        DatabaseOp::SubscribeWrites {
            subscription_id,
            scope,
        } => {
            // Read permission and session-key possession were checked by the
            // dispatcher. Bind a reused ID to exactly the original scope.
            if let Some(sub) = ctx.subscribed_lock().get(&subscription_id) {
                if sub.tree == root_id && &sub.identity == identity && sub.scope == scope {
                    return Ok(ServiceResponse::Ok);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "subscription ID is already in use",
                )
                .into());
            }
            let mut db = Database::open(instance, &root_id).await?;
            if scope == ReadScope::AllowUnverified {
                db = db.allow_unverified();
            }
            let lane = ctx.notifications.clone();
            let registration = lane.register();
            let key = registration.key;
            let callback = db
                .on_write(move |snapshot, db| {
                    lane.offer(
                        key,
                        Notification::DatabaseWrite {
                            root_id: db.root_id().clone(),
                            subscription_id,
                            snapshot: snapshot.clone(),
                        },
                    );
                    async { Ok(()) }
                })
                .await?;
            // The per-connection request loop is serial. The watch's worker
            // orders initial delivery and later frames outside the tree lock.
            ctx.subscribed_lock().insert(
                subscription_id,
                Subscription {
                    tree: root_id,
                    identity: identity.clone(),
                    scope,
                    _registration: registration,
                    _callback: callback,
                },
            );
            Ok(ServiceResponse::Ok)
        }
        DatabaseOp::UnsubscribeWrites { subscription_id } => {
            let mut subs = ctx.subscribed_lock();
            if let Some(sub) = subs.get(&subscription_id) {
                if sub.tree != root_id || &sub.identity != identity {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "subscription scope mismatch",
                    )
                    .into());
                }
                subs.remove(&subscription_id);
            }
            Ok(ServiceResponse::Ok)
        }

        DatabaseOp::FetchBlobRange { cid, start, end } => {
            let blob = match instance
                .fetch_blob_range_for_database(&root_id, &cid, start..end, ensure_blob_fits)
                .await
            {
                Ok(blob) => blob,
                Err(Error::Sync(error)) => match *error {
                    SyncError::BlobUnavailable { cid, attempt } => {
                        return Ok(ServiceResponse::BlobUnavailable { cid, attempt });
                    }
                    error => return Err(error.into()),
                },
                Err(error) => return Err(error),
            };
            Ok(ServiceResponse::Blob(blob))
        }
        DatabaseOp::CreateTicket => Ok(ServiceResponse::DatabaseTicket(
            crate::account::ticket_locator(instance, &root_id).await?,
        )),
    }
}

fn random_token() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Refuse blob bytes the wire cannot carry, before they are framed.
///
/// A response the writer cannot frame would otherwise end the connection and
/// leave the client waiting on a reply that never arrives. Blob bytes encode as
/// a JSON number array, so the encoded length is computed from the bytes
/// without serializing them.
fn ensure_blob_fits(bytes: &[u8]) -> crate::Result<()> {
    let encoded = blob_array_size(bytes);
    if encoded > MAX_BLOB_ARRAY_BYTES {
        return Err(crate::backend::BackendError::BlobResponseTooLarge {
            size: bytes.len(),
            encoded_bytes: encoded,
        }
        .into());
    }
    Ok(())
}

/// Refuse a record the wire cannot carry, before it is framed.
fn ensure_record_fits(record: Option<&Vec<u8>>) -> crate::Result<()> {
    if let Some(record) = record {
        let encoded = serde_json::to_vec(record)?.len();
        if encoded > crate::service::protocol::MAX_RECORD_CHUNK_BYTES as usize {
            return Err(crate::backend::BackendError::RecordTooLarge {
                encoded_bytes: encoded,
            }
            .into());
        }
    }
    Ok(())
}

/// Trim a page to the caller's encoded-byte budget, re-deriving the exclusive
/// continuation key from what actually survives. A single record that cannot
/// fit under the budget is an error rather than a silently empty page.
fn bounded_page(
    mut page: crate::backend::RecordPage,
    max_encoded_bytes: u32,
) -> crate::Result<crate::backend::RecordPage> {
    let limit = max_encoded_bytes.min(crate::service::protocol::MAX_RECORD_CHUNK_BYTES) as usize;
    let mut size = 2usize;
    let mut keep = 0usize;
    for record in &page.records {
        let record_size = serde_json::to_vec(record)?.len();
        // Even a single record needs the surrounding JSON array brackets.
        if record_size + 2 > limit {
            return Err(crate::backend::BackendError::RecordTooLarge {
                encoded_bytes: record_size,
            }
            .into());
        }
        let separator = usize::from(keep != 0);
        if size + separator + record_size > limit {
            break;
        }
        size += separator + record_size;
        keep += 1;
    }
    if keep < page.records.len() {
        page.records.truncate(keep);
        page.next = page.records.last().map(|(key, _)| key.clone());
    }
    Ok(page)
}

/// Bind a client-supplied Store-state request to the authenticated session.
///
/// The request travels with its own database and scope, so both are checked
/// against the gate the dispatcher already applied: the database must be the
/// authorized one, and a client may only address shared state or its own user
/// scope. Client-computed state is written under the user scope, so one
/// session cannot publish into another's namespace or into the daemon's.
fn session_store_state_request(
    mut request: StoreStateRequest,
    login_id: &str,
    database: &ID,
) -> crate::Result<StoreStateRequest> {
    if request.database != *database || request.lifecycle != StoreStateLifecycle::Derived {
        return Err(crate::backend::BackendError::InvalidStoreStateStagingToken.into());
    }
    match &request.scope {
        CacheScope::Shared => request.scope = CacheScope::Login(login_id.to_string()),
        CacheScope::Login(uuid) if uuid == login_id => {}
        CacheScope::Login(_) => {
            return Err(crate::backend::BackendError::InvalidStoreStateStagingToken.into());
        }
    }
    Ok(request)
}

/// Resolve a session staging token, recording the chunk digest so a retried
/// upload is idempotent and a changed one is refused.
fn session_staging(
    ctx: &ConnectionContext,
    login_id: &str,
    database: &ID,
    token: &str,
    chunk_id: u64,
    digest: blake3::Hash,
) -> crate::Result<(StagingToken, bool)> {
    let mut staging = ctx.staging.lock().unwrap();
    let value = staging
        .get_mut(token)
        .filter(|value| {
            !value.published && value.login_id == login_id && value.database == *database
        })
        .ok_or(crate::backend::BackendError::InvalidStoreStateStagingToken)?;
    if let Some(existing) = value.chunks.get(&chunk_id) {
        if *existing != digest {
            return Err(crate::backend::BackendError::InvalidStoreStateStagingToken.into());
        }
        return Ok((value.backend.clone(), true));
    }
    if value.chunks.len() >= MAX_STAGING_CHUNKS {
        return Err(BackendError::StoreStateNotRetained {
            reason: "private cache chunk budget".into(),
        }
        .into());
    }
    value.chunks.insert(chunk_id, digest);
    value.last_used = Instant::now();
    Ok((value.backend.clone(), false))
}

fn take_staging(
    ctx: &ConnectionContext,
    login_id: &str,
    database: &ID,
    token: &str,
) -> crate::Result<Option<SessionStaging>> {
    let mut staging = ctx.staging.lock().unwrap();
    if staging.get(token).is_some_and(|value| {
        value.published || value.login_id != login_id || value.database != *database
    }) {
        return Err(BackendError::InvalidStoreStateStagingToken.into());
    }
    Ok(staging.remove(token))
}

/// Handle `ServiceRequest::TrustedLoginAccount`: look up the user's full record,
/// mint a challenge, and move the connection into `AwaitingProof`.
async fn handle_trusted_login_account(
    instance: &Instance,
    state: &mut ConnectionState,
    username: String,
) -> crate::Result<ServiceResponse> {
    // Look up the full `AccountInfo`. The encrypted root key + salt ship to the
    // client so it can decrypt locally and sign the challenge in the same
    // round-trip; the daemon never sees the password or the plaintext key.
    // The non-credential fields (account_id, status) ride along so the
    // client can build the `AccountSession` session after proof without a second wire
    // read of `_users`. If the lookup fails (no such user, disabled,
    // duplicates), drop back to `PreAuth` and bubble the error.
    let users_db = instance.users_db().await?;
    let (login_id, account_info) = match lookup_account_record(&users_db, &username).await {
        Ok(v) => v,
        Err(e) => {
            *state = ConnectionState::PreAuth;
            return Err(e);
        }
    };

    let expected_pubkey = account_info.credentials.root_key_id.clone();
    let challenge = generate_challenge();
    *state = ConnectionState::AwaitingProof {
        account_id: Some(account_info.account_id.clone()),
        username,
        login_id: login_id.clone(),
        challenge: challenge.clone(),
        expected_pubkey,
    };
    Ok(ServiceResponse::TrustedLoginChallenge {
        challenge,
        login_id,
        account_info,
    })
}

/// Handle `ServiceRequest::TrustedLoginProve`: verify the signature against the
/// stored challenge and either transition to `Authenticated` or drop back
/// to `PreAuth`.
fn handle_trusted_login_prove(
    state: &mut ConnectionState,
    signature: &[u8],
) -> crate::Result<ServiceResponse> {
    let (username, account_id, login_id, challenge, expected_pubkey) =
        match std::mem::replace(state, ConnectionState::PreAuth) {
            ConnectionState::AwaitingProof {
                username,
                login_id,
                challenge,
                expected_pubkey,
                account_id,
            } => (username, account_id, login_id, challenge, expected_pubkey),
            other => {
                // Restore the (unexpected) state we just took out so subsequent
                // requests see consistent state.
                *state = other;
                return Err(crate::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "TrustedLoginProve received outside of AwaitingProof state",
                )));
            }
        };

    match verify_challenge_response(&challenge, signature, &expected_pubkey) {
        Ok(()) => {
            let mut session_keyset = HashSet::new();
            session_keyset.insert(expected_pubkey.clone());
            *state = ConnectionState::Authenticated {
                account_id,
                username,
                login_id,
                login_pubkey: expected_pubkey,
                session_keyset,
                pending_key_challenges: HashMap::new(),
            };
            Ok(ServiceResponse::TrustedLoginOk)
        }
        Err(e) => {
            // Already reset to PreAuth via the mem::replace above.
            Err(crate::Error::Auth(Box::new(e)))
        }
    }
}

/// Handle `ServiceRequest::SessionKeyChallenge`: mint a single-use challenge
/// bound to `pubkey` and stash it in the connection's pending-challenges map.
///
/// Requires an authenticated connection. A repeat call for the same pubkey
/// overwrites the prior challenge — last-issued wins, so a stale challenge
/// can't be replayed.
fn handle_session_key_challenge(
    state: &mut ConnectionState,
    pubkey: PublicKey,
) -> crate::Result<ServiceResponse> {
    match state {
        ConnectionState::Authenticated {
            pending_key_challenges,
            ..
        } => {
            let challenge = generate_challenge();
            pending_key_challenges.insert(pubkey, challenge.clone());
            Ok(ServiceResponse::SessionKeyChallenge { challenge })
        }
        _ => Err(crate::Error::Auth(Box::new(
            AuthError::InvalidAuthConfiguration {
                reason: "SessionKeyChallenge requires an authenticated connection; \
                     complete TrustedLogin* first"
                    .to_string(),
            },
        ))),
    }
}

/// Handle `ServiceRequest::SessionKeyRegister`: verify the signature against
/// the matching pending challenge and, on success, add `pubkey` to the
/// connection's session keyset.
///
/// The challenge is consumed (removed) whether verification succeeds or fails,
/// so a bad signature can't be retried against the same challenge.
fn handle_session_key_register(
    state: &mut ConnectionState,
    pubkey: PublicKey,
    signature: &[u8],
) -> crate::Result<ServiceResponse> {
    match state {
        ConnectionState::Authenticated {
            session_keyset,
            pending_key_challenges,
            ..
        } => {
            let challenge = pending_key_challenges.remove(&pubkey).ok_or_else(|| {
                crate::Error::Auth(Box::new(AuthError::InvalidAuthConfiguration {
                    reason: format!(
                        "no outstanding SessionKeyChallenge for pubkey '{pubkey}'; \
                         issue the challenge before registering"
                    ),
                }))
            })?;
            verify_challenge_response(&challenge, signature, &pubkey)
                .map_err(|e| crate::Error::Auth(Box::new(e)))?;
            session_keyset.insert(pubkey);
            Ok(ServiceResponse::Ok)
        }
        _ => Err(crate::Error::Auth(Box::new(
            AuthError::InvalidAuthConfiguration {
                reason: "SessionKeyRegister requires an authenticated connection; \
                     complete TrustedLogin* first"
                    .to_string(),
            },
        ))),
    }
}

fn require_authenticated(state: &ConnectionState, operation: &str) -> crate::Result<()> {
    if matches!(state, ConnectionState::Authenticated { .. }) {
        return Ok(());
    }
    Err(crate::Error::Auth(Box::new(
        AuthError::InvalidAuthConfiguration {
            reason: format!(
                "{operation} requires an authenticated connection; complete TrustedLogin* first"
            ),
        },
    )))
}

/// Send a client-signed ticket bootstrap through the daemon's sync engine.
///
/// The daemon only acts for a key this connection has proven it holds, and
/// never sees that key's private half: the client signs the peer-bound
/// request proof itself. Pending and rejected results are returned as data
/// so the client can rebuild the exact error its caller matches on.
async fn handle_ticket_bootstrap(
    instance: &Instance,
    state: &ConnectionState,
    request: TicketBootstrapRequest,
) -> crate::Result<ServiceResponse> {
    let ConnectionState::Authenticated { session_keyset, .. } = state else {
        return Err(crate::Error::Auth(Box::new(
            AuthError::InvalidAuthConfiguration {
                reason: "TicketBootstrap requires an authenticated connection; \
                         complete TrustedLogin* first"
                    .to_string(),
            },
        )));
    };
    if !session_keyset.contains(&request.auth.key) {
        return Err(crate::Error::Auth(Box::new(
            AuthError::InvalidAuthConfiguration {
                reason: format!(
                    "requesting key '{}' is not in this connection's session keyset; \
                     register it with SessionKeyChallenge/SessionKeyRegister first",
                    request.auth.key
                ),
            },
        )));
    }
    // The daemon's sync store is shared by every user, and a successful
    // exchange ties the database to the chosen peer and sends it whatever
    // that peer reports missing. A database this daemon already holds is
    // therefore joined only by a key that can already read it here; an
    // absent database passes through, as the create flow does.
    gate_tree_permission(
        instance,
        &request.auth.key,
        &SigKey::from_pubkey(&request.auth.key),
        &request.database_id,
        Permission::Read,
        false,
    )
    .await?;

    let sync = instance.sync().ok_or(SyncError::SyncNotEnabled)?;
    let sync_request = SyncTreeRequest {
        tree_id: request.database_id,
        our_tips: request.tips,
        peer_pubkey: None,
        requesting_key: Some(request.auth.key.clone()),
        requesting_key_name: Some(request.requesting_key_name),
        requested_permission: Some(request.requested_permission),
        metadata: request.metadata,
        auth: Some(request.auth),
        dependency_path: vec![],
        bounds: None,
    };
    let outcome = match sync
        .bootstrap_with_signed_request(&request.address, &request.peer, sync_request)
        .await
    {
        Ok(()) => TicketBootstrapOutcome::Complete,
        Err(crate::Error::Sync(error)) => match *error {
            SyncError::BootstrapPending {
                request_id,
                message,
            } => TicketBootstrapOutcome::Pending {
                request_id,
                message,
            },
            SyncError::BootstrapRejected {
                request_id,
                message,
            } => TicketBootstrapOutcome::Rejected {
                request_id,
                message,
            },
            other => return Err(crate::Error::Sync(Box::new(other))),
        },
        Err(error) => return Err(error),
    };
    Ok(ServiceResponse::TicketBootstrapOutcome(outcome))
}

/// Resolve `pubkey`'s permission against `tree_id`'s `auth_settings` and reject
/// the request if the resolved level doesn't cover `required`.
///
/// If the database doesn't exist on this daemon yet and `require_existing`
/// is false, the gate passes through so the dispatched op surfaces its own
/// response (NotFound, empty result, or — for write coordination — a
/// no-op). This is what keeps the legitimate "create a new database" flow
/// working: `Database::create` reads tips on the tree before its root entry
/// has propagated, so an outright denial here would break creation. The
/// cost is that callers can still distinguish "no such database" from
/// "exists but no access"; closing that existence-leak channel is filed as
/// a follow-up.
///
/// `require_existing = true` flips that to **fail closed**: an absent
/// target is denied rather than waved through. Used for the
/// `SetInstanceMetadata` admin gate and private cache staging; neither is
/// part of database creation.
///
/// When the gate does fire, the denial error is the same shape regardless
/// of which sub-check failed (key not in auth_settings, mismatched hint,
/// insufficient permission level): no internal detail about *why* leaks
/// back over the wire.
///
/// System databases (`_users`, `_databases`, `_sync`, `_instance`) are gated
/// like any other tree: callers must hold the required permission in the
/// system DB's `auth_settings`. The instance-admin bootstrap (first user on
/// the device) writes the first user as `Admin(0)` on `_users` and
/// `_databases`, which is how legitimate administrative access is granted —
/// the previous hardcoded read exemption is gone. The daemon's device-keyed
/// local path still handles internal system-database maintenance writes that
/// originate inside the server.
async fn gate_tree_permission(
    instance: &Instance,
    pubkey: &PublicKey,
    identity: &SigKey,
    tree_id: &ID,
    required: Permission,
    require_existing: bool,
) -> crate::Result<()> {
    let role = match required {
        Permission::Read => "Read",
        Permission::Write(_) => "Write",
        Permission::Admin(_) => "Admin",
    };
    let denied = || {
        crate::Error::Auth(Box::new(AuthError::PermissionDenied {
            reason: format!("tree {tree_id}: pubkey {pubkey} not permitted for {role}"),
        }))
    };

    if !instance.has_database(tree_id).await {
        return if require_existing {
            Err(denied())
        } else {
            Ok(())
        };
    }

    let database = Database::open(instance, tree_id).await?;
    let auth_settings = database.live_auth_settings().await.map_err(|_| denied())?;

    let resolved =
        match resolve_identity_permission(pubkey, identity, &auth_settings, Some(instance)).await {
            Ok(p) => p,
            // Resolution failures (key not found, mismatch, etc.) collapse to the
            // same shape as an insufficient-permission denial, so the client
            // can't tell whether its identity was unknown or merely too low.
            Err(_) => return Err(denied()),
        };

    let allowed = match required {
        Permission::Read => true,
        Permission::Write(_) => resolved.can_write(),
        Permission::Admin(_) => resolved.can_admin(),
    };

    if !allowed {
        return Err(denied());
    }

    Ok(())
}

/// Per-tree read gate for ops keyed by a raw entry id, which therefore
/// carry no inline tree id and never hit the pre-dispatch `tree_id()` gate
/// (`Get`). The tree to authorise against is only knowable *after* the
/// fetch: it is the entry's claimed `tree.root`, or — for a tree-root
/// entry, whose `root()` is `None` — the entry's own id.
///
/// Model B (hard multi-tenant boundary): system DBs are unencrypted and
/// protected solely by this gate, so a raw cross-tree `Get` MUST resolve
/// and check the real owning tree before returning content. Delegates to
/// `gate_tree_permission`, so the `has_database`-absent passthrough and the
/// opaque denial shape are identical to the inline-tree-id path.
async fn gate_entry_read(
    instance: &Instance,
    pubkey: &PublicKey,
    identity: &SigKey,
    entry: &crate::entry::Entry,
) -> crate::Result<()> {
    let owning_tree = entry.root().unwrap_or_else(|| entry.id());
    // create-flow passthrough (false): a Get against a tree not yet
    // registered on this daemon must be waved through, same as the
    // inline-tree-id path.
    gate_tree_permission(
        instance,
        pubkey,
        identity,
        &owning_tree,
        Permission::Read,
        false,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;
    use tokio::net::UnixStream;
    use tokio::sync::oneshot;

    use crate::backend::database::InMemory;
    use crate::service::client::RemoteConnection;
    use crate::service::protocol::{Handshake, write_frame};

    // Fail the first ordinary reply write, without closing the underlying socket.
    struct ReplyIo {
        stream: UnixStream,
        handshake_flushed: bool,
        shutdown_after_fault: Option<oneshot::Sender<()>>,
        failed_reply: bool,
    }

    impl AsyncRead for ReplyIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ReplyIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.handshake_flushed && self.shutdown_after_fault.is_some() && !self.failed_reply {
                self.failed_reply = true;
                return Poll::Ready(Err(io::Error::other("mock reply write failure")));
            }
            Pin::new(&mut self.stream).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let result = Pin::new(&mut self.stream).poll_flush(cx);
            if matches!(result, Poll::Ready(Ok(()))) {
                self.handshake_flushed = true;
            }
            result
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let result = Pin::new(&mut self.stream).poll_shutdown(cx);
            if matches!(result, Poll::Ready(Ok(())))
                && let Some(shutdown) = self.shutdown_after_fault.take()
            {
                assert!(self.failed_reply);
                shutdown.send(()).unwrap();
            }
            result
        }
    }

    // Fixture creation and the handshake are not part of the reply liveness budget.
    const SDK_REPLY_SETUP_WATCHDOG: Duration = Duration::from_secs(30);

    async fn sdk_reply_connection(
        shutdown_after_fault: Option<oneshot::Sender<()>>,
    ) -> (RemoteConnection, tokio::task::JoinHandle<crate::Result<()>>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reply.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();
        let handler = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(
                ReplyIo {
                    stream,
                    handshake_flushed: false,
                    shutdown_after_fault,
                    failed_reply: false,
                },
                instance,
                1,
                TOKEN_IDLE_TTL,
                TOKEN_IDLE_TTL,
                Capabilities {
                    credentials: false,
                    state_admission: None,
                },
            )
            .await
        });
        let client = RemoteConnection::connect(path).await.unwrap();
        (client, handler)
    }

    #[tokio::test]
    async fn test_sdk_reply_write_failure_retires_connection() {
        let (shutdown, observed_shutdown) = oneshot::channel();
        let (client, handler) = tokio::time::timeout(
            SDK_REPLY_SETUP_WATCHDOG,
            sdk_reply_connection(Some(shutdown)),
        )
        .await
        .expect("SDK reply-write fixture setup and handshake did not complete");
        let watchdog = Duration::from_secs(5);

        // The SDK queues its response waiter before sending this single request.
        // Keep the client alive and issue no other request or shutdown.
        let result = tokio::time::timeout(watchdog, client.get_instance_metadata())
            .await
            .expect("SDK caller still pending after the reply write failed");
        assert!(
            matches!(result, Err(crate::Error::Io(e)) if e.kind() == io::ErrorKind::ConnectionAborted)
        );
        assert!(client.is_closed());
        let handler_result = tokio::time::timeout(watchdog, handler)
            .await
            .expect("failed server connection handler did not exit")
            .unwrap();
        assert!(
            matches!(handler_result, Err(crate::Error::Io(e)) if e.to_string() == "mock reply write failure")
        );
        observed_shutdown
            .await
            .expect("writer did not explicitly shut down after the injected reply error");
    }

    #[tokio::test]
    async fn test_sdk_reply_write_keeps_connection_usable() {
        let (client, handler) =
            tokio::time::timeout(SDK_REPLY_SETUP_WATCHDOG, sdk_reply_connection(None))
                .await
                .expect("SDK reply-write fixture setup and handshake did not complete");

        tokio::time::timeout(Duration::from_secs(5), async {
            assert!(client.get_instance_metadata().await.unwrap().is_some());
            assert!(client.get_instance_metadata().await.unwrap().is_some());
            drop(client);
            handler.await.unwrap().unwrap();
        })
        .await
        .expect("SDK control did not finish normally");
    }

    fn private_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(PARENT_MODE)).unwrap();
        dir
    }

    /// Helper: start a server on a temp socket, return path + shutdown sender.
    async fn start_test_server() -> (
        PathBuf,
        watch::Sender<()>,
        tokio::task::JoinHandle<crate::Result<()>>,
        Instance,
    ) {
        let dir = private_tempdir();
        let socket_path = dir.keep().join("test.sock");
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();
        let (tx, rx) = watch::channel(());
        let server = ServiceServer::bind(instance.clone(), socket_path.clone())
            .await
            .unwrap();
        let task = tokio::spawn(server.run(rx));
        (socket_path, tx, task, instance)
    }

    #[tokio::test]
    async fn test_server_starts_and_shuts_down() {
        let (socket_path, tx, task, _instance) = start_test_server().await;
        assert!(socket_path.exists());
        drop(tx);
        task.await.unwrap().unwrap();
        assert!(!socket_path.exists());
    }

    #[tokio::test]
    async fn pending_response_does_not_suspend_private_build_expiry() {
        use crate::backend::ProjectionDescriptor;

        let (instance, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();
        let database = ID::from_bytes("test database");
        let token = instance
            .backend()
            .begin_store_state_staging(StoreStateRequest {
                database: database.clone(),
                store: "watch test".into(),
                lifecycle: StoreStateLifecycle::Derived,
                scope: CacheScope::Shared,
                projection: ProjectionDescriptor {
                    name: "test".into(),
                    version: 1,
                },
                source_key: vec![42],
            })
            .await
            .unwrap();
        let check_build = || {
            instance
                .backend()
                .stage_store_state_records(&token, Default::default())
        };
        check_build().await.unwrap();

        let ctx = ConnectionContext {
            conn_id: 0,
            notifications: Arc::default(),
            instance: instance.clone(),
            subscribed: Default::default(),
            staging: std::sync::Mutex::new(HashMap::from([(
                "build".into(),
                SessionStaging {
                    backend: token.clone(),
                    login_id: "test".into(),
                    database,
                    published: false,
                    chunks: HashMap::new(),
                    last_used: Instant::now(),
                },
            )])),
            staging_idle_ttl: Duration::from_millis(30),
            published_view_idle_ttl: TOKEN_IDLE_TTL,
            capabilities: Capabilities {
                credentials: false,
                state_admission: None,
            },
        };

        let (responses, mut writer) = mpsc::channel(RESPONSE_QUEUE_CAPACITY);
        responses.try_send(Box::new(ServiceResponse::Ok)).unwrap();
        let send = ctx.send_response(&responses, ServiceResponse::Unsupported);
        let observe_before_drain = async {
            loop {
                match check_build().await {
                    Ok(()) => tokio::time::sleep(Duration::from_millis(5)).await,
                    Err(crate::Error::Backend(err))
                        if matches!(*err, BackendError::InvalidStoreStateStagingToken) =>
                    {
                        break;
                    }
                    result => panic!("unexpected build status: {result:?}"),
                }
            }
            assert!(matches!(
                writer.recv().await.as_deref(),
                Some(ServiceResponse::Ok)
            ));
            assert!(matches!(
                writer.recv().await.as_deref(),
                Some(ServiceResponse::Unsupported)
            ));
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(send, observe_before_drain)
        })
        .await
        .expect("expired build survived while the response FIFO was full");
        assert!(sent);
    }

    #[tokio::test]
    async fn blob_wanted_service_requests_require_the_owning_login() -> crate::Result<()> {
        let dir = private_tempdir();
        let socket = dir.path().join("wanted.sock");
        let (instance, mut owner) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("owner"),
        )
        .await?;
        owner
            .admin()
            .await?
            .create_account(crate::NewAccount::passwordless("other"))
            .await?;
        let key = owner.get_default_key()?;
        let database = owner.create_database(crate::crdt::Doc::new(), &key).await?;
        let cid = ID::from_bytes(b"private wanted intent");
        database.set_wanted_blobs([cid.clone()]).await?;

        let server = ServiceServer::bind(instance, &socket).await?;
        let (shutdown, rx) = watch::channel(());
        let server = tokio::spawn(server.run(rx));
        let url = format!("unix://{}", socket.display());
        let login = Instance::connect(&url).await?;
        let other = login.login_account("other", "").await?;
        let signer = Instance::connect(&url).await?;
        let (secret, _) = crate::auth::crypto::generate_keypair();
        signer
            .remote_connection()
            .unwrap()
            .authenticate_signer(&secret)
            .await?;
        for client in [&login, &signer] {
            let conn = client.remote_connection().unwrap();
            let asking_as = owner.login_id();
            let root = database.root_id();
            for result in [
                conn.wanted_blobs_remote(asking_as, root.clone())
                    .await
                    .map(|_| ()),
                conn.set_wanted_blobs_remote(asking_as, root.clone(), vec![])
                    .await,
                conn.fetch_wanted_blobs_remote(asking_as, root.clone(), key.clone())
                    .await,
                conn.request_ok(ServiceRequest::ReleaseUntrackedBlobs {
                    login_id: asking_as.to_owned(),
                    database: root.clone(),
                })
                .await
                .map(|_| ()),
            ] {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("InsufficientPermissions")
                );
            }
            // These identities may still observe the status of explicitly named bytes.
            assert_eq!(conn.blob_status_remote(vec![cid.clone()]).await?.len(), 1);
        }
        drop((login, signer, other));
        let connected = Instance::connect(&url).await?;
        let same_owner = connected.login_account("owner", "").await?;
        assert_eq!(
            same_owner.wanted_blobs(database.root_id()).await?,
            vec![cid]
        );
        let untracked = ID::from_dagcbor_bytes(b"not tracked");
        assert!(matches!(same_owner.set_wanted_blobs(&untracked, []).await,
            Err(crate::Error::Account(e)) if matches!(&*e, crate::account::AccountError::DatabaseNotTracked { database_id } if database_id == &untracked)
        ));
        drop((same_owner, connected));
        drop(shutdown);
        server.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn connected_login_exchange_checks_owner_before_commit() -> crate::Result<()> {
        use crate::{
            account::{AccountStatus, local_logins, local_state},
            crdt::Doc,
            store::DocStore,
        };
        let (socket, shutdown, server, instance) = start_test_server().await;
        let mut admin = instance.login_account("admin", "").await?;
        let key = admin.get_default_key()?;
        let clear = admin.create_database(Doc::new(), &key).await?;
        let remove = admin.create_database(Doc::new(), &key).await?;
        let cid = ID::from_bytes(b"inactive owner");
        for db in [&clear, &remove] {
            db.share().await?;
            db.set_wanted_blobs([cid.clone()]).await?;
        }
        instance.enable_sync().await?;
        let connected = Instance::connect(format!("unix://{}", socket.display())).await?;
        let mut login = connected.login_account("admin", "").await?;
        let engine = instance.require_local_engine()?;
        let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
        let sync = instance.sync().unwrap();
        let links = || async {
            let tx = sync.sync_tree().new_transaction().await?;
            tx.get_store::<DocStore>("database_users")
                .await?
                .get_all()
                .await
        };
        let remove_id = remove.root_id().to_string();
        assert!(links().await?.contains_key(&remove_id));
        let (id, mut info) = local_logins::lookup(&instance, "admin").await?;
        let before = local_state::read_raw(&instance, &id).await?;
        memory
            .inner
            .write()
            .unwrap()
            .local_accounts
            .remove("login:admin");
        assert!(login.untrack_database(remove.root_id()).await.is_err());
        assert!(local_state::read_raw(&instance, &id).await? == before);
        let mut changed = info.clone();
        changed.account_id = clear.root_id().clone();
        let record =
            serde_json::to_vec(&serde_json::json!({"login_id": id, "info": changed})).unwrap();
        memory
            .inner
            .write()
            .unwrap()
            .local_accounts
            .insert("login:admin".into(), record);
        assert!(login.untrack_database(remove.root_id()).await.is_err());
        assert!(local_state::read_raw(&instance, &id).await? == before);

        info.status = AccountStatus::Disabled;
        let record =
            serde_json::to_vec(&serde_json::json!({"login_id": id, "info": info})).unwrap();
        memory
            .inner
            .write()
            .unwrap()
            .local_accounts
            .insert("login:admin".into(), record);
        assert!(instance.login_account("admin", "").await.is_err());
        assert_eq!(
            login.wanted_blobs(clear.root_id()).await?,
            std::slice::from_ref(&cid)
        );
        assert!(
            login
                .set_wanted_blobs(clear.root_id(), [cid.clone()])
                .await
                .is_err()
        );
        login.set_wanted_blobs(clear.root_id(), []).await?;
        assert!(login.wanted_blobs(clear.root_id()).await?.is_empty());
        assert_eq!(engine.pinned_cids().await?, [cid].into_iter().collect());
        login.untrack_database(remove.root_id()).await?;
        assert!(engine.pinned_cids().await?.is_empty());
        let current = links().await?;
        assert!(!current.contains_key(&remove_id));
        assert!(current.contains_key(clear.root_id().to_string()));
        drop((login, connected, shutdown));
        server.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn state_exchange_releases_only_the_removed_registration() -> crate::Result<()> {
        use crate::{
            NewAccount,
            account::{local_state::LocalAccountState, types::SyncSettings},
            auth::AuthKey,
            crdt::Doc,
        };

        let (instance, mut owner) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        owner
            .admin()
            .await?
            .create_account(NewAccount::passwordless("other"))
            .await?;
        let mut other = instance.login_account("other", "").await?;
        let other_key = other.get_default_key()?;
        let owner_key = owner.get_default_key()?;
        let database = owner.create_database(Doc::new(), &owner_key).await?;
        let root = database.root_id();
        database
            .with_transaction(|tx| {
                let other_key = other_key.clone();
                async move {
                    tx.get_settings()?
                        .set_auth_key(&other_key, AuthKey::active(None, Permission::Read))
                        .await
                }
            })
            .await?;
        let removed = ID::from_bytes(b"removed owner's blob");
        let retained = ID::from_bytes(b"other owner's blob");
        let replacement = ID::from_bytes(b"replacement registration blob");
        owner.set_wanted_blobs(root, [removed.clone()]).await?;
        other
            .track_database_with_wanted_blobs(
                root,
                &other_key,
                SyncSettings::disabled(),
                [retained.clone()],
            )
            .await?;

        let dir = private_tempdir();
        let socket = dir.path().join("wanted.sock");
        let (shutdown, rx) = watch::channel(());
        let server = tokio::spawn(
            ServiceServer::bind(instance.clone(), &socket)
                .await?
                .run(rx),
        );
        let connected = Instance::connect(format!("unix://{}", socket.display())).await?;
        let login = connected.login_account("owner", "").await?;
        let conn = connected.remote_connection().unwrap();
        let login_id = login.login_id();
        let engine = instance.require_local_engine()?;
        assert_eq!(
            engine.pinned_cids().await?,
            [removed, retained.clone()].into_iter().collect()
        );

        let before = conn.local_account_state(login_id).await?.unwrap();
        let mut after: LocalAccountState = serde_json::from_slice(&before).unwrap();
        assert!(after.databases.remove(&root.to_string()).is_some());
        let after = serde_json::to_vec(&after).unwrap();
        // This is the entire untrack performed by pre-wanted clients. Do not
        // run explicit GC, which would independently prune abandoned pins.
        assert!(
            conn.exchange_local_account_state(login_id, Some(&before), &after)
                .await?
        );
        assert_eq!(
            conn.local_account_state(login_id).await?,
            Some(after.clone())
        );
        assert_eq!(
            engine.pinned_cids().await?,
            [retained.clone()].into_iter().collect()
        );

        owner
            .track_database_with_wanted_blobs(
                root,
                &owner_key,
                SyncSettings::on_commit(),
                [replacement.clone()],
            )
            .await?;
        assert!(
            !conn
                .exchange_local_account_state(login_id, Some(&before), &after)
                .await?
        );
        // A legacy client's delayed follow-up must not clear the replacement.
        assert!(matches!(
            conn.request_ok(ServiceRequest::ReleaseUntrackedBlobs {
                login_id: login_id.to_owned(),
                database: root.clone(),
            })
            .await?,
            ServiceResponse::Ok
        ));
        assert_eq!(
            engine.pinned_cids().await?,
            [replacement, retained].into_iter().collect()
        );
        drop((login, connected));
        drop(shutdown);
        server.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn test_bind_creates_private_nested_parents_and_group_socket() {
        let dir = private_tempdir();
        let parents = [dir.path().join("one"), dir.path().join("one/two")];
        let socket_path = parents[1].join("test.sock");
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();

        let server = ServiceServer::bind(instance, &socket_path).await.unwrap();

        for parent in parents {
            assert_eq!(
                std::fs::metadata(parent).unwrap().permissions().mode() & 0o777,
                PARENT_MODE
            );
        }
        assert_eq!(
            std::fs::symlink_metadata(&socket_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            SOCKET_MODE
        );
        drop(server);
        assert!(!socket_path.exists());
    }

    #[tokio::test]
    async fn test_existing_group_traversable_parent_is_preserved() {
        let dir = private_tempdir();
        let parent = dir.path().join("shared");
        tokio::fs::create_dir(&parent).await.unwrap();
        tokio::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o750))
            .await
            .unwrap();
        let socket_path = parent.join("test.sock");
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();

        let server = ServiceServer::bind(instance, &socket_path).await.unwrap();
        let parent_metadata = std::fs::metadata(&parent).unwrap();
        let socket_metadata = std::fs::symlink_metadata(&socket_path).unwrap();

        assert_eq!(parent_metadata.permissions().mode() & 0o777, 0o750);
        assert_eq!(socket_metadata.permissions().mode() & 0o777, 0o660);
        assert_eq!(socket_metadata.gid(), parent_metadata.gid());
        let lock_metadata = std::fs::symlink_metadata(lock_path(&socket_path)).unwrap();
        assert_eq!(
            lock_metadata.permissions().mode() & 0o777,
            0o600,
            "endpoint lock must remain owner-only"
        );
        drop(server);
    }

    #[tokio::test]
    async fn test_existing_endpoint_lock_is_restricted() {
        let dir = private_tempdir();
        let socket_path = dir.path().join("test.sock");
        let lock_path = lock_path(&socket_path);
        tokio::fs::write(&lock_path, b"").await.unwrap();
        tokio::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o660))
            .await
            .unwrap();
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();

        let server = ServiceServer::bind(instance, &socket_path).await.unwrap();
        assert_eq!(
            std::fs::symlink_metadata(lock_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "existing endpoint lock must be restricted"
        );
        drop(server);
    }

    #[tokio::test]
    async fn test_group_or_other_writable_parent_is_refused() {
        let dir = private_tempdir();
        for mode in [0o720, 0o702] {
            let parent = dir.path().join(format!("unsafe-{mode:o}"));
            tokio::fs::create_dir(&parent).await.unwrap();
            tokio::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode))
                .await
                .unwrap();
            let socket_path = parent.join("test.sock");
            let (instance, _admin) = Instance::create_backend(
                Box::new(InMemory::new()),
                crate::NewAccount::passwordless("admin"),
            )
            .await
            .unwrap();

            assert!(
                ServiceServer::bind(instance, &socket_path).await.is_err(),
                "mode {mode:o} must be refused"
            );
            assert!(!socket_path.exists());
        }
    }

    #[tokio::test]
    async fn test_symlinked_parent_component_is_refused() {
        let dir = private_tempdir();
        let target = dir.path().join("target");
        tokio::fs::create_dir(&target).await.unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let socket_path = link.join("nested/test.sock");
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();

        assert!(ServiceServer::bind(instance, &socket_path).await.is_err());
        assert!(!target.join("nested").exists());
    }

    #[test]
    fn test_permissive_umask_does_not_widen_created_parents() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "service::server::tests::permissive_umask_bind_helper",
                "--nocapture",
            ])
            .env("EIDETICA_TEST_PERMISSIVE_UMASK", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    async fn permissive_umask_bind_helper() {
        if std::env::var_os("EIDETICA_TEST_PERMISSIVE_UMASK").is_none() {
            return;
        }

        unsafe { libc::umask(0) };
        let dir = private_tempdir();
        let parents = [dir.path().join("one"), dir.path().join("one/two")];
        let socket_path = parents[1].join("test.sock");
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();

        let server = ServiceServer::bind(instance, &socket_path).await.unwrap();
        for parent in parents {
            assert_eq!(
                std::fs::metadata(parent).unwrap().permissions().mode() & 0o777,
                PARENT_MODE
            );
        }
        drop(server);
    }

    #[tokio::test]
    async fn snapshot_watch_v0_1_server_rejects_legacy_and_wrong_revision() {
        let (socket, _shutdown, _task, _instance) = start_test_server().await;
        for revision in [None, Some(0)] {
            let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
            let mut handshake = serde_json::json!({"protocol_version":0});
            if let Some(revision) = revision {
                handshake["protocol_revision"] = revision.into();
            }
            write_frame(&mut stream, &handshake).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                if revision.is_some() {
                    let ack: HandshakeAck = read_frame(&mut stream).await.unwrap().unwrap();
                    assert_eq!(ack.protocol_revision, PROTOCOL_REVISION);
                }
                assert!(
                    read_frame::<_, serde_json::Value>(&mut stream)
                        .await
                        .unwrap()
                        .is_none()
                );
            })
            .await
            .expect("legacy connection remained open");
        }
    }

    #[tokio::test]
    async fn test_wrong_protocol_version() {
        let (socket_path, _tx, _task, _instance) = start_test_server().await;

        let stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);

        // Send a version that remains wrong when the protocol is bumped.
        let handshake = Handshake {
            protocol_version: PROTOCOL_VERSION.saturating_add(1),
            protocol_revision: crate::service::protocol::PROTOCOL_REVISION,
        };
        write_frame(&mut writer, &handshake).await.unwrap();

        // Read ack (server sends its version back)
        let ack: Option<HandshakeAck> = read_frame(&mut reader).await.unwrap();
        let ack = ack.unwrap();
        assert_eq!(ack.protocol_version, PROTOCOL_VERSION);

        // Connection should be closed by server after version mismatch
        // Next read should get EOF
        let result: crate::Result<Option<ServiceResponse>> = read_frame(&mut reader).await;
        assert!(result.unwrap().is_none());
    }

    /// Load-bearing invariant: `ConnectionState` must never hold plaintext
    /// signing material in any variant. The daemon participates in storage
    /// and challenge-response only; the rejected Branch A design held
    /// decrypted user keys server-side and that boundary was reinstated by
    /// design (see Service Architecture doc § Decision record).
    ///
    /// Structure of the test: construct each variant, destructure with named
    /// fields (so adding a field forces this test to be edited), and check
    /// the static type of each field is not `PrivateKey`. A future refactor
    /// that adds e.g. `decrypted_root_key: PrivateKey` to `Authenticated`
    /// would either fail the type check at runtime or fail the destructure
    /// match exhaustiveness at compile time.
    #[test]
    fn connection_state_never_holds_private_key() {
        use crate::auth::crypto::{PrivateKey, generate_keypair};
        use std::any::TypeId;

        fn assert_not_private_key<T: 'static>(_value: &T, label: &str) {
            assert_ne!(
                TypeId::of::<T>(),
                TypeId::of::<PrivateKey>(),
                "ConnectionState field `{label}` is PrivateKey — daemon must not hold plaintext keys"
            );
        }

        let (_signing, pubkey) = generate_keypair();
        let states = [
            ConnectionState::PreAuth,
            ConnectionState::AwaitingProof {
                account_id: None,
                username: "u".to_string(),
                login_id: "uu".to_string(),
                challenge: vec![1, 2, 3],
                expected_pubkey: pubkey.clone(),
            },
            ConnectionState::Authenticated {
                account_id: None,
                username: "u".to_string(),
                login_id: "uu".to_string(),
                login_pubkey: pubkey.clone(),
                session_keyset: {
                    let mut s = HashSet::new();
                    s.insert(pubkey);
                    s
                },
                pending_key_challenges: HashMap::new(),
            },
        ];

        for state in &states {
            match state {
                ConnectionState::PreAuth => {}
                ConnectionState::AwaitingProof {
                    account_id,
                    username,
                    login_id,
                    challenge,
                    expected_pubkey,
                } => {
                    assert_not_private_key(account_id, "AwaitingProof::account_id");
                    assert_not_private_key(username, "AwaitingProof::username");
                    assert_not_private_key(login_id, "AwaitingProof::login_id");
                    assert_not_private_key(challenge, "AwaitingProof::challenge");
                    assert_not_private_key(expected_pubkey, "AwaitingProof::expected_pubkey");
                }
                ConnectionState::Authenticated {
                    account_id,
                    username,
                    login_id,
                    login_pubkey,
                    session_keyset,
                    pending_key_challenges,
                } => {
                    assert_not_private_key(account_id, "Authenticated::account_id");
                    assert_not_private_key(username, "Authenticated::username");
                    assert_not_private_key(login_id, "Authenticated::login_id");
                    assert_not_private_key(login_pubkey, "Authenticated::login_pubkey");
                    for k in session_keyset {
                        assert_not_private_key(k, "Authenticated::session_keyset entry");
                    }
                    for (k, ch) in pending_key_challenges {
                        assert_not_private_key(k, "Authenticated::pending_key_challenges key");
                        assert_not_private_key(
                            ch,
                            "Authenticated::pending_key_challenges challenge",
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn test_authenticated_request_rejected_without_login() {
        // Companion to the integration test `test_unauthenticated_backend_op_rejected`
        // — exercises the same gate path against the raw protocol so a
        // regression here surfaces immediately, not just at the
        // `RemoteConnection` layer.
        let (socket_path, _tx, _task, _instance) = start_test_server().await;

        let stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);

        write_frame(
            &mut writer,
            &Handshake {
                protocol_version: PROTOCOL_VERSION,
                protocol_revision: crate::service::protocol::PROTOCOL_REVISION,
            },
        )
        .await
        .unwrap();
        let _ack: Option<HandshakeAck> = read_frame(&mut reader).await.unwrap();

        // Send an AuthenticatedDb request without completing TrustedLogin.
        write_frame(
            &mut writer,
            &ServiceRequest::AuthenticatedDb(Box::new(AuthenticatedDbRequest {
                root_id: crate::entry::ID::default(),
                identity: crate::auth::types::SigKey::default(),
                op: DatabaseOp::GetEntry {
                    id: crate::entry::ID::from_bytes("nonexistent"),
                },
            })),
        )
        .await
        .unwrap();

        let frame: Option<ServerFrame> = read_frame(&mut reader).await.unwrap();
        let resp = match frame.unwrap() {
            ServerFrame::Response(r) => *r,
            other => panic!("Expected Response frame, got {other:?}"),
        };
        match resp {
            ServiceResponse::Error(e) => {
                assert_eq!(
                    e.module, "auth",
                    "expected an auth-module error from the gate; got {e:?}"
                );
            }
            other => panic!("Expected gate Error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_verified_index_parents_authorizes_exact_tree() {
        use crate::instance::backend::{Backend, RemoteBackend};

        let (socket_path, tx, task, instance) = start_test_server().await;
        let admin = instance.login_account("admin", "").await.unwrap();
        admin
            .admin()
            .await
            .unwrap()
            .create_account(crate::NewAccount::passwordless("reader"))
            .await
            .unwrap();

        let client = RemoteConnection::connect(&socket_path).await.unwrap();
        let backend = RemoteBackend::new(client.clone(), None);
        let private_tree = instance.users_db_id();
        let err = backend
            .verified_index_parents(private_tree, private_tree)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("[auth::InvalidAuthConfiguration]"));

        client.trusted_login("admin", "").await.unwrap();
        let admin_identity = client.session_identity().unwrap();
        assert_eq!(
            backend
                .verified_index_parents(private_tree, private_tree)
                .await
                .unwrap(),
            Some(vec![])
        );

        let (_, reader, _) = client.trusted_login("reader", "").await.unwrap();
        let err = backend
            .verified_index_parents(private_tree, private_tree)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("[auth::PermissionDenied]"));
        for id in [private_tree.clone(), ID::from_bytes("missing entry")] {
            assert_eq!(
                backend
                    .verified_index_parents(&reader.account_id, &id)
                    .await
                    .unwrap(),
                None
            );
        }
        let err = RemoteBackend::new(client, Some(admin_identity))
            .verified_index_parents(private_tree, private_tree)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("[auth::SigningKeyMismatch]"));

        drop(backend);
        drop(tx);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_get_instance_metadata() {
        let (socket_path, _tx, _task, _instance) = start_test_server().await;

        let stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);

        // Handshake
        write_frame(
            &mut writer,
            &Handshake {
                protocol_version: PROTOCOL_VERSION,
                protocol_revision: crate::service::protocol::PROTOCOL_REVISION,
            },
        )
        .await
        .unwrap();
        let _ack: Option<HandshakeAck> = read_frame(&mut reader).await.unwrap();

        // Request metadata
        write_frame(&mut writer, &ServiceRequest::GetInstanceMetadata)
            .await
            .unwrap();

        let frame: Option<ServerFrame> = read_frame(&mut reader).await.unwrap();
        let resp = match frame.unwrap() {
            ServerFrame::Response(r) => *r,
            other => panic!("Expected Response frame, got {other:?}"),
        };
        match resp {
            ServiceResponse::InstanceMetadata(Some(_meta)) => {
                // Server was initialized so metadata should exist
            }
            other => panic!("Expected InstanceMetadata(Some), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_stale_socket_cleanup() {
        let dir = private_tempdir();
        let socket_path = dir.path().join("test.sock");
        drop(UnixListener::bind(&socket_path).unwrap());
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();

        let server = ServiceServer::bind(instance, &socket_path).await.unwrap();
        assert!(tokio::net::UnixStream::connect(&socket_path).await.is_ok());
        drop(server);
        assert!(!socket_path.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_simultaneous_bind_refuses_one_and_winner_serves_protocol() {
        let dir = private_tempdir();
        let socket_path = dir.path().join("test.sock");
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();
        let expected_id = instance.id();
        let barrier = Arc::new(tokio::sync::Barrier::new(3));

        let contender = |instance: Instance| {
            let barrier = barrier.clone();
            let socket_path = socket_path.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                ServiceServer::bind(instance, socket_path).await
            })
        };
        let first = contender(instance.clone());
        let second = contender(instance);
        barrier.wait().await;
        let (first, second) = tokio::time::timeout(Duration::from_secs(1), async {
            (first.await.unwrap(), second.await.unwrap())
        })
        .await
        .expect("simultaneous binds must finish within a bound");

        let (winner, error) = match (first, second) {
            (Ok(winner), Err(error)) | (Err(error), Ok(winner)) => (winner, error),
            (Ok(_), Ok(_)) => panic!("only one simultaneous bind may succeed"),
            (Err(first), Err(second)) => {
                panic!("one simultaneous bind must succeed; got {first:?} and {second:?}")
            }
        };
        assert!(
            matches!(&error, crate::Error::Io(error) if error.kind() == std::io::ErrorKind::AddrInUse),
            "expected AddrInUse, got {error:?}"
        );

        let (shutdown, rx) = watch::channel(());
        let task = tokio::spawn(winner.run(rx));
        let client = tokio::time::timeout(
            Duration::from_secs(1),
            Instance::connect(format!("unix://{}", socket_path.display())),
        )
        .await
        .expect("the winning server must answer within a bound")
        .expect("the winning server must complete a protocol request");
        assert_eq!(client.id(), expected_id);

        drop(client);
        drop(shutdown);
        task.await.unwrap().unwrap();
        assert!(!socket_path.exists());
    }

    #[tokio::test]
    async fn test_existing_regular_file_is_refused_and_preserved() {
        let dir = private_tempdir();
        let socket_path = dir.path().join("test.sock");
        tokio::fs::write(&socket_path, b"keep me").await.unwrap();
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();

        assert!(ServiceServer::bind(instance, &socket_path).await.is_err());
        assert_eq!(tokio::fs::read(&socket_path).await.unwrap(), b"keep me");
    }

    #[tokio::test]
    async fn test_dropping_bound_server_cleans_owned_socket_only() {
        let dir = private_tempdir();
        let socket_path = dir.path().join("test.sock");
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();

        let server = ServiceServer::bind(instance, &socket_path).await.unwrap();
        tokio::fs::remove_file(&socket_path).await.unwrap();
        tokio::fs::write(&socket_path, b"replacement")
            .await
            .unwrap();
        drop(server);
        assert_eq!(tokio::fs::read(&socket_path).await.unwrap(), b"replacement");
    }

    #[tokio::test]
    async fn test_bind_failure_is_returned_before_server_is_ready() {
        let dir = private_tempdir();
        let parent = dir.path().join("not-a-directory");
        let socket_path = parent.join("test.sock");
        tokio::fs::write(&parent, "file").await.unwrap();
        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();

        assert!(ServiceServer::bind(instance, &socket_path).await.is_err());
        assert!(!socket_path.exists());
    }

    /// D8 regression: `require_existing` flips the create-flow passthrough
    /// to fail-closed. An absent target is waved through with `false` (the
    /// `Database::create` path) but denied with `true` (the
    /// `SetInstanceMetadata` admin gate), so an unreadable `_databases`
    /// can't become a fail-open hole.
    #[tokio::test]
    async fn test_gate_require_existing_fails_closed_on_absent_db() {
        use crate::auth::crypto::generate_keypair;

        let (instance, _admin) = Instance::create_backend(
            Box::new(InMemory::new()),
            crate::NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();
        let (_sk, pubkey) = generate_keypair();
        let absent = ID::from_bytes("no-such-tree");

        gate_tree_permission(
            &instance,
            &pubkey,
            &SigKey::default(),
            &absent,
            Permission::Admin(0),
            false,
        )
        .await
        .expect("create-flow passthrough must wave an absent tree through");

        let err = gate_tree_permission(
            &instance,
            &pubkey,
            &SigKey::default(),
            &absent,
            Permission::Admin(0),
            true,
        )
        .await
        .expect_err("require_existing must deny an absent tree");
        assert!(
            matches!(&err, crate::Error::Auth(b) if matches!(**b, AuthError::PermissionDenied { .. })),
            "expected PermissionDenied, got: {err:?}",
        );
    }
}
