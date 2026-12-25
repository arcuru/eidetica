//! Remote connection client for the Eidetica service.
//!
//! `RemoteConnection` connects to an Eidetica service server and forwards
//! storage operations as RPC calls. It backs the `RemoteBackend` implementation
//! of the `Backend` seam and is not itself a `BackendImpl`.
//!
//! Authentication uses the client-side-signing flow described in the Service
//! Architecture doc § Security Model: `RemoteConnection::trusted_login` drives
//! the daemon's `TrustedLoginAccount` / `TrustedLoginProve` challenge-response,
//! decrypts the user's root signing key in-process, and signs the challenge
//! locally. The daemon never sees the password or the plaintext signing key.
//! After login, subsequent backend operations travel inside the `Authenticated`
//! envelope and are dispatched against the user's identity; the daemon gates
//! each one per-tree against the target database's auth settings.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, Weak};

use futures_util::FutureExt;
use tokio::net::{
    UnixStream,
    unix::{OwnedReadHalf, OwnedWriteHalf},
};
#[cfg(test)]
use tokio::sync::mpsc;
use tokio::sync::{Mutex, oneshot, watch};
use uuid::Uuid;

use crate::account::types::AccountInfo;
use crate::auth::crypto::{PrivateKey, PublicKey};
use crate::auth::types::SigKey;
use crate::backend::{
    InstanceMetadata, RecordMutations, RecordPage, RecordRange, StoreStateRequest,
};
use crate::database::VerifiedStoreTip;
use crate::entry::{Entry, ID};
use crate::instance::{CallbackId, WeakInstance};
use crate::lease::{LeaseAcquireResponse, LeaseKey, LeaseStatus};
use crate::service::error::service_error_to_eidetica_error;
#[cfg(test)]
use crate::service::protocol::ServerFrame;
use crate::service::protocol::{
    AuthenticatedDbRequest, DatabaseOp, Handshake, HandshakeAck, IncomingServerFrame, MergeState,
    Notification, PROTOCOL_REVISION, PROTOCOL_VERSION, ReadScope, ServiceRequest, ServiceResponse,
    TicketBootstrapOutcome, TicketBootstrapRequest, TransactionContext, WireCrdtValue, read_frame,
    write_frame,
};
use crate::snapshot::Snapshot;

/// Grace period before sending cancellation for a dropped registration.
/// A replacement always has a distinct ID and its own ordered initial Snapshot.
const IDLE_GRACE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// How often the sweep task wakes up to check for expired `Idle`
/// entries. Half the grace window so an entry that becomes Idle right
/// after a sweep tick still gets unsubscribed within roughly one grace
/// window's worth of clock time.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Returns the idle grace window.
///
/// Production callers get [`IDLE_GRACE_WINDOW`]. Under the `testing`
/// feature, [`set_idle_grace_window_for_test`] can install an override
/// so the lazy-unsubscribe sweep path is exercisable without waiting
/// the full production grace window.
fn idle_grace_window() -> std::time::Duration {
    #[cfg(feature = "testing")]
    {
        if let Some(d) = TEST_IDLE_GRACE_WINDOW.get() {
            return *d;
        }
    }
    IDLE_GRACE_WINDOW
}

/// Returns the sweep interval.
///
/// Production callers get [`SWEEP_INTERVAL`]. Under the `testing`
/// feature, [`set_sweep_interval_for_test`] can install an override
/// so the sweep fires promptly in test suites.
fn sweep_interval() -> std::time::Duration {
    #[cfg(feature = "testing")]
    {
        if let Some(d) = TEST_SWEEP_INTERVAL.get() {
            return *d;
        }
    }
    SWEEP_INTERVAL
}

#[cfg(feature = "testing")]
static TEST_IDLE_GRACE_WINDOW: std::sync::OnceLock<std::time::Duration> =
    std::sync::OnceLock::new();

#[cfg(feature = "testing")]
static TEST_SWEEP_INTERVAL: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();

/// Override the idle grace window for tests.
///
/// Call once, before any connection that spawns the sweep task. The
/// value is process-global (a `OnceLock`); subsequent calls are
/// no-ops.
#[cfg(feature = "testing")]
pub fn set_idle_grace_window_for_test(d: std::time::Duration) {
    let _ = TEST_IDLE_GRACE_WINDOW.set(d);
}

/// Override the sweep interval for tests.
///
/// Call once, before any connection that spawns the sweep task. The
/// value is process-global (a `OnceLock`); subsequent calls are
/// no-ops.
#[cfg(feature = "testing")]
pub fn set_sweep_interval_for_test(d: std::time::Duration) {
    let _ = TEST_SWEEP_INTERVAL.set(d);
}

/// Per-connection session state, populated by `trusted_login` on success.
///
/// Holds the verified public key and this authentication's writer checkpoints.
/// The plaintext signing key is intentionally **not** stored here — it lives
/// in the caller's `AccountSession` or independently keyed database handle. The
/// daemon-side `ConnectionState::Authenticated` is what carries the
/// `login_id` (for chunk 6's cache scoping); the client doesn't need it.
#[derive(Clone, Debug)]
struct SessionState {
    session_pubkey: PublicKey,
    writer_cache: Arc<crate::transaction::WriterCache>,
}

/// A distinct wire registration. Cancellation is lazily sent by the sweep;
/// IDs are never reused, so an old unsubscribe cannot cancel a new watch.
struct RemoteSubscription {
    tree: ID,
    identity: SigKey,
    idle_since: Option<std::time::Instant>,
}

type Admission = tokio::sync::OwnedMutexGuard<()>;

struct ResponseWait {
    response: oneshot::Receiver<ServiceResponse>,
    acquisition: Option<Arc<PendingLeaseAcquire>>,
}

impl ResponseWait {
    async fn receive(self) -> crate::Result<ServiceResponse> {
        let response = self.response.await.map_err(|_| connection_aborted())?;
        if let Some(acquisition) = self.acquisition {
            acquisition.accepted.store(true, Ordering::Release);
        }
        Ok(response)
    }
}

// The reader and a cancelled explicit release race to own the single retry.
struct ReleaseRetry<'a> {
    conn: &'a RemoteConnection,
    key: &'a LeaseKey,
    grant: Uuid,
    claimed: Arc<AtomicBool>,
}

impl Drop for ReleaseRetry<'_> {
    fn drop(&mut self) {
        if !self.claimed.swap(true, Ordering::AcqRel) {
            self.conn
                .lease_cleanup(self.key.clone(), None, Some(self.grant));
        }
    }
}

struct PendingCleanup {
    root: ID,
    op: DatabaseOp,
    claimed: Option<Arc<AtomicBool>>,
}

struct PendingRequest {
    response: oneshot::Sender<ServiceResponse>,
    // A cancelled acquisition must not leave an unobservable grant behind.
    abandoned_grant: Option<Arc<PendingLeaseAcquire>>,
    registering_watch: Option<(LeaseKey, Uuid)>,
    cleanup: Option<PendingCleanup>,
}

// The request future and its pending FIFO slot each own this token. If the
// caller cancels either before OR after response delivery, the last token drop
// releases the grant. A received response disarms it in the caller's same poll.
struct PendingLeaseAcquire {
    connection: Weak<RemoteConnectionInner>,
    key: LeaseKey,
    grant: std::sync::Mutex<Option<Uuid>>,
    accepted: AtomicBool,
}

impl Drop for PendingLeaseAcquire {
    fn drop(&mut self) {
        if self.accepted.load(Ordering::Acquire) {
            return;
        }
        let Some(grant_id) = *self.grant.lock().unwrap_or_else(|p| p.into_inner()) else {
            return;
        };
        if let Some(inner) = self.connection.upgrade() {
            RemoteConnection {
                inner,
                _live: None,
                signer: None,
            }
            .lease_cleanup(self.key.clone(), None, Some(grant_id));
        }
    }
}

struct RemoteLeaseWatch {
    registered: bool,
    key: LeaseKey,
    tx: watch::Sender<Option<LeaseStatus>>,
}

fn reconcile_lease_status(tx: &watch::Sender<Option<LeaseStatus>>, status: LeaseStatus) {
    tx.send_if_modified(|current| {
        if current
            .as_ref()
            .is_some_and(|old| old.generation >= status.generation)
        {
            return false;
        }
        *current = Some(status);
        true
    });
}

/// Internal state for a remote connection, wrapped in Arc for Clone.
struct RemoteConnectionInner {
    #[cfg(feature = "testing")]
    requests_sent: std::sync::atomic::AtomicUsize,
    /// An owned duplicate of the socket, used only for synchronous shutdown.
    /// It closes both directions even while a frame write holds `writer`.
    shutdown_socket: std::os::unix::net::UnixStream,
    /// Owns the write half of the socket. `tokio::sync::Mutex` because
    /// `write_frame` is async. Background cleanup also holds this while
    /// draining earlier replies; ordinary callers hold it only for one frame;
    /// the await on the response itself happens *after* the lock is released
    /// so concurrent callers don't serialise on read-side latency.
    writer: Mutex<Option<OwnedWriteHalf>>,
    /// FIFO of awaiting response slots. `request()` pushes one before
    /// releasing the writer lock; the reader task pops the front on every
    /// `ServerFrame::Response` so request and response order line up. The
    /// VecDeque is guarded by a plain `std::sync::Mutex` — never held
    /// across an await — so it can't deadlock with the writer lock.
    pending: std::sync::Mutex<VecDeque<PendingRequest>>,
    drained: tokio::sync::Notify,
    runtime: tokio::runtime::Handle,
    /// Set once by [`RemoteConnection::attach_instance`] right after
    /// `Instance::connect` has finished building the Instance. The reader
    /// task reads (cheap clone of the inner `Weak`) on each
    /// [`Notification::DatabaseWrite`] to dispatch into the instance's
    /// callback registry. Stays `None` until attach; notifications can't
    /// arrive in that window because the client subscribes lazily on the
    /// first `Database::on_write` registration, which itself can't run
    /// until the Instance exists.
    weak_instance: std::sync::Mutex<Option<WeakInstance>>,
    /// Set on successful `trusted_login`; read by `backend_request` to populate
    /// the `Authenticated` envelope's identity field. `RwLock` because reads
    /// are far more frequent than the one-shot login write.
    ///
    /// Accessed poison-tolerantly via [`RemoteConnectionInner::session_read`]
    /// and [`RemoteConnectionInner::session_write`]: a panic in one task
    /// while holding the guard must not promote itself to a permanent connection
    /// outage. The worst observable case is a half-written session field, which
    /// the caller already treats as "unauthenticated" (`session_identity`
    /// returns `None` and the per-tree gate rejects the op).
    session: RwLock<Option<SessionState>>,
    /// Pubkeys this client has already proven possession of on this
    /// connection (via `SessionKeyChallenge`/`SessionKeyRegister`), plus the
    /// login pubkey added in `trusted_login`. Lets `register_session_key`
    /// short-circuit when the key has already been registered, avoiding
    /// per-request wire chatter for the common case where a single per-DB
    /// key is reused across many ops.
    registered_keys: Mutex<HashSet<PublicKey>>,
    #[cfg(test)]
    login_proof_checkpoints: std::sync::Mutex<Option<LoginProofCheckpoints>>,
    /// Keep compound possession proofs and database requests outside a racing
    /// login handshake, which replaces the server's connection keyset.
    authentication: Arc<Mutex<()>>,
    /// Serialize rejection with reader-observed login success, never with
    /// caller progress through a compound authentication exchange.
    deferred: std::sync::Mutex<Vec<(ID, DatabaseOp)>>,
    subscriptions: std::sync::Mutex<HashMap<CallbackId, RemoteSubscription>>,
    /// Set to `true` on retirement or when the reader task exits (EOF, error,
    /// or cancellation). Once set, [`RemoteConnection::request`]
    /// short-circuits with `ConnectionAborted` instead of pushing a fresh
    /// oneshot that would never be matched.
    ///
    /// Required because dropping the user-visible `RemoteConnection` does
    /// not tear down the inner Arc (the reader task holds its own clone);
    /// post-reader-exit calls would otherwise queue a sender into
    /// [`Self::pending`] and `await` indefinitely on a `recv()` that no
    /// one can fulfil. `pending` is cleared on reader exit, but a fresh
    /// request landing *after* the clear would push a new sender into
    /// the now-orphan queue.
    ///
    /// Teardown publishes this with `Release` ordering before draining
    /// `pending`. Requests check with `Acquire` both before locking the writer
    /// and after enqueueing, so a racing slot either joins the drain or fails
    /// the closed check instead of waiting for a response.
    closed: AtomicBool,
    lease_loss: watch::Sender<bool>,
    lease_watches: std::sync::Mutex<HashMap<Uuid, RemoteLeaseWatch>>,
    /// Reader task cancellation, used when the connection is retired.
    reader_abort: std::sync::Mutex<Option<tokio::task::AbortHandle>>,
}

impl RemoteConnectionInner {
    /// Acquire a read guard on `session`, tolerating poisoning.
    ///
    /// See the field-level doc on [`Self::session`] for the recovery rationale.
    fn session_read(&self) -> std::sync::RwLockReadGuard<'_, Option<SessionState>> {
        self.session
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Acquire a write guard on `session`, tolerating poisoning.
    fn session_write(&self) -> std::sync::RwLockWriteGuard<'_, Option<SessionState>> {
        self.session
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Acquire the pending-queue lock, tolerating poisoning.
    fn pending_lock(&self) -> std::sync::MutexGuard<'_, VecDeque<PendingRequest>> {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Mark this connection dead and drop all dependent state. Used on
    /// reader future drop and by the sweep when an
    /// `UnsubscribeWrites` times out (a daemon that can't ack a trivial
    /// hashmap removal in seconds is broken; tear down and let the
    /// caller reconnect).
    ///
    /// 1. Mark `closed` with `Release` ordering so future `request()`
    ///    calls short-circuit before pushing senders into an orphan
    ///    queue.
    /// 2. Shut down both socket directions without acquiring `writer`, waking
    ///    blocked frame writes even while user-facing clones remain alive.
    /// 3. Drain `pending` — every awaiting caller sees `RecvError`
    ///    and surfaces `ConnectionAborted`.
    /// 4. Cancel attached registrations and drop retained subscription state.
    /// 5. Abort the reader, including when a sweep retires the connection.
    fn mark_dead(&self) {
        self.closed.store(true, Ordering::Release);
        // Already-disconnected sockets may report NotConnected. The fence and
        // waiter cleanup still apply on every call, including repeated retirement.
        let _ = self.shutdown_socket.shutdown(std::net::Shutdown::Both);
        self.lease_loss.send_replace(true);
        self.lease_watches
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.pending_lock().clear();
        self.deferred
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.drained.notify_one();
        let subscriptions =
            std::mem::take(&mut *self.subscriptions.lock().unwrap_or_else(|p| p.into_inner()));
        let instance = self
            .weak_instance
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .and_then(|w| w.upgrade());
        if let Some(instance) = instance {
            for (id, sub) in subscriptions {
                instance.remove_write_callback(&sub.tree, id);
            }
        }
        if let Some(handle) = self
            .reader_abort
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
    }
}

/// A connection to a remote Eidetica service server over a Unix domain socket.
///
/// `RemoteConnection` backs the `RemoteBackend` implementation of the `Backend`
/// seam. It provides the storage operations as inherent methods, plus additional
/// coordination methods like `notify_entry_written`.
///
/// Cloning is cheap (Arc-backed).
///
/// **Teardown.** The reader task holds a strong `Arc<RemoteConnectionInner>`
/// and `inner` owns the socket's `WriteHalf`, so neither half of the split
/// stream can drop on its own: the reader parks in `read_frame` until the
/// daemon EOFs, and the daemon only EOFs once our socket closes. The
/// `live` token breaks that cycle — when the last user-facing handle drops
/// it calls `RemoteConnectionInner::mark_dead`, shutting down both socket
/// directions and aborting the reader. [`Self::retire`] performs the same
/// teardown without waiting for other handles or pending calls to drop.
/// The daemon sees EOF when it next reads and scrubs the connection's
/// subscriptions via its `ConnectionGuard`.
#[derive(Clone)]
pub struct RemoteConnection {
    inner: Arc<RemoteConnectionInner>,
    /// A keyed database handle retains only its own signer, never a login's
    /// entire bundle. It can renew possession after connection reauthentication.
    signer: Option<PrivateKey>,
    /// `Some` on every user-facing handle; `None` on internal handles
    /// minted from a task that must not keep the connection alive (the
    /// sweep). Cloning a user handle clones the token, so teardown fires
    /// only when the last one goes.
    _live: Option<Arc<ConnLiveness>>,
}

/// Independent teardown owners: the last user-facing handle and the reader
/// future each retire the connection on drop, regardless of the other.
struct ConnLiveness(Arc<RemoteConnectionInner>);

/// Keeps the database's signer available without extending socket lifetime.
#[derive(Clone, Debug)]
pub(crate) struct WeakRemoteConnection {
    live: Weak<ConnLiveness>,
    signer: Option<PrivateKey>,
}

impl WeakRemoteConnection {
    pub(crate) fn upgrade(&self) -> crate::Result<RemoteConnection> {
        let live = self.live.upgrade().ok_or_else(connection_aborted)?;
        Ok(RemoteConnection {
            inner: live.0.clone(),
            signer: self.signer.clone(),
            _live: Some(live),
        })
    }
}

/// The caller can disappear while the runtime is driving its write. Serialize
/// cancellation with starting the frame and completing it under the writer lock.
#[derive(Default)]
enum Submission {
    #[default]
    Queued,
    Writing,
    Finished,
}

struct CancelSubmission<'a> {
    inner: &'a RemoteConnectionInner,
    state: Arc<std::sync::Mutex<Submission>>,
}

impl Drop for CancelSubmission<'_> {
    fn drop(&mut self) {
        let previous = std::mem::replace(&mut *self.state.lock().unwrap(), Submission::Finished);
        if matches!(previous, Submission::Writing) {
            self.inner.mark_dead();
        }
    }
}

/// An interrupted frame cannot share its connection with another request.
/// Dropping an owned write half shuts down the socket's write side immediately.
struct FrameWriteGuard<'a> {
    inner: &'a RemoteConnectionInner,
    writer: &'a mut Option<OwnedWriteHalf>,
    complete: bool,
}

impl Drop for FrameWriteGuard<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.writer.take();
            self.inner.mark_dead();
        }
    }
}

#[cfg(test)]
struct LoginProofCheckpoints {
    ready: oneshot::Sender<std::time::Instant>,
    accepted: oneshot::Sender<std::time::Instant>,
}

/// A submitted login proof can replace the server session before the client
/// observes success. If completion is ambiguous, disconnect owns cleanup.
struct LoginProofGuard<'a> {
    inner: &'a RemoteConnectionInner,
    complete: bool,
}

impl Drop for LoginProofGuard<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.inner.mark_dead();
        }
    }
}

impl Drop for ConnLiveness {
    fn drop(&mut self) {
        self.0.mark_dead();
    }
}

impl std::fmt::Debug for RemoteConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteConnection").finish_non_exhaustive()
    }
}

impl RemoteConnection {
    /// Number of complete request frames written by this connection and its clones.
    #[cfg(feature = "testing")]
    pub fn requests_sent(&self) -> usize {
        self.inner.requests_sent.load(Ordering::Relaxed)
    }

    /// Connect to a service server at the given socket path.
    ///
    /// Performs the protocol handshake, then spawns a background reader
    /// task that demuxes [`ServerFrame`](crate::service::protocol::ServerFrame)s:
    /// `Response` frames pop the next pending oneshot in FIFO order,
    /// `Notification` frames dispatch into
    /// the attached `Instance`'s callback registry (after
    /// [`Self::attach_instance`] has been called).
    pub async fn connect(path: impl AsRef<Path>) -> crate::Result<Self> {
        let stream = UnixStream::connect(path.as_ref()).await?;
        let shutdown_socket = stream.into_std()?;
        let stream = UnixStream::from_std(shutdown_socket.try_clone()?)?;
        let (mut reader, mut writer) = stream.into_split();

        // Send handshake
        let handshake = Handshake {
            protocol_version: PROTOCOL_VERSION,
            protocol_revision: crate::service::protocol::PROTOCOL_REVISION,
        };
        write_frame(&mut writer, &handshake).await?;

        // Read ack
        let ack: HandshakeAck = read_frame(&mut reader).await?.ok_or_else(|| {
            crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "Server closed connection during handshake",
            ))
        })?;

        if ack.protocol_version != PROTOCOL_VERSION || ack.protocol_revision != PROTOCOL_REVISION {
            return Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "Protocol version mismatch: client={}.{}, server={}.{}",
                    PROTOCOL_VERSION,
                    PROTOCOL_REVISION,
                    ack.protocol_version,
                    ack.protocol_revision
                ),
            )));
        }

        let inner = Arc::new(RemoteConnectionInner {
            drained: tokio::sync::Notify::new(),
            runtime: tokio::runtime::Handle::current(),
            #[cfg(feature = "testing")]
            requests_sent: Default::default(),
            shutdown_socket,
            writer: Mutex::new(Some(writer)),
            pending: std::sync::Mutex::new(VecDeque::new()),
            weak_instance: std::sync::Mutex::new(None),
            session: RwLock::new(None),
            registered_keys: Mutex::new(HashSet::new()),
            #[cfg(test)]
            login_proof_checkpoints: std::sync::Mutex::new(None),
            authentication: Arc::default(),
            deferred: Default::default(),
            subscriptions: std::sync::Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            lease_loss: watch::channel(false).0,
            lease_watches: std::sync::Mutex::new(HashMap::new()),
            reader_abort: std::sync::Mutex::new(None),
        });

        let reader_handle = tokio::spawn(run_reader_task(reader, ConnLiveness(inner.clone())));
        *inner.reader_abort.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(reader_handle.abort_handle());

        // Spawn the lazy-unsubscribe sweep. It holds a `Weak<inner>` so
        // it doesn't extend `inner`'s lifetime; exits when `weak.upgrade()`
        // returns `None` (the connection is being torn down).
        let weak_for_sweep = Arc::downgrade(&inner);
        tokio::spawn(run_sweep_task(weak_for_sweep));

        let _live = Some(Arc::new(ConnLiveness(inner.clone())));
        Ok(Self {
            inner,
            _live,
            signer: None,
        })
    }

    pub(crate) fn with_signer(mut self, signer: PrivateKey) -> Self {
        self.signer = Some(signer);
        self
    }

    pub(crate) fn downgrade(&self) -> WeakRemoteConnection {
        WeakRemoteConnection {
            live: self._live.as_ref().map(Arc::downgrade).unwrap_or_default(),
            signer: self.signer.clone(),
        }
    }

    /// Permanently retire this connection and every clone of it.
    ///
    /// Shuts down both socket directions, fences new requests and releases
    /// pending response waiters. Blocked frame writes wake with native I/O
    /// errors; queued requests fail instead of writing to the retired stream.
    /// This is synchronous and idempotent: it does not acquire the async writer
    /// mutex, send an RPC, wait for a response or require other handles to drop.
    ///
    /// Retirement is not rollback or proof that a started write did not commit.
    /// A response already delivered before retirement may still succeed. Keep
    /// ownership of started operations and await their results; reconcile any
    /// uncertain outcome before retrying. Nothing is automatically replayed.
    /// Already-running callbacks and server-side operations are not joined or
    /// cancelled by this method.
    ///
    /// To reconnect, construct a fresh [`RemoteConnection::connect`] or
    /// [`crate::Instance::connect`] and authenticate again. Existing Instances,
    /// Databases and clones remain attached to this retired connection.
    pub fn retire(&self) {
        self.inner.mark_dead();
    }

    /// Whether this connection has observed a transport failure or been retired.
    /// A false result is not a liveness probe; a subsequent operation may fail.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Attach an `Instance` to this connection so the reader task can
    /// dispatch incoming [`Notification::DatabaseWrite`]s into the
    /// instance's callback registry. Called exactly once by
    /// `Instance::connect` after the Instance has been constructed.
    /// Subsequent calls overwrite the previous reference, but no caller
    /// does that today.
    pub(crate) fn attach_instance(&self, weak: WeakInstance) {
        *self
            .inner
            .weak_instance
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(weak);
    }

    /// Send a request and await its response.
    ///
    /// Take the writer lock; push a oneshot into the pending FIFO; write
    /// the frame; release the lock; await the oneshot. Pushing the
    /// oneshot *while still holding the writer lock* guarantees the FIFO
    /// order in `pending` lines up with the on-wire order so the reader
    /// task pairs each `ServerFrame::Response` with the right caller.
    /// Concurrent `request()` calls do not serialise on the response
    /// wait — only on the (cheap) frame write.
    ///
    /// Check `closed` before locking, under the lock, and after enqueueing.
    /// An interrupted or failed write shuts down the write half and clears all
    /// pending responses. Dropping only the response wait leaves its FIFO slot
    /// for the reader to consume, so subsequent responses keep their association.
    async fn request(&self, req: ServiceRequest) -> crate::Result<ServiceResponse> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(connection_aborted());
        }
        self.submit(req, None, None).await
    }

    async fn submit(
        &self,
        req: ServiceRequest,
        admission: Option<Admission>,
        retry: Option<Arc<AtomicBool>>,
    ) -> crate::Result<ServiceResponse> {
        let conn = Self {
            inner: self.inner.clone(),
            _live: None,
            signer: None,
        };
        let state = Arc::<std::sync::Mutex<Submission>>::default();
        let cancel = CancelSubmission {
            inner: &self.inner,
            state: state.clone(),
        };
        // Poll once inline to preserve writer queue order and avoid a task for
        // ready writes. Hand off the same future on either lock or socket Pending:
        // neither a mutex reservation nor a partial frame may depend on repolling.
        let mut write = Box::pin(async move {
            let writer = conn.inner.writer.lock().await;
            conn.write_locked(req, writer, admission, retry, Some(&state))
                .await
        });
        let wait = match write.as_mut().now_or_never() {
            Some(result) => result?,
            None => {
                let (mut tx, rx) = oneshot::channel();
                self.inner.runtime.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = tx.closed() => (),
                        result = write => { let _ = tx.send(result); }
                    }
                });
                rx.await.map_err(|_| connection_aborted())??
            }
        };
        drop(cancel);
        wait.receive().await
    }

    // The daemon dispatches serially. Even a cancelled caller leaves a FIFO
    // slot until its response arrives. Reserve the next write while draining
    // those slots, then bound both the cleanup frame write and its response.
    async fn timed_cleanup(
        &self,
        req: ServiceRequest,
        budget: std::time::Duration,
    ) -> Result<crate::Result<ServiceResponse>, tokio::time::error::Elapsed> {
        let writer = self.inner.writer.lock().await;
        while !self.inner.pending_lock().is_empty() {
            self.inner.drained.notified().await;
        }
        tokio::time::timeout(budget, async {
            self.write_locked(req, writer, None, None, None)
                .await?
                .receive()
                .await
        })
        .await
    }

    #[cfg(test)]
    pub(super) async fn wait_for_written_requests(&self, count: usize) {
        while self.inner.pending_lock().len() < count {
            tokio::task::yield_now().await;
        }
        // A pending slot precedes the write; the writer unlocks after it.
        let _writer = self.inner.writer.lock().await;
    }

    async fn write_locked(
        &self,
        req: ServiceRequest,
        mut writer: tokio::sync::MutexGuard<'_, Option<OwnedWriteHalf>>,
        admission: Option<Admission>,
        retry: Option<Arc<AtomicBool>>,
        submission: Option<&std::sync::Mutex<Submission>>,
    ) -> crate::Result<ResponseWait> {
        let cleanup = match &req {
            ServiceRequest::AuthenticatedDb(request)
                if matches!(
                    request.op,
                    DatabaseOp::ReleaseLease { .. } | DatabaseOp::UnwatchLease { .. }
                ) =>
            {
                Some(PendingCleanup {
                    root: request.root_id.clone(),
                    op: request.op.clone(),
                    claimed: retry,
                })
            }
            _ => None,
        };
        let registering_watch = match &req {
            ServiceRequest::AuthenticatedDb(request) => match &request.op {
                DatabaseOp::WatchLease { name, watch_id } => Some((
                    LeaseKey {
                        root: request.root_id.clone(),
                        name: name.clone(),
                    },
                    *watch_id,
                )),
                _ => None,
            },
            _ => None,
        };
        let abandoned_grant = match &req {
            ServiceRequest::AuthenticatedDb(request) => match &request.op {
                DatabaseOp::TryAcquireLease { name } => Some(Arc::new(PendingLeaseAcquire {
                    connection: Arc::downgrade(&self.inner),
                    key: LeaseKey {
                        root: request.root_id.clone(),
                        name: name.clone(),
                    },
                    grant: std::sync::Mutex::new(None),
                    accepted: AtomicBool::new(false),
                })),
                _ => None,
            },
            _ => None,
        };
        let (tx, rx) = oneshot::channel::<ServiceResponse>();
        {
            // Re-check under the writer lock to close the race where the
            // reader exits and clears `pending` between our pre-check and
            // this point. If we observe `closed` now, drop our oneshot on
            // the floor without pushing — no reader means no response.
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(connection_aborted());
            }
            if let Some(state) = submission {
                let mut state = state.lock().unwrap();
                if matches!(*state, Submission::Finished) {
                    return Err(connection_aborted());
                }
                *state = Submission::Writing;
            }
            // Cancellation/error while writing retires the whole connection:
            // a partial frame cannot be completed by a subsequent request.
            let mut frame = FrameWriteGuard {
                inner: &self.inner,
                writer: &mut writer,
                complete: false,
            };
            self.inner.pending_lock().push_back(PendingRequest {
                response: tx,
                abandoned_grant: abandoned_grant.clone(),
                registering_watch,
                cleanup,
            });
            // Reader teardown publishes closed before draining pending. The
            // slot must exist before this last check or it can miss the drain.
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(connection_aborted());
            }
            write_frame(frame.writer.as_mut().ok_or_else(connection_aborted)?, &req).await?;
            #[cfg(feature = "testing")]
            self.inner.requests_sent.fetch_add(1, Ordering::Relaxed);
            if let Some(state) = submission {
                let mut state = state.lock().unwrap();
                if matches!(*state, Submission::Finished) {
                    // Cancellation won. Retire before unlocking the writer.
                    return Err(connection_aborted());
                }
                *state = Submission::Finished;
            }
            frame.complete = true;
        }
        drop(writer);
        // Dispatch is FIFO. A later login cannot overtake this frame, and
        // cleanup must not need this caller to poll its response.
        drop(admission);
        Ok(ResponseWait {
            response: rx,
            acquisition: abandoned_grant,
        })
    }

    /// Send a request and convert error responses to `crate::Error`.
    pub(crate) async fn request_ok(&self, req: ServiceRequest) -> crate::Result<ServiceResponse> {
        Self::response_ok(self.request(req).await?)
    }

    fn response_ok(resp: ServiceResponse) -> crate::Result<ServiceResponse> {
        match resp {
            ServiceResponse::Error(e) => Err(service_error_to_eidetica_error(e)),
            ServiceResponse::Unsupported => Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "service operation is not supported by the peer",
            ))),
            other => Ok(other),
        }
    }

    /// Wrap a `DatabaseOp` in the `AuthenticatedDb` envelope and send it.
    ///
    /// Resolve an unbound identity while holding the authentication lock so
    /// it cannot become stale while waiting for a concurrent login.
    async fn db_request(
        &self,
        root_id: ID,
        identity: impl Into<Option<SigKey>>,
        op: DatabaseOp,
    ) -> crate::Result<ServiceResponse> {
        let admission = self.inner.authentication.clone().lock_owned().await;
        if let Some(signer) = &self.signer {
            self.register_session_key_locked(signer).await?;
        }
        let identity = identity
            .into()
            .or_else(|| self.session_identity())
            .unwrap_or_default();
        let request = Self::authenticated_db_request(root_id, identity, op);
        Self::response_ok(self.submit(request, Some(admission), None).await?)
    }

    fn authenticated_db_request(root_id: ID, identity: SigKey, op: DatabaseOp) -> ServiceRequest {
        ServiceRequest::AuthenticatedDb(Box::new(AuthenticatedDbRequest {
            root_id,
            identity,
            op,
        }))
    }

    pub(crate) fn lease_loss_receiver(&self) -> watch::Receiver<bool> {
        self.inner.lease_loss.subscribe()
    }

    pub(crate) async fn lease_status(
        &self,
        key: &LeaseKey,
        identity: Option<SigKey>,
    ) -> crate::Result<LeaseStatus> {
        match self
            .db_request(
                key.root.clone(),
                identity,
                DatabaseOp::LeaseStatus {
                    name: key.name.clone(),
                },
            )
            .await?
        {
            ServiceResponse::LeaseStatus(status) => Ok(status),
            other => Err(unexpected_response("LeaseStatus", &other)),
        }
    }

    pub(crate) async fn lease_acquire(
        &self,
        key: &LeaseKey,
        identity: Option<SigKey>,
    ) -> crate::Result<LeaseAcquireResponse> {
        match self
            .db_request(
                key.root.clone(),
                identity,
                DatabaseOp::TryAcquireLease {
                    name: key.name.clone(),
                },
            )
            .await?
        {
            ServiceResponse::LeaseAcquired(result) => Ok(result),
            other => Err(unexpected_response("LeaseAcquired", &other)),
        }
    }

    pub(crate) async fn lease_release(&self, key: &LeaseKey, grant_id: Uuid) -> crate::Result<()> {
        let retry = ReleaseRetry {
            conn: self,
            key,
            grant: grant_id,
            claimed: Arc::default(),
        };
        // No hint: use the authenticated session at dispatch, even if a
        // concurrent proof has replaced the client's cached identity.
        let request = Self::authenticated_db_request(
            key.root.clone(),
            SigKey::default(),
            DatabaseOp::ReleaseLease {
                name: key.name.clone(),
                grant_id,
            },
        );
        let response = self
            .submit(request, None, Some(retry.claimed.clone()))
            .await?;
        Self::expect_ok(Self::response_ok(response)?)?;
        retry.claimed.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) async fn lease_watch(
        &self,
        key: &LeaseKey,
        identity: Option<SigKey>,
        id: Uuid,
        tx: watch::Sender<Option<LeaseStatus>>,
    ) -> crate::Result<()> {
        self.inner
            .lease_watches
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                id,
                RemoteLeaseWatch {
                    registered: false,
                    key: key.clone(),
                    tx,
                },
            );
        let response = self
            .db_request(
                key.root.clone(),
                identity,
                DatabaseOp::WatchLease {
                    name: key.name.clone(),
                    watch_id: id,
                },
            )
            .await
            .inspect_err(|_| {
                // A rejected registration needs no unwatch. In particular, do
                // not accumulate deferred cleanups for unauthenticated reads.
                // On cancellation the reader handles a late success.
                self.inner
                    .lease_watches
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&id);
            })?;
        let ServiceResponse::LeaseStatus(status) = response else {
            return Err(unexpected_response("LeaseStatus", &response));
        };
        let watches = self
            .inner
            .lease_watches
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(watcher) = watches.get(&id) else {
            return Err(connection_aborted());
        };
        // A newer notification can arrive before this response. Never overwrite it.
        reconcile_lease_status(&watcher.tx, status);
        Ok(())
    }

    pub(crate) fn lease_cleanup_on_drop(
        &self,
        key: LeaseKey,
        watch_id: Option<Uuid>,
        grant_id: Option<Uuid>,
    ) -> Box<dyn Fn() + Send + Sync> {
        let weak = Arc::downgrade(&self.inner);
        Box::new(move || {
            if let Some(inner) = weak.upgrade() {
                RemoteConnection {
                    inner,
                    _live: None,
                    signer: None,
                }
                .lease_cleanup(key.clone(), watch_id, grant_id);
            }
        })
    }

    /// Local removal is synchronous; wire cleanup is bounded and best-effort.
    /// Internal handles do not keep the user connection alive.
    pub(crate) fn lease_cleanup(
        &self,
        key: LeaseKey,
        watch_id: Option<Uuid>,
        grant_id: Option<Uuid>,
    ) {
        let op = if let Some(id) = watch_id {
            if self
                .inner
                .lease_watches
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id)
                .is_none_or(|watch| !watch.registered)
            {
                return;
            }
            DatabaseOp::UnwatchLease {
                name: key.name,
                watch_id: id,
            }
        } else if let Some(id) = grant_id {
            DatabaseOp::ReleaseLease {
                name: key.name,
                grant_id: id,
            }
        } else {
            return;
        };
        self.spawn_lease_cleanup(key.root, op, UNSUBSCRIBE_RTT_TIMEOUT);
    }

    fn spawn_lease_cleanup(&self, root: ID, op: DatabaseOp, budget: std::time::Duration) {
        let conn = Self {
            inner: self.inner.clone(),
            _live: None,
            signer: None,
        };
        self.inner.runtime.spawn(async move {
            if conn.inner.closed.load(Ordering::Acquire) {
                return;
            }
            let request = Self::authenticated_db_request(root, SigKey::default(), op);
            match conn.timed_cleanup(request, budget).await {
                Ok(Ok(ServiceResponse::Ok)) => {}
                Ok(Ok(ServiceResponse::Error(e)))
                    if e.module == "auth" && e.kind == "InvalidAuthConfiguration" =>
                {
                    // The reader queued this before delivering the rejection.
                }
                Ok(Ok(ServiceResponse::Error(e)))
                    if e.module == "auth" && e.kind == "PermissionDenied" =>
                {
                    // This connection no longer owns that ID (e.g. a cancelled
                    // release succeeded). Never disturb a successor.
                }
                _ => conn.inner.mark_dead(), // ConnectionGuard is the fallback.
            }
        });
    }

    fn defer_cleanup(&self, cleanup: PendingCleanup) {
        let mut deferred = self
            .inner
            .deferred
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !self.is_closed()
            && !cleanup
                .claimed
                .is_some_and(|flag| flag.swap(true, Ordering::AcqRel))
        {
            deferred.push((cleanup.root, cleanup.op));
        }
    }

    fn replay_cleanup(&self) {
        let requests = {
            let mut deferred = self
                .inner
                .deferred
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *deferred)
        };
        for (root, op) in requests {
            self.spawn_lease_cleanup(root, op, UNSUBSCRIBE_RTT_TIMEOUT);
        }
    }

    /// Prove a caller-owned signer, with no daemon credential-store dependency.
    pub(crate) async fn authenticate_signer(&self, signer: &PrivateKey) -> crate::Result<()> {
        let _admission = self.inner.authentication.lock().await;
        self.inner.registered_keys.lock().await.clear();
        let response = self
            .request_ok(ServiceRequest::SignerChallenge {
                pubkey: signer.public_key(),
            })
            .await?;
        let challenge = match response {
            ServiceResponse::SignerChallenge { challenge } => challenge,
            other => return Err(unexpected_response("SignerChallenge", &other)),
        };
        let signature = signer.try_sign(&challenge)?;
        self.complete_login_proof(signature, signer.public_key())
            .await
    }

    async fn complete_login_proof(
        &self,
        signature: Vec<u8>,
        pubkey: PublicKey,
    ) -> crate::Result<()> {
        #[cfg(test)]
        let accepted = self
            .inner
            .login_proof_checkpoints
            .lock()
            .unwrap()
            .take()
            .map(|checkpoints| {
                let _ = checkpoints.ready.send(std::time::Instant::now());
                checkpoints.accepted
            });
        let mut proof = LoginProofGuard {
            inner: &self.inner,
            complete: false,
        };
        let response = self
            .request(ServiceRequest::TrustedLoginProve { signature })
            .await?;
        match response {
            ServiceResponse::TrustedLoginOk => {
                #[cfg(test)]
                if let Some(accepted) = accepted {
                    // The fixture holds the lock across this poll, so the keyset
                    // update below will park with the proof guard still armed.
                    assert!(self.inner.registered_keys.try_lock().is_err());
                    let _ = accepted.send(std::time::Instant::now());
                }
                self.record_authenticated_key(pubkey).await;
                proof.complete = true;
                Ok(())
            }
            ServiceResponse::Error(_) | ServiceResponse::Unsupported => {
                // The peer definitively rejected the proof. Keep the socket
                // available for a retry, with cleanup still deferred.
                proof.complete = true;
                Self::response_ok(response).map(|_| ())
            }
            other => Err(unexpected_response("TrustedLoginOk", &other)),
        }
    }

    async fn record_authenticated_key(&self, pubkey: PublicKey) {
        *self.inner.session_write() = Some(SessionState {
            session_pubkey: pubkey.clone(),
            writer_cache: Arc::default(),
        });
        // Reauthentication replaces the server keyset. Mirror it exactly;
        // retaining this cache would skip required possession proofs on reopen.
        let mut keys = self.inner.registered_keys.lock().await;
        keys.clear();
        keys.insert(pubkey);
    }

    pub(crate) async fn register_local_account(
        &self,
        login_id: &str,
        info: &AccountInfo,
    ) -> crate::Result<()> {
        match self
            .request_ok(ServiceRequest::RegisterLocalAccount {
                login_id: login_id.to_owned(),
                account_info: Box::new(info.clone()),
            })
            .await?
        {
            ServiceResponse::Ok => Ok(()),
            other => Err(unexpected_response("Ok", &other)),
        }
    }
    pub(crate) async fn list_local_accounts(&self) -> crate::Result<Vec<String>> {
        match self.request_ok(ServiceRequest::ListLocalAccounts).await? {
            ServiceResponse::LocalAccounts(names) => Ok(names),
            other => Err(unexpected_response("LocalAccounts", &other)),
        }
    }

    pub(crate) async fn local_account_state(
        &self,
        login_id: &str,
    ) -> crate::Result<Option<Vec<u8>>> {
        match self
            .request_ok(ServiceRequest::LocalAccountState {
                login_id: login_id.to_owned(),
            })
            .await?
        {
            ServiceResponse::LocalAccountState(bytes) => Ok(bytes),
            other => Err(unexpected_response("LocalAccountState", &other)),
        }
    }

    pub(crate) async fn exchange_local_account_state(
        &self,
        login_id: &str,
        expected: Option<&[u8]>,
        value: &[u8],
    ) -> crate::Result<bool> {
        match self
            .request_ok(ServiceRequest::ExchangeLocalAccountState {
                login_id: login_id.to_owned(),
                expected: expected.map(<[u8]>::to_vec),
                value: value.to_vec(),
            })
            .await?
        {
            ServiceResponse::LocalAccountStateExchanged(changed) => Ok(changed),
            other => Err(unexpected_response("LocalAccountStateExchanged", &other)),
        }
    }

    /// Authenticate this connection as `username` by completing the
    /// `TrustedLogin*` handshake against the daemon.
    ///
    /// Flow: send `TrustedLoginAccount` → receive challenge + the user's full
    /// `AccountInfo` (encrypted credentials, user-database id, status) → derive
    /// the password-encryption key locally (Argon2id) and decrypt the root
    /// signing key in-process (including for empty passwords) → sign
    /// the challenge → send `TrustedLoginProve` → expect `TrustedLoginOk`.
    ///
    /// The daemon never receives the password or plaintext signing key in this handshake; the
    /// trust model for shipping the encrypted blob over the socket is captured
    /// in the Service Architecture doc § Trusted login threat model.
    ///
    /// On success the connection's server-side state is `Authenticated`. The
    /// caller receives the record and its unlocked credential owner so it can
    /// build the `AccountSession` without a second login-directory lookup —
    /// reads through the wire always travel as the authenticated user, which
    /// with the per-tree gate means a fresh user without permissions on
    /// `_users` would not be able to re-fetch it.
    pub(crate) async fn trusted_login(
        &self,
        username: &str,
        password: &str,
    ) -> crate::Result<(String, AccountInfo, crate::account::UnlockedCredentials)> {
        let _admission = self.inner.authentication.lock().await;
        // A failed/abandoned attempt also invalidates the server keyset.
        self.inner.registered_keys.lock().await.clear();
        // Step 1: name the user, receive challenge + user record.
        let resp = self
            .request_ok(ServiceRequest::TrustedLoginAccount {
                username: username.to_string(),
            })
            .await?;
        let (challenge, login_id, account_info) = match resp {
            ServiceResponse::TrustedLoginChallenge {
                challenge,
                login_id,
                account_info,
            } => (challenge, login_id, account_info),
            other => return Err(unexpected_response("TrustedLoginChallenge", &other)),
        };

        // Unlock the authenticated Account locator and all supplied keys locally.
        let credentials = &account_info.credentials;
        let unlocked = credentials.unlock(&account_info.account_id, password)?;
        let signing_key = unlocked.signer(&credentials.root_key_id)?;

        // Step 3: sign the challenge and send the proof.
        let signature = signing_key.try_sign(&challenge)?;
        self.complete_login_proof(signature, credentials.root_key_id.clone())
            .await?;
        Ok((login_id, account_info, unlocked))
    }

    /// Prove possession of `signing_key` and add its public key to the
    /// connection's session keyset.
    ///
    /// Used by every `Database` handle whose `RemoteBackend` carries a
    /// per-database identity (e.g. `Database::create` on a connected
    /// instance, or `user.open_database_with_key` over the wire): the daemon
    /// gates reads against the *acting* pubkey from the identity hint, and
    /// the acting pubkey must be in the keyset, so we register the per-DB
    /// key before the first read.
    ///
    /// Idempotent and cheap on repeated calls: a successful registration
    /// caches the pubkey in `registered_keys`, and a follow-up call with the
    /// same key returns `Ok(())` without touching the wire. The login pubkey
    /// is seeded into the cache by `trusted_login`.
    ///
    /// Cryptographically a two-step proof of possession:
    /// 1. `SessionKeyChallenge { pubkey }` → server returns a single-use,
    ///    pubkey-bound random challenge.
    /// 2. Client signs the challenge with `signing_key`; `SessionKeyRegister
    ///    { pubkey, signature }` → server verifies and inserts the pubkey
    ///    into its `session_keyset`.
    pub(crate) async fn register_session_key(&self, signing_key: &PrivateKey) -> crate::Result<()> {
        let _guard = self.inner.authentication.lock().await;
        self.register_session_key_locked(signing_key).await
    }

    async fn register_session_key_locked(&self, signing_key: &PrivateKey) -> crate::Result<()> {
        let pubkey = signing_key.public_key();
        {
            let cache = self.inner.registered_keys.lock().await;
            if cache.contains(&pubkey) {
                return Ok(());
            }
        }
        // Step 1: ask for a challenge bound to this pubkey.
        let resp = self
            .request_ok(ServiceRequest::SessionKeyChallenge {
                pubkey: pubkey.clone(),
            })
            .await?;
        let challenge = match resp {
            ServiceResponse::SessionKeyChallenge { challenge } => challenge,
            other => return Err(unexpected_response("SessionKeyChallenge", &other)),
        };
        // Step 2: sign and submit. The daemon verifies and joins the pubkey
        // into the connection's keyset on Ok.
        let signature = signing_key.try_sign(&challenge)?;
        let resp = self
            .request_ok(ServiceRequest::SessionKeyRegister {
                pubkey: pubkey.clone(),
                signature,
            })
            .await?;
        Self::expect_ok(resp)?;
        self.inner.registered_keys.lock().await.insert(pubkey);
        Ok(())
    }

    pub(crate) async fn database_ticket(
        &self,
        tree_id: &ID,
        identity: SigKey,
    ) -> crate::Result<crate::sync::DatabaseTicket> {
        let response = self
            .db_request(tree_id.clone(), identity, DatabaseOp::CreateTicket)
            .await?;
        match response {
            ServiceResponse::DatabaseTicket(ticket) => Ok(ticket),
            other => Err(unexpected_response("DatabaseTicket", &other)),
        }
    }

    pub(crate) async fn passive_read(
        &self,
        ticket: &crate::sync::DatabaseTicket,
        peer: &PublicKey,
        agent: &ID,
        key: &PrivateKey,
        instance: &crate::Instance,
    ) -> crate::Result<crate::Snapshot> {
        use crate::{service::protocol::PassiveReadRequest, sync::protocol::SyncRequestAuth};

        self.register_session_key(key).await?;
        let response = self
            .request_ok(ServiceRequest::PassiveReadPrepare {
                ticket: Box::new(ticket.clone()),
                peer: peer.clone(),
                agent: agent.clone(),
                key: key.public_key(),
            })
            .await?;
        let ServiceResponse::PassiveReadRoute { address, tips } = response else {
            return Err(unexpected_response("PassiveReadRoute", &response));
        };
        let auth = SyncRequestAuth::try_sign_passive(
            key,
            peer,
            ticket.database_id(),
            agent,
            &tips,
            instance.clock().now_millis(),
        )?;
        let request = PassiveReadRequest {
            database_id: ticket.database_id().clone(),
            agent: agent.clone(),
            peer: peer.clone(),
            address,
            tips,
            auth,
        };
        match self
            .request_ok(ServiceRequest::PassiveRead(Box::new(request)))
            .await?
        {
            ServiceResponse::PassiveReadSnapshot(snapshot) if !snapshot.is_empty() => Ok(snapshot),
            other => Err(unexpected_response("PassiveReadSnapshot", &other)),
        }
    }

    /// Join a database from `ticket` through the daemon's sync engine.
    ///
    /// The daemon picks the route and sends the request; `signing_key` stays
    /// in this process and signs only the peer-bound request proof. The key is
    /// first registered in the connection's session keyset, which the daemon
    /// requires before acting for it. `now_millis` is the proof timestamp.
    ///
    /// Pending and rejected requests return the same
    /// [`SyncError::BootstrapPending`](crate::sync::SyncError::BootstrapPending)
    /// and [`SyncError::BootstrapRejected`](crate::sync::SyncError::BootstrapRejected)
    /// an embedded [`Sync`](crate::sync::Sync) would.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn bootstrap_ticket(
        &self,
        ticket: &crate::sync::DatabaseTicket,
        signing_key: &PrivateKey,
        requesting_key_name: &str,
        requested_permission: crate::auth::Permission,
        metadata: Option<crate::crdt::Doc>,
        now_millis: u64,
        require_direct_key: bool,
    ) -> crate::Result<()> {
        use crate::sync::{SyncError, protocol::SyncRequestAuth};

        self.register_session_key(signing_key).await?;
        let response = self
            .request_ok(ServiceRequest::TicketBootstrapPrepare {
                ticket: ticket.clone(),
            })
            .await?;
        let (address, peer, tips) = match response {
            ServiceResponse::TicketBootstrapRoute {
                address,
                peer,
                tips,
            } => (address, peer, tips),
            other => return Err(unexpected_response("TicketBootstrapRoute", &other)),
        };
        let auth = SyncRequestAuth::try_sign_access(
            signing_key,
            &peer,
            ticket.database_id(),
            &tips,
            now_millis,
            require_direct_key.then_some(requested_permission),
        )?;
        let request = Box::new(TicketBootstrapRequest {
            database_id: ticket.database_id().clone(),
            address,
            peer,
            tips,
            requesting_key_name: requesting_key_name.to_owned(),
            requested_permission,
            metadata,
            auth,
        });
        let response = self
            .request_ok(ServiceRequest::TicketBootstrap(request))
            .await?;
        match response {
            ServiceResponse::TicketBootstrapOutcome(outcome) => match outcome {
                TicketBootstrapOutcome::Complete => Ok(()),
                TicketBootstrapOutcome::Pending {
                    request_id,
                    message,
                } => Err(SyncError::BootstrapPending {
                    request_id,
                    message,
                }
                .into()),
                TicketBootstrapOutcome::Rejected {
                    request_id,
                    message,
                } => Err(SyncError::BootstrapRejected {
                    request_id,
                    message,
                }
                .into()),
            },
            other => Err(unexpected_response("TicketBootstrapOutcome", &other)),
        }
    }

    pub(crate) async fn pending_access_requests(
        &self,
        root_id: &ID,
        identity: crate::auth::SigKey,
    ) -> crate::Result<Vec<(String, crate::sync::BootstrapRequest)>> {
        match self
            .request_ok(ServiceRequest::AccessRequests {
                root_id: root_id.clone(),
                identity,
            })
            .await?
        {
            ServiceResponse::AccessRequests(requests) => Ok(requests),
            other => Err(unexpected_response("AccessRequests", &other)),
        }
    }

    pub(crate) async fn finish_access_request(
        &self,
        root_id: &ID,
        request_id: &str,
        identity: crate::auth::SigKey,
        reject: bool,
    ) -> crate::Result<()> {
        Self::expect_ok(
            self.request_ok(ServiceRequest::FinishAccessRequest {
                root_id: root_id.clone(),
                request_id: request_id.to_owned(),
                identity,
                reject,
            })
            .await?,
        )
    }

    // === Response extraction helpers ===

    fn expect_ok(resp: ServiceResponse) -> crate::Result<()> {
        match resp {
            ServiceResponse::Ok => Ok(()),
            other => Err(unexpected_response("Ok", &other)),
        }
    }

    // === Instance-level operations ===

    /// Reauthentication replaces the cache even when the login key is unchanged.
    pub(crate) fn writer_cache(&self) -> Arc<crate::transaction::WriterCache> {
        self.inner
            .session_read()
            .as_ref()
            .map(|s| s.writer_cache.clone())
            .unwrap_or_default()
    }

    pub(crate) fn writer_signer(&self) -> Option<PublicKey> {
        self.signer.as_ref().map(PrivateKey::public_key)
    }

    /// Build a `SigKey` from the session pubkey, when logged in.
    pub fn session_identity(&self) -> Option<SigKey> {
        self.inner
            .session_read()
            .as_ref()
            .map(|s| SigKey::from_pubkey(&s.session_pubkey))
    }

    /// Wait until `mark_dead` sets the closed flag used by `request()`.
    ///
    /// Tests must observe this flag rather than assume EOF has been processed
    /// after a fixed delay. This does not wait for teardown to finish.
    /// Callers must bound the wait with a timeout.
    #[cfg(feature = "testing")]
    pub async fn wait_closed_for_test(&self) {
        while !self.is_closed() {
            tokio::task::yield_now().await;
        }
    }

    pub async fn get_instance_metadata(&self) -> crate::Result<Option<InstanceMetadata>> {
        let resp = self.request_ok(ServiceRequest::GetInstanceMetadata).await?;
        match resp {
            ServiceResponse::InstanceMetadata(meta) => Ok(meta),
            other => Err(unexpected_response("InstanceMetadata", &other)),
        }
    }

    pub async fn set_instance_metadata(&self, metadata: &InstanceMetadata) -> crate::Result<()> {
        // Gated server-side as Admin on `_databases`, not on `root_id`, so the
        // scope's `root_id` is unused for this op (default is fine).
        let identity = self.session_identity().unwrap_or_default();
        let resp = self
            .db_request(
                ID::default(),
                identity,
                DatabaseOp::SetInstanceMetadata {
                    metadata: Box::new(metadata.clone()),
                },
            )
            .await?;
        Self::expect_ok(resp)
    }

    /// Each local registration has its own wire identity and initial Snapshot.
    pub(crate) async fn subscribe_writes(
        &self,
        id: CallbackId,
        tree: ID,
        identity: SigKey,
        scope: ReadScope,
    ) -> crate::Result<()> {
        {
            let mut subscriptions = self
                .inner
                .subscriptions
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            // Retirement publishes closed before draining this registry.
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(connection_aborted());
            }
            subscriptions.insert(
                id,
                RemoteSubscription {
                    tree: tree.clone(),
                    identity: identity.clone(),
                    idle_since: None,
                },
            );
        }
        let result = self
            .db_request(
                tree,
                identity,
                DatabaseOp::SubscribeWrites {
                    subscription_id: id.0,
                    scope,
                },
            )
            .await
            .and_then(Self::expect_ok);
        if result.is_err() {
            self.inner
                .subscriptions
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
        }
        result
    }

    /// Drop never waits on socket I/O. A distinct ID prevents re-registration
    /// from racing a deferred unsubscribe for an older watch on the same tree.
    pub(crate) fn transition_to_idle(&self, id: CallbackId) {
        if let Some(sub) = self
            .inner
            .subscriptions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&id)
        {
            sub.idle_since = Some(std::time::Instant::now());
        }
    }

    // === Database operations (DatabaseOp via AuthenticatedDb envelope) ===

    /// Acquire a [`TransactionContext`] for the given stores and scope.
    ///
    /// The returned context includes main-tree parents with heights,
    /// per-store subtree parents, `_settings` tips, and the merged
    /// `_settings` value — everything needed to build and sign an entry
    /// locally without further round-trips.
    pub async fn begin_transaction(
        &self,
        root_id: ID,
        identity: SigKey,
        stores: Vec<String>,
        scope: ReadScope,
    ) -> crate::Result<TransactionContext> {
        let resp = self
            .db_request(
                root_id,
                identity,
                DatabaseOp::BeginTransaction { stores, scope },
            )
            .await?;
        match resp {
            ServiceResponse::TransactionContext(ctx) => Ok(ctx),
            other => Err(unexpected_response("TransactionContext", &other)),
        }
    }

    /// Fetch the server-materialized Doc projection at its current Verified cut.
    /// The legacy response does not carry the cut. Unsupported or encrypted
    /// projections and computation refusal are errors, not empty documents.
    pub async fn get_store_state(
        &self,
        root_id: ID,
        identity: SigKey,
        store: String,
    ) -> crate::Result<WireCrdtValue> {
        let resp = self
            .db_request(root_id, identity, DatabaseOp::GetStoreState { store })
            .await?;
        match resp {
            ServiceResponse::CrdtValue(v) => Ok(v),
            other => Err(unexpected_response("CrdtValue", &other)),
        }
    }

    /// Fetch opaque Entries in replay order from explicit Store tips.
    /// Derive `tips` with `store_snapshot_at` from the selected main snapshot.
    /// The legacy `scope` field does not validate or filter the replay.
    /// See [`Database::get_store_entries`](crate::Database::get_store_entries).
    pub async fn get_store_entries(
        &self,
        root_id: ID,
        identity: SigKey,
        store: String,
        tips: Vec<ID>,
        scope: ReadScope,
    ) -> crate::Result<Vec<Entry>> {
        let resp = self
            .db_request(
                root_id,
                identity,
                DatabaseOp::GetStoreEntries { store, tips, scope },
            )
            .await?;
        match resp {
            ServiceResponse::Entries(entries) => Ok(entries),
            other => Err(unexpected_response("Entries", &other)),
        }
    }

    /// Fetch the database's Verified-frontier tips (convenience wrapper).
    pub async fn get_verified_tips(
        &self,
        root_id: ID,
        identity: SigKey,
    ) -> crate::Result<Snapshot> {
        self.get_snapshot(root_id, identity, ReadScope::Verified)
            .await
    }

    /// Fetch the selected frontier with this handle's acting identity.
    pub async fn get_snapshot(
        &self,
        root_id: ID,
        identity: SigKey,
        scope: ReadScope,
    ) -> crate::Result<Snapshot> {
        let resp = self
            .db_request(root_id, identity, DatabaseOp::GetSnapshot { scope })
            .await?;
        match resp {
            ServiceResponse::Ids(ids) => Ok(ids),
            other => Err(unexpected_response("Ids", &other)),
        }
    }

    /// Submit a client-signed entry to the server.
    ///
    /// The server stores the entry as `Unverified` and runs its own
    /// verification pass — it never trusts a submitted entry's claimed
    /// validity.
    pub async fn submit_signed_entry(
        &self,
        root_id: ID,
        identity: SigKey,
        entry: Entry,
    ) -> crate::Result<()> {
        let resp = self
            .db_request(
                root_id,
                identity,
                DatabaseOp::SubmitSignedEntry {
                    entry: Box::new(entry),
                },
            )
            .await?;
        match resp {
            ServiceResponse::Ok => Ok(()),
            other => Err(unexpected_response("Ok", &other)),
        }
    }

    /// Fetch a single database entry by id.
    ///
    /// Gated post-fetch by the entry's owning tree, so the caller must hold
    /// at least `Read` on the database the entry belongs to.
    pub async fn db_get_entry(
        &self,
        root_id: ID,
        identity: SigKey,
        id: ID,
    ) -> crate::Result<Entry> {
        let resp = self
            .db_request(root_id, identity, DatabaseOp::GetEntry { id })
            .await?;
        match resp {
            ServiceResponse::Entry(entry) => Ok(entry),
            other => Err(unexpected_response("Entry", &other)),
        }
    }

    /// Query parent IDs without fetching entry bodies.
    pub(crate) async fn verified_index_parents(
        &self,
        root_id: ID,
        identity: SigKey,
        id: ID,
    ) -> crate::Result<Option<Vec<ID>>> {
        let resp = self
            .db_request(root_id, identity, DatabaseOp::VerifiedIndexParents { id })
            .await?;
        match resp {
            ServiceResponse::VerifiedIndexParents(parents) => Ok(parents),
            other => Err(unexpected_response("VerifiedIndexParents", &other)),
        }
    }

    /// Re-run historical authentication on the daemon, under the caller's
    /// per-database identity. No client-supplied status is accepted.
    pub async fn verify_entry_signature(
        &self,
        root_id: ID,
        identity: SigKey,
        id: ID,
    ) -> crate::Result<bool> {
        let resp = self
            .db_request(root_id, identity, DatabaseOp::VerifyEntrySignature { id })
            .await?;
        match resp {
            ServiceResponse::EntrySignatureValid(valid) => Ok(valid),
            other => Err(unexpected_response("EntrySignatureValid", &other)),
        }
    }

    /// Subtree tips reachable from given main-tree entries.
    pub async fn store_snapshot_at(
        &self,
        root_id: ID,
        identity: SigKey,
        store: String,
        up_to: Vec<ID>,
    ) -> crate::Result<Snapshot> {
        let resp = self
            .db_request(
                root_id,
                identity,
                DatabaseOp::GetStoreTipsUpToEntries { store, up_to },
            )
            .await?;
        match resp {
            ServiceResponse::Ids(ids) => Ok(ids),
            other => Err(unexpected_response("Ids", &other)),
        }
    }

    pub(crate) async fn try_verified_store_snapshot(
        &self,
        root_id: ID,
        identity: SigKey,
        store: String,
    ) -> crate::Result<Option<Snapshot>> {
        let resp = self
            .db_request(
                root_id,
                identity,
                DatabaseOp::TryVerifiedStoreSnapshot { store },
            )
            .await?;
        match resp {
            ServiceResponse::Ids(ids) => Ok(Some(ids)),
            ServiceResponse::Ok => Ok(None),
            other => Err(unexpected_response("Ids or Ok", &other)),
        }
    }

    pub(crate) async fn try_verified_store_tips(
        &self,
        root_id: ID,
        identity: SigKey,
        store: String,
    ) -> crate::Result<Option<Vec<VerifiedStoreTip>>> {
        let resp = self
            .db_request(
                root_id,
                identity,
                DatabaseOp::TryVerifiedStoreTips { store },
            )
            .await?;
        match resp {
            ServiceResponse::VerifiedStoreTips(tips) => Ok(tips),
            other => Err(unexpected_response("VerifiedStoreTips", &other)),
        }
    }

    /// Compute merge state: lowest common ancestor + path to tip entries.
    pub async fn compute_merge_state(
        &self,
        root_id: ID,
        identity: SigKey,
        store: String,
        entry_ids: Vec<ID>,
    ) -> crate::Result<MergeState> {
        let resp = self
            .db_request(
                root_id,
                identity,
                DatabaseOp::ComputeMergeState { store, entry_ids },
            )
            .await?;
        match resp {
            ServiceResponse::MergeState(state) => Ok(state),
            other => Err(unexpected_response("MergeState", &other)),
        }
    }

    /// Resolve cached state, returning its opaque server-issued view onto the published record set.
    pub async fn resolve_store_state(
        &self,
        identity: SigKey,
        request: StoreStateRequest,
    ) -> crate::Result<Option<String>> {
        match self
            .db_request(
                request.database.clone(),
                identity,
                DatabaseOp::ResolveStoreState { request },
            )
            .await?
        {
            ServiceResponse::RecordView(view) => Ok(view),
            other => Err(unexpected_response("RecordView", &other)),
        }
    }

    /// Begin a private build, returning its opaque capability.
    pub async fn begin_store_state_staging(
        &self,
        identity: SigKey,
        request: StoreStateRequest,
    ) -> crate::Result<String> {
        match self
            .db_request(
                request.database.clone(),
                identity,
                DatabaseOp::BeginStoreStateStaging { request },
            )
            .await?
        {
            ServiceResponse::Token(token) => Ok(token),
            other => Err(unexpected_response("Token", &other)),
        }
    }

    /// Upload one idempotent chunk of records into the private build.
    pub async fn stage_store_state_records(
        &self,
        root: ID,
        identity: SigKey,
        token: String,
        chunk_id: u64,
        records: RecordMutations,
    ) -> crate::Result<()> {
        self.db_request(
            root,
            identity,
            DatabaseOp::StageStoreStateRecords {
                token,
                chunk_id,
                records: records.into_iter().collect(),
            },
        )
        .await
        .and_then(Self::expect_ok)
    }

    /// Publish the private build and return a view onto the published record set.
    pub async fn publish_store_state(
        &self,
        root: ID,
        identity: SigKey,
        token: String,
    ) -> crate::Result<String> {
        match self
            .db_request(root, identity, DatabaseOp::PublishStoreState { token })
            .await?
        {
            ServiceResponse::RecordView(Some(view)) => Ok(view),
            other => Err(unexpected_response("RecordView", &other)),
        }
    }

    /// Discard an unfinished private build and its bytes.
    pub async fn abort_store_state(
        &self,
        root: ID,
        identity: SigKey,
        token: String,
    ) -> crate::Result<()> {
        self.db_request(root, identity, DatabaseOp::AbortStoreState { token })
            .await
            .and_then(Self::expect_ok)
    }

    /// Read one record through a resolved view.
    pub async fn store_state_record_get(
        &self,
        root: ID,
        identity: SigKey,
        view: String,
        key: Vec<u8>,
    ) -> crate::Result<Option<Vec<u8>>> {
        match self
            .db_request(
                root,
                identity,
                DatabaseOp::StoreStateRecordGet { view, key },
            )
            .await?
        {
            ServiceResponse::Record(record) => Ok(record),
            other => Err(unexpected_response("Record", &other)),
        }
    }

    /// Read one bounded ordered page through a resolved view.
    #[allow(clippy::too_many_arguments)]
    pub async fn store_state_record_scan(
        &self,
        root: ID,
        identity: SigKey,
        view: String,
        range: RecordRange,
        after: Option<Vec<u8>>,
        max_records: u32,
        max_encoded_bytes: u32,
    ) -> crate::Result<RecordPage> {
        match self
            .db_request(
                root,
                identity,
                DatabaseOp::StoreStateRecordScan {
                    view,
                    range,
                    after,
                    max_records,
                    max_encoded_bytes,
                },
            )
            .await?
        {
            ServiceResponse::RecordPage(page) => Ok(page),
            other => Err(unexpected_response("RecordPage", &other)),
        }
    }
}

fn unexpected_response(expected: &str, actual: &ServiceResponse) -> crate::Error {
    crate::Error::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("Expected {expected} response, got {actual:?}"),
    ))
}

/// Canonical "connection torn down" error returned to any caller whose
/// request couldn't reach (or be answered by) the daemon.
fn connection_aborted() -> crate::Error {
    crate::Error::Io(std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "Server closed connection unexpectedly",
    ))
}

/// Background task driving the read half of the socket.
///
/// Loops on [`read_frame`] and demuxes by [`IncomingServerFrame`] variant:
///
/// - `Response(r)`: pop the front of the pending FIFO and resolve its
///   oneshot. If the queue is empty something has gone badly wrong
///   (server sent more responses than the client issued requests) — log
///   and continue.
///   Unknown responses still consume exactly one slot as Unsupported; unknown
///   optional notifications consume no slots and invoke no callbacks.
/// - `Notification(Notification::DatabaseWrite { … })`: upgrade the
///   attached `WeakInstance` and route the event into its callback
///   mailbox via `Instance::deliver_snapshot`. If no
///   instance is attached yet or the instance has been dropped, the
///   notification is silently dropped — both are expected end-states,
///   not errors.
///
/// The caller supplies an independent liveness guard as a future argument,
/// so even cancellation before the first poll shuts down the socket and
/// wakes waiters. Normal EOF and read errors retire through the same guard.
async fn run_reader_task(mut reader: OwnedReadHalf, liveness: ConnLiveness) {
    let inner = &liveness.0;
    loop {
        let frame_result: crate::Result<Option<IncomingServerFrame>> =
            read_frame(&mut reader).await;
        let frame = match frame_result {
            Ok(Some(f)) => f,
            Ok(None) => break, // Clean EOF
            Err(e) => {
                tracing::debug!("RemoteConnection reader error: {e}");
                break;
            }
        };

        match frame {
            IncomingServerFrame::Response(resp) => {
                let next = {
                    let mut pending = inner.pending_lock();
                    let next = pending.pop_front();
                    if pending.is_empty() {
                        inner.drained.notify_one();
                    }
                    next
                };
                match next {
                    Some(pending) => {
                        // Rejections and proof success are ordered by the reader,
                        // not by when the respective callers next get polled.
                        if let Some(cleanup) = pending.cleanup
                            && matches!(&*resp, ServiceResponse::Error(e) if e.module == "auth" && e.kind == "InvalidAuthConfiguration")
                        {
                            RemoteConnection {
                                inner: inner.clone(),
                                _live: None,
                                signer: None,
                            }
                            .defer_cleanup(cleanup);
                        }
                        if matches!(&*resp, ServiceResponse::TrustedLoginOk) {
                            RemoteConnection {
                                inner: inner.clone(),
                                _live: None,
                                signer: None,
                            }
                            .replay_cleanup();
                        }
                        if let ServiceResponse::LeaseAcquired(LeaseAcquireResponse::Granted {
                            grant_id,
                        }) = &*resp
                            && let Some(acquisition) = &pending.abandoned_grant
                        {
                            *acquisition.grant.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(*grant_id);
                        }
                        if matches!(&*resp, ServiceResponse::LeaseStatus(_))
                            && let Some((key, watch_id)) = pending.registering_watch
                        {
                            // Drop and response delivery race under the routing lock.
                            // Only a confirmed registration needs an unwatch.
                            let mut watches = inner
                                .lease_watches
                                .lock()
                                .unwrap_or_else(|p| p.into_inner());
                            if let Some(watch) = watches.get_mut(&watch_id) {
                                watch.registered = true;
                            } else {
                                drop(watches);
                                RemoteConnection {
                                    inner: inner.clone(),
                                    _live: None,
                                    signer: None,
                                }
                                .spawn_lease_cleanup(
                                    key.root,
                                    DatabaseOp::UnwatchLease {
                                        name: key.name,
                                        watch_id,
                                    },
                                    UNSUBSCRIBE_RTT_TIMEOUT,
                                );
                            }
                        }
                        let _ = pending.response.send(*resp);
                    }
                    None => {
                        tracing::warn!(
                            "RemoteConnection reader: response with no pending request; dropping"
                        );
                    }
                }
            }
            IncomingServerFrame::Notification(Some(notif)) => {
                route_notification(inner, notif);
            }
            IncomingServerFrame::Notification(None) => {}
        }
    }
}

/// The socket reader only offers a Snapshot to its exact mailbox; it never
/// invokes or awaits user work. No per-tree transport dispatch queue is needed.
fn route_notification(inner: &Arc<RemoteConnectionInner>, notification: Notification) {
    if let Notification::LeaseChanged {
        root_id,
        name,
        watch_id,
        status,
    } = &notification
    {
        let watches = inner
            .lease_watches
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(watcher) = watches.get(watch_id)
            && watcher.key.root == *root_id
            && watcher.key.name == *name
        {
            reconcile_lease_status(&watcher.tx, status.clone());
        }
        return;
    }
    let instance = inner
        .weak_instance
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .and_then(|w| w.upgrade());
    if let Some(instance) = instance
        && !inner.closed.load(Ordering::Acquire)
    {
        match notification {
            Notification::DatabaseWrite {
                root_id,
                subscription_id,
                snapshot,
            } => instance.deliver_snapshot(&root_id, CallbackId(subscription_id), snapshot),
            Notification::LeaseChanged { .. } => {
                unreachable!("lease notifications are routed inline")
            }
        }
    }
}

const UNSUBSCRIBE_RTT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

async fn run_sweep_task(weak_inner: Weak<RemoteConnectionInner>) {
    let mut ticker = tokio::time::interval(sweep_interval());
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let Some(inner) = weak_inner.upgrade() else {
            return;
        };
        if !sweep_expired(inner, UNSUBSCRIBE_RTT_TIMEOUT).await {
            return;
        }
    }
}

/// Cancel every expired registration. Returns `false` once the connection is dead.
async fn sweep_expired(inner: Arc<RemoteConnectionInner>, rtt_budget: std::time::Duration) -> bool {
    if inner.closed.load(Ordering::Acquire) {
        return false;
    }
    let expired = {
        let mut subscriptions = inner
            .subscriptions
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = std::time::Instant::now();
        let ids: Vec<_> = subscriptions
            .iter()
            .filter_map(|(id, sub)| {
                sub.idle_since
                    .filter(|since| now.duration_since(*since) >= idle_grace_window())
                    .map(|_| *id)
            })
            .collect();
        ids.into_iter()
            .map(|id| (id, subscriptions.remove(&id).unwrap()))
            .collect::<Vec<_>>()
    };
    let conn = RemoteConnection {
        inner,
        _live: None,
        signer: None,
    };
    for (id, sub) in expired {
        // Waiting for a login or another frame is local queueing, not
        // evidence against the peer. Only time the cancellation itself.
        let _admission = conn.inner.authentication.lock().await;
        if conn.inner.closed.load(Ordering::Acquire) {
            return false;
        }
        // The sweep has no signer to register; use the same request envelope
        // without adding another async frame to ordinary database requests.
        let request = RemoteConnection::authenticated_db_request(
            sub.tree,
            sub.identity,
            DatabaseOp::UnsubscribeWrites {
                subscription_id: id.0,
            },
        );
        match conn.timed_cleanup(request, rtt_budget).await {
            Ok(response) => {
                if let Err(error) = response.and_then(RemoteConnection::expect_ok) {
                    tracing::debug!(%error, "Unsubscribe failed");
                }
            }
            Err(_) => {
                conn.inner.mark_dead();
                return false;
            }
        }
    }
    // Retirement can wake the FIFO drain after admission, before the
    // unsubscribe frame is sent. Don't report that sweep as live.
    !conn.inner.closed.load(Ordering::Acquire)
}

#[cfg(test)]
mod compatibility_tests;
#[cfg(test)]
mod retirement_tests;
#[cfg(test)]
mod sweep_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Exercise the real connect/handshake/background-reader path, not a mock FIFO.
    pub(super) async fn connect_peer() -> (RemoteConnection, UnixStream) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let peer = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let handshake: Handshake = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(handshake.protocol_version, 0);
            write_frame(
                &mut stream,
                &HandshakeAck {
                    protocol_version: 0,
                    protocol_revision: crate::service::protocol::PROTOCOL_REVISION,
                },
            )
            .await
            .unwrap();
            stream
        };
        let (conn, peer) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(RemoteConnection::connect(&path), peer)
        })
        .await
        .unwrap();
        (conn.unwrap(), peer)
    }

    pub(super) async fn read_request(peer: &mut UnixStream, label: &str) {
        let request: ServiceRequest =
            tokio::time::timeout(Duration::from_secs(2), read_frame(peer))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert!(
            matches!(request, ServiceRequest::TrustedLoginAccount { username } if username == label)
        );
    }

    #[tokio::test]
    async fn passive_read_signs_after_route_preparation() {
        use crate::sync::{DatabaseTicket, peer_types::Address};
        use crate::{FixedClock, Instance, NewAccount, backend::database::InMemory};

        let clock = Arc::new(FixedClock::default());
        let (instance, _) = Instance::create_backend_with_clock(
            Box::new(InMemory::new()),
            clock.clone(),
            NewAccount::passwordless("reader"),
        )
        .await
        .unwrap();
        let _hold = clock.hold();
        let after_prepare = clock.get() + 60_000;
        let tree = ID::from_bytes("target");
        let ticket = DatabaseTicket::new(tree.clone());
        let agent = ID::from_bytes("agent");
        let peer = PrivateKey::generate().public_key();
        let key = PrivateKey::generate();
        let (conn, mut daemon) = connect_peer().await;
        // Model a key already registered on this connection; only route preparation blocks.
        conn.inner
            .registered_keys
            .lock()
            .await
            .insert(key.public_key());

        let tips = Snapshot::new(vec![tree.clone()]);
        let serve = async {
            let request: ServiceRequest = read_frame(&mut daemon).await.unwrap().unwrap();
            assert!(matches!(request, ServiceRequest::PassiveReadPrepare { .. }));
            // Advance time while the prepare RPC is still waiting for its reply.
            clock.set(after_prepare);
            write_frame(
                &mut daemon,
                &ServerFrame::Response(Box::new(ServiceResponse::PassiveReadRoute {
                    address: Address::http("127.0.0.1:1"),
                    tips: tips.clone(),
                })),
            )
            .await
            .unwrap();

            let request: ServiceRequest = read_frame(&mut daemon).await.unwrap().unwrap();
            let ServiceRequest::PassiveRead(request) = request else {
                panic!("expected the signed passive read, got {request:?}");
            };
            assert_eq!(request.auth.timestamp_ms, after_prepare);
            request
                .auth
                .verify_passive(&peer, &tree, &agent, &tips)
                .unwrap();
            write_frame(
                &mut daemon,
                &ServerFrame::Response(Box::new(ServiceResponse::PassiveReadSnapshot(
                    tips.clone(),
                ))),
            )
            .await
            .unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                conn.passive_read(&ticket, &peer, &agent, &key, &instance),
                serve
            )
        })
        .await
        .expect("passive read RPC timed out");
        assert_eq!(result.unwrap(), tips);
    }

    /// Build a `RemoteConnection` over a socketpair — enough to exercise the
    /// subscription state machine without a daemon. No reader task is
    /// spawned and no wire traffic is sent; the peer end is returned so the
    /// caller keeps the socket open for the duration of the test.
    pub(super) fn test_conn() -> (RemoteConnection, tokio::net::UnixStream) {
        let (conn, _reader, peer) = test_conn_with_reader();
        (conn, peer)
    }

    fn test_conn_with_reader() -> (RemoteConnection, OwnedReadHalf, tokio::net::UnixStream) {
        let (client_side, peer) = tokio::net::UnixStream::pair().unwrap();
        let shutdown_socket = client_side.into_std().unwrap();
        let client_side = UnixStream::from_std(shutdown_socket.try_clone().unwrap()).unwrap();
        let (reader, writer) = client_side.into_split();
        let inner = Arc::new(RemoteConnectionInner {
            drained: tokio::sync::Notify::new(),
            runtime: tokio::runtime::Handle::current(),
            #[cfg(feature = "testing")]
            requests_sent: Default::default(),
            shutdown_socket,
            writer: Mutex::new(Some(writer)),
            pending: std::sync::Mutex::new(VecDeque::new()),
            weak_instance: std::sync::Mutex::new(None),
            session: RwLock::new(None),
            registered_keys: Mutex::new(HashSet::new()),
            login_proof_checkpoints: std::sync::Mutex::new(None),
            authentication: Arc::default(),
            deferred: Default::default(),
            subscriptions: std::sync::Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            lease_loss: watch::channel(false).0,
            lease_watches: std::sync::Mutex::new(HashMap::new()),
            reader_abort: std::sync::Mutex::new(None),
        });
        (
            RemoteConnection {
                inner,
                _live: None,
                signer: None,
            },
            reader,
            peer,
        )
    }

    #[tokio::test]
    async fn test_lease_reader_dropped_before_first_poll_retires_connection() {
        let (conn, reader, mut peer) = test_conn_with_reader();
        let mut loss = conn.lease_loss_receiver();
        let reader = run_reader_task(reader, ConnLiveness(conn.inner.clone()));
        let mut pending = std::pin::pin!(conn.get_instance_metadata());

        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                biased;
                result = &mut pending => panic!("request completed without a response: {result:?}"),
                req = read_frame::<_, ServiceRequest>(&mut peer) => {
                    assert!(matches!(req.unwrap().unwrap(), ServiceRequest::GetInstanceMetadata));
                }
            }
        })
        .await
        .expect("pending request did not reach the peer");

        assert!(!*loss.borrow());
        drop(reader); // No poll, no EOF, and the connection is still retained.

        tokio::time::timeout(Duration::from_secs(2), async {
            loss.changed().await.unwrap();
            assert!(*loss.borrow());
            for result in [pending.await, conn.get_instance_metadata().await] {
                assert!(matches!(result, Err(crate::Error::Io(error))
                    if error.kind() == std::io::ErrorKind::ConnectionAborted));
            }
            assert!(
                read_frame::<_, ServiceRequest>(&mut peer)
                    .await
                    .unwrap()
                    .is_none()
            );
        })
        .await
        .expect("unpolled reader drop did not retire the connection");
    }

    #[tokio::test]
    async fn test_lease_notifications_reconcile_before_initial_response_and_drop() {
        let (conn, mut peer) = connect_peer().await;
        let key = LeaseKey {
            root: ID::from_bytes("db"),
            name: "runtime".into(),
        };
        let id = Uuid::new_v4();
        let (tx, mut rx) = watch::channel(None);
        let pending_conn = conn.clone();
        let pending_key = key.clone();
        let watch_task = tokio::spawn(async move {
            pending_conn
                .lease_watch(&pending_key, Some(SigKey::default()), id, tx)
                .await
        });
        let _: ServiceRequest = read_frame(&mut peer).await.unwrap().unwrap();
        let newer = LeaseStatus {
            holder: Some(crate::lease::LeaseOwner::Connection(Uuid::new_v4())),
            generation: 2,
        };
        route_notification(
            &conn.inner,
            Notification::LeaseChanged {
                root_id: key.root.clone(),
                name: key.name.clone(),
                watch_id: id,
                status: newer.clone(),
            },
        );
        write_frame(
            &mut peer,
            &ServerFrame::Response(Box::new(ServiceResponse::LeaseStatus(LeaseStatus {
                holder: None,
                generation: 0,
            }))),
        )
        .await
        .unwrap();
        watch_task.await.unwrap().unwrap();
        assert_eq!(*rx.borrow_and_update(), Some(newer.clone()));
        route_notification(
            &conn.inner,
            Notification::LeaseChanged {
                root_id: key.root.clone(),
                name: key.name.clone(),
                watch_id: id,
                status: LeaseStatus {
                    holder: None,
                    generation: 1,
                },
            },
        );
        assert!(!rx.has_changed().unwrap());
        assert_eq!(*rx.borrow(), Some(newer));
        let cleanup = conn.lease_cleanup_on_drop(key, Some(id), None);
        let (_, pubkey) = crate::auth::crypto::generate_keypair();
        *conn.inner.session.write().unwrap() = Some(SessionState {
            session_pubkey: pubkey.clone(),
            writer_cache: Arc::default(),
        });
        std::thread::spawn(cleanup).join().unwrap();
        assert!(conn.inner.lease_watches.lock().unwrap().is_empty());
        let request: ServiceRequest =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut peer))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert!(
            matches!(request, ServiceRequest::AuthenticatedDb(req) if req.identity == SigKey::default() && matches!(req.op, DatabaseOp::UnwatchLease { watch_id, .. } if watch_id == id))
        );
        write_frame(
            &mut peer,
            &ServerFrame::Response(Box::new(ServiceResponse::Ok)),
        )
        .await
        .unwrap();
        assert!(rx.changed().await.is_err());
    }

    #[tokio::test]
    async fn test_lease_cancelled_watch_only_unwatches_confirmed_registration() {
        for supported in [false, true] {
            let (conn, mut peer) = connect_peer().await;
            let key = LeaseKey {
                root: ID::default(),
                name: "runtime".into(),
            };
            let id = Uuid::new_v4();
            let (tx, _rx) = watch::channel(None);
            let mut registration = Box::pin(conn.lease_watch(&key, None, id, tx));
            tokio::select! {
                result = &mut registration => panic!("unexpected response: {result:?}"),
                req = read_frame::<_, ServiceRequest>(&mut peer) => assert!(matches!(req.unwrap().unwrap(), ServiceRequest::AuthenticatedDb(req) if matches!(req.op, DatabaseOp::WatchLease { .. }))),
            }
            drop(registration);
            conn.lease_cleanup(key, Some(id), None);
            assert!(conn.inner.lease_watches.lock().unwrap().is_empty());
            let response = if supported {
                ServiceResponse::LeaseStatus(LeaseStatus {
                    holder: None,
                    generation: 0,
                })
            } else {
                ServiceResponse::Unsupported
            };
            write_frame(&mut peer, &ServerFrame::Response(Box::new(response)))
                .await
                .unwrap();
            if supported {
                let request: ServiceRequest =
                    tokio::time::timeout(Duration::from_secs(2), read_frame(&mut peer))
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                assert!(
                    matches!(request, ServiceRequest::AuthenticatedDb(req) if matches!(req.op, DatabaseOp::UnwatchLease { watch_id, .. } if watch_id == id))
                );
                write_frame(
                    &mut peer,
                    &ServerFrame::Response(Box::new(ServiceResponse::Ok)),
                )
                .await
                .unwrap();
            }
            // Drain registration before checking for an unexpected unwatch.
            tokio::time::timeout(Duration::from_secs(2), async {
                while !conn.inner.pending_lock().is_empty() {
                    tokio::task::yield_now().await;
                }
                let (reply, ()) =
                    tokio::join!(conn.request(ServiceRequest::GetInstanceMetadata), async {
                        let req: ServiceRequest = read_frame(&mut peer).await.unwrap().unwrap();
                        assert!(matches!(req, ServiceRequest::GetInstanceMetadata));
                        write_frame(
                            &mut peer,
                            &ServerFrame::Response(Box::new(ServiceResponse::Ok)),
                        )
                        .await
                        .unwrap();
                    });
                assert!(matches!(reply.unwrap(), ServiceResponse::Ok));
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn test_lease_cancelled_acquisition_releases_owner_only_grant() {
        let (conn, reader, mut peer) = test_conn_with_reader();
        let reader_task = tokio::spawn(run_reader_task(reader, ConnLiveness(conn.inner.clone())));
        *conn.inner.reader_abort.lock().unwrap() = Some(reader_task.abort_handle());
        let key = LeaseKey {
            root: ID::from_bytes("db"),
            name: "runtime".into(),
        };
        let request_conn = conn.clone();
        let request_key = key.clone();
        let acquisition = tokio::spawn(async move {
            request_conn
                .lease_acquire(&request_key, Some(SigKey::default()))
                .await
        });
        let _: ServiceRequest = read_frame(&mut peer).await.unwrap().unwrap();
        acquisition.abort();
        assert!(acquisition.await.unwrap_err().is_cancelled());
        let grant = Uuid::new_v4();
        write_frame(
            &mut peer,
            &ServerFrame::Response(Box::new(ServiceResponse::LeaseAcquired(
                LeaseAcquireResponse::Granted { grant_id: grant },
            ))),
        )
        .await
        .unwrap();
        let request: ServiceRequest =
            tokio::time::timeout(std::time::Duration::from_secs(2), read_frame(&mut peer))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert!(
            matches!(request, ServiceRequest::AuthenticatedDb(req) if req.root_id == key.root && matches!(req.op, DatabaseOp::ReleaseLease { ref name, grant_id } if *name == key.name && grant_id == grant))
        );
        write_frame(
            &mut peer,
            &ServerFrame::Response(Box::new(ServiceResponse::Ok)),
        )
        .await
        .unwrap();
        conn.inner.mark_dead();
        let _ = reader_task.await;
    }

    #[tokio::test]
    async fn test_lease_cancelled_release_retries_original_grant() {
        use crate::{Database, Instance, NewAccount, lease::LeaseAcquire};

        let (instance, _) =
            Instance::connect_or_create("memory://", NewAccount::passwordless("admin"))
                .await
                .unwrap();
        let (conn, mut peer) = connect_peer().await;
        let entry = Entry::root_builder().build().unwrap();
        let root = entry.id();
        let grant = Uuid::new_v4();

        tokio::time::timeout(Duration::from_secs(3), async {
            let (guard, ()) = tokio::join!(
                async {
                    let db = Database::open_remote(&instance, conn.clone(), &root, SigKey::default())
                        .await
                        .unwrap();
                    let LeaseAcquire::Granted(guard) =
                        db.local_lease("runtime").try_acquire().await.unwrap()
                    else {
                        panic!("expected a grant");
                    };
                    guard
                },
                async {
                    let request = read_frame::<_, ServiceRequest>(&mut peer).await.unwrap().unwrap();
                    assert!(matches!(request, ServiceRequest::AuthenticatedDb(req)
                        if matches!(req.op, DatabaseOp::GetEntry { ref id } if *id == root)));
                    write_frame(&mut peer, &ServerFrame::Response(Box::new(ServiceResponse::Entry(entry))))
                        .await
                        .unwrap();
                    let request = read_frame::<_, ServiceRequest>(&mut peer).await.unwrap().unwrap();
                    assert!(matches!(request, ServiceRequest::AuthenticatedDb(req)
                        if req.root_id == root && matches!(req.op, DatabaseOp::TryAcquireLease { ref name } if name == "runtime")));
                    write_frame(&mut peer, &ServerFrame::Response(Box::new(ServiceResponse::LeaseAcquired(
                        LeaseAcquireResponse::Granted { grant_id: grant },
                    ))))
                    .await
                    .unwrap();
                }
            );

            let mut release = Box::pin(guard.release());
            let original = tokio::select! {
                result = &mut release => panic!("release completed before acknowledgment: {result:?}"),
                request = read_frame::<_, ServiceRequest>(&mut peer) => request.unwrap().unwrap(),
            };
            let assert_release = |request| {
                assert!(matches!(request, ServiceRequest::AuthenticatedDb(req)
                    if req.root_id == root && matches!(req.op, DatabaseOp::ReleaseLease { ref name, grant_id }
                        if name == "runtime" && grant_id == grant)));
            };
            assert_release(original);
            drop(release); // The peer has the complete frame but has not acknowledged it.
            write_frame(&mut peer, &ServerFrame::Response(Box::new(ServiceResponse::Ok)))
                .await
                .unwrap();
            let retry = read_frame::<_, ServiceRequest>(&mut peer).await.unwrap().unwrap();
            // The real-daemon stale-ID fixture checks this replay against a successor.
            assert_release(retry);
        })
        .await
        .expect("cancelled explicit release did not retry the original grant");
    }

    #[tokio::test]
    async fn test_lease_suspended_login_replays_before_cancellation() {
        use std::{future::Future, task::Poll, time::Instant};

        use crate::{Database, Instance, NewAccount, crdt::Doc, service::server::ServiceServer};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.sock");
        let (local, admin) =
            Instance::connect_or_create("memory://", NewAccount::passwordless("admin"))
                .await
                .unwrap();
        let mut admin = admin.unwrap();
        let key = admin.get_default_key().unwrap();
        let signer = admin.get_signing_key(&key).unwrap();
        let db = admin.create_database(Doc::new(), &key).await.unwrap();
        let (_shutdown, stop) = watch::channel(());
        tokio::spawn(ServiceServer::bind(local, &path).await.unwrap().run(stop));
        let local_lease = db.local_lease("runtime");

        for signer_login in [false, true] {
            let mode = if signer_login { "signer" } else { "account" };
            let client = Instance::connect(&format!("unix://{}", path.display()))
                .await
                .unwrap();
            client.login_account("admin", "").await.unwrap();
            let conn = client.remote_connection().unwrap();
            let remote_db = Database::open(&client, db.root_id()).await.unwrap();
            let crate::lease::LeaseAcquire::Granted(guard) = remote_db
                .local_lease("runtime")
                .try_acquire()
                .await
                .unwrap()
            else {
                panic!("expected a grant");
            };
            assert!(conn.trusted_login("missing", "").await.is_err());
            let start = Instant::now();
            let mut release = Box::pin(guard.release());
            // On this current-thread runtime, submit once and stop polling
            // before the daemon can respond.
            std::future::poll_fn(|cx| {
                assert!(release.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(conn.inner.pending_lock().len(), 1);
            tokio::time::timeout(Duration::from_secs(3), async {
                while !conn.inner.pending_lock().is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(local_lease.status().await.unwrap().holder.is_some());
            eprintln!("{mode} failed release and deferral: {:?}", start.elapsed());

            let (ready, proof_ready) = oneshot::channel();
            let (accepted, proof_accepted) = oneshot::channel();
            *conn.inner.login_proof_checkpoints.lock().unwrap() =
                Some(LoginProofCheckpoints { ready, accepted });
            let writer = conn.inner.writer.lock().await;
            let mut login = Box::pin(async {
                if signer_login {
                    conn.authenticate_signer(&signer).await.unwrap();
                } else {
                    conn.trusted_login("admin", "").await.unwrap();
                }
            });
            std::future::poll_fn(|cx| {
                assert!(login.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            // The challenge is blocked on the writer, after the initial cache
            // clear. Block the later keyset update without delaying the proof.
            let keys = conn.inner.registered_keys.try_lock().unwrap();
            let start = Instant::now();
            drop(writer);
            let ready_at = tokio::select! {
                biased;
                result = tokio::time::timeout(Duration::from_secs(3), proof_ready) => result
                    .unwrap_or_else(|_| panic!("{mode}: challenge/signing (including account unlock) timed out"))
                    .unwrap(),
                () = &mut login => panic!("{mode}: login completed before proof checkpoint"),
            };
            eprintln!("{mode} challenge and signing: {:?}", ready_at - start);
            let accepted_at = tokio::select! {
                biased;
                result = tokio::time::timeout(Duration::from_secs(3), proof_accepted) => result
                    .unwrap_or_else(|_| panic!("{mode}: daemon did not accept proof"))
                    .unwrap(),
                () = &mut login => panic!("{mode}: proof completed without updating the keyset"),
            };
            eprintln!(
                "{mode} proof accepted with keyset blocked: {:?}",
                accepted_at - ready_at
            );
            let start = Instant::now();
            // The reader saw proof success. Replay must not wait for the
            // login caller to resume, publish its keyset, or retire the socket.
            let replacement =
                tokio::time::timeout(Duration::from_secs(3), local_lease.wait_acquire())
                    .await
                    .unwrap_or_else(|_| panic!("{mode}: suspended login stranded a grant"))
                    .unwrap();
            assert!(!conn.is_closed());
            if signer_login {
                drop(login);
                drop(keys);
                assert!(conn.is_closed());
            } else {
                drop(keys);
                login.await;
                conn.get_instance_metadata().await.unwrap();
            }
            assert!(release.await.is_err());
            assert!(conn.inner.deferred.lock().unwrap().is_empty());
            eprintln!(
                "{mode} successor acquisition and proof cancellation: {:?}",
                start.elapsed()
            );
            replacement.release().await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_lease_cancelled_frame_closes_socket_with_live_handles() {
        use tokio::io::AsyncReadExt;

        let (conn, mut peer) = test_conn();
        let mut loss = conn.lease_loss_receiver();
        // Cancellation runs while request() still holds the writer lock.
        let mut writer = conn.inner.writer.lock().await;
        drop(FrameWriteGuard {
            inner: &conn.inner,
            writer: &mut writer,
            complete: false,
        });
        loss.changed().await.unwrap();
        assert!(*loss.borrow());
        let mut byte = [0];
        let read = tokio::time::timeout(std::time::Duration::from_secs(1), peer.read(&mut byte))
            .await
            .expect("the daemon must see EOF even while client handles remain alive")
            .unwrap();
        assert_eq!(read, 0);
    }

    #[tokio::test]
    async fn test_lease_connection_loss_drops_watch_senders_and_signals_guards() {
        let (conn, _peer) = test_conn();
        let mut loss = conn.lease_loss_receiver();
        let (tx, mut rx) = watch::channel(None);
        conn.inner.lease_watches.lock().unwrap().insert(
            Uuid::new_v4(),
            RemoteLeaseWatch {
                registered: true,
                key: LeaseKey {
                    root: ID::from_bytes("db"),
                    name: "runtime".into(),
                },
                tx,
            },
        );
        conn.inner.mark_dead();
        loss.changed().await.unwrap();
        assert!(*loss.borrow());
        assert!(rx.changed().await.is_err());
        assert!(conn.inner.lease_watches.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn test_lease_cleanup_progress_with_suspended_callers() {
        let (conn, mut peer) = connect_peer().await;
        let key = LeaseKey {
            root: ID::from_bytes("db"),
            name: "runtime".into(),
        };
        let explicit = Uuid::new_v4();
        let dropped = Uuid::new_v4();
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut status = Box::pin(conn.lease_status(&key, None));
            tokio::select! {
                result = &mut status => panic!("premature status: {result:?}"),
                request = read_frame::<_, ServiceRequest>(&mut peer) => request.unwrap().unwrap(),
            };
            write_frame(&mut peer, &ServerFrame::Response(Box::new(ServiceResponse::LeaseStatus(
                LeaseStatus { holder: None, generation: 0 },
            )))).await.unwrap();
            // On this single-thread runtime the reader sends the response in
            // the same poll that removes its slot. Don't poll the caller yet.
            while !conn.inner.pending_lock().is_empty() {
                tokio::task::yield_now().await;
            }
            let mut release = Box::pin(conn.lease_release(&key, explicit));
            let request = tokio::select! {
                result = &mut release => panic!("premature release: {result:?}"),
                request = read_frame::<_, ServiceRequest>(&mut peer) => request.unwrap().unwrap(),
            };
            assert!(matches!(request, ServiceRequest::AuthenticatedDb(req)
                if matches!(req.op, DatabaseOp::ReleaseLease { grant_id, .. } if grant_id == explicit)));
            write_frame(&mut peer, &ServerFrame::Response(Box::new(ServiceResponse::Ok))).await.unwrap();
            // Leave both callers suspended while drop cleanup drains the FIFO.
            conn.lease_cleanup(key.clone(), None, Some(dropped));
            let request = read_frame::<_, ServiceRequest>(&mut peer).await.unwrap().unwrap();
            assert!(matches!(request, ServiceRequest::AuthenticatedDb(req)
                if matches!(req.op, DatabaseOp::ReleaseLease { grant_id, .. } if grant_id == dropped)));
            write_frame(&mut peer, &ServerFrame::Response(Box::new(ServiceResponse::Ok))).await.unwrap();
            release.await.unwrap();
            status.await.unwrap();
        }).await.expect("suspended caller blocked lease cleanup");
    }

    #[tokio::test]
    async fn test_lease_cancelled_after_response_delivery_releases_grant() {
        let (conn, mut peer) = test_conn();
        let key = LeaseKey {
            root: ID::from_bytes("db"),
            name: "runtime".into(),
        };
        let request_conn = conn.clone();
        let request_key = key.clone();
        let acquisition = tokio::spawn(async move {
            request_conn
                .lease_acquire(&request_key, Some(SigKey::default()))
                .await
        });
        let _: ServiceRequest = read_frame(&mut peer).await.unwrap().unwrap();
        let pending = conn.inner.pending_lock().pop_front().unwrap();
        let grant = Uuid::new_v4();
        // Deliver without yielding to the acquisition task, then cancel it.
        // This is the window a send-error-only cleanup cannot cover.
        *pending
            .abandoned_grant
            .as_ref()
            .unwrap()
            .grant
            .lock()
            .unwrap() = Some(grant);
        pending
            .response
            .send(ServiceResponse::LeaseAcquired(
                LeaseAcquireResponse::Granted { grant_id: grant },
            ))
            .unwrap();
        drop(pending.abandoned_grant);
        acquisition.abort();
        assert!(acquisition.await.unwrap_err().is_cancelled());
        let request: ServiceRequest =
            tokio::time::timeout(std::time::Duration::from_secs(2), read_frame(&mut peer))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert!(
            matches!(request, ServiceRequest::AuthenticatedDb(req) if matches!(req.op, DatabaseOp::ReleaseLease { grant_id, .. } if grant_id == grant))
        );
        conn.inner
            .pending_lock()
            .pop_front()
            .unwrap()
            .response
            .send(ServiceResponse::Ok)
            .unwrap();
    }
}

#[cfg(test)]
mod frame_cancellation_tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn cancelled_queued_frame_never_reaches_peer() {
        let (conn, mut peer) = super::tests::connect_peer().await;
        let writer = conn.inner.writer.lock().await;
        let mut queued = Box::pin(conn.request(ServiceRequest::GetInstanceMetadata));
        assert!(queued.as_mut().now_or_never().is_none());
        drop(queued);
        drop(writer);
        let mut next = Box::pin(conn.request(ServiceRequest::TrustedLoginAccount {
            username: "next".into(),
        }));
        tokio::select! {
            _ = super::tests::read_request(&mut peer, "next") => (),
            result = &mut next => panic!("premature response: {result:?}"),
            _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("writer stranded"),
        }
        assert!(!conn.is_closed());
    }

    #[tokio::test]
    async fn cancelled_partial_service_frame_retires_connection() {
        let (conn, mut peer) = super::tests::test_conn();
        // Larger than a socket's send buffer, but below the protocol cap.
        let request = ServiceRequest::TrustedLoginAccount {
            username: "x".repeat(2 * 1024 * 1024),
        };
        let mut sending = Box::pin(conn.request(request));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut sending)
                .await
                .is_err()
        );
        let mut prefix = [0; 4];
        peer.read_exact(&mut prefix).await.unwrap();
        let expected = u32::from_be_bytes(prefix) as usize;
        assert!(
            expected > 1024 * 1024,
            "positive control: frame write never began"
        );
        drop(sending);
        assert!(
            conn.inner.closed.load(Ordering::Acquire),
            "cancelled partial frame left a live FIFO connection"
        );
        assert!(
            conn.inner.pending_lock().is_empty(),
            "cancelled frame stranded a waiter"
        );
        assert!(
            conn.request(ServiceRequest::GetInstanceMetadata)
                .await
                .is_err()
        );
        let mut remainder = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut remainder))
            .await
            .expect("retired frame must close the write side")
            .unwrap();
        assert!(
            remainder.len() < expected,
            "test did not cancel a partial frame"
        );
    }

    #[tokio::test]
    async fn cancelled_response_wait_keeps_fifo_association() {
        let (conn, mut peer) = super::tests::connect_peer().await;
        let mut first = Box::pin(conn.request(ServiceRequest::TrustedLoginAccount {
            username: "first".into(),
        }));
        tokio::select! {
            _ = super::tests::read_request(&mut peer, "first") => {},
            result = &mut first => panic!("first response unexpectedly completed: {result:?}"),
        }
        drop(first);
        assert!(
            !conn.inner.closed.load(Ordering::Acquire),
            "dropping a response waiter retired a complete frame"
        );
        let second = conn.request(ServiceRequest::TrustedLoginAccount {
            username: "second".into(),
        });
        let respond = async {
            super::tests::read_request(&mut peer, "second").await;
            for challenge in [vec![1], vec![2]] {
                write_frame(
                    &mut peer,
                    &ServerFrame::Response(Box::new(ServiceResponse::SessionKeyChallenge {
                        challenge,
                    })),
                )
                .await
                .unwrap();
            }
        };
        let (response, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(second, respond)
        })
        .await
        .unwrap();
        let response = response.unwrap();
        assert!(
            matches!(response, ServiceResponse::SessionKeyChallenge { challenge } if challenge == vec![2]),
            "cancelled response was misassociated"
        );
    }

    #[tokio::test]
    async fn failed_frame_write_retires_fifo() {
        let (conn, peer) = super::tests::test_conn();
        drop(peer);
        assert!(
            conn.request(ServiceRequest::GetInstanceMetadata)
                .await
                .is_err()
        );
        assert!(conn.inner.closed.load(Ordering::Acquire));
        assert!(conn.inner.pending_lock().is_empty());
        assert!(
            conn.request(ServiceRequest::GetInstanceMetadata)
                .await
                .is_err()
        );
    }
}
