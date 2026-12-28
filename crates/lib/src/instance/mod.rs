//!
//! Provides the main database structures (`Instance` and `Database`).
//!
//! `Instance` manages multiple `Database` instances and interacts with the storage `Database`.
//! `Database` represents a single, independent history of data entries, analogous to a table or branch.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{
    Clock, Database, Entry, Result, SystemClock,
    account::AccountSession,
    auth::crypto::{PrivateKey, PublicKey},
    backend::{
        BackendError, BackendImpl, BlobMeta, InstanceMetadata, InstanceSecrets, VerificationStatus,
    },
    entry::ID,
    snapshot::Snapshot,
    sync::{
        Sync,
        background::MAX_CONCURRENT_BLOB_COMMANDS,
        handler::{SpentRequestNonces, new_inbound_blob_slots},
    },
};
#[cfg(all(unix, feature = "service"))]
use crate::{auth::SigKey, service::client::RemoteConnection};
use handle_trait::Handle;

pub mod backend;
mod credential_store;
pub mod errors;
pub mod new_account;
pub mod settings_merge;
pub mod url;
pub(crate) mod wanted_blobs;

#[cfg(test)]
mod tests;

// Re-export main types for easier access
#[cfg(all(unix, feature = "service"))]
use backend::RemoteBackend;
use backend::{Backend, LocalBackend};
pub use errors::InstanceError;
pub use new_account::NewAccount;

/// Origin of a native write, used by internal sync hooks to avoid echoing
/// received entries. Application watches carry only the latest Snapshot.
/// Downstream matches must include a wildcard for future sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum WriteSource {
    /// Write originated from a local transaction commit
    Local,
    /// Write originated from a remote source (e.g., sync, replication)
    Remote,
}

/// Boxed future returned by a Snapshot callback.
pub(crate) type AsyncWriteCallbackFuture =
    Pin<Box<dyn Future<Output = Result<()>> + Send + 'static>>;

pub(crate) type AsyncWriteCallbackFn =
    Arc<dyn Fn(&Snapshot, &Database) -> AsyncWriteCallbackFuture + Send + std::marker::Sync>;

/// Opaque identifier, also used as the connection-local wire subscription ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CallbackId(pub(crate) u64);

mod watch;
use watch::PerDbCallbackEntry;
type PerDbCallbackVec = Vec<Arc<PerDbCallbackEntry>>;

// Internal write hooks are not application watches. Sync owns its checkpoints
// and reacts independently of selected application views or delivery speed.
type GlobalCallbackFn =
    Arc<dyn Fn(WriteSource, &Database) -> AsyncWriteCallbackFuture + Send + std::marker::Sync>;
type GlobalCallbackVec = Vec<GlobalCallbackFn>;

/// Handle to a registered write callback. **Drop to unregister.**
///
/// Returned by [`Database::on_write`](crate::Database::on_write). While this
/// value is alive the callback fires on writes; dropping it removes the
/// registration. Use [`detach`](Self::detach) to keep the callback registered
/// for the life of the [`Instance`] when you don't want to manage the lifetime
/// yourself.
///
/// Holds a weak reference to the [`Instance`], so a `WriteCallback` will not
/// keep the Instance alive on its own.
#[must_use = "dropping a WriteCallback unregisters it; call .detach() to keep the callback registered"]
pub struct WriteCallback {
    instance: WeakInstance,
    tree_id: ID,
    id: CallbackId,
    detached: bool,
}

impl WriteCallback {
    pub(crate) fn new_per_database(instance: WeakInstance, tree_id: ID, id: CallbackId) -> Self {
        Self {
            instance,
            tree_id,
            id,
            detached: false,
        }
    }

    /// Consume the handle without unregistering. The callback remains active
    /// for the life of the [`Instance`].
    ///
    /// Implementation note: this sets a flag rather than calling `mem::forget`
    /// so that field destructors (the `WeakInstance`'s weak count, the
    /// `tree_id`'s heap allocation) still run — only our `Drop` impl is
    /// short-circuited.
    pub fn detach(mut self) {
        self.detached = true;
    }
}

impl std::fmt::Debug for WriteCallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteCallback")
            .field("id", &self.id)
            .field("tree_id", &self.tree_id)
            .field("detached", &self.detached)
            .finish()
    }
}

impl Drop for WriteCallback {
    fn drop(&mut self) {
        if self.detached {
            return;
        }
        if let Some(instance) = self.instance.upgrade() {
            instance.remove_write_callback(&self.tree_id, self.id);
            #[cfg(all(unix, feature = "service"))]
            if let Some(conn) = instance.remote_connection() {
                conn.transition_to_idle(self.id);
            }
        }
    }
}

/// Internal state for Instance
///
/// This structure holds the actual implementation data for Instance.
/// Instance itself is just a cheap-to-clone handle wrapping Arc<InstanceInternal>.
pub(crate) struct InstanceInternal {
    writer_cache: Arc<crate::transaction::WriterCache>,
    /// The database storage backend
    backend: Arc<dyn Backend>,
    /// Time provider for timestamps
    clock: Arc<dyn Clock>,
    /// Synchronization module for this database instance
    /// TODO: Overengineered, Sync can be created by default but disabled
    sync: std::sync::OnceLock<Arc<Sync>>,
    /// Single-use request state outlives handlers and listener restarts.
    spent_request_nonces: SpentRequestNonces,
    /// Public instance metadata (device identity, system database IDs)
    metadata: InstanceMetadata,
    /// Private instance secrets (None for remote instances without key access)
    secrets: Option<InstanceSecrets>,
    /// JSON snapshot file path for an in-memory backend constructed via
    /// `memory:///path.json` (or set explicitly through
    /// [`Instance::snapshot_to_path`]). [`Instance::flush`] and the
    /// [`Drop`] safety net write through this. `None` on any non-snapshot
    /// backend.
    ///
    /// The mutex serves double duty: it guards the path slot itself (so
    /// `set_snapshot_path` doesn't race with readers) AND serializes the
    /// actual write so concurrent callers from `flush` / `snapshot_to_path`
    /// / `Drop` don't race on the shared `<path>.tmp` staging file in
    /// [`InMemory::save_to_file`]. Held across sync I/O only — never
    /// across an `.await`. Poison-tolerant: a panic mid-write leaves the
    /// on-disk snapshot unchanged but must not strand the [`Instance`].
    snapshot_path: Mutex<Option<PathBuf>>,
    /// Handle-scoped mailboxes, grouped by tree for selected-frontier fan-out.
    write_callbacks: Mutex<HashMap<ID, PerDbCallbackVec>>,
    /// Global callbacks fired for every write across every database.
    /// Tree-agnostic — no per-callback cursor.
    global_write_callbacks: Mutex<GlobalCallbackVec>,
    /// Monotonic id source for [`CallbackId`].
    next_callback_id: AtomicU64,
    /// Serialize tree mutation, selected-frontier publication and registration.
    /// No guard is held while invoking or awaiting application callbacks.
    tree_locks: Mutex<HashMap<ID, Arc<tokio::sync::Mutex<()>>>>,
    /// Serialize local blob reads/writes/pins with the complete GC sweep so
    /// its pin/access snapshot stays valid until deletion (including unlink).
    /// coding: global lock; use per-CID locking if blob throughput warrants it.
    blob_lock: tokio::sync::Mutex<()>,
    /// Shared by independently started peer listeners on this Instance.
    inbound_blob_slots: std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
    /// Shared by independently started sync engines on this Instance.
    outbound_blob_slots: std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
    /// What this running Instance observed while fetching wanted blobs.
    blob_fetch: Arc<std::sync::Mutex<wanted_blobs::BlobFetchState>>,
    blob_fetch_slots: Arc<tokio::sync::Semaphore>,
    // Terminal drain can win initialization (None), or join the sole runner.
    blob_runner: std::sync::OnceLock<Option<wanted_blobs::WantedBlobRunner>>,
}

impl std::fmt::Debug for InstanceInternal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceInternal")
            .field("backend", &"<BackendDB>")
            .field("clock", &self.clock)
            .field("sync", &self.sync)
            .field("metadata", &self.metadata)
            .field("secrets", &self.secrets.is_some())
            .field(
                "write_callbacks",
                &format!(
                    "<{} per-db callbacks>",
                    self.write_callbacks
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .len()
                ),
            )
            .field(
                "global_write_callbacks",
                &format!(
                    "<{} global callbacks>",
                    self.global_write_callbacks
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .len()
                ),
            )
            .field(
                "next_callback_id",
                &self.next_callback_id.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl InstanceInternal {
    /// Synchronously write a JSON snapshot of the underlying backend to `path`.
    ///
    /// Returns [`InstanceError::SnapshotNotSupported`] for any backend other
    /// than the local in-memory backend. Shared by [`Instance::snapshot_to_path`],
    /// [`Instance::flush`], and the [`Drop`] fallback so the three can't drift.
    ///
    /// **Caller must hold the [`snapshot_path`](Self::snapshot_path) mutex.**
    /// That lock serializes the write — without it, concurrent callers
    /// would race on the shared `<path>.tmp` staging file in
    /// [`InMemory::save_to_file`]. The critical section is fully sync; no
    /// `.await` happens while the lock is held.
    fn save_snapshot_locked(&self, path: &std::path::Path) -> Result<()> {
        use crate::backend::database::InMemory;
        let engine = self
            .backend
            .local_engine()
            .ok_or(InstanceError::SnapshotNotSupported)?;
        let in_memory = engine
            .as_any()
            .downcast_ref::<InMemory>()
            .ok_or(InstanceError::SnapshotNotSupported)?;
        in_memory.save_to_file(path)
    }
}

/// Best-effort snapshot save on the *last* `InstanceInternal` drop.
///
/// Fires when the `Arc<InstanceInternal>` reaches refcount 0 and a snapshot
/// path is armed (i.e. the `Instance` was constructed via a
/// `memory:///path.json` URL). [`Instance::flush`] does **not** clear the
/// snapshot path, so Drop fires even after a successful `flush()` — the
/// write is idempotent (same atomic tmp+rename), so the worst case is one
/// extra write of unchanged JSON.
///
/// **Errors are logged via `tracing::error!`, not surfaced** — `Drop` can't
/// return a `Result` and panicking would be worse than logging. Apps that
/// care about snapshot durability should call [`Instance::flush`] at
/// well-defined checkpoints and inspect its `Result`; Drop is a safety net,
/// not the primary persistence path. If `flush()` failed with a permanent
/// error (e.g. nonexistent parent directory), Drop will fail the same way
/// and emit a second log line — accept this redundancy as the cost of a
/// best-effort fallback.
///
/// **Blocking I/O warning:** the snapshot write is synchronous
/// (`std::fs::write` + `rename`). If the `Instance` is dropped on a tokio
/// worker thread, this blocks that worker for the duration of the write —
/// negligible for small snapshots, but pathological for very large ones.
/// Prefer `flush().await` (which still blocks briefly, but does so under
/// explicit caller control).
impl Drop for InstanceInternal {
    fn drop(&mut self) {
        // Stop automatic work before a potentially blocking snapshot write.
        drop(self.blob_runner.take());
        // Drop runs at Arc refcount 0, so no other handle can race here —
        // any in-flight `flush()` future holds `&self` and thus an Arc
        // clone, which would have prevented Drop from firing. We still
        // acquire the lock for the write so the locking discipline in
        // `save_snapshot_locked`'s doc-comment holds uniformly. The lock
        // is uncontended at this point.
        let mut guard = match self.snapshot_path.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let Some(path) = guard.take() else { return };

        if let Err(e) = self.save_snapshot_locked(&path) {
            tracing::error!(
                snapshot_path = %path.display(),
                error = %e,
                "Drop: snapshot save failed. Call `Instance::flush().await` at \
                 checkpoints to inspect the error via Result; Drop is a safety net only.",
            );
        }
    }
}
/// Database implementation on top of the storage backend.
///
/// Instance manages infrastructure only:
/// - Backend storage and device identity
/// - System databases (_users, _databases, _sync)
/// - Account management (create, login, list)
///
/// All database creation and key operations happen through AccountSession after login.
///
/// Instance is a cheap-to-clone handle around `Arc<InstanceInternal>`.
///
/// ## Example
///
/// ```
/// # use eidetica::{Instance, NewAccount, crdt::Doc};
/// # #[tokio::main]
/// # async fn main() -> eidetica::Result<()> {
/// // Bootstrap a fresh instance with an initial admin user. The first user
/// // created on an instance is automatically granted Admin on the system
/// // databases.
/// let (instance, maybe_user) = Instance::connect_or_create(
///     "memory://",
///     NewAccount::passwordless("alice"),
/// ).await?;
/// let mut user = maybe_user.expect("memory:// is always fresh");
///
/// // Use AccountSession API for operations
/// let mut settings = Doc::new();
/// settings.set("name", "my_database");
/// let default_key = user.get_default_key()?;
/// let db = user.create_database(settings, &default_key).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Handle)]
pub struct Instance {
    inner: Arc<InstanceInternal>,
}

/// Options for [`Instance::gc_blobs`](Instance::gc_blobs).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GcOptions {
    /// Evict least-recently-used unpinned blobs until total blob bytes are at
    /// or below this. `None` evicts every collectable unpinned blob.
    pub max_total_bytes: Option<u64>,
    /// Grace window (ms): never evict a blob accessed within this many
    /// milliseconds of now. Protects a just-written-but-not-yet-pinned blob
    /// from a concurrent sweep. Default 60_000.
    pub min_age_ms: u64,
}

impl Default for GcOptions {
    fn default() -> Self {
        Self {
            max_total_bytes: None,
            min_age_ms: 60_000,
        }
    }
}

/// Outcome of a [`Instance::gc_blobs`](Instance::gc_blobs) pass — aggregate
/// counts only; the swept CID list is never returned.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GcReport {
    /// Number of blobs evicted.
    pub evicted_count: usize,
    /// Total bytes reclaimed by eviction.
    pub reclaimed_bytes: u64,
    /// Total blob bytes still held locally after the pass.
    pub retained_bytes: u64,
    /// Bytes belonging to pinned blobs (a subset of `retained_bytes`).
    pub pinned_bytes: u64,
}

/// Weak reference to an Instance.
///
/// This is a weak handle that does not prevent the Instance from being dropped.
/// Dependent objects (Database, Sync, BackgroundSync) hold weak references to avoid
/// circular reference cycles that would leak memory.
///
/// Use `upgrade()` to convert to a strong `Instance` reference.
#[derive(Clone, Debug, Handle)]
pub struct WeakInstance {
    inner: Weak<InstanceInternal>,
}

impl Instance {
    /// Open a connection to an eidetica instance described by a connection URL.
    ///
    /// Strict load: returns [`InstanceError::NotInitialized`] when the URL
    /// points at an embedded backend (`sqlite://`, `postgres://`, `memory://`)
    /// that has no eidetica metadata yet. Use
    /// [`Instance::connect_or_create`] to bootstrap an embedded backend on
    /// first run.
    ///
    /// Supported URL schemes:
    /// - `sqlite://./app.db` — embedded sqlite backend; URL is passed through
    ///   to `sqlx::sqlite`, so any sqlx-accepted form works
    ///   (`?mode=rwc&journal_mode=WAL` etc.).
    /// - `postgres://user:pwd@host/db` — embedded postgres backend; URL is
    ///   passed through to `sqlx::postgres`.
    /// - `unix:///run/eidetica/sock` — thin client to a running daemon.
    /// - `memory://` — empty in-memory backend. Strict load against an
    ///   empty in-memory backend always errors `NotInitialized`; use
    ///   `connect_or_create` for a fresh in-memory instance.
    /// - `memory:///path/to/snap.json` — in-memory backend with a JSON
    ///   snapshot file (load-on-start; snapshot writes via
    ///   [`Instance::flush`] / [`Instance::snapshot_to_path`] / Drop fallback).
    ///
    /// See [`crate::instance::url`] for the full URL grammar.
    ///
    /// # Example
    ///
    /// `connect()` only succeeds against an already-initialised backend.
    /// The two-phase pattern below bootstraps once, then re-opens with
    /// the strict load:
    ///
    /// ```
    /// # #[tokio::main]
    /// # async fn main() -> eidetica::Result<()> {
    /// use eidetica::{Instance, NewAccount};
    ///
    /// let temp = tempfile::tempdir()?;
    /// let snapshot = temp.path().join("app.json");
    /// let url = format!("memory://{}", snapshot.display());
    ///
    /// // First run: bootstrap and flush a snapshot to disk.
    /// {
    ///     let (instance, maybe_user) =
    ///         Instance::connect_or_create(&url, NewAccount::passwordless("alice")).await?;
    ///     let _user = maybe_user.expect("fresh bootstrap on first run");
    ///     instance.flush()?;
    /// }
    ///
    /// // Later: strict connect against the persisted snapshot.
    /// let instance = Instance::connect(&url).await?;
    /// let _user = instance.login_account("alice", "").await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Calling `connect()` on a backend with no eidetica metadata returns
    /// [`InstanceError::NotInitialized`]; reach for
    /// [`Instance::connect_or_create`] when first-run bootstrap is part
    /// of the expected lifecycle.
    pub async fn connect(url: impl AsRef<str>) -> Result<Self> {
        Self::connect_impl(url.as_ref(), Arc::new(SystemClock)).await
    }

    /// Open or initialise an eidetica instance described by a connection URL.
    ///
    /// On the load arm: identical to [`Instance::connect`]; `initial` is
    /// silently ignored and the second tuple element is `None`.
    ///
    /// On the bootstrap arm: initialises the backend at the URL with the
    /// supplied [`NewAccount`] as the first admin and returns
    /// `(Instance, Some(AccountSession))`. Only embedded backends
    /// (sqlite/postgres/memory) ever take the bootstrap arm. For `unix://` URLs,
    /// this only connects to an already running daemon. It neither starts nor
    /// initializes the daemon, and returns an error if the connection fails.
    /// On success, `initial` is ignored and the second tuple element is `None`;
    /// log in separately with [`Instance::login_account`].
    ///
    /// # Example
    /// ```
    /// # use eidetica::{Instance, NewAccount};
    /// # #[tokio::main]
    /// # async fn main() -> eidetica::Result<()> {
    /// let (instance, maybe_user) = Instance::connect_or_create(
    ///     "memory://",
    ///     NewAccount::passwordless("alice"),
    /// ).await?;
    /// let mut user = match maybe_user {
    ///     Some(u) => u,
    ///     None => instance.login_account("alice", "").await?,
    /// };
    /// # let _ = user.get_default_key()?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn connect_or_create(
        url: impl AsRef<str>,
        initial: NewAccount,
    ) -> Result<(Self, Option<AccountSession>)> {
        Self::connect_or_create_impl(url.as_ref(), initial, Arc::new(SystemClock)).await
    }

    /// Escape hatch: open or initialise an eidetica instance against a
    /// pre-built [`BackendImpl`] (sqlite, postgres, in-memory, or custom).
    ///
    /// Same load-or-bootstrap semantics as [`Instance::connect_or_create`]
    /// but skips URL parsing. Useful for tests, embedded apps that want to
    /// configure the backend's pool/runtime manually, or backends not yet
    /// exposed via a URL scheme.
    pub async fn connect_or_create_backend(
        backend: Box<dyn BackendImpl>,
        initial: NewAccount,
    ) -> Result<(Self, Option<AccountSession>)> {
        Self::connect_or_create_backend_impl(
            Arc::from(backend),
            initial,
            Arc::new(SystemClock),
            None,
        )
        .await
    }

    /// Strict-load escape hatch: open an eidetica instance against a
    /// pre-built [`BackendImpl`] that's already been initialised. Mirrors
    /// [`Instance::connect`]'s strict semantics for the URL-less case.
    ///
    /// Errors with [`InstanceError::NotInitialized`] if the backend has no
    /// instance metadata; use [`Instance::connect_or_create_backend`] when you want
    /// to bootstrap on an empty backend. This uses the backend's own device key;
    /// use [`Instance::open_backend_with_device_key_dir`] if the key was stored
    /// separately.
    pub async fn open_backend(backend: Box<dyn BackendImpl>) -> Result<Self> {
        Self::open_impl(backend, Arc::new(SystemClock)).await
    }

    /// Open a local instance initialised with a separate device-key directory.
    ///
    /// Use the same Unix-private directory and trusted path required by
    /// [`Instance::create_backend_with_device_key_dir`]. Opening never imports
    /// legacy credentials or provisions a missing key.
    pub async fn open_backend_with_device_key_dir(
        backend: Box<dyn BackendImpl>,
        directory: &Path,
    ) -> Result<Self> {
        let backend: Arc<dyn BackendImpl> = Arc::from(backend);
        credential_store::reject_legacy(&*backend).await?;
        let metadata = backend
            .get_instance_metadata()
            .await?
            .ok_or(InstanceError::NotInitialized)?;
        let secrets = credential_store::load(directory).await?;
        Self::from_local(backend, Arc::new(SystemClock), metadata, secrets)
    }

    /// Test variant of [`Instance::open_backend`] with an injectable clock.
    ///
    /// Gated behind the `testing` feature and not for production use: an
    /// instance whose clock a caller controls can be made to write entries with
    /// arbitrary timestamps.
    #[cfg(any(test, feature = "testing"))]
    pub async fn open_backend_with_clock(
        backend: Box<dyn BackendImpl>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        Self::open_impl(backend, clock).await
    }

    /// Strict-create escape hatch: initialise an eidetica instance on a
    /// fresh pre-built [`BackendImpl`] and bootstrap an initial admin user.
    ///
    /// Errors with [`InstanceError::InstanceAlreadyExists`] if the backend
    /// is already initialised; use [`Instance::connect_or_create_backend`] when the
    /// caller doesn't want to choose between load and create up front.
    pub async fn create_backend(
        backend: Box<dyn BackendImpl>,
        initial: NewAccount,
    ) -> Result<(Self, AccountSession)> {
        Self::create_backend_impl(backend, initial, Arc::new(SystemClock)).await
    }

    /// Initialise a fresh, disposable backend with a separate device-key store.
    ///
    /// On Unix, `directory` must already exist, be owned by the effective user
    /// and have mode 0700. Its path and ancestors must be controlled by the
    /// caller or trusted system users. Keep it outside any directory subject to
    /// cache cleanup. Use the backend's ordinary exclusive ownership rules.
    ///
    /// The key is written once before initialising the backend. If subsequent
    /// bootstrap fails, the file is retained; there is no automatic retry with
    /// a new identity. This trial does not migrate existing databases.
    pub async fn create_backend_with_device_key_dir(
        backend: Box<dyn BackendImpl>,
        initial: NewAccount,
        directory: &Path,
    ) -> Result<(Self, AccountSession)> {
        let backend: Arc<dyn BackendImpl> = Arc::from(backend);
        credential_store::reject_legacy(&*backend).await?;
        if backend.get_instance_metadata().await?.is_some() {
            return Err(InstanceError::InstanceAlreadyExists.into());
        }
        if !backend.all_roots().await?.is_empty() {
            return Err(credential_store::failure(
                "database contains roots without instance metadata; preserve both stores for inspection",
            ));
        }
        Self::create_internal(backend, Arc::new(SystemClock), initial, Some(directory)).await
    }

    /// Test variant of [`Instance::create_backend`] with an injectable clock.
    ///
    /// Arg order: backend, clock, initial — clock goes in the middle so
    /// migrating from the prior `create_with_clock` is a pure rename.
    ///
    /// Gated behind the `testing` feature and not for production use: an
    /// instance whose clock a caller controls can be made to write entries with
    /// arbitrary timestamps.
    #[cfg(any(test, feature = "testing"))]
    pub async fn create_backend_with_clock(
        backend: Box<dyn BackendImpl>,
        clock: Arc<dyn Clock>,
        initial: NewAccount,
    ) -> Result<(Self, AccountSession)> {
        Self::create_backend_impl(backend, initial, clock).await
    }

    async fn create_backend_impl(
        backend: Box<dyn BackendImpl>,
        initial: NewAccount,
        clock: Arc<dyn Clock>,
    ) -> Result<(Self, AccountSession)> {
        let backend: Arc<dyn BackendImpl> = Arc::from(backend);
        if backend.get_instance_metadata().await?.is_some() {
            return Err(InstanceError::InstanceAlreadyExists.into());
        }
        Self::create_internal(backend, clock, initial, None).await
    }

    // Clock injection is exposed only through the pre-built-backend
    // variants ([`open_backend_with_clock`] and [`create_backend_with_clock`]).
    // The URL-based `connect_*` constructors deliberately have no
    // `_with_clock` siblings: every existing test that needs deterministic
    // timestamps already builds an `InMemory` backend directly, so a URL-
    // shaped clock entry point would be dead weight.

    // ============ Internal URL dispatchers ============

    async fn connect_impl(url: &str, clock: Arc<dyn Clock>) -> Result<Self> {
        let parsed = url::parse(url)?;
        match parsed {
            url::ConnectionUrl::Sqlite { url } => Self::connect_sqlite(&url, clock).await,
            url::ConnectionUrl::Postgres { url } => Self::connect_postgres(&url, clock).await,
            url::ConnectionUrl::Unix { socket_path } => {
                Self::connect_unix_socket(socket_path, clock).await
            }
            url::ConnectionUrl::Memory { snapshot_path } => {
                Self::connect_memory(snapshot_path, clock).await
            }
        }
    }

    async fn connect_or_create_impl(
        url: &str,
        initial: NewAccount,
        clock: Arc<dyn Clock>,
    ) -> Result<(Self, Option<AccountSession>)> {
        let parsed = url::parse(url)?;
        match parsed {
            url::ConnectionUrl::Sqlite { url } => {
                let backend = open_sqlite_backend(&url).await?;
                Self::connect_or_create_backend_impl(Arc::from(backend), initial, clock, None).await
            }
            url::ConnectionUrl::Postgres { url } => {
                let backend = open_postgres_backend(&url).await?;
                Self::connect_or_create_backend_impl(Arc::from(backend), initial, clock, None).await
            }
            url::ConnectionUrl::Unix { socket_path } => {
                // Daemons own their own initialisation. connect_or_create
                // against `unix://` degrades to a plain connect; `initial`
                // is unused on this arm. Log it so the silent drop is
                // discoverable when debugging "why didn't my initial user
                // get created?" on a remote URL.
                tracing::debug!(
                    socket_path = %socket_path.display(),
                    username = %initial.username,
                    "connect_or_create against `unix://` is degrading to `connect`; \
                     `initial` is ignored — daemons own their own initialisation. \
                     Run `eidetica daemon init` to bootstrap a daemon-side instance."
                );
                let instance = Self::connect_unix_socket(socket_path, clock).await?;
                Ok((instance, None))
            }
            url::ConnectionUrl::Memory { snapshot_path } => {
                use crate::backend::database::InMemory;
                // Build the backend from a single `try_load_from_file` call.
                // `Ok(None)` means the file didn't exist at read time (the
                // bootstrap-friendly "first run" case → empty backend).
                // `Ok(Some(loaded))` means the file existed and parsed; if
                // it carries no instance metadata it's foreign data that
                // happened to satisfy the `SerializableDatabase` shape, and
                // we refuse to bootstrap over it (the next snapshot would
                // silently overwrite the caller's file). Doing the existence
                // test and the read in one call removes the TOCTOU window a
                // separate `path.exists()` check would open.
                let backend: Box<dyn BackendImpl> = match snapshot_path.as_deref() {
                    None => Box::new(InMemory::new()),
                    Some(path) => {
                        let loaded = InMemory::try_load_from_file(path).await.map_err(|e| {
                            InstanceError::InvalidSnapshot {
                                path: path.to_path_buf(),
                                reason: e.to_string(),
                            }
                        })?;
                        match loaded {
                            None => Box::new(InMemory::new()),
                            Some(loaded) => {
                                let boxed: Box<dyn BackendImpl> = Box::new(loaded);
                                if boxed.get_instance_metadata().await?.is_none() {
                                    return Err(InstanceError::InvalidSnapshot {
                                        path: path.to_path_buf(),
                                        reason: "snapshot file exists but contains no instance \
                                             metadata; refusing to bootstrap on top of foreign \
                                             data. Delete or move the file to create a fresh \
                                             instance at this path."
                                            .into(),
                                    }
                                    .into());
                                }
                                boxed
                            }
                        }
                    }
                };
                Self::connect_or_create_backend_impl(
                    Arc::from(backend),
                    initial,
                    clock,
                    snapshot_path,
                )
                .await
            }
        }
    }

    /// Internal: load-or-bootstrap against a pre-built backend, optionally
    /// remembering a snapshot path so Drop / flush can write to it.
    async fn connect_or_create_backend_impl(
        backend: Arc<dyn BackendImpl>,
        initial: NewAccount,
        clock: Arc<dyn Clock>,
        snapshot_path: Option<PathBuf>,
    ) -> Result<(Self, Option<AccountSession>)> {
        if let Some(metadata) = backend.get_instance_metadata().await? {
            let instance = Self::open_impl_arc_with_metadata(backend, clock, metadata).await?;
            instance.set_snapshot_path(snapshot_path);
            Ok((instance, None))
        } else {
            let (instance, user) = Self::create_internal(backend, clock, initial, None).await?;
            instance.set_snapshot_path(snapshot_path);
            Ok((instance, Some(user)))
        }
    }

    // ============ Backend connection helpers ============

    #[cfg(all(unix, feature = "service"))]
    async fn connect_unix_socket(socket_path: PathBuf, clock: Arc<dyn Clock>) -> Result<Self> {
        let conn = crate::service::client::RemoteConnection::connect(&socket_path).await?;
        // Keep a clone for the post-construction `attach_instance` call:
        // the reader task spawned inside `RemoteConnection::connect` needs a
        // `WeakInstance` to route push notifications into, and the Instance
        // doesn't exist yet here.
        let conn_for_attach = conn.clone();
        let backend: Arc<dyn Backend> = Arc::new(RemoteBackend::new(conn, None));

        // Load metadata from the remote backend
        let metadata = backend
            .get_instance_metadata()
            .await?
            .ok_or(InstanceError::DeviceKeyNotFound)?;

        // No local secrets — keys are held server-side after login.
        let inner = Arc::new(InstanceInternal {
            writer_cache: Arc::default(),
            backend,
            clock,
            sync: std::sync::OnceLock::new(),
            spent_request_nonces: SpentRequestNonces::default(),
            metadata,
            secrets: None,
            snapshot_path: Mutex::new(None),
            write_callbacks: Mutex::new(HashMap::new()),
            global_write_callbacks: Mutex::new(Vec::new()),
            next_callback_id: AtomicU64::new(0),
            tree_locks: Mutex::new(HashMap::new()),
            blob_lock: tokio::sync::Mutex::new(()),
            inbound_blob_slots: Default::default(),
            outbound_blob_slots: Default::default(),
            blob_fetch: Arc::default(),
            blob_fetch_slots: Arc::new(tokio::sync::Semaphore::new(
                wanted_blobs::MAX_CONCURRENT_BLOB_FETCHES,
            )),
            blob_runner: Default::default(),
        });
        let instance = Self { inner };
        // Hand the reader task a Weak reference so it can dispatch
        // server-pushed `Notification::DatabaseWrite` frames into this
        // Instance's callback registry. Must run *after* the Instance is
        // constructed; until then the reader task drops notifications
        // (none can arrive because the client only subscribes lazily on
        // the first `Database::on_write` call).
        conn_for_attach.attach_instance(instance.downgrade());
        Ok(instance)
    }

    #[cfg(not(all(unix, feature = "service")))]
    async fn connect_unix_socket(_socket_path: PathBuf, _clock: Arc<dyn Clock>) -> Result<Self> {
        Err(InstanceError::BackendUnavailable {
            scheme: "unix",
            missing_feature: "service",
        }
        .into())
    }

    async fn connect_sqlite(url: &str, clock: Arc<dyn Clock>) -> Result<Self> {
        let backend = open_sqlite_backend(url).await?;
        Self::open_impl(backend, clock).await
    }

    async fn connect_postgres(url: &str, clock: Arc<dyn Clock>) -> Result<Self> {
        let backend = open_postgres_backend(url).await?;
        Self::open_impl(backend, clock).await
    }

    async fn connect_memory(snapshot_path: Option<PathBuf>, clock: Arc<dyn Clock>) -> Result<Self> {
        use crate::backend::database::InMemory;
        // Strict load: a snapshot URL that points at a non-existent file
        // cannot satisfy `connect`'s "must already be initialised" contract.
        // `try_load_from_file` returns `Ok(None)` when the file doesn't
        // exist, which we translate into a pointed `InvalidSnapshot`. Using
        // the same call for the existence test and the read removes the
        // TOCTOU window a separate `path.exists()` check would open: if the
        // file vanishes mid-call, the underlying `read_to_string` surfaces
        // `NotFound` and lands us in the same `None` arm.
        let backend: Box<dyn BackendImpl> = match snapshot_path.as_deref() {
            None => Box::new(InMemory::new()),
            Some(path) => {
                let loaded = InMemory::try_load_from_file(path).await.map_err(|e| {
                    InstanceError::InvalidSnapshot {
                        path: path.to_path_buf(),
                        reason: e.to_string(),
                    }
                })?;
                match loaded {
                    Some(loaded) => Box::new(loaded),
                    None => {
                        return Err(InstanceError::InvalidSnapshot {
                            path: path.to_path_buf(),
                            reason: "snapshot file does not exist; \
                                     use `Instance::connect_or_create` to bootstrap a new instance \
                                     at this path, or pass `memory://` for an ephemeral instance"
                                .into(),
                        }
                        .into());
                    }
                }
            }
        };
        let instance = Self::open_impl(backend, clock).await?;
        instance.set_snapshot_path(snapshot_path);
        Ok(instance)
    }

    /// Flush deferred persistence state to disk.
    ///
    /// For an `Instance` constructed via a `memory:///path.json` URL, this
    /// writes the current backend state to the snapshot path (atomic on
    /// POSIX — `<path>.tmp` then rename). For sqlite/postgres/unix
    /// backends this is a no-op; those storage layers handle persistence
    /// inline.
    ///
    /// Idempotent and reentrant — call it as often as you like at
    /// well-defined checkpoints. The snapshot path stays armed, so the
    /// [`Drop`] fallback continues to fire on the last handle as a safety
    /// net. The `Instance` (and any clones) remain fully usable after
    /// `flush()` returns; this is not a shutdown.
    ///
    /// If `flush()` fails (e.g. nonexistent parent directory), the error
    /// surfaces in the `Result`. Drop will later try the same write and
    /// fail the same way, logging via `tracing::error!`. The duplicate
    /// signal is intentional — Drop must report what it sees.
    ///
    /// **Blocking I/O note:** the snapshot write is synchronous
    /// (`std::fs::write` + `rename`) and runs inline on the caller. Hence
    /// the sync signature — there is no `.await` inside. If you're calling
    /// from a tokio task, this briefly blocks the runtime worker;
    /// negligible for small snapshots.
    pub fn flush(&self) -> Result<()> {
        // Acquire the snapshot_path lock once and hold it across the
        // write — the lock both gates the path slot and serializes the
        // sync I/O so concurrent flushes don't clobber each other's
        // staging tempfile. The path stays armed (we read, don't take)
        // so subsequent flushes and the Drop safety net keep working.
        let guard = self
            .inner
            .snapshot_path
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(path) = guard.as_deref() {
            self.inner.save_snapshot_locked(path)?;
        }
        Ok(())
    }

    /// Write a JSON snapshot of the in-memory backend to `path`.
    ///
    /// The write goes to `<path>.tmp` and then renames into place. On POSIX
    /// the rename is atomic; on Windows it is not atomic when the
    /// destination already exists. Returns
    /// [`InstanceError::SnapshotNotSupported`] on any backend other than
    /// the in-memory backend.
    pub fn snapshot_to_path(&self, path: impl AsRef<std::path::Path>) -> Result<()> {
        let _guard = self
            .inner
            .snapshot_path
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        self.inner.save_snapshot_locked(path.as_ref())
    }

    /// Stash the snapshot path on the InstanceInternal so Drop / close can
    /// find it. Only meaningful for in-memory backends — no-op for others.
    fn set_snapshot_path(&self, path: Option<PathBuf>) {
        if path.is_none() {
            return;
        }
        // Poison-tolerant: a panic in another holder must not strand the
        // Instance — the snapshot path is a simple swappable Option.
        let mut guard = self
            .inner
            .snapshot_path
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = path;
    }

    /// Internal load-only implementation that works with any clock.
    async fn open_impl(backend: Box<dyn BackendImpl>, clock: Arc<dyn Clock>) -> Result<Self> {
        let backend: Arc<dyn BackendImpl> = Arc::from(backend);

        // Strict: require existing InstanceMetadata. Initialisation is the
        // caller's responsibility (`connect_or_create` / `connect_or_create_backend`).
        let metadata = backend
            .get_instance_metadata()
            .await?
            .ok_or(InstanceError::NotInitialized)?;

        Self::open_impl_arc_with_metadata(backend, clock, metadata).await
    }

    /// Load-only helper that accepts an already-arc'd backend and the
    /// already-fetched metadata. Used by `connect_or_create_backend_impl`,
    /// which has already inspected metadata to choose between the load
    /// and bootstrap arms — passing it through avoids a redundant
    /// `get_instance_metadata` round-trip.
    async fn open_impl_arc_with_metadata(
        backend: Arc<dyn BackendImpl>,
        clock: Arc<dyn Clock>,
        metadata: InstanceMetadata,
    ) -> Result<Self> {
        let secrets = backend
            .get_instance_secrets()
            .await?
            .ok_or(InstanceError::MissingLocalDeviceKey)?;
        Self::from_local(backend, clock, metadata, secrets)
    }

    fn from_local(
        backend: Arc<dyn BackendImpl>,
        clock: Arc<dyn Clock>,
        metadata: InstanceMetadata,
        secrets: InstanceSecrets,
    ) -> Result<Self> {
        if secrets.signing_key.public_key() != metadata.id {
            return Err(InstanceError::DeviceKeyMismatch.into());
        }
        let inner = Arc::new(InstanceInternal {
            writer_cache: Arc::default(),
            backend: Arc::new(LocalBackend::new(backend)),
            clock,
            sync: std::sync::OnceLock::new(),
            spent_request_nonces: SpentRequestNonces::default(),
            metadata,
            secrets: Some(secrets),
            snapshot_path: Mutex::new(None),
            write_callbacks: Mutex::new(HashMap::new()),
            global_write_callbacks: Mutex::new(Vec::new()),
            next_callback_id: AtomicU64::new(0),
            tree_locks: Mutex::new(HashMap::new()),
            blob_lock: tokio::sync::Mutex::new(()),
            inbound_blob_slots: Default::default(),
            outbound_blob_slots: Default::default(),
            blob_fetch: Arc::default(),
            blob_fetch_slots: Arc::new(tokio::sync::Semaphore::new(
                wanted_blobs::MAX_CONCURRENT_BLOB_FETCHES,
            )),
            blob_runner: Default::default(),
        });
        Ok(Self { inner })
    }

    /// Internal create implementation. Returns the new `Instance` along with
    /// the just-bootstrapped initial `AccountSession`, materialised directly from the
    /// keys we generated (no redundant login round-trip).
    async fn create_internal(
        backend: Arc<dyn BackendImpl>,
        clock: Arc<dyn Clock>,
        initial: NewAccount,
        device_key_dir: Option<&Path>,
    ) -> Result<(Self, AccountSession)> {
        use crate::account::system_databases::{
            create_accounts_database, create_databases_tracking,
        };

        // 1. Reserve the separate credential store before any bootstrap writes.
        // A stale or unavailable store must not leave new system roots behind.
        let secrets = InstanceSecrets {
            signing_key: PrivateKey::generate(),
        };
        let device_id = secrets.signing_key.public_key();
        if let Some(directory) = device_key_dir {
            credential_store::create(directory, secrets.clone()).await?;
        }

        // 2. Create system databases with device_key passed directly
        // Create a temporary Instance for database creation (databases will store full IDs later)
        //
        // SAFETY: The temporary instance has empty users_db_id and databases_db_id placeholders.
        // This is safe because:
        // 1. We only use it to create new system databases via Database::create()
        // 2. Database::create() doesn't access the instance's system database IDs
        // 3. The system databases don't exist yet, so their IDs can't be referenced
        // 4. The temporary instance is only used during initial setup and discarded
        // 5. The real instance is constructed afterward with the correct database IDs
        let temp_instance = Self {
            inner: Arc::new(InstanceInternal {
                writer_cache: Arc::default(),
                backend: Arc::new(LocalBackend::new(Arc::clone(&backend))),
                clock: Arc::clone(&clock),
                sync: std::sync::OnceLock::new(),
                spent_request_nonces: SpentRequestNonces::default(),
                metadata: InstanceMetadata {
                    id: device_id.clone(),
                    users_db: ID::default(), // Placeholder - system DBs don't exist yet
                    databases_db: ID::default(), // Placeholder - system DBs don't exist yet
                    sync_db: None,
                },
                secrets: Some(secrets.clone()),
                snapshot_path: Mutex::new(None),
                write_callbacks: Mutex::new(HashMap::new()),
                global_write_callbacks: Mutex::new(Vec::new()),
                next_callback_id: AtomicU64::new(0),
                tree_locks: Mutex::new(HashMap::new()),
                blob_lock: tokio::sync::Mutex::new(()),
                inbound_blob_slots: Default::default(),
                outbound_blob_slots: Default::default(),
                blob_fetch: Arc::default(),
                blob_fetch_slots: Arc::new(tokio::sync::Semaphore::new(
                    wanted_blobs::MAX_CONCURRENT_BLOB_FETCHES,
                )),
                blob_runner: Default::default(),
            }),
        };
        let users_db = create_accounts_database(&temp_instance, &secrets.signing_key).await?;
        let databases_db = create_databases_tracking(&temp_instance, &secrets.signing_key).await?;

        // 3. Publish metadata only once the device key has been saved. In
        // separate-store mode no key material is written to the backend.
        if device_key_dir.is_none() {
            backend.set_instance_secrets(&secrets).await?;
        }

        let metadata = InstanceMetadata {
            id: device_id,
            users_db: users_db.root_id().clone(),
            databases_db: databases_db.root_id().clone(),
            sync_db: None,
        };
        backend.set_instance_metadata(&metadata).await?;

        // 4. Build real instance
        let inner = Arc::new(InstanceInternal {
            writer_cache: Arc::default(),
            backend: Arc::new(LocalBackend::new(backend)),
            clock,
            sync: std::sync::OnceLock::new(),
            spent_request_nonces: SpentRequestNonces::default(),
            metadata,
            secrets: Some(secrets),
            snapshot_path: Mutex::new(None),
            write_callbacks: Mutex::new(HashMap::new()),
            global_write_callbacks: Mutex::new(Vec::new()),
            next_callback_id: AtomicU64::new(0),
            tree_locks: Mutex::new(HashMap::new()),
            blob_lock: tokio::sync::Mutex::new(()),
            inbound_blob_slots: Default::default(),
            outbound_blob_slots: Default::default(),
            blob_fetch: Arc::default(),
            blob_fetch_slots: Arc::new(tokio::sync::Semaphore::new(
                wanted_blobs::MAX_CONCURRENT_BLOB_FETCHES,
            )),
            blob_runner: Default::default(),
        });

        let instance = Self { inner };

        // 5. Bootstrap the initial user. The first user created on an
        // instance is automatically promoted to Admin on the system
        // databases by `system_databases::create_account`'s
        // first-user-becomes-admin logic.
        let users_db = instance.users_db().await?;
        let (login_id, account_info, _root_key) = crate::account::system_databases::create_account(
            &users_db,
            &instance,
            &initial.username,
            &initial.password,
        )
        .await?;

        // 6. Unlock the authenticated local bundle without a second directory
        // lookup, then materialise the registered AccountSession.
        let user = crate::account::system_databases::build_account_session(
            &instance,
            &login_id,
            &account_info,
            account_info
                .credentials
                .unlock(&account_info.account_id, &initial.password)?,
        )
        .await?;

        Ok((instance, user))
    }

    /// Get a reference to the backend seam.
    pub fn backend(&self) -> &Arc<dyn Backend> {
        &self.inner.backend
    }

    pub(crate) fn writer_cache(&self) -> Arc<crate::transaction::WriterCache> {
        self.inner.writer_cache.clone()
    }

    /// The concrete in-process storage engine, or [`OperationNotSupported`] on
    /// a remote instance.
    ///
    /// Off-seam local-only operations (instance secrets, verification-status
    /// mutation, `all_roots`/`get_tree` raw dumps, scope-keyed cache) are
    /// performed through this accessor, so they are reachable only where a
    /// concrete local backend exists.
    ///
    /// [`OperationNotSupported`]: InstanceError::OperationNotSupported
    pub(crate) fn require_local_engine(&self) -> Result<Arc<dyn BackendImpl>> {
        self.inner.backend.local_engine().ok_or_else(|| {
            InstanceError::OperationNotSupported {
                operation: "local backend engine on remote instance".to_string(),
            }
            .into()
        })
    }

    /// The remote connection backing this instance, if it was created via
    /// [`connect`](Self::connect). Returns `None` for local instances.
    ///
    /// Useful for constructing a [`Database`](crate::Database) that routes
    /// reads through the Database-level wire API while sharing the same
    /// connection and session as the instance's write path. Calling
    /// [`RemoteConnection::retire`](crate::service::RemoteConnection::retire)
    /// on the returned handle also retires this Instance and all handles sharing
    /// its connection; reconnect by constructing a fresh Instance.
    #[cfg(all(unix, feature = "service"))]
    pub fn remote_connection(&self) -> Option<RemoteConnection> {
        self.inner.backend.remote_connection()
    }

    /// Check whether the Instance's backend can read an entry.
    ///
    /// `false` can mean the entry is missing, access was denied, or a backend
    /// or connection error occurred. On a connected Instance this uses the
    /// connection's session identity, not a per-database identity. To read an
    /// entry and handle errors, use [`Database::get_entry`](crate::Database::get_entry)
    /// on a handle opened with the intended database identity.
    pub async fn has_entry(&self, id: &ID) -> bool {
        self.inner.backend.get(id).await.is_ok()
    }

    /// Check whether the Instance's backend reports a nonempty tip snapshot.
    ///
    /// Unlike [`Self::has_entry`], this checks tip state rather than the root
    /// entry. An empty snapshot or any error (including denial or connection
    /// failure) returns `false`. On a connected Instance this uses the
    /// connection's session identity, not a per-database identity. To inspect
    /// the selected tip frontier and handle errors, use
    /// [`Database::snapshot`](crate::Database::snapshot) on a handle opened with
    /// the intended database identity. A successful snapshot can still be empty.
    pub async fn has_database(&self, root_id: &ID) -> bool {
        match self.inner.backend.snapshot(root_id).await {
            Ok(snap) => !snap.is_empty(),
            Err(_) => false,
        }
    }

    // === Blob Storage (content-addressed, out-of-band from the entry DAG) ===

    /// Store bytes in the local blob tier and return their content address.
    ///
    /// The returned [`ID`] is the raw-codec (`0x55`) BLAKE3 CID of the bytes;
    /// embed it (as a string, or inside a typed reference) in any store value
    /// to "attach" the blob. Idempotent — the same bytes always yield the same
    /// CID; a re-store refreshes access time without adding another blob. This does NOT
    /// commit anything to the DAG: the caller embeds the returned CID in a
    /// store value and commits that entry normally.
    ///
    /// Rejects blobs larger than [`DEFAULT_MAX_BLOB_BYTES`](crate::backend::DEFAULT_MAX_BLOB_BYTES)
    /// ([`BackendError::BlobTooLarge`]);
    ///
    /// Routes through the backend seam, so it works on both local and remote
    /// (daemon-backed) instances. On a remote instance the bytes are submitted
    /// over the service wire as a global blob (`PutBlob`); the daemon
    /// re-verifies the content address.
    pub async fn put_blob(&self, data: impl Into<Vec<u8>>) -> Result<ID> {
        let data = data.into();
        crate::backend::validate_blob_size(data.len())?;
        let cid = ID::from_bytes(&data);
        self.persist_blob(&cid, data).await?;
        Ok(cid)
    }

    /// Store bytes and return a typed [`BlobRef`](crate::blob::BlobRef) carrying
    /// both the content address and the size.
    ///
    /// Identical to [`put_blob`](Self::put_blob) except for the return type: the
    /// reference is ready to embed in a Store value, with a declared size that
    /// readers can check before reading bytes. Resolve it with
    /// [`get_blob_ref`](Self::get_blob_ref).
    pub async fn put_blob_ref(&self, data: impl Into<Vec<u8>>) -> Result<crate::blob::BlobRef> {
        let data = data.into();
        let size = data.len() as u64;
        let cid = self.put_blob(data).await?;
        Ok(crate::blob::BlobRef::new(cid, size))
    }

    /// Read a blob's bytes by content address from this Instance's storage.
    ///
    /// Local only: on an embedded Instance this is its own store, on a
    /// connected Instance the daemon's store. It never asks peers.
    /// Returns `Ok(None)` if absent. Returned bytes are guaranteed to hash to
    /// `cid`. Errors with
    /// [`BlobInvalidCodec`](crate::backend::errors::BackendError::BlobInvalidCodec)
    /// if `cid` is not a raw-codec blob address.
    pub async fn get_blob(&self, cid: &ID) -> Result<Option<Vec<u8>>> {
        self.get_blob_local(cid).await
    }

    /// Resolve a blob named by a [`BlobRef`](crate::blob::BlobRef), using the
    /// declared size as both an up-front guard and a post-fetch integrity check.
    ///
    /// The declared `size` is enforced *before* any fetch: a reference larger
    /// than [`DEFAULT_MAX_BLOB_BYTES`](crate::backend::DEFAULT_MAX_BLOB_BYTES) is
    /// rejected with
    /// [`BlobTooLarge`](crate::backend::errors::BackendError::BlobTooLarge)
    /// before reading (size-before-fetch, §5.4). Resolution then
    /// reads local storage exactly as [`get_blob`](Self::get_blob), and the bytes
    /// must be exactly `size` long — a content address pins identity but not
    /// declared length, so a mismatch is rejected with
    /// [`BlobSizeMismatch`](crate::backend::errors::BackendError::BlobSizeMismatch).
    /// `Ok(None)` if the blob is not held locally.
    pub async fn get_blob_ref(&self, blob_ref: &crate::blob::BlobRef) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_size(usize::try_from(blob_ref.size).unwrap_or(usize::MAX))?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.remote_connection() {
            crate::backend::validate_blob_cid(&blob_ref.cid)?;
            return conn.get_blob_ref_remote(blob_ref).await;
        }
        self.get_blob_local_checked(&blob_ref.cid, |bytes| {
            crate::backend::verify_blob_size(&blob_ref.cid, blob_ref.size, bytes.len() as u64)
        })
        .await
    }

    /// Publish verified bytes and stamp recency in the storage engine, under
    /// the same lock as GC. A remote put uses the daemon's clock, not the client's.
    pub(crate) async fn persist_blob(&self, cid: &ID, data: Vec<u8>) -> Result<()> {
        let _guard = self.inner.blob_lock.lock().await;
        self.inner
            .backend
            .put_blob(cid, data, self.inner.clock.as_ref())
            .await
    }

    /// Local-only blob lookup; never consults sync peers.
    ///
    /// Routes through the backend seam: on a local instance this is the
    /// in-process engine; on a remote instance it is the daemon's own store
    /// (still not a peer fetch). Returns `Ok(None)` if absent.
    pub async fn get_blob_local(&self, cid: &ID) -> Result<Option<Vec<u8>>> {
        self.get_blob_local_checked(cid, |_| Ok(())).await
    }

    /// Check a verified hit before refreshing recency, under the same lock as GC.
    pub(crate) async fn get_blob_local_checked(
        &self,
        cid: &ID,
        check: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_cid(cid)?;
        let _guard = self.inner.blob_lock.lock().await;
        let blob = self.inner.backend.get_blob(cid).await?;
        if let Some(bytes) = &blob {
            check(bytes)?;
            // On a remote backend the daemon stamps its own reads.
            if let Some(engine) = self.inner.backend.local_engine() {
                self.stamp_blob_read(engine.as_ref(), cid).await?;
            }
        }
        Ok(blob)
    }

    /// Read a byte range of a blob from this Instance's storage.
    ///
    /// `range` is a half-open byte range into the blob, clamped to the blob's
    /// length: an over-long `end` yields the available tail, and a `start` at or
    /// past the end yields an empty slice. Local only, like
    /// [`get_blob`](Self::get_blob); `Ok(None)` means the blob is not held.
    /// Errors with
    /// [`BlobInvalidCodec`](crate::backend::errors::BackendError::BlobInvalidCodec)
    /// for a non-raw `cid`.
    ///
    /// An in-process engine reads only the requested window from storage,
    /// and a connected Instance asks its daemon for just that window.
    pub async fn get_blob_range(
        &self,
        cid: &ID,
        range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_cid(cid)?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.remote_connection() {
            return conn
                .get_blob_range_remote(cid.clone(), range.start, range.end)
                .await;
        }
        self.get_blob_range_local_checked(cid, range, |_| Ok(()))
            .await
    }

    /// Read and verify just the local window with its persisted Bao outboard.
    /// Check the decoded bytes before refreshing recency, under the GC lock.
    /// Returns `Ok(None)` if there is no local engine or the blob is absent.
    pub(crate) async fn get_blob_range_local_checked(
        &self,
        cid: &ID,
        range: std::ops::Range<u64>,
        check: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_cid(cid)?;
        let Some(engine) = self.inner.backend.local_engine() else {
            return Ok(None);
        };
        let _guard = self.inner.blob_lock.lock().await;
        let Some(encoded) =
            Self::encode_blob_range_local(engine.as_ref(), cid, range.clone()).await?
        else {
            return Ok(None);
        };
        let bytes = crate::blob::bao::decode_range(cid, range, &encoded)?;
        check(&bytes)?;
        self.stamp_blob_read(engine.as_ref(), cid).await?;
        Ok(Some(bytes))
    }

    async fn stamp_blob_read(&self, engine: &dyn BackendImpl, cid: &ID) -> Result<()> {
        let now = self.inner.clock.now_millis() as i64;
        if !engine.stamp_blob_accessed(cid, now).await? {
            return Err(BackendError::StateInconsistency {
                reason: "blob read stamp did not update exactly one row".into(),
            }
            .into());
        }
        Ok(())
    }

    pub(crate) fn inbound_blob_slots(&self) -> &Arc<tokio::sync::Semaphore> {
        self.inner
            .inbound_blob_slots
            .get_or_init(new_inbound_blob_slots)
    }

    pub(crate) fn outbound_blob_slots(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(
            self.inner.outbound_blob_slots.get_or_init(|| {
                Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BLOB_COMMANDS))
            }),
        )
    }

    /// Encode a range for a peer from local storage only, without refreshing
    /// the blob's GC grace window.
    pub(crate) async fn encode_blob_range_for_peer(
        &self,
        cid: &ID,
        range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_cid(cid)?;
        let _guard = self.inner.blob_lock.lock().await;
        let engine = self.local_blob_engine()?;
        Self::encode_blob_range_local(engine.as_ref(), cid, range).await
    }

    /// Read and encode the chunk-aligned window without stamping access.
    /// The caller holds the GC lock across read, admission and stamping.
    async fn encode_blob_range_local(
        engine: &dyn BackendImpl,
        cid: &ID,
        range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        let Some((size, outboard)) = engine.get_blob_header(cid).await? else {
            return Ok(None);
        };
        // Check persisted metadata before it controls the storage read, not
        // only when the Bao encoder receives the resulting window.
        if size > crate::backend::DEFAULT_MAX_BLOB_BYTES as u64 {
            return Err(crate::backend::BackendError::BlobTooLarge {
                size: size.try_into().unwrap_or(usize::MAX),
                max: crate::backend::DEFAULT_MAX_BLOB_BYTES,
            }
            .into());
        }
        // Read only the chunk-aligned window the encoder needs, not the blob.
        let window = crate::blob::bao::serve_window(size, range.clone());
        let window_bytes = engine
            .get_blob_range(cid, window.clone())
            .await?
            .ok_or_else(|| crate::backend::BackendError::BlobStreamInvalid { cid: cid.clone() })?;
        let encoded = crate::blob::bao::encode_range_with_outboard(
            cid,
            size,
            &outboard,
            window.start,
            &window_bytes,
            range,
        )?;
        Ok(Some(encoded))
    }

    /// Whether local storage records a complete blob for `cid`.
    /// Advisory: never consults peers or verifies the bytes again.
    pub(crate) async fn has_blob_local(&self, cid: &ID) -> Result<bool> {
        crate::backend::validate_blob_cid(cid)?;
        let engine = self.local_blob_engine()?;
        engine.has_blob(cid).await
    }

    /// Receive `range` of a blob for a Database: local storage first, then
    /// that Database's peers. Check a local hit before stamping recency, or
    /// check received bytes before returning them without storing them.
    ///
    /// `Ok(None)` only after complete provider preparation for the bounded
    /// round and an absent answer from every provider asked. No providers,
    /// incomplete preparation, or provider failures result in
    /// [`SyncError::BlobUnavailable`](crate::sync::SyncError::BlobUnavailable).
    pub(crate) async fn fetch_blob_range_for_database(
        &self,
        database: &ID,
        cid: &ID,
        range: std::ops::Range<u64>,
        check: impl Fn(&[u8]) -> Result<()>,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(bytes) = self
            .get_blob_range_local_checked(cid, range.clone(), &check)
            .await?
        {
            return Ok(Some(bytes));
        }
        let sync = self.sync().ok_or(crate::sync::SyncError::SyncNotEnabled)?;
        let bytes = sync.fetch_blob_for_database(database, cid, range).await?;
        if let Some(bytes) = &bytes {
            check(bytes)?;
        }
        Ok(bytes)
    }

    // === Local blob garbage collection ===

    /// Storage for local GC. Connected clients route GC to their daemon before
    /// reaching this helper.
    fn local_blob_engine(&self) -> Result<std::sync::Arc<dyn crate::backend::BackendImpl>> {
        self.inner
            .backend
            .local_engine()
            .ok_or_else(|| InstanceError::BlobOpRequiresLocalEngine.into())
    }

    /// Garbage-collect unowned locally-held cache bytes.
    ///
    /// Blobs wanted by any Database registration are never evicted, nor are
    /// blobs accessed within [`GcOptions::min_age_ms`] (the grace window that
    /// protects a just-written but not-yet-pinned blob from a concurrent
    /// sweep). Among the remaining (unpinned, aged-out) blobs, eviction is
    /// **least-recently-used first**:
    /// - [`GcOptions::max_total_bytes`] `= Some(n)`: evict LRU blobs until total
    ///   blob bytes are `≤ n` (a no-op if already under).
    /// - `= None`: evict every collectable unpinned blob.
    ///
    /// Deletion is complete-only (a blob is removed whole). Returns a
    /// [`GcReport`] of aggregate counts/bytes — never the list of swept CIDs
    /// (no enumeration is exposed). On a remote instance the pass runs on
    /// the daemon, which owns the blobs and evaluates the grace window against
    /// its own clock.
    pub async fn gc_blobs(&self, opts: GcOptions) -> Result<GcReport> {
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.remote_connection() {
            return conn.gc_blobs_remote(opts).await;
        }
        let _guard = self.inner.blob_lock.lock().await;
        let engine = self.local_blob_engine()?;
        let now = self.inner.clock.now_millis() as i64;

        self.prune_unregistered_blob_pins_locked().await?;
        let pinned = engine.pinned_cids().await?;
        let metas = engine.all_blob_meta().await?;
        Self::sweep_blob_candidates(engine.as_ref(), now, opts, pinned, metas).await
    }

    async fn sweep_blob_candidates(
        engine: &dyn BackendImpl,
        now: i64,
        opts: GcOptions,
        pinned: HashSet<ID>,
        mut metas: Vec<BlobMeta>,
    ) -> Result<GcReport> {
        // Validate the aggregate before the first deletion. Reclaimed and
        // pinned sizes below sum subsets of this same bounded total.
        let total_bytes = metas
            .iter()
            .try_fold(0u64, |total, meta| total.checked_add(meta.size))
            .ok_or_else(|| BackendError::StateInconsistency {
                reason: "total blob size exceeds u64".into(),
            })?;

        // Eviction candidates: unpinned and outside the grace window. Sorted
        // least-recently-used first.
        let mut candidates: Vec<_> = metas
            .iter_mut()
            .filter(|m| {
                !pinned.contains(&m.cid)
                    && m.last_accessed <= now
                    && now.saturating_sub(m.last_accessed) as u64 >= opts.min_age_ms
            })
            .collect();
        candidates.sort_by_key(|m| m.last_accessed);

        let mut current_total = total_bytes;
        let mut reclaimed_bytes = 0u64;
        let mut evicted_count = 0usize;
        for m in candidates {
            // Stop early once we're under the target (size-driven mode).
            if let Some(max) = opts.max_total_bytes
                && current_total <= max
            {
                break;
            }
            if engine.evict_blob(m).await? {
                current_total = current_total.saturating_sub(m.size);
                reclaimed_bytes += m.size;
                evicted_count += 1;
                m.size = 0;
            }
        }

        // Include pins added after selection, but not pins on bytes already
        // evicted. Pinning a CID that's not held is allowed at the engine seam.
        let pinned = engine.pinned_cids().await?;
        let pinned_bytes = metas
            .iter()
            .filter(|m| pinned.contains(&m.cid))
            .map(|m| m.size)
            .sum();
        Ok(GcReport {
            evicted_count,
            reclaimed_bytes,
            retained_bytes: current_total,
            pinned_bytes,
        })
    }

    /// Get a reference to the clock.
    ///
    /// The clock is used for timestamps in height calculations and peer tracking.
    pub(crate) fn clock(&self) -> &dyn Clock {
        &*self.inner.clock
    }

    pub(crate) fn spent_request_nonces(&self) -> &SpentRequestNonces {
        &self.inner.spent_request_nonces
    }

    /// Get a cloned Arc of the clock.
    ///
    /// Used when passing the clock to components that need ownership (e.g., HeightCalculator).
    pub(crate) fn clock_arc(&self) -> Arc<dyn Clock> {
        self.inner.clock.clone()
    }

    // === Backend pass-through methods (pub(crate) for internal use) ===

    /// Get an entry from the backend
    pub(crate) async fn get(&self, id: &crate::entry::ID) -> Result<crate::entry::Entry> {
        self.inner.backend.get(id).await
    }

    // === System database accessors ===

    /// Get the _users database
    ///
    /// This constructs a Database instance on-the-fly to avoid circular references.
    /// On a local instance the device signing key is attached so users-table
    /// writes (e.g., the local `create_account` path) can sign. On a remote
    /// instance the device key lives on the daemon side and isn't available
    /// locally, so no key is attached — the returned handle is read-only.
    /// Write paths on a remote instance must instead go through
    /// [`Instance::users_db_for_session`], which attaches the caller's
    /// session signing key (e.g. admin's key on the `InstanceAdmin`
    /// `create_account` path) and routes through `Database::open_remote`.
    pub(crate) async fn users_db(&self) -> Result<Database> {
        let db = Database::open(self, &self.inner.metadata.users_db).await?;
        #[cfg(all(unix, feature = "service"))]
        if self.remote_connection().is_some() {
            return Ok(db);
        }
        Ok(db.with_key(self.signing_key()?.clone()))
    }

    /// Open the _users system database with a specific signing key (not the device
    /// key).  Used by the admin-session paths
    /// ([`InstanceAdmin`](crate::account::InstanceAdmin), `AccountSession::admin_check`) on
    /// remote instances where the device key is unavailable.
    pub(crate) async fn users_db_for_session(&self, signing_key: &PrivateKey) -> Result<Database> {
        self.open_system_db_for_session(&self.inner.metadata.users_db, signing_key)
            .await
    }

    /// Open a system database for an authenticated session.
    ///
    /// On a remote instance this routes every read through the connection's
    /// Database wire protocol ([`Database::open_remote`], a per-handle
    /// `RemoteBackend`), gated by the session key's identity — the plain
    /// [`Database::open`] path instead clones the instance's session backend,
    /// so on a connected instance its reads carry the connection's login
    /// identity. On a local instance it opens against the local backend as
    /// before. The signing key is attached for writes.
    pub(crate) async fn open_system_db_for_session(
        &self,
        root_id: &ID,
        signing_key: &PrivateKey,
    ) -> Result<Database> {
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.remote_connection() {
            // The daemon gates per-tree reads against the acting pubkey
            // from the request's identity hint, and the hint here is
            // `signing_key.public_key()` (the caller's chosen identity for
            // this DB). The hint must be in the connection's session keyset
            // — register it now so subsequent reads through the returned
            // `RemoteBackend` are accepted.
            conn.register_session_key(signing_key).await?;
            let identity = SigKey::from_pubkey(&signing_key.public_key());
            return Ok(Database::open_remote(
                self,
                conn.with_signer(signing_key.clone()),
                root_id,
                identity,
            )
            .await?
            .with_key(signing_key.clone()));
        }
        Ok(Database::open(self, root_id)
            .await?
            .with_key(signing_key.clone()))
    }

    /// Get the _databases tracking database
    ///
    /// Parallel to `users_db()` — opens the instance's database-registry
    /// system DB with the device signing key attached. Used by the
    /// instance-admin bootstrap path (`system_databases::create_account`) to add
    /// the first user's pubkey as `Admin(0)` on the registry, so subsequent
    /// admin-gated instance ops (e.g., `SetInstanceMetadata`) can authorize
    /// against the user's key instead of the device key.
    pub(crate) async fn databases_db(&self) -> Result<Database> {
        Ok(Database::open(self, &self.inner.metadata.databases_db)
            .await?
            .with_key(self.signing_key()?.clone()))
    }

    /// Root id of the `_databases` system DB.
    ///
    /// The service daemon uses this to gate admin-only ops
    /// (e.g., `SetInstanceMetadata`) against `_databases.auth_settings`:
    /// an instance admin is a user with `Admin` on `_databases`.
    pub(crate) fn databases_db_id(&self) -> &ID {
        &self.inner.metadata.databases_db
    }

    /// Root id of the `_users` system DB.
    ///
    /// Parallel to `databases_db_id()`. Lets an instance admin open `_users`
    /// keyed by their own signing key (rather than the device key that
    /// `users_db()` attaches), so admin-gated edits to `_users.auth_settings`
    /// resolve against the admin's identity.
    pub(crate) fn users_db_id(&self) -> &ID {
        &self.inner.metadata.users_db
    }

    // === Account Management ===

    /// Login an account with its password string.
    ///
    /// Opens this installation's registered [`AccountSession`] and unlocks its
    /// local keys. The login name is not the Account root ID. Provide the password
    /// string, including empty for passwordless accounts. On the Unix service,
    /// the daemon sends the initial encrypted record before proof of possession;
    /// unlock and signing happen in the client. Use only a trusted local socket.
    /// To open without a registered login, see [`AccountSession::from_signer`].
    ///
    /// # Arguments
    /// * `user_id` - Instance-local login name (username)
    /// * `password` - Password string; use an empty string for passwordless users.
    ///
    /// # Returns
    /// A Result containing the AccountSession
    pub async fn login_account(&self, user_id: &str, password: &str) -> Result<AccountSession> {
        // trusted_login retrieves the wrapped login record and unlocks it in
        // the client. Build the session from that result and exact-login-scoped
        // native state; neither the daemon nor the socket carries plaintext keys.
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.remote_connection() {
            let (login_id, account_info, signing_key) =
                conn.trusted_login(user_id, password).await?;
            return crate::account::system_databases::build_account_session(
                self,
                &login_id,
                &account_info,
                signing_key,
            )
            .await;
        }

        use crate::account::system_databases::login_account;
        let users_db = self.users_db().await?;
        login_account(&users_db, self, user_id, password).await
    }

    // === AccountSession-Sync Integration ===

    // === Device Identity Management ===
    //
    // The Instance's public identity is stored in InstanceMetadata, and the private
    // signing key is stored in InstanceSecrets. Both are cached in memory.

    /// Get the device signing key.
    ///
    /// # Internal Use Only
    ///
    /// This method provides direct access to the instance's cryptographic identity
    /// and is intended for internal operations that require the device key (sync,
    /// system database creation, authentication validation, etc.).
    ///
    /// These operations should only be performed by the server/instance administrator,
    /// but we don't verify that yet. Future versions may add admin permission checks.
    ///
    /// Similar to `Database::open` (without a key), this is a controlled escape hatch
    /// for internal library operations. Use with care - prefer AccountSession API for normal operations.
    ///
    /// Returns an error if this is a remote Instance that does not have access to the
    /// device key (e.g., connected via RPC where secrets are never transmitted).
    #[cfg(not(any(test, feature = "testing")))]
    pub(crate) fn signing_key(&self) -> Result<&PrivateKey> {
        self.inner
            .secrets
            .as_ref()
            .map(|s| &s.signing_key)
            .ok_or_else(|| InstanceError::DeviceKeyNotFound.into())
    }

    /// Test-only: Get the device signing key.
    ///
    /// This is exposed for testing purposes only. In production, use the AccountSession API.
    ///
    /// Returns an error if this is a remote Instance that does not have access to the
    /// device key.
    #[cfg(any(test, feature = "testing"))]
    pub fn signing_key(&self) -> Result<&PrivateKey> {
        self.inner
            .secrets
            .as_ref()
            .map(|s| &s.signing_key)
            .ok_or_else(|| InstanceError::DeviceKeyNotFound.into())
    }

    /// Get the instance identity (public key).
    ///
    /// # Returns
    /// The instance's public key identity.
    pub fn id(&self) -> PublicKey {
        self.inner.metadata.id.clone()
    }

    // === Synchronization Management ===
    //
    // These methods provide access to the Sync module for managing synchronization
    // settings and state for this database instance.

    /// Initializes the Sync module for this instance.
    ///
    /// Enables synchronization operations for this instance. This method is idempotent;
    /// calling it multiple times has no effect.
    ///
    /// # Errors
    /// Returns an error if the sync settings database cannot be created or if device key
    /// generation/storage fails.
    pub async fn enable_sync(&self) -> Result<()> {
        // Check if there is an existing Sync already loaded
        if self.inner.sync.get().is_some() {
            return Ok(());
        }

        // A remote Instance must not run sync client-side: building a Sync
        // here would spin up a background sync engine that drives RPCs against
        // the daemon's backend — duplicating (and racing) the daemon's own
        // sync. Sync is owned by the process that owns the Instance.
        //
        // Return `Ok(())` so callers on a connected instance get the same
        // no-op success they would on a local instance where sync is already
        // running daemon-side. Long-term this should become an admin-gated
        // operation that lets a client ask the daemon to enable its sync
        // subsystem; until that ships, the client-side `enable_sync` is
        // intentionally a silent no-op because the daemon either already
        // has sync running or it doesn't, and the client can't change that.
        //
        // TODO(service): expose an admin-gated `enable_sync` on
        // `InstanceAdmin` so a client can enable sync remotely.
        #[cfg(all(unix, feature = "service"))]
        if self.remote_connection().is_some() {
            return Ok(());
        }

        // Check InstanceMetadata for existing sync_db
        let metadata = self
            .backend()
            .get_instance_metadata()
            .await?
            .ok_or(InstanceError::DeviceKeyNotFound)?; // Metadata must exist if instance is initialized

        let sync = if let Some(ref sync_db) = metadata.sync_db {
            // Load existing sync tree
            Sync::load(self.clone(), sync_db).await?
        } else {
            // Create new sync tree
            let sync = Sync::new(self.clone()).await?;

            // Save sync_db to metadata
            let mut new_metadata = metadata;
            new_metadata.sync_db = Some(sync.sync_tree_root_id().clone());
            self.backend().set_instance_metadata(&new_metadata).await?;

            sync
        };

        let sync_arc = Arc::new(sync);

        // Initialize the sync engine (no transports registered yet)
        // Users should call register_transport() to add transports
        sync_arc.start_background_sync()?;

        // Sync wants to observe writes across *every* tree, including
        // trees created after this point — there's no fixed tree set to
        // register per-db callbacks against, so this is one of the few
        // legitimate uses of `register_global_write_callback`. Idempotent
        // because `enable_sync` early-returns at the top if sync is
        // already initialized (`self.inner.sync.get().is_some()`); without
        // that guard this would register a duplicate hook every call.
        let sync_for_callback = Arc::clone(&sync_arc);
        self.register_global_write_callback(move |source, database| {
            let sync = Arc::clone(&sync_for_callback);
            let database = database.clone();
            async move {
                if source == WriteSource::Local {
                    sync.on_local_write(&database).await
                } else {
                    Ok(())
                }
            }
        });

        let _ = self.inner.sync.set(sync_arc);
        Ok(())
    }

    /// Get a reference to the Sync module.
    ///
    /// Returns a cheap-to-clone Arc handle to the Sync module. The Sync module
    /// uses interior mutability (AtomicBool and OnceLock) so &self methods are sufficient.
    ///
    /// # Returns
    /// An `Option` containing an `Arc<Sync>` if the Sync module is initialized.
    pub fn sync(&self) -> Option<Arc<Sync>> {
        self.inner.sync.get().map(Arc::clone)
    }

    /// Flush all pending sync operations.
    ///
    /// This is a convenience method that processes all queued entries and
    /// retries any failed sends. If sync is not enabled, returns Ok(()).
    ///
    /// This is useful to force pending syncs to complete, e.g. on program shutdown.
    ///
    /// # Returns
    /// `Ok(())` if sync is not enabled or all operations completed successfully,
    /// or an error if sends failed.
    pub async fn flush_sync(&self) -> Result<()> {
        if let Some(sync) = self.sync() {
            sync.flush().await
        } else {
            Ok(())
        }
    }

    // === Entry Write Coordination ===
    //
    // All entry writes go through Instance::put_entry() which handles backend storage
    // and callback dispatch. This centralizes write coordination and ensures hooks fire.

    /// Install a handle-scoped mailbox. Caller supplies the initial Snapshot
    /// under the tree lock locally; a remote registration gets it over the wire.
    pub(crate) fn register_write_callback<F, Fut>(
        &self,
        database: Database,
        callback: F,
    ) -> CallbackId
    where
        F: Fn(&Snapshot, &Database) -> Fut + Send + std::marker::Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let id = CallbackId(self.inner.next_callback_id.fetch_add(1, Ordering::Relaxed));
        let cb: AsyncWriteCallbackFn =
            Arc::new(move |snapshot, database| Box::pin(callback(snapshot, database)));
        let tree = database.root_id().clone();
        let entry = PerDbCallbackEntry::new(id, database, cb);
        self.inner
            .write_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(tree)
            .or_default()
            .push(entry);
        id
    }

    /// Purpose-built internal hook for sync; never an application event payload.
    pub(crate) fn register_global_write_callback<F, Fut>(&self, callback: F)
    where
        F: Fn(WriteSource, &Database) -> Fut + Send + std::marker::Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let cb: GlobalCallbackFn = Arc::new(move |source, db| Box::pin(callback(source, db)));
        self.inner
            .global_write_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(cb);
    }

    pub(crate) fn remove_write_callback(&self, tree_id: &ID, id: CallbackId) {
        let mut callbacks = self
            .inner
            .write_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entries) = callbacks.get_mut(tree_id) {
            entries.retain(|entry| {
                if entry.id == id {
                    entry.cancel();
                    false
                } else {
                    true
                }
            });
            if entries.is_empty() {
                callbacks.remove(tree_id);
            }
        }
    }

    /// Count live per-tree registrations for lifecycle tests.
    #[cfg(any(test, feature = "testing"))]
    pub fn write_callback_count(&self, tree: &ID) -> usize {
        self.inner
            .write_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tree)
            .map_or(0, Vec::len)
    }

    /// Target exactly one registration; never fan a remote view into other
    /// registrations for the same tree, identity, or visibility.
    pub(crate) fn deliver_snapshot(&self, tree: &ID, id: CallbackId, snapshot: Snapshot) {
        let entries = self
            .inner
            .write_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = entries
            .get(tree)
            .and_then(|entries| entries.iter().find(|entry| entry.id == id))
        {
            entry.offer(snapshot);
        }
    }

    /// Serialize mutation, selected-frontier publication and watch registration.
    pub(crate) fn tree_lock(&self, tree_id: &ID) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .inner
            .tree_locks
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        Arc::clone(
            locks
                .entry(tree_id.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Write an entry to the backend and dispatch callbacks.
    ///
    /// This is the central coordination point for all entry writes in the system.
    /// All writes must go through this method to ensure:
    /// - Entries are persisted to the backend
    /// - Appropriate callbacks are triggered based on write source
    /// - Hooks have full context (entry, database, instance)
    ///
    /// Serialized per-tree against [`Self::put_remote_entries`] and watch
    /// registration. Application callbacks are asynchronous to this call.
    ///
    /// For embedded imports, use `VerificationStatus::Unverified` to stage
    /// without validation. A connected instance ignores `verification` and
    /// `source`: the daemon stages the entry for its own verification and
    /// acknowledges it only if `Verified`. A verification error is not a
    /// rollback. See [`crate::Database::insert_raw`].
    ///
    /// # Arguments
    /// * `tree_id` - The root ID of the database being written to
    /// * `verification` - Authentication verification status of the entry
    /// * `entry` - The entry to write
    /// * `source` - Whether this is a local or remote write
    ///
    /// # Returns
    /// A Result indicating success or failure
    pub async fn put_entry(
        &self,
        tree_id: &ID,
        verification: crate::backend::VerificationStatus,
        entry: Entry,
        source: WriteSource,
    ) -> Result<()> {
        let lock = self.tree_lock(tree_id);
        let guard = lock.lock_owned().await;
        self.put_entry_under_tree_lock(guard, tree_id, verification, entry, source)
            .await
    }

    /// Write an entry while the caller holds this tree's write lock.
    pub(crate) async fn put_entry_under_tree_lock(
        &self,
        guard: tokio::sync::OwnedMutexGuard<()>,
        tree_id: &ID,
        verification: crate::backend::VerificationStatus,
        entry: Entry,
        source: WriteSource,
    ) -> Result<()> {
        self.backend()
            .write_entry(verification, entry, source)
            .await?;
        // Connected writes are published only by the daemon. Locally even
        // Unverified/Failed insertion can change an opt-in selected frontier.
        if self.backend().local_engine().is_some() {
            self.publish_write(
                guard,
                tree_id,
                source,
                verification == VerificationStatus::Verified,
            )
            .await?;
        }
        Ok(())
    }

    /// Store a batch as Unverified, publish any opt-in frontier change, then
    /// verify it locally. Promotion/failure publishes the resulting selected
    /// frontiers independently of application callback delivery.
    ///
    /// A storage failure stops ingestion and is returned to the caller. Entries
    /// already stored remain available to a later retry and are published to
    /// opt-in watches; this is not rollback.
    /// Returns the verification report for the resulting Unverified region.
    ///
    /// Serialized per-tree against [`Self::put_entry`] and other concurrent
    /// `put_remote_entries` calls so selection is ordered with mutations.
    ///
    /// Entries are stored as [`VerificationStatus::Unverified`] without
    /// exception: they arrive from outside this node's local validation pass,
    /// so this node has not verified them and a peer cannot assert that it
    /// did. A later local re-verification pass may promote them.
    ///
    /// # Arguments
    /// * `tree_id` - The root ID of the database receiving the batch
    /// * `entries` - The entries to ingest
    pub(crate) async fn put_remote_entries(
        &self,
        tree_id: &ID,
        entries: Vec<Entry>,
    ) -> Result<crate::database::VerifyReport> {
        // Validate the entire envelope before the first write. The backend files
        // entries under their own root, not under this caller-supplied tree.
        for entry in &entries {
            if entry.root().unwrap_or_else(|| entry.id()) != *tree_id {
                return Err(BackendError::EntryNotInTree {
                    entry_id: entry.id(),
                    tree_id: tree_id.clone(),
                }
                .into());
            }
        }
        if entries.is_empty() {
            return Ok(crate::database::VerifyReport::default());
        }

        // Store the batch under the tree lock; release before calling
        // `verify`, which acquires its own lock for verification and publication.
        {
            let guard = self.tree_lock(tree_id).lock_owned().await;
            let mut count = 0;
            let mut ingestion = Ok(());
            for entry in entries {
                if let Err(error) = self.backend().put(entry).await {
                    ingestion = Err(error);
                    break;
                }
                count += 1;
            }
            let publication = if count > 0 {
                self.publish_write(guard, tree_id, WriteSource::Remote, false)
                    .await
            } else {
                Ok(())
            };
            // Report the storage error even if publication also failed.
            ingestion.and(publication)?;
        };

        // Run verify inline. `Database::verify` walks the Unverified
        // region in O(K), promotes whatever can be settled, and fires
        // one batched `Verified` event for the promotions. Sync-ingest
        // subscribers see the promotion without needing to schedule
        // their own verify pass.
        Database::open(self, tree_id).await?.verify().await
    }

    /// Demote `entry_id` to [`VerificationStatus::Unverified`] and
    /// cascade the demotion to every `Verified` descendant in
    /// `tree_id`'s DAG.
    ///
    /// **Why the cascade.** The `Verified` set on a tree is
    /// prefix-closed: an entry is `Verified` only if every one of its
    /// ancestors is. Demoting an ancestor without also demoting its
    /// `Verified` descendants breaks that invariant, which means
    /// `Database::verify`'s targeted walk-from-tips cannot find the
    /// demoted entry — it's hidden behind a still-`Verified` descendant
    /// and would be stranded. The cascade restores the invariant.
    ///
    /// **Scope.** Today's only callers are tests (and the v0
    /// re-verification scenarios they exercise). Production code does
    /// not demote `Verified` → `Unverified` at all under the current
    /// verify implementation. If a future demotion path appears (e.g.
    /// retroactive settings-change-driven invalidation) it should route
    /// through this method.
    ///
    /// O(N) maintenance, delegated to one atomic backend status/descendant/frontier
    /// update. Failed decisions are preserved; not a hot path.
    ///
    /// Exposed publicly under `cfg(test)` and the `testing` feature so
    /// integration tests in the `it` crate can use it; otherwise
    /// `pub(crate)`-equivalent.
    #[cfg(any(test, feature = "testing"))]
    pub async fn demote_to_unverified(&self, tree_id: &ID, entry_id: &ID) -> Result<()> {
        self.demote_to_unverified_impl(tree_id, entry_id).await
    }

    #[cfg(not(any(test, feature = "testing")))]
    pub(crate) async fn demote_to_unverified(&self, tree_id: &ID, entry_id: &ID) -> Result<()> {
        self.demote_to_unverified_impl(tree_id, entry_id).await
    }

    async fn demote_to_unverified_impl(&self, tree_id: &ID, entry_id: &ID) -> Result<()> {
        let backend = self.require_local_engine()?;
        let entry = backend.get(entry_id).await?;
        if !entry.in_tree(tree_id) {
            return Err(crate::backend::errors::BackendError::EntryNotInTree {
                entry_id: entry_id.clone(),
                tree_id: tree_id.clone(),
            }
            .into());
        }
        backend
            .update_verification_status(entry_id, VerificationStatus::Unverified)
            .await
    }

    /// Publish retained selected frontiers under the tree lock, then release
    /// it before running internal hooks. Application workers cross the lock
    /// boundary independently before invoking user callbacks.
    pub(crate) async fn publish_write(
        &self,
        guard: tokio::sync::OwnedMutexGuard<()>,
        tree_id: &ID,
        source: WriteSource,
        run_hooks: bool,
    ) -> Result<()> {
        let entries = self
            .inner
            .write_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tree_id)
            .cloned()
            .unwrap_or_default();
        let backend = self.require_local_engine()?;
        let watch_result = async {
            let mut verified = None;
            let mut non_failed = None;
            for entry in entries {
                let selected = if entry.database.includes_unverified() {
                    if non_failed.is_none() {
                        non_failed = Some(backend.non_failed_snapshot(tree_id).await?);
                    }
                    non_failed.as_ref().unwrap()
                } else {
                    if verified.is_none() {
                        verified = Some(backend.verified_snapshot(tree_id).await?);
                    }
                    verified.as_ref().unwrap()
                };
                entry.offer(selected.clone());
            }
            Ok(())
        }
        .await;
        drop(guard);
        // Watch reads can fail after the write commits. Still notify sync of eligible writes.
        if run_hooks {
            let mut joins = tokio::task::JoinSet::new();
            let hooks = self
                .inner
                .global_write_callbacks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let database =
                Database::from_parts(tree_id.clone(), self.downgrade(), self.backend().clone());
            for hook in hooks {
                let db = database.clone();
                joins.spawn(async move {
                    if let Err(error) = hook(source, &db).await {
                        tracing::error!(%error, "Internal write hook failed");
                    }
                });
            }
            while joins.join_next().await.is_some() {}
        }
        watch_result
    }

    /// Downgrade to a weak reference.
    ///
    /// Creates a weak reference that does not prevent the Instance from being dropped.
    /// This is useful for preventing circular reference cycles in dependent objects.
    ///
    /// # Returns
    /// A `WeakInstance` that can be upgraded back to a strong reference.
    pub fn downgrade(&self) -> WeakInstance {
        WeakInstance {
            inner: Arc::downgrade(&self.inner),
        }
    }
}

impl WeakInstance {
    /// Upgrade to a strong reference.
    ///
    /// Attempts to upgrade this weak reference to a strong `Instance` reference.
    /// Returns `None` if the Instance has already been dropped.
    ///
    /// # Returns
    /// `Some(Instance)` if the Instance still exists, `None` otherwise.
    ///
    /// # Example
    /// ```
    /// # use eidetica::{Instance, NewAccount};
    /// # #[tokio::main]
    /// # async fn main() -> eidetica::Result<()> {
    /// let (instance, maybe_user) = Instance::connect_or_create(
    ///     "memory://",
    ///     NewAccount::passwordless("alice"),
    /// ).await?;
    /// let user = maybe_user.expect("memory:// is always fresh");
    /// let weak = instance.downgrade();
    ///
    /// // Upgrade works while instance exists
    /// assert!(weak.upgrade().is_some());
    ///
    /// // AccountSession holds its own strong handle to the Instance — drop it too so
    /// // the weak upgrade can fail.
    /// drop(user);
    /// drop(instance);
    /// // Upgrade fails after instance is dropped
    /// assert!(weak.upgrade().is_none());
    /// # Ok(())
    /// # }
    /// ```
    pub fn upgrade(&self) -> Option<Instance> {
        self.inner.upgrade().map(|inner| Instance { inner })
    }
}

// ============ URL-dispatch backend constructors ============

#[cfg(feature = "sqlite")]
async fn open_sqlite_backend(url: &str) -> Result<Box<dyn BackendImpl>> {
    let backend = crate::backend::database::Sqlite::connect(url).await?;
    Ok(Box::new(backend))
}

#[cfg(not(feature = "sqlite"))]
async fn open_sqlite_backend(_url: &str) -> Result<Box<dyn BackendImpl>> {
    Err(InstanceError::BackendUnavailable {
        scheme: "sqlite",
        missing_feature: "sqlite",
    }
    .into())
}

#[cfg(feature = "postgres")]
async fn open_postgres_backend(url: &str) -> Result<Box<dyn BackendImpl>> {
    let backend = crate::backend::database::Postgres::connect(url).await?;
    Ok(Box::new(backend))
}

#[cfg(not(feature = "postgres"))]
async fn open_postgres_backend(_url: &str) -> Result<Box<dyn BackendImpl>> {
    Err(InstanceError::BackendUnavailable {
        scheme: "postgres",
        missing_feature: "postgres",
    }
    .into())
}
