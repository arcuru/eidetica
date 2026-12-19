//!
//! Provides the main database structures (`Instance` and `Database`).
//!
//! `Instance` manages multiple `Database` instances and interacts with the storage `Database`.
//! `Database` represents a single, independent history of data entries, analogous to a table or branch.

use std::{
    collections::HashMap,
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
    account::{AccountSession, local_state::MappingView},
    auth::crypto::{PrivateKey, PublicKey},
    backend::{BackendError, BackendImpl, InstanceMetadata, InstanceSecrets, VerificationStatus},
    entry::ID,
    snapshot::Snapshot,
    sync::{Sync, handler::SpentRequestNonces},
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

/// Hand off the tree guard with the operation *before* storage can commit.
/// Dropping the caller detaches the task, never the mutation from its
/// publication. A live caller still receives the actual storage outcome.
pub(crate) async fn own_mutation<T: Send + 'static>(
    mutation: impl Future<Output = Result<T>> + Send + 'static,
) -> Result<T> {
    #[cfg(test)]
    let mutation = mapping_publication_tests::with_pauses(mutation);
    tokio::spawn(mutation)
        .await
        .map_err(std::io::Error::other)?
}

/// Boxed future returned by a Snapshot callback.
pub(crate) type AsyncWriteCallbackFuture =
    Pin<Box<dyn Future<Output = Result<()>> + Send + 'static>>;

pub(crate) type AsyncWriteCallbackFn =
    Arc<dyn Fn(&Snapshot, &Database, bool) -> AsyncWriteCallbackFuture + Send + std::marker::Sync>;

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

/// Removes both embedded write subscriptions when the last owner of a view drops it.
pub(crate) struct ManagedAccountViewRegistration {
    instance: WeakInstance,
    roots: [ID; 2],
    view: Weak<MappingView>,
}

impl Drop for ManagedAccountViewRegistration {
    fn drop(&mut self) {
        let Some(instance) = self.instance.upgrade() else {
            return;
        };
        let mut by_root = instance
            .inner
            .managed_account_views
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for root in &self.roots {
            if let Some(views) = by_root.get_mut(root) {
                views.retain(|view| !view.ptr_eq(&self.view));
                if views.is_empty() {
                    by_root.remove(root);
                }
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
    /// Only one initializer may build the coordinator and register its hook.
    sync_start: tokio::sync::Mutex<()>,
    /// Serialize the installation decision with managed commit notices, not
    /// the scan itself: projection can write trees and must not block writers.
    sync_dirty: Mutex<bool>,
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
    managed_account_views: Mutex<HashMap<ID, Vec<Weak<MappingView>>>>,
    /// Global callbacks fired for every write across every database.
    /// Tree-agnostic — no per-callback cursor.
    global_write_callbacks: Mutex<GlobalCallbackVec>,
    /// Monotonic id source for [`CallbackId`].
    next_callback_id: AtomicU64,
    /// Serialize tree mutation, selected-frontier publication and registration.
    /// No guard is held while invoking or awaiting application callbacks.
    tree_locks: Mutex<HashMap<ID, Arc<tokio::sync::Mutex<()>>>>,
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
            sync_start: Default::default(),
            sync_dirty: Default::default(),
            spent_request_nonces: SpentRequestNonces::default(),
            metadata,
            secrets: None,
            snapshot_path: Mutex::new(None),
            write_callbacks: Mutex::new(HashMap::new()),
            managed_account_views: Mutex::new(HashMap::new()),
            global_write_callbacks: Mutex::new(Vec::new()),
            next_callback_id: AtomicU64::new(0),
            tree_locks: Mutex::new(HashMap::new()),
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
            sync_start: Default::default(),
            sync_dirty: Default::default(),
            spent_request_nonces: SpentRequestNonces::default(),
            metadata,
            secrets: Some(secrets),
            snapshot_path: Mutex::new(None),
            write_callbacks: Mutex::new(HashMap::new()),
            managed_account_views: Mutex::new(HashMap::new()),
            global_write_callbacks: Mutex::new(Vec::new()),
            next_callback_id: AtomicU64::new(0),
            tree_locks: Mutex::new(HashMap::new()),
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
                sync_start: Default::default(),
                sync_dirty: Default::default(),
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
                managed_account_views: Mutex::new(HashMap::new()),
                global_write_callbacks: Mutex::new(Vec::new()),
                next_callback_id: AtomicU64::new(0),
                tree_locks: Mutex::new(HashMap::new()),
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
            sync_start: Default::default(),
            sync_dirty: Default::default(),
            spent_request_nonces: SpentRequestNonces::default(),
            metadata,
            secrets: Some(secrets),
            snapshot_path: Mutex::new(None),
            write_callbacks: Mutex::new(HashMap::new()),
            managed_account_views: Mutex::new(HashMap::new()),
            global_write_callbacks: Mutex::new(Vec::new()),
            next_callback_id: AtomicU64::new(0),
            tree_locks: Mutex::new(HashMap::new()),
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
            None,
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
            let (login_id, account_info, unlocked, proof_epoch) =
                conn.trusted_login(user_id, password).await?;
            return crate::account::system_databases::build_account_session(
                self,
                &login_id,
                &account_info,
                unlocked,
                Some(proof_epoch),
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

        let _start = self.inner.sync_start.lock().await;
        if self.sync().is_some() {
            return Ok(());
        }
        *self.inner.sync_dirty.lock().unwrap() = false;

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

        #[cfg(test)]
        if let Ok((entered, resume)) = SYNC_SCANNED.try_with(Clone::clone) {
            entered.notify_one();
            resume.notified().await;
        }
        // A writer that finished during startup could not notify a coordinator
        // yet. Reconcile its durable inputs, then keep the clean check atomic
        // with installation. No lock on the notice path spans an await.
        let _install = loop {
            {
                let mut dirty = self.inner.sync_dirty.lock().unwrap();
                if !std::mem::take(&mut *dirty) {
                    break dirty;
                }
            }
            sync.reconcile_account_settings().await?;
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

    pub(crate) fn register_managed_account_view(
        &self,
        roots: [ID; 2],
        view: &Arc<MappingView>,
    ) -> ManagedAccountViewRegistration {
        let registration = ManagedAccountViewRegistration {
            instance: self.downgrade(),
            roots,
            view: Arc::downgrade(view),
        };
        let mut by_root = self.inner.managed_account_views.lock().unwrap();
        for root in &registration.roots {
            by_root
                .entry(root.clone())
                .or_default()
                .push(registration.view.clone());
        }
        registration
    }

    /// Install a handle-scoped mailbox. Caller supplies the initial Snapshot
    /// under the tree lock locally; a remote registration gets it over the wire.
    pub(crate) fn register_write_callback<F, Fut>(
        &self,
        database: Database,
        observe_unavailable: bool,
        callback: F,
    ) -> CallbackId
    where
        F: Fn(&Snapshot, &Database, bool) -> Fut + Send + std::marker::Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let id = CallbackId(self.inner.next_callback_id.fetch_add(1, Ordering::Relaxed));
        let cb: AsyncWriteCallbackFn = Arc::new(move |snapshot, database, unavailable| {
            Box::pin(callback(snapshot, database, unavailable))
        });
        let tree = database.root_id().clone();
        let entry = PerDbCallbackEntry::new(id, database, observe_unavailable, cb);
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
    pub(crate) fn deliver_snapshot(
        &self,
        tree: &ID,
        id: CallbackId,
        snapshot: Snapshot,
        unavailable: bool,
    ) {
        let entries = self
            .inner
            .write_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = entries
            .get(tree)
            .and_then(|entries| entries.iter().find(|entry| entry.id == id))
        {
            entry.offer_observation(snapshot, unavailable);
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
        // Genesis was authored against a temporary bootstrap handle; take
        // the same real root lock that locator publication will acquire.
        let managed_root;
        let tree_id = if entry.is_instance_local_root() {
            managed_root = entry.id();
            &managed_root
        } else {
            tree_id
        };
        let lock = self.tree_lock(tree_id);
        let guard = lock.lock_owned().await;
        self.store_locked_entry(guard, true, tree_id, verification, entry, source)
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
        self.store_locked_entry(guard, false, tree_id, verification, entry, source)
            .await
    }

    async fn store_locked_entry(
        &self,
        guard: tokio::sync::OwnedMutexGuard<()>,
        may_yield: bool,
        tree_id: &ID,
        verification: VerificationStatus,
        entry: Entry,
        source: WriteSource,
    ) -> Result<()> {
        let (guard, authority, managed) = if let Some(engine) = self.backend().local_engine()
            && engine.local_account_state_format().await?
                == crate::backend::LocalAccountStateFormat::Managed
        {
            // Proof resolution is a large future; keep it out of the generic
            // transaction frame used by every ordinary database operation.
            Box::pin(crate::account::local_db::validate_managed_write(
                self,
                engine.as_ref(),
                tree_id,
                &entry,
                guard,
                may_yield,
            ))
            .await?
        } else {
            (guard, Vec::new(), None)
        };
        let verification = if managed.is_some() {
            VerificationStatus::Verified
        } else {
            verification
        };
        let managed_edit = match managed {
            Some(crate::account::local_db::ManagedWrite::Append(account)) => {
                Some((account, entry.id()))
            }
            _ => None,
        };
        // Connected writes are published only by the daemon.
        if self.backend().local_engine().is_none() {
            return self
                .backend()
                .write_entry(verification, entry, source)
                .await;
        }
        let instance = self.clone();
        let tree = tree_id.clone();
        let managed_change = managed_edit.is_some();
        own_mutation(async move {
            let write = instance
                .backend()
                .write_entry(verification, entry, source)
                .await;
            drop(authority);
            if managed_change && instance.sync().is_none() {
                *instance.inner.sync_dirty.lock().unwrap() = true;
            }
            // Even an unsuccessful reply may follow a durable mutation.
            // Observers sample storage; sync hooks only run on acknowledgement.
            let publication = instance
                .publish_write(
                    guard,
                    &tree,
                    source,
                    write.is_ok() && verification == VerificationStatus::Verified,
                )
                .await;
            write.and(publication)
        })
        .await?;
        if let Some((account, entry_id)) = managed_edit
            && let Some(sync) = self.sync()
        {
            Box::pin(sync.sync_managed_account(&account))
                .await
                .map_err(
                    |error| crate::account::AccountError::LocalStateSyncPending {
                        entry_id,
                        source: Box::new(error),
                    },
                )?;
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
            crate::sync::utils::require_network_genesis(entry)?;
        }
        if entries.is_empty() {
            return Ok(crate::database::VerifyReport::default());
        }

        // Store the batch under the tree lock; release before calling
        // `verify`, which acquires its own lock for verification and publication.
        {
            let guard = self.tree_lock(tree_id).lock_owned().await;
            crate::sync::utils::require_network_root(
                self.require_local_engine()?.as_ref(),
                tree_id,
            )
            .await?;
            let instance = self.clone();
            let tree = tree_id.clone();
            own_mutation(async move {
                let mut ingestion = Ok(());
                for entry in entries {
                    if let Err(error) = instance.backend().put(entry).await {
                        ingestion = Err(error);
                        break;
                    }
                }
                let publication = instance
                    .publish_write(guard, &tree, WriteSource::Remote, false)
                    .await;
                // Report the storage error even if publication also failed.
                ingestion.and(publication)
            })
            .await?;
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
        // Upgrade outside the mutex: dropping the last strong reference to a
        // view takes this same mutex to unregister it.
        let registered = self
            .inner
            .managed_account_views
            .lock()
            .unwrap()
            .get(tree_id)
            .cloned()
            .unwrap_or_default();
        // On cancellation locals drop in reverse declaration order. Release
        // the lock before dropping the senders that unblock refresh workers.
        let mut releases = Vec::with_capacity(registered.len());
        let guard = guard;
        let mut attempts = Vec::with_capacity(registered.len());
        for view in registered.into_iter().filter_map(|view| view.upgrade()) {
            let (release, released) = tokio::sync::oneshot::channel();
            attempts.push(view.enqueue_refresh(tree_id, released));
            releases.push(release);
        }
        #[cfg(test)]
        mapping_publication_tests::pause_publication().await;
        let entries = self
            .inner
            .write_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tree_id)
            .cloned()
            .unwrap_or_default();
        let backend = self.require_local_engine()?;
        let mut watch_result = Ok(());
        for include_unverified in [false, true] {
            let watches = || {
                entries
                    .iter()
                    .filter(|entry| entry.database.includes_unverified() == include_unverified)
            };
            if watches().next().is_none() {
                continue;
            }
            let selected = if include_unverified {
                backend.non_failed_snapshot(tree_id).await
            } else {
                backend.verified_snapshot(tree_id).await
            };
            match selected {
                Ok(snapshot) => {
                    for entry in watches() {
                        entry.offer(snapshot.clone());
                    }
                }
                Err(error) => {
                    for entry in watches() {
                        entry.offer_unavailable();
                    }
                    watch_result = watch_result.and(Err(error));
                }
            }
        }
        drop(guard);
        // Release all workers before waiting on any one of them. A first
        // outcome (success or fail-closed) suffices; retries outlive the call.
        for release in releases {
            let _ = release.send(());
        }
        for (revision, mut attempted) in attempts {
            let _ = attempted.wait_for(|attempt| *attempt >= revision).await;
        }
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

#[cfg(test)]
tokio::task_local! {
    pub(crate) static SYNC_SCANNED: (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);
}

#[cfg(test)]
pub(crate) mod mapping_publication_tests {
    use super::*;
    use crate::{
        account::local_db,
        auth::{AuthKey, Permission, SigKey, crypto::generate_keypair},
        backend::database::InMemory,
        crdt::Doc,
    };
    use std::time::Duration;
    use tokio::sync::Notify;

    tokio::task_local! {
        static PUBLICATION_PAUSE: (Arc<Notify>, Arc<Notify>);
        static DURABLE_PAUSE: (Arc<Notify>, Arc<Notify>);
    }

    // Carry only these test barriers into the owned mutation task.
    pub(super) fn with_pauses<F: Future>(work: F) -> impl Future<Output = F::Output> {
        let durable = DURABLE_PAUSE.try_with(Clone::clone);
        let publication = PUBLICATION_PAUSE.try_with(Clone::clone);
        async move {
            if let Ok(pause) = durable {
                DURABLE_PAUSE.scope(pause, work).await
            } else if let Ok(pause) = publication {
                PUBLICATION_PAUSE.scope(pause, work).await
            } else {
                work.await
            }
        }
    }

    pub(crate) async fn pause_durable() {
        if let Ok((entered, resume)) = DURABLE_PAUSE.try_with(Clone::clone) {
            entered.notify_one();
            resume.notified().await;
        }
    }

    pub(super) async fn pause_publication() {
        if let Ok((entered, resume)) = PUBLICATION_PAUSE.try_with(Clone::clone) {
            entered.notify_one();
            resume.notified().await;
        }
    }

    const DEADLINE: Duration = Duration::from_secs(5);

    async fn at_pause(entered: &Notify, writer: Pin<&mut impl Future>) {
        tokio::select! {
            () = entered.notified() => {},
            _ = writer => panic!("writer completed before the publication pause"),
            () = tokio::time::sleep(DEADLINE) => panic!("writer did not reach the pause"),
        }
    }

    async fn fixture() -> Result<(Instance, AccountSession, PublicKey, ID, [AccountSession; 2])> {
        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, mut owner) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        let key = owner.get_default_key()?;
        let target = owner.create_database(Doc::new(), &key).await?;
        let readers = [
            Box::pin(instance.login_account("owner", "")).await?,
            Box::pin(instance.login_account("owner", "")).await?,
        ];
        Ok((instance, owner, key, target.root_id().clone(), readers))
    }

    async fn expect_mapping(
        readers: &[AccountSession],
        key: &PublicKey,
        target: &ID,
        expected: &SigKey,
    ) {
        // Only synchronous lookups: nothing here can trigger a refresh.
        tokio::time::timeout(DEADLINE, async {
            while !readers.iter().all(|reader| {
                reader
                    .key_mapping(key, target)
                    .is_ok_and(|value| value.as_ref() == Some(expected))
            }) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("retained sessions did not passively observe the committed mapping");
    }

    #[tokio::test]
    async fn managed_sync_start_retries_interruption_and_installs_one_hook() -> Result<()> {
        let (instance, _owner, _, _, _readers) = fixture().await?;
        let hooks = || instance.inner.global_write_callbacks.lock().unwrap().len();
        let before = hooks();
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let start = || {
            Box::pin(SYNC_SCANNED.scope((entered.clone(), resume.clone()), instance.enable_sync()))
        };
        let mut interrupted = start();
        at_pause(&entered, interrupted.as_mut()).await;
        drop(interrupted);
        assert!(instance.sync().is_none());
        assert_eq!(hooks(), before);

        let mut retry = start();
        at_pause(&entered, retry.as_mut()).await;
        let mut concurrent = Box::pin(instance.enable_sync());
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(concurrent.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        resume.notify_one();
        tokio::time::timeout(DEADLINE, async { tokio::try_join!(retry, concurrent) })
            .await
            .expect("concurrent startup stalled")?;
        assert!(instance.sync().is_some());
        assert_eq!(hooks(), before + 1);
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn managed_mapping_publication_cancel_after_sql_commit() -> Result<()> {
        let backend = crate::backend::database::Sqlite::in_memory().await?;
        backend.activate_managed_local_account_state().await?;
        let (instance, mut owner) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        let key = owner.get_default_key()?;
        let target = owner.create_database(Doc::new(), &key).await?;
        let readers = [
            Box::pin(instance.login_account("owner", "")).await?,
            Box::pin(instance.login_account("owner", "")).await?,
        ];
        let working = local_db::local_bound_root(&instance, owner.account().id())
            .await?
            .unwrap();
        let engine = instance.require_local_engine()?;
        let before = engine.verified_snapshot(&working).await?;
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let expected = SigKey::from_name("durable");
        let mut writer = Box::pin(DURABLE_PAUSE.scope(
            (entered.clone(), resume.clone()),
            owner.map_key(&key, target.root_id(), expected.clone()),
        ));
        at_pause(&entered, writer.as_mut()).await;
        assert_ne!(engine.verified_snapshot(&working).await?, before);
        drop(writer);
        resume.notify_one();
        expect_mapping(&readers, &key, target.root_id(), &expected).await;
        Ok(())
    }

    #[tokio::test]
    async fn managed_mapping_publication_cancel_after_promotion() -> Result<()> {
        let (instance, owner, _, target, _) = fixture().await?;
        let (secret, member) = generate_keypair();
        let account = owner.account().database().clone();
        let grant = account.new_transaction().await?;
        grant
            .get_settings()?
            .set_auth_key(&member, AuthKey::active(None, Permission::Write(5)))
            .await?;
        grant.commit().await?;
        owner
            .admin()
            .await?
            .register_account_login(
                account.root_id(),
                secret,
                NewAccount::passwordless("member"),
            )
            .await?;
        let mut editor = Box::pin(instance.login_account("member", "")).await?;
        let observer = Box::pin(instance.login_account("member", "")).await?;
        let previous = SigKey::from_pubkey(&member);
        editor.map_key(&member, &target, previous.clone()).await?;
        let revoke = account.new_transaction().await?;
        revoke.get_settings()?.revoke_auth_key(&member).await?;
        let id = revoke.commit().await?;
        instance
            .demote_to_unverified(account.root_id(), &id)
            .await?;
        // Model a received, still Unverified revocation. Baseline both views
        // without the access hook immediately promoting the tip again.
        let readers = [editor, observer];
        for reader in &readers {
            crate::database::without_auto_verify(reader.tracked_database(&target)).await?;
            assert_eq!(
                reader.key_mapping(&member, &target)?,
                Some(previous.clone())
            );
        }
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let mut pass =
            Box::pin(DURABLE_PAUSE.scope((entered.clone(), resume.clone()), account.verify()));
        at_pause(&entered, pass.as_mut()).await;
        assert_eq!(
            instance
                .require_local_engine()?
                .get_verification_status(&id)
                .await?,
            VerificationStatus::Verified
        );
        drop(pass);
        resume.notify_one();
        tokio::time::timeout(DEADLINE, async {
            while readers
                .iter()
                .any(|reader| reader.key_mapping(&member, &target).is_ok())
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("cancelled verification left revoked mappings live");
        Ok(())
    }

    #[tokio::test]
    async fn managed_mapping_publication_completes_during_inventory_churn() -> Result<()> {
        use crate::account::local_state::MappingSampleStep;
        let (instance, mut owner, key, target, readers) = fixture().await?;
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let view = view_for(&instance, owner.account().id());
        let expected = SigKey::from_name("under-churn");
        let reads = std::cell::Cell::new(0);
        let churn = async {
            loop {
                entered.notified().await;
                readers[1].tracked_database(&target).await.unwrap();
                assert_eq!(
                    readers[1].key_mapping(&key, &target).unwrap(),
                    Some(expected.clone())
                );
                reads.set(reads.get() + 1);
                view.sample_steps
                    .lock()
                    .unwrap()
                    .push_back(MappingSampleStep::Pause(entered.clone(), resume.clone()));
                resume.notify_one();
            }
        };
        view.sample_steps
            .lock()
            .unwrap()
            .push_back(MappingSampleStep::Pause(entered.clone(), resume.clone()));
        tokio::select! {
            _ = churn => unreachable!(),
            result = owner.map_key(&key, &target, expected.clone()) => result?,
            () = tokio::time::sleep(DEADLINE) => panic!("successful inventory reads starved the writer"),
        }
        assert!(reads.get() > 0);
        for reader in readers {
            assert_eq!(reader.key_mapping(&key, &target)?, Some(expected.clone()));
        }
        Ok(())
    }

    #[tokio::test]
    async fn managed_mapping_publication_recovers_cancelled_writer() -> Result<()> {
        let (instance, mut owner, key, target, readers) = fixture().await?;
        let working = local_db::local_bound_root(&instance, owner.account().id())
            .await?
            .unwrap();
        let before = instance
            .require_local_engine()?
            .verified_snapshot(&working)
            .await?;
        let entered = Arc::new(Notify::new());
        let expected = SigKey::from_name("cancelled-writer");
        let resume = Arc::new(Notify::new());
        let mut writer = Box::pin(PUBLICATION_PAUSE.scope(
            (entered.clone(), resume.clone()),
            owner.map_key(&key, &target, expected.clone()),
        ));
        at_pause(&entered, writer.as_mut()).await;
        assert_ne!(
            instance
                .require_local_engine()?
                .verified_snapshot(&working)
                .await?,
            before
        );
        drop(writer);
        resume.notify_one();

        expect_mapping(&readers, &key, &target, &expected).await;
        Ok(())
    }

    #[tokio::test]
    async fn managed_mapping_publication_keeps_benign_lookup_available() -> Result<()> {
        let (_, mut owner, key, target, readers) = fixture().await?;
        let previous = SigKey::from_pubkey(&key);
        let expected = SigKey::from_name("next");
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let mut writer = Box::pin(PUBLICATION_PAUSE.scope(
            (entered.clone(), resume.clone()),
            owner.map_key(&key, &target, expected.clone()),
        ));
        at_pause(&entered, writer.as_mut()).await;
        for reader in &readers {
            assert_eq!(reader.key_mapping(&key, &target)?, Some(previous.clone()));
        }
        resume.notify_one();
        tokio::time::timeout(DEADLINE, writer)
            .await
            .expect("writer stalled")?;
        for reader in &readers {
            assert_eq!(reader.key_mapping(&key, &target)?, Some(expected.clone()));
            // A compatibility mapping is not authority to open the target.
            assert!(reader.open_database(&target).await.is_err());
        }
        Ok(())
    }

    fn view_for(instance: &Instance, account: &ID) -> Arc<MappingView> {
        let view = instance.inner.managed_account_views.lock().unwrap()[account]
            .last()
            .unwrap()
            .clone();
        view.upgrade().unwrap()
    }

    #[tokio::test]
    async fn managed_mapping_publication_retries_transient_read() -> Result<()> {
        use crate::account::local_state::MappingSampleStep;

        let (instance, mut owner, key, target, readers) = fixture().await?;
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        view_for(&instance, owner.account().id())
            .sample_steps
            .lock()
            .unwrap()
            .extend([
                MappingSampleStep::Fail,
                MappingSampleStep::Pause(entered.clone(), resume.clone()),
            ]);
        let expected = SigKey::from_name("after-retry");
        tokio::time::timeout(DEADLINE, owner.map_key(&key, &target, expected.clone()))
            .await
            .expect("writer waited for the retry")?;
        assert!(
            readers[1].key_mapping(&key, &target).is_err(),
            "unknown read must retire keys"
        );
        tokio::time::timeout(DEADLINE, entered.notified())
            .await
            .expect("no passive retry");
        resume.notify_one();
        expect_mapping(&readers, &key, &target, &expected).await;
        Ok(())
    }

    #[tokio::test]
    async fn managed_mapping_publication_fences_stale_read_on_revocation() -> Result<()> {
        use crate::account::local_state::MappingSampleStep;

        let (instance, mut owner, _, target, _) = fixture().await?;
        let (secret, member) = generate_keypair();
        let account = owner.account().database().clone();
        let grant = account.new_transaction().await?;
        grant
            .get_settings()?
            .set_auth_key(&member, AuthKey::active(None, Permission::Write(5)))
            .await?;
        grant.commit().await?;
        owner
            .admin()
            .await?
            .register_account_login(
                account.root_id(),
                secret,
                NewAccount::passwordless("member"),
            )
            .await?;
        let mut editor = Box::pin(instance.login_account("member", "")).await?;
        let observer = Box::pin(instance.login_account("member", "")).await?;
        let previous = SigKey::from_pubkey(&member);
        editor.map_key(&member, &target, previous.clone()).await?;
        assert_eq!(observer.key_mapping(&member, &target)?, Some(previous));

        let sampled = Arc::new(Notify::new());
        let finish_sample = Arc::new(Notify::new());
        let resampled = Arc::new(Notify::new());
        let finish_resample = Arc::new(Notify::new());
        view_for(&instance, account.root_id())
            .sample_steps
            .lock()
            .unwrap()
            .extend([
                MappingSampleStep::Pause(sampled.clone(), finish_sample.clone()),
                MappingSampleStep::Pause(resampled.clone(), finish_resample.clone()),
            ]);
        let owner_key = owner.get_default_key()?;
        let mut edit =
            Box::pin(owner.map_key(&owner_key, &target, SigKey::from_name("concurrent")));
        at_pause(&sampled, edit.as_mut()).await;

        let revoke = account.new_transaction().await?;
        revoke.get_settings()?.revoke_auth_key(&member).await?;
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let mut writer =
            Box::pin(PUBLICATION_PAUSE.scope((entered.clone(), resume.clone()), revoke.commit()));
        at_pause(&entered, writer.as_mut()).await;
        assert!(observer.key_mapping(&member, &target).is_err());
        finish_sample.notify_one();
        resume.notify_one();
        let mut both = Box::pin(async { tokio::join!(writer, edit) });
        at_pause(&resampled, both.as_mut()).await;
        assert!(
            observer.key_mapping(&member, &target).is_err(),
            "stale sample restored revoked keys"
        );
        finish_resample.notify_one();
        let (revoked, edited) = tokio::time::timeout(DEADLINE, both)
            .await
            .expect("publication did not settle");
        revoked?;
        edited?;
        assert!(observer.key_mapping(&member, &target).is_err());
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
async fn test_managed_account_view_registration_lifetime() -> Result<()> {
    use crate::{account::local_db, backend::database::InMemory};

    let backend = InMemory::new();
    backend.activate_managed_local_account_state().await?;
    let (instance, owner) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
    let counts = || {
        let by_root = instance.inner.managed_account_views.lock().unwrap();
        (by_root.len(), by_root.values().map(Vec::len).sum::<usize>())
    };
    assert_eq!(counts(), (2, 2));

    let account_root = owner.account().id();
    let working_root = local_db::local_bound_root(&instance, account_root)
        .await?
        .expect("managed working root");
    let retained = {
        let by_root = instance.inner.managed_account_views.lock().unwrap();
        let account_view = &by_root[account_root][0];
        assert!(account_view.ptr_eq(&by_root[&working_root][0]));
        account_view.clone()
    }
    .upgrade()
    .expect("owner holds the view");

    let same_roots = instance.login_account("owner", "").await?;
    assert_eq!(counts(), (2, 4));
    owner
        .admin()
        .await?
        .create_account(NewAccount::passwordless("another"))
        .await?;
    let distinct_roots = instance.login_account("another", "").await?;
    assert_eq!(counts(), (4, 6));

    drop(owner);
    assert_eq!(counts(), (4, 6));
    drop(retained);
    assert_eq!(counts(), (4, 4));
    drop(distinct_roots);
    assert_eq!(counts(), (2, 2));
    drop(same_roots);
    assert_eq!(counts(), (0, 0));
    Ok(())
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
