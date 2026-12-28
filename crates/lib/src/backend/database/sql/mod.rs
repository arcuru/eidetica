//! SQL-based backend implementations for Eidetica storage.
//!
//! This module provides SQL database backends that implement the `BackendImpl` trait,
//! allowing Eidetica entries to be stored in relational databases.
//!
//! ## Available Backends
//!
//! - **SQLite** (feature: `sqlite`): Embedded database
//! - **PostgreSQL** (feature: `postgres`): PostgreSQL database
//!
//! ## Architecture
//!
//! The SQL backend uses sqlx with `AnyPool` for multi-database support.
//! All methods are async to match the async `BackendImpl` trait.
//!
//! ## Schema and Migrations
//!
//! The database schema is defined in the [`schema`] module and automatically
//! initialized when connecting. Migrations are handled via code-based functions
//! rather than SQL files to support dialect differences between SQLite and PostgreSQL.
//!
//! See [`schema`] module documentation for details on adding migrations.

mod blob_disk;
mod cache;
mod index_parents;
#[cfg(feature = "sqlite")]
mod maintenance;
mod non_failed;
#[cfg(feature = "sqlite")]
mod sqlite_cache;
#[cfg(all(test, feature = "sqlite", unix))]
mod sqlite_ownership_tests;
mod storage;
mod traversal;
mod verified;

/// Schema definition and migration system.
pub mod schema;

#[cfg(feature = "sqlite")]
pub use maintenance::SqliteCheckpoint;

use std::any::Any;
use std::collections::BTreeSet;
#[cfg(feature = "sqlite")]
use std::fs::{File, OpenOptions, TryLockError};
#[cfg(feature = "sqlite")]
use std::io;
#[cfg(feature = "sqlite")]
use std::path::{Path, PathBuf};
#[cfg(feature = "sqlite")]
use std::str::FromStr;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
use std::time::Duration;

use async_trait::async_trait;
#[cfg(feature = "postgres")]
use sqlx::AnyConnection;
#[cfg(feature = "postgres")]
use sqlx::Connection;
use sqlx::any::AnyPoolOptions;
#[cfg(feature = "sqlite")]
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{AnyPool, Executor};

use crate::backend::errors::BackendError;
use crate::backend::{
    BackendImpl, DerivedCachePolicy, InstanceMetadata, InstanceSecrets, RecordMutations,
    RecordPage, RecordRange, RecordView, StagingToken, StoreStateLifecycle, StoreStateRequest,
    VerificationStatus,
};
use crate::entry::{Entry, ID};
use crate::snapshot::Snapshot;
use crate::{Clock, Result};

use super::recency::RecencyState;

/// Extension trait for sqlx Result types to simplify error handling.
///
/// Similar to `anyhow::Context`, this trait adds a method to convert
/// sqlx errors to `BackendError::SqlxError` with a context message.
pub(crate) trait SqlxResultExt<T> {
    /// Convert sqlx error to BackendError with context message.
    fn sql_context(self, context: &str) -> Result<T>;
}

impl<T> SqlxResultExt<T> for std::result::Result<T, sqlx::Error> {
    fn sql_context(self, context: &str) -> Result<T> {
        self.map_err(|e| {
            BackendError::SqlxError {
                reason: format!("{context}: {e}"),
                source: Some(e),
            }
            .into()
        })
    }
}

/// Database backend kind for SQL dialect selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbKind {
    /// SQLite database
    Sqlite,
    /// PostgreSQL database
    Postgres,
}

/// SQL-based backend implementing `BackendImpl` using sqlx.
///
/// This backend supports both SQLite and PostgreSQL through sqlx's `AnyPool`.
///
/// # Concurrency
///
/// `SqlxBackend` is `Send + Sync` as required by `BackendImpl`. The underlying
/// sqlx pool handles connection pooling and thread safety. Each backend owns its
/// persistent storage namespace exclusively for its lifetime. Share one backend
/// through the Eidetica service rather than opening the same storage directly.
///
/// # Test Isolation
///
/// For PostgreSQL, each backend instance can use its own schema for test isolation.
/// Use `connect_postgres_isolated()` to create an isolated backend for testing.
///
/// ```compile_fail
/// use eidetica::backend::database::SqlxBackend;
///
/// fn cannot_escape_pool(backend: SqlxBackend) {
///     let _ = backend.pool();
/// }
/// ```
pub struct SqlxBackend {
    pool: Option<AnyPool>,
    derived_pool: Option<AnyPool>,
    _cache_owner: Option<StorageOwner>,
    kind: DbKind,
    /// Directory for the on-disk blob tier, or `None` to keep every blob
    /// inline in the SQL `data` column. Orthogonal to [`kind`](Self::kind): the
    /// blob storage is local to the owning `Instance` (one backend = its
    /// database + blob dir + cache), so it applies equally to SQLite and
    /// Postgres. Set it via [`with_blob_dir`](Self::with_blob_dir);
    /// [`open_sqlite`](Self::open_sqlite) seeds a sensible default
    /// (`<db>.blobs`). In-memory SQLite leaves it `None` (nothing is on disk).
    blob_dir: Option<std::path::PathBuf>,
    /// Keep a selected file generation live until a raw backend range read finishes.
    blob_files: tokio::sync::RwLock<()>,
    _owner: Option<StorageOwner>,
    #[cfg(all(feature = "postgres", feature = "testing"))]
    postgres_token: Option<String>,
    /// Bounds for the derived Store-state materialization cache (one policy
    /// surface; see [`DerivedCachePolicy`]).
    pub(crate) derived_cache_policy: std::sync::RwLock<DerivedCachePolicy>,
    /// Exact access order while open; reads touch only this map.
    pub(crate) cache_recency: std::sync::Mutex<RecencyState>,
    /// Whether the recency clock was seeded above the persisted maximum.
    pub(crate) cache_tick_seeded: std::sync::atomic::AtomicBool,
    /// Durable recency flushes performed (test-only observable for the
    /// no-write-per-hit gate).
    #[cfg(feature = "testing")]
    pub(crate) recency_flushes: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    pub(crate) boundary_rows: std::sync::Mutex<Vec<[usize; 3]>>,
}

impl Drop for SqlxBackend {
    fn drop(&mut self) {
        // Mark every pool handle closed before releasing the ownership lock. Creating this
        // future performs the close transition; waiting is unnecessary for the fence.
        // Checked-out SQLx connections remain valid until returned, so PostgreSQL retains
        // their shared advisory locks until then.
        if let Some(pool) = self.derived_pool.take() {
            drop(pool.close());
        }
        if let Some(pool) = self.pool.take() {
            drop(pool.close());
        }
    }
}

enum StorageOwner {
    #[cfg(feature = "sqlite")]
    Sqlite {
        _lock: SqliteOwnerLock,
        path: PathBuf,
    },
    #[cfg(feature = "postgres")]
    Postgres {
        _connection: tokio::sync::Mutex<AnyConnection>,
    },
}

#[cfg(feature = "sqlite")]
struct SqliteOwnerLock {
    _file: File,
    #[cfg(unix)]
    owner_pid: u32,
}

#[cfg(all(feature = "sqlite", unix))]
impl Drop for SqliteOwnerLock {
    fn drop(&mut self) {
        // A pre-exec child can still hold the open file description after we
        // close our fd. Unlock explicitly, but never from an inherited guard:
        // that would also unlock the live parent's claim.
        if std::process::id() == self.owner_pid {
            // Closing the file remains the fallback if explicit unlock fails.
            let _ = self._file.unlock();
        }
    }
}

#[cfg(feature = "sqlite")]
fn prepare_sqlite(url: &str) -> Result<Option<StorageOwner>> {
    let normalized_url = normalize_sqlite_url(url);
    let options = SqliteConnectOptions::from_str(&normalized_url).map_err(|error| {
        BackendError::SqlxError {
            reason: format!("Failed to parse SQLite connection URL: {error}"),
            source: Some(error),
        }
    })?;
    if sqlite_is_in_memory(&normalized_url) {
        return Ok(None);
    }

    let database_path =
        canonical_database_path(options.get_filename(), false).map_err(|error| {
            BackendError::SqlxError {
                reason: format!(
                    "Failed to identify SQLite database `{}`: {error}",
                    options.get_filename().display()
                ),
                source: None,
            }
        })?;
    let lock_path = sqlite_owner_lock_path(&database_path);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| BackendError::SqlxError {
            reason: format!(
                "Failed to open SQLite ownership sidecar `{}`: {error}",
                lock_path.display()
            ),
            source: None,
        })?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(StorageOwner::Sqlite {
            _lock: SqliteOwnerLock {
                _file: lock,
                #[cfg(unix)]
                owner_pid: std::process::id(),
            },
            path: database_path,
        })),
        Err(TryLockError::WouldBlock) => Err(BackendError::StorageAlreadyOwned {
            namespace: database_path.display().to_string(),
        }
        .into()),
        Err(TryLockError::Error(error)) => Err(BackendError::SqlxError {
            reason: format!(
                "Failed to claim SQLite database ownership `{}`: {error}",
                database_path.display()
            ),
            source: None,
        }
        .into()),
    }
}

#[cfg(feature = "sqlite")]
fn sqlite_owner_lock_path(database_path: &Path) -> PathBuf {
    let mut path = database_path.as_os_str().to_owned();
    path.push(".eidetica-owner");
    PathBuf::from(path)
}

/// Each SQLite image owns its WAL/SHM/journal and stable ownership sidecar.
/// A custom C path must not alias any part of H's image (or vice versa).
#[cfg(feature = "sqlite")]
fn sqlite_paths_overlap(history: &Path, cache: &Path) -> io::Result<bool> {
    let paths = |database: &Path| -> io::Result<Vec<PathBuf>> {
        ["", "-wal", "-shm", "-journal", ".eidetica-owner"]
            .iter()
            .map(|&suffix| {
                let mut path = database.as_os_str().to_owned();
                path.push(suffix);
                let transient = matches!(suffix, "-wal" | "-shm" | "-journal");
                canonical_database_path(Path::new(&path), transient)
            })
            .collect()
    };
    let history = paths(history)?;
    let cache = paths(cache)?;
    Ok(history.iter().any(|path| cache.contains(path)))
}

#[cfg(feature = "sqlite")]
fn checked_cache_url(history_url: &str, cache: &Path) -> Result<String> {
    let options = SqliteConnectOptions::from_str(history_url)
        .sql_context("Failed to parse SQLite history path")?;
    if sqlite_paths_overlap(options.get_filename(), cache).map_err(|error| {
        BackendError::StateInconsistency {
            reason: format!("Failed to resolve SQLite sidecar paths: {error}"),
        }
    })? {
        return Err(BackendError::StateInconsistency {
            reason: "SQLite history and cache paths or sidecars collide".into(),
        }
        .into());
    }
    sqlite_path_url(cache)
}

#[cfg(feature = "sqlite")]
fn normalize_sqlite_url(url: &str) -> String {
    let Some(rest) = url.strip_prefix("sqlite:file:") else {
        return url.to_owned();
    };
    if rest == ":memory:" || rest.starts_with(":memory:?") {
        return url.to_owned();
    }
    format!("sqlite:{rest}")
}

#[cfg(feature = "sqlite")]
fn sqlite_is_in_memory(url: &str) -> bool {
    let url = url
        .trim_start_matches("sqlite://")
        .trim_start_matches("sqlite:");
    let (database, _) = url.split_once('?').unwrap_or((url, ""));
    database == ":memory:" || database == "file::memory:" || sqlite_file_mode(url)
}

#[cfg(feature = "sqlite")]
fn sqlite_file_mode(url: &str) -> bool {
    let query = url.split_once('?').map_or("", |(_, query)| query);
    url::form_urlencoded::parse(query.as_bytes())
        .any(|(key, value)| key == "mode" && value == "memory")
}

#[cfg(feature = "sqlite")]
fn canonical_database_path(path: &Path, transient: bool) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };

    match absolute.symlink_metadata() {
        Ok(metadata) => match absolute.canonicalize() {
            // SQLite's last connection can unlink a sidecar after its owner
            // releases the lock. Treat only a now-absent regular sidecar as
            // missing, not a dangling symlink or a stable ownership path.
            Err(error)
                if transient
                    && metadata.is_file()
                    && error.kind() == io::ErrorKind::NotFound
                    && matches!(absolute.symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound) =>
                {}
            result => return result,
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let file_name = absolute.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path has no file name",
        )
    })?;
    let parent = absolute.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "database path has no parent")
    })?;
    Ok(parent.canonicalize()?.join(file_name))
}

#[cfg(feature = "sqlite")]
fn sqlite_path_url(path: &Path) -> Result<String> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|error| BackendError::SqlxError {
                reason: format!("Failed to resolve SQLite database path: {error}"),
                source: None,
            })?
            .join(path)
    };
    let file_url = url::Url::from_file_path(&absolute).map_err(|()| BackendError::SqlxError {
        reason: format!(
            "Failed to encode SQLite database path `{}` as a file URL",
            absolute.display()
        ),
        source: None,
    })?;
    Ok(format!(
        "sqlite:{}?mode=rwc",
        &file_url.as_str()["file:".len()..]
    ))
}

impl SqlxBackend {
    /// Get a reference to the underlying pool for SQL backend modules.
    pub(crate) fn pool(&self) -> &AnyPool {
        self.pool.as_ref().expect("SQL pool must exist until drop")
    }

    /// Internal cache maintenance always uses C for SQLite and the existing
    /// single pool for PostgreSQL.
    pub(crate) fn cache_pool(&self) -> &AnyPool {
        self.derived_pool.as_ref().unwrap_or_else(|| self.pool())
    }

    fn state_pool(&self, lifecycle: StoreStateLifecycle) -> Result<&AnyPool> {
        match lifecycle {
            StoreStateLifecycle::Derived => Ok(self.cache_pool()),
            StoreStateLifecycle::Authoritative => Ok(self.pool()),
            StoreStateLifecycle::Staging => Err(BackendError::InvalidStoreStateStagingToken.into()),
        }
    }

    fn namespace_pool(&self, namespace_id: &str) -> Result<&AnyPool> {
        #[cfg(feature = "sqlite")]
        if self.is_sqlite() && namespace_id.starts_with("sqlite-cache-") {
            let Some(id) = namespace_id.strip_prefix(sqlite_cache::NAMESPACE_PREFIX) else {
                return Err(BackendError::InvalidStoreStateView.into());
            };
            uuid::Uuid::parse_str(id).map_err(|_| BackendError::InvalidStoreStateView)?;
            return Ok(self.cache_pool());
        }
        Ok(self.pool())
    }

    fn token_pool(&self, token: &StagingToken) -> Result<&AnyPool> {
        let pool = self.state_pool(token.target.lifecycle)?;
        let routed = self
            .namespace_pool(&token.namespace_id)
            .map_err(|_| BackendError::InvalidStoreStateStagingToken)?;
        if !std::ptr::eq(pool, routed) {
            return Err(BackendError::InvalidStoreStateStagingToken.into());
        }
        Ok(pool)
    }

    #[cfg(all(feature = "postgres", feature = "testing"))]
    #[doc(hidden)]
    pub async fn test_postgres_checked_out_connection(
        &self,
    ) -> Result<sqlx::pool::PoolConnection<sqlx::Any>> {
        self.pool()
            .acquire()
            .await
            .sql_context("Failed to acquire PostgreSQL test connection")
    }

    /// Get the database kind.
    pub fn kind(&self) -> DbKind {
        self.kind
    }

    /// The on-disk blob-tier directory, if this backend has one. `None` means
    /// every blob is stored inline in SQL.
    pub(crate) fn blob_dir(&self) -> Option<&std::path::Path> {
        self.blob_dir.as_deref()
    }

    /// Attach an on-disk blob tier rooted at `dir`, regardless of
    /// database kind. Blobs larger than the inline threshold are then stored as
    /// row-owned files under `dir` (read via `pread`), while the
    /// database keeps the metadata; smaller blobs stay inline. The directory is
    /// created lazily on first write.
    ///
    /// Reopen with the same directory to access those rows. Independent SQL
    /// databases may use the same directory, but a copy of a database must use
    /// its own copy of the files.
    ///
    /// ```ignore
    /// let backend = Postgres::connect(url).await?.with_blob_dir("/var/lib/eidetica/blobs");
    /// let backend = Sqlite::open(path).await?.with_blob_dir("/var/lib/eidetica/blobs");
    /// ```
    pub fn with_blob_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.blob_dir = Some(dir.into());
        self
    }

    /// Check if this backend is using SQLite.
    pub fn is_sqlite(&self) -> bool {
        self.kind == DbKind::Sqlite
    }

    /// Check if this backend is using PostgreSQL.
    pub fn is_postgres(&self) -> bool {
        self.kind == DbKind::Postgres
    }

    /// Current bounds for the derived Store-state materialization cache.
    pub(crate) fn cache_policy(&self) -> DerivedCachePolicy {
        *self.derived_cache_policy.read().unwrap()
    }

    /// Test-only knob shrinking the derived-cache bounds so eviction is
    /// reachable without publishing a thousand namespaces.
    ///
    /// Production policy is supplied at construction; this is compiled out of
    /// every non-`testing` build.
    #[cfg(feature = "testing")]
    pub fn testing_set_derived_cache_policy(&self, policy: DerivedCachePolicy) {
        *self.derived_cache_policy.write().unwrap() = policy;
    }

    /// Test-only count of durable recency flushes performed.
    ///
    /// The no-write-per-hit gate asserts this grows far slower than the
    /// number of cache reads.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn testing_recency_flush_count(&self) -> u64 {
        self.recency_flushes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(all(feature = "postgres", feature = "testing"))]
    #[doc(hidden)]
    pub async fn test_postgres_owner_pid(&self) -> Result<i32> {
        let _connection = match self
            ._owner
            .as_ref()
            .expect("PostgreSQL backend must hold an ownership connection")
        {
            StorageOwner::Postgres { _connection } => _connection,
            #[cfg(feature = "sqlite")]
            StorageOwner::Sqlite { .. } => unreachable!("only PostgreSQL ownership is queried"),
        };
        let mut connection = _connection.lock().await;
        let (pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
            .fetch_one(&mut *connection)
            .await
            .sql_context("Failed to read PostgreSQL ownership session")?;
        Ok(pid)
    }

    #[cfg(all(feature = "postgres", feature = "testing"))]
    #[doc(hidden)]
    pub async fn test_postgres_pool_pids(&self) -> Result<Vec<i32>> {
        let mut connections = Vec::with_capacity(2);
        for _ in 0..2 {
            connections.push(
                self.pool()
                    .acquire()
                    .await
                    .sql_context("Failed to acquire PostgreSQL test connection")?,
            );
        }
        let mut pids = Vec::with_capacity(connections.len());
        for connection in &mut connections {
            let (pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
                .fetch_one(&mut **connection)
                .await
                .sql_context("Failed to read PostgreSQL pool session")?;
            pids.push(pid);
        }
        Ok(pids)
    }

    #[cfg(all(feature = "postgres", feature = "testing"))]
    #[doc(hidden)]
    pub fn test_postgres_token(&self) -> &str {
        self.postgres_token
            .as_deref()
            .expect("PostgreSQL backend must hold an ownership token")
    }
}

// Test-only Store-state stage pause hook.
//
// A regression test for same-token stage-vs-publish interleavings needs to
// park a `stage_store_state_records` call after token validation (advisory
// locks held) but before any record writes, run a competing publish, then
// release the stage. Production call paths cannot pause mid-transaction, and
// a sleep-based race would be flaky by construction, so this narrow hook
// exists behind the `testing` feature only: it is compiled out of every
// production build, adds no trait surface, and is a no-op (one map miss)
// unless a test registered a gate for the exact staging namespace. Gates are
// one-shot and keyed by namespace UUID, so parallel tests cannot observe or
// disturb each other.
#[cfg(feature = "testing")]
#[derive(Debug)]
pub struct StoreStateStagePause {
    validated: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[cfg(feature = "testing")]
impl StoreStateStagePause {
    fn new() -> Self {
        Self {
            validated: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        }
    }

    /// Wait until the staged call reaches the pause point (bounded).
    ///
    /// # Panics
    ///
    /// Panics after 15 seconds: a timeout means the test never drove a stage
    /// through the gate, i.e. a harness bug, not a backend result.
    pub async fn wait_validated(&self) {
        if tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.validated.notified(),
        )
        .await
        .is_err()
        {
            panic!("Store-state stage pause gate never reached: test harness bug");
        }
    }

    /// Let the paused stage proceed to its writes.
    pub fn release(&self) {
        self.release.notify_one();
    }
}

#[cfg(feature = "testing")]
static STORE_STATE_STAGE_PAUSES: std::sync::OnceLock<
    tokio::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<StoreStateStagePause>>>,
> = std::sync::OnceLock::new();

#[cfg(feature = "testing")]
fn store_state_stage_pauses() -> &'static tokio::sync::Mutex<
    std::collections::HashMap<String, std::sync::Arc<StoreStateStagePause>>,
> {
    STORE_STATE_STAGE_PAUSES
        .get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Register a one-shot pause gate for the given staging namespace.
///
/// The next `stage_store_state_records` call for this namespace signals the
/// gate after validating its token and waits (bounded) for [`StoreStateStagePause::release`]
/// before writing any records. Returns the gate the test drives.
#[cfg(feature = "testing")]
impl SqlxBackend {
    pub async fn testing_register_stage_pause(
        namespace_id: &str,
    ) -> std::sync::Arc<StoreStateStagePause> {
        let gate = std::sync::Arc::new(StoreStateStagePause::new());
        store_state_stage_pauses()
            .lock()
            .await
            .insert(namespace_id.to_string(), gate.clone());
        gate
    }
}

/// Fire the pause gate for a namespace, if a test registered one.
///
/// Called from `stage_store_state_records` after token validation, before
/// record writes. One-shot: the gate is removed before signalling, so a late
/// duplicate stage for the same namespace proceeds unpaused.
#[cfg(feature = "testing")]
pub(crate) async fn fire_store_state_stage_pause(namespace_id: &str) {
    let gate = store_state_stage_pauses().lock().await.remove(namespace_id);
    let Some(gate) = gate else { return };
    gate.validated.notify_one();
    if tokio::time::timeout(std::time::Duration::from_secs(15), gate.release.notified())
        .await
        .is_err()
    {
        panic!(
            "Store-state stage pause gate for namespace {namespace_id} was never released: test harness bug"
        );
    }
}

/// Filesystem-safe encoding of the existing device public key, not a
/// separately persisted storage identifier.
#[cfg(feature = "sqlite")]
fn instance_cache_file(metadata: &InstanceMetadata) -> String {
    format!(
        "{}.sqlite",
        hex::encode(metadata.id.to_prefixed_string().as_bytes())
    )
}

#[cfg(feature = "sqlite")]
#[derive(Clone, Copy)]
enum SqliteCacheLocation<'a> {
    File(&'a Path),
    Directory(&'a Path),
    /// Keep C in memory, even for persistent history.
    Memory,
    /// Persistent C at this path with an empty, private in-memory H. Only
    /// [`SqliteCache`] uses this; it never exposes the H surface.
    Standalone(&'a Path),
}

#[cfg(feature = "sqlite")]
async fn sqlite_pool(normalized_url: &str, is_in_memory: bool) -> Result<AnyPool> {
    // For SQLite in-memory databases with shared cache, we must prevent
    // all connections from being closed. When the last connection closes,
    // the in-memory database is destroyed and all data is lost.
    //
    // IMPORTANT: SQLite pragmas like busy_timeout and synchronous are per-connection
    // settings. We use after_connect to ensure every connection in the pool has
    // these configured, not just one.
    let pool = if is_in_memory {
        AnyPoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .after_connect(|conn, _meta| {
                Box::pin(async move {
                    // In-memory databases don't need WAL mode (all in RAM)
                    // but still need busy_timeout for lock contention
                    conn.execute("PRAGMA busy_timeout = 5000;").await?;
                    Ok(())
                })
            })
            .connect(normalized_url)
            .await
            .sql_context("Failed to connect to SQLite")?
    } else {
        AnyPoolOptions::new()
            .max_connections(5)
            .after_connect(|conn, _meta| {
                Box::pin(async move {
                    // File-based SQLite per-connection settings:
                    // - synchronous=NORMAL: Balanced durability (safe with WAL)
                    // - busy_timeout=5000: Wait up to 5s for locks before failing
                    //
                    // Note: journal_mode=WAL is a database-level setting that persists,
                    // so we only set it once after pool creation, not per-connection.
                    conn.execute("PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;")
                        .await?;
                    Ok(())
                })
            })
            .connect(normalized_url)
            .await
            .sql_context("Failed to connect to SQLite")?
    };
    Ok(pool)
}

// SQLite-specific implementations
#[cfg(feature = "sqlite")]
impl SqlxBackend {
    /// Open a SQLite database at the given path.
    ///
    /// Creates the database file and schema if they don't exist.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the SQLite database file
    ///
    /// # Example
    ///
    /// ```ignore
    /// use eidetica::backend::database::sql::SqlxBackend;
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let backend = SqlxBackend::open_sqlite("my_database.db").await.unwrap();
    /// }
    /// ```
    pub async fn open_sqlite<P: AsRef<std::path::Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        // mode=rwc: read-write-create (create file if it doesn't exist)
        let url = sqlite_path_url(path)?;
        // The on-disk blob tier lives in a sibling directory named
        // "<db-file>.blobs", so it shares the DB file's device (atomic renames)
        // and travels with it. Large blobs go here; small ones stay inline.
        let mut blob_dir = path.as_os_str().to_owned();
        blob_dir.push(".blobs");
        let blob_dir = PathBuf::from(blob_dir);
        Ok(Self::connect_sqlite_configured(&url, None, None)
            .await?
            .with_blob_dir(blob_dir))
    }

    /// Connect to a SQLite database using a connection URL.
    ///
    /// Blobs are stored inline in SQL (no on-disk tier); use [`open_sqlite`] for
    /// a file-based database with the hybrid inline/disk tier.
    ///
    /// # Arguments
    ///
    /// * `url` - SQLite connection URL (e.g., "sqlite:./my.db")
    ///
    /// [`open_sqlite`]: Self::open_sqlite
    pub async fn connect_sqlite(url: &str) -> Result<Self> {
        Self::connect_sqlite_configured(url, None, None).await
    }

    /// Connect with explicit bounds, applied before startup reclamation/trim.
    pub async fn connect_sqlite_with_cache_policy(
        url: &str,
        policy: DerivedCachePolicy,
    ) -> Result<Self> {
        Self::connect_sqlite_configured(url, Some(policy), None).await
    }

    /// Open a file with explicit live derived-cache bounds.
    pub async fn open_sqlite_with_cache_policy<P: AsRef<std::path::Path>>(
        path: P,
        policy: DerivedCachePolicy,
    ) -> Result<Self> {
        let mut blob_dir = path.as_ref().as_os_str().to_owned();
        blob_dir.push(".blobs");
        Ok(
            Self::connect_sqlite_with_cache_policy(&sqlite_path_url(path.as_ref())?, policy)
                .await?
                .with_blob_dir(PathBuf::from(blob_dir)),
        )
    }

    /// Connect with a separately provisioned cache path and explicit bounds.
    /// A persistent cache path is invalid for an in-memory history database.
    pub async fn connect_sqlite_with_cache_path(
        url: &str,
        cache_path: &Path,
        policy: DerivedCachePolicy,
    ) -> Result<Self> {
        Self::connect_sqlite_configured(
            url,
            Some(policy),
            Some(SqliteCacheLocation::File(cache_path)),
        )
        .await
    }

    async fn connect_sqlite_configured(
        url: &str,
        policy: Option<DerivedCachePolicy>,
        cache_location: Option<SqliteCacheLocation<'_>>,
    ) -> Result<Self> {
        // Install any driver support
        sqlx::any::install_default_drivers();

        let storage = prepare_sqlite(url)?;
        let is_in_memory = storage.is_none();
        let normalized_url = normalize_sqlite_url(url);

        if is_in_memory
            && matches!(
                cache_location,
                Some(SqliteCacheLocation::File(_) | SqliteCacheLocation::Directory(_))
            )
        {
            return Err(BackendError::StateInconsistency {
                reason: "a SQLite cache location requires persistent history".into(),
            }
            .into());
        }
        // Reject fixed-path/sidecar collisions before opening either image.
        let fixed_cache_url = match cache_location {
            Some(SqliteCacheLocation::File(path)) => {
                Some(checked_cache_url(&normalized_url, path)?)
            }
            // H is private memory, so no history image or sidecar can collide.
            Some(SqliteCacheLocation::Standalone(path)) => Some(sqlite_path_url(path)?),
            None if !is_in_memory => {
                let options = SqliteConnectOptions::from_str(&normalized_url)
                    .sql_context("Failed to parse SQLite history path")?;
                let mut path = options.get_filename().as_os_str().to_owned();
                path.push(".cache");
                Some(checked_cache_url(&normalized_url, Path::new(&path))?)
            }
            _ => None,
        };
        let cache_owner = fixed_cache_url
            .as_deref()
            .map(prepare_sqlite)
            .transpose()?
            .flatten();
        // Directory naming reads only complete metadata from history. Bootstrap
        // never publishes incomplete metadata just to select a cache filename.
        let pool = sqlite_pool(&normalized_url, is_in_memory).await?;

        let mut backend = Self {
            pool: Some(pool),
            derived_pool: None,
            _cache_owner: cache_owner,
            kind: DbKind::Sqlite,
            _owner: storage,
            #[cfg(all(feature = "postgres", feature = "testing"))]
            postgres_token: None,
            derived_cache_policy: std::sync::RwLock::new(policy.unwrap_or_else(|| {
                if is_in_memory {
                    DerivedCachePolicy::default()
                } else {
                    DerivedCachePolicy::persistent()
                }
            })),
            cache_recency: std::sync::Mutex::new(RecencyState::default()),
            cache_tick_seeded: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "testing")]
            recency_flushes: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            boundary_rows: Default::default(),
            blob_dir: None,
            blob_files: Default::default(),
        };

        let cache_url = if let Some(url) = fixed_cache_url {
            url
        } else if let Some(SqliteCacheLocation::Directory(dir)) = cache_location {
            if !dir.is_dir() {
                return Err(BackendError::StateInconsistency {
                    reason: "SQLite cache directory must exist and be writable".into(),
                }
                .into());
            }
            let (exists,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'instance_metadata'",
            ).fetch_one(backend.pool()).await.sql_context("Failed to inspect SQLite instance metadata")?;
            let metadata = if exists == 0 {
                None
            } else {
                backend.get_instance_metadata().await?
            };
            if let Some(metadata) = metadata {
                let url =
                    checked_cache_url(&normalized_url, &dir.join(instance_cache_file(&metadata)))?;
                backend._cache_owner = prepare_sqlite(&url)?;
                url
            } else {
                format!(
                    "sqlite:file:cache_{}?mode=memory&cache=shared",
                    uuid::Uuid::new_v4()
                )
            }
        } else {
            format!(
                "sqlite:file:cache_{}?mode=memory&cache=shared",
                uuid::Uuid::new_v4()
            )
        };
        backend.derived_pool =
            Some(sqlite_pool(&cache_url, sqlite_is_in_memory(&cache_url)).await?);
        // Both cooperative claims and C validation precede authoritative schema
        // changes; a wrong/owned cache cannot trigger H migration.
        sqlite_cache::validate(&backend).await?;
        schema::initialize(&backend).await?;
        sqlite_cache::initialize(&backend).await?;
        for (pool, memory) in [
            (backend.pool(), is_in_memory),
            (backend.cache_pool(), sqlite_is_in_memory(&cache_url)),
        ] {
            if !memory {
                sqlx::query("PRAGMA journal_mode = WAL;")
                    .execute(pool)
                    .await
                    .sql_context("Failed to set SQLite WAL mode")?;
            }
        }
        // Connections opened for preflight/DDL may still hold DELETE mode even
        // after another connection persisted WAL. Reopen under the same claims
        // so every file connection inherits WAL before exposing the backend.
        if !is_in_memory {
            backend.pool.take().unwrap().close().await;
            backend.pool = Some(sqlite_pool(&normalized_url, false).await?);
        }
        if !sqlite_is_in_memory(&cache_url) {
            backend.derived_pool.take().unwrap().close().await;
            backend.derived_pool = Some(sqlite_pool(&cache_url, false).await?);
        }
        cache::startup(&backend).await?;

        Ok(backend)
    }

    /// Open history with cache files beneath an explicit directory.
    /// The directory must exist and be writable. Initialized instances use their
    /// existing public key as the filename; uninitialized instances use memory
    /// until reopened, without writing incomplete instance metadata.
    pub async fn open_sqlite_with_cache_dir(
        path: &Path,
        directory: &Path,
        policy: DerivedCachePolicy,
    ) -> Result<Self> {
        Self::connect_sqlite_configured(
            &sqlite_path_url(path)?,
            Some(policy),
            Some(SqliteCacheLocation::Directory(directory)),
        )
        .await
    }

    /// Open persistent history whose own Derived cache stays in memory.
    ///
    /// Use this primary when [`crate::backend::SplitBackend`] routes Derived
    /// state to a separately selected cache, so no unused cache file is created.
    pub async fn open_sqlite_with_memory_cache(
        path: &Path,
        policy: DerivedCachePolicy,
    ) -> Result<Self> {
        Self::connect_sqlite_configured(
            &sqlite_path_url(path)?,
            Some(policy),
            Some(SqliteCacheLocation::Memory),
        )
        .await
    }

    /// Create an in-memory SQLite database (async).
    ///
    /// The database exists only for the lifetime of this backend instance.
    /// Useful for testing.
    ///
    /// # Example
    ///
    /// ```ignore
    /// use eidetica::backend::database::sql::SqlxBackend;
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let backend = SqlxBackend::sqlite_in_memory().await.unwrap();
    /// }
    /// ```
    pub async fn sqlite_in_memory() -> Result<Self> {
        // Use shared cache mode for in-memory SQLite so all connections in the pool
        // share the same database. Without this, each connection gets its own
        // isolated in-memory database.
        // Use a unique name per instance to avoid sharing between tests.
        let unique_id = uuid::Uuid::new_v4();
        let url = format!("sqlite:file:mem_{unique_id}?mode=memory&cache=shared");
        Self::connect_sqlite(&url).await
    }
}

// PostgreSQL-specific implementations
#[cfg(feature = "postgres")]
const POSTGRES_OWNERSHIP_TABLE: &str = "_eidetica_storage_owner";

#[cfg(feature = "postgres")]
const POSTGRES_NAMESPACE_LOCK: &str = "hashtextextended(format('eidetica-storage-v1:%s/%s:%s/%s', octet_length(current_database()), current_database(), octet_length(current_schema()), current_schema()), 0)";

/// Release a failed constructor's PostgreSQL claim before reporting the failure.
///
/// Closing a session only asks the server to end it, and its advisory locks persist until
/// that session exits, so an immediate retry could still find the namespace owned. The
/// still-open owner session therefore waits for the exclusive namespace lock, which it can
/// take only after every pool session has exited, then releases its own locks. Cleanup
/// failures leave release to session exit and never replace the original error.
#[cfg(feature = "postgres")]
async fn release_failed_postgres_claim(pool: Option<AnyPool>, mut owner: AnyConnection) {
    if let Some(pool) = pool {
        pool.close().await;
    }
    // Bound the wait if a session cannot exit; preserve the constructor's original error.
    let _ = owner.execute("SET lock_timeout = '5s'").await;
    // SAFETY: the lock expression is a compile-time constant.
    let _ = owner
        .execute(sqlx::AssertSqlSafe(format!(
            "SELECT pg_advisory_lock({POSTGRES_NAMESPACE_LOCK})"
        )))
        .await;
    let _ = owner.execute("SELECT pg_advisory_unlock_all()").await;
    let _ = owner.close().await;
}

#[cfg(feature = "postgres")]
impl SqlxBackend {
    /// Connect to a PostgreSQL database using a connection URL.
    ///
    /// This connects to the default (public) schema. For test isolation,
    /// use `connect_postgres_isolated()` instead.
    ///
    /// # Arguments
    ///
    /// * `url` - PostgreSQL connection URL (e.g., "postgres://user:pass@localhost/dbname")
    ///
    /// # Example
    ///
    /// ```ignore
    /// use eidetica::backend::database::sql::SqlxBackend;
    ///
    /// let backend = SqlxBackend::connect_postgres("postgres://localhost/eidetica").await.unwrap();
    /// ```
    pub async fn connect_postgres(url: &str) -> Result<Self> {
        Self::connect_postgres_with_schema(url, None).await
    }

    /// Connect with explicit bounds, applied before startup reclamation/trim.
    pub async fn connect_postgres_with_cache_policy(
        url: &str,
        policy: DerivedCachePolicy,
    ) -> Result<Self> {
        Self::connect_postgres_configured(url, None, policy).await
    }

    /// Connect to a PostgreSQL database with a specific schema for isolation.
    ///
    /// Creates a unique schema if `schema_name` is provided, providing test isolation.
    /// Each test can use its own schema so they don't interfere with each other.
    ///
    /// # Arguments
    ///
    /// * `url` - PostgreSQL connection URL
    /// * `schema_name` - Optional schema name. If None, uses the default (public) schema.
    async fn connect_postgres_with_schema(url: &str, schema_name: Option<String>) -> Result<Self> {
        Self::connect_postgres_configured(url, schema_name, DerivedCachePolicy::persistent()).await
    }

    async fn connect_postgres_configured(
        url: &str,
        schema_name: Option<String>,
        policy: DerivedCachePolicy,
    ) -> Result<Self> {
        // Install any driver support
        sqlx::any::install_default_drivers();

        // Quote identifiers even for the testing hook, which accepts caller-supplied
        // schema names. Doubling quotes keeps the entire name inside one identifier.
        let schema_name = schema_name.map(|name| format!("\"{}\"", name.replace('"', "\"\"")));

        // If schema_name is provided, first create the schema, then use after_connect
        // to set search_path on each connection. This is more reliable than URL options
        // which don't work consistently across all network configurations.
        if let Some(ref schema) = schema_name {
            // First connect to create the schema if needed
            let temp_pool = AnyPoolOptions::new()
                .max_connections(1)
                .connect(url)
                .await
                .sql_context("Failed to connect to PostgreSQL")?;

            // SAFETY: the schema is a quoted, escaped identifier, not SQL text.
            let create_schema = format!("CREATE SCHEMA IF NOT EXISTS {schema}");
            sqlx::query(sqlx::AssertSqlSafe(create_schema))
                .execute(&temp_pool)
                .await
                .sql_context(&format!("Failed to create schema {schema}"))?;

            temp_pool.close().await;
        }

        // Build pool with after_connect hook to set search_path on each connection
        // For isolated (test) connections, use smaller pool to avoid exhausting
        // PostgreSQL's max_connections when running many tests in parallel.
        let mut owner = AnyConnection::connect(url)
            .await
            .sql_context("Failed to connect to PostgreSQL")?;
        if let Some(ref schema) = schema_name {
            // SAFETY: the schema is a quoted, escaped identifier.
            let set_path = format!("SET search_path TO {schema}");
            owner
                .execute(sqlx::AssertSqlSafe(set_path))
                .await
                .sql_context("Failed to select PostgreSQL storage namespace")?;
        }

        // SAFETY: the lock expression is a compile-time constant.
        let (database, schema, acquired): (String, String, bool) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT current_database()::text, current_schema()::text, pg_try_advisory_lock({POSTGRES_NAMESPACE_LOCK})"
        )))
        .fetch_one(&mut owner)
        .await
        .sql_context("Failed to claim PostgreSQL storage ownership")?;
        if !acquired {
            return Err(BackendError::StorageAlreadyOwned {
                namespace: format!("PostgreSQL database `{database}` schema `{schema}`"),
            }
            .into());
        }

        let token = uuid::Uuid::new_v4().to_string();
        let pool = match Self::finish_postgres_claim(&mut owner, url, schema_name, &token).await {
            Ok(pool) => pool,
            Err(error) => {
                release_failed_postgres_claim(None, owner).await;
                return Err(error);
            }
        };

        let mut backend = Self {
            pool: Some(pool),
            derived_pool: None,
            _cache_owner: None,
            kind: DbKind::Postgres,
            _owner: None,
            #[cfg(feature = "testing")]
            postgres_token: Some(token),
            derived_cache_policy: std::sync::RwLock::new(policy),
            cache_recency: std::sync::Mutex::new(RecencyState::default()),
            cache_tick_seeded: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "testing")]
            recency_flushes: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            boundary_rows: Default::default(),
            // Attach an on-disk blob tier via `with_blob_dir`; bare connections
            // keep blobs inline (Postgres TOASTs large BYTEA out of line).
            blob_dir: None,
            blob_files: Default::default(),
        };

        // Initialize schema (tables will be created in the current search_path)
        if let Err(error) = async {
            schema::initialize(&backend).await?;
            cache::startup(&backend).await
        }
        .await
        {
            release_failed_postgres_claim(backend.pool.take(), owner).await;
            return Err(error);
        }
        backend._owner = Some(StorageOwner::Postgres {
            _connection: tokio::sync::Mutex::new(owner),
        });

        Ok(backend)
    }

    /// Publish this claim's ownership token, fence the owner session, and open the pool.
    async fn finish_postgres_claim(
        owner: &mut AnyConnection,
        url: &str,
        schema_name: Option<String>,
        token: &str,
    ) -> Result<AnyPool> {
        // SAFETY: the ownership table name is a compile-time constant.
        owner
            .execute(sqlx::AssertSqlSafe(format!(
                "CREATE TABLE IF NOT EXISTS {POSTGRES_OWNERSHIP_TABLE} (id SMALLINT PRIMARY KEY CHECK (id = 1), token TEXT NOT NULL)"
            )))
            .await
            .sql_context("Failed to initialize PostgreSQL storage ownership metadata")?;
        // SAFETY: the table name is a constant; the ownership token stays bound.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {POSTGRES_OWNERSHIP_TABLE} (id, token) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET token = EXCLUDED.token"
        )))
        .bind(token)
        .execute(&mut *owner)
        .await
        .sql_context("Failed to publish PostgreSQL storage ownership token")?;
        // SAFETY: both advisory-lock expressions use only a compile-time constant.
        owner
            .execute(sqlx::AssertSqlSafe(format!(
                "SELECT pg_advisory_lock_shared({POSTGRES_NAMESPACE_LOCK})"
            )))
            .await
            .sql_context("Failed to fence PostgreSQL storage ownership")?;
        owner
            .execute(sqlx::AssertSqlSafe(format!(
                "SELECT pg_advisory_unlock({POSTGRES_NAMESPACE_LOCK})"
            )))
            .await
            .sql_context("Failed to finish PostgreSQL storage ownership claim")?;

        let schema_for_hook = schema_name.clone();
        let is_isolated = schema_name.is_some();
        let mut pool_options = AnyPoolOptions::new();

        if is_isolated {
            // Test isolation: 2 connections is enough, with longer timeout to wait
            // rather than fail when many tests run in parallel
            pool_options = pool_options
                .max_connections(2)
                .acquire_timeout(Duration::from_secs(30));
        } else {
            // Production: 5 connections for real concurrency needs
            pool_options = pool_options.max_connections(5);
        }

        let token_for_hook = token.to_owned();
        pool_options
            .after_connect(move |conn, _meta| {
                let schema = schema_for_hook.clone();
                let token = token_for_hook.clone();
                Box::pin(async move {
                    if let Some(ref schema) = schema {
                        // SAFETY: the schema was quoted and escaped before this hook.
                        let set_path = format!("SET search_path TO {schema}");
                        conn.execute(sqlx::AssertSqlSafe(set_path)).await?;
                    }
                    // SAFETY: the lock expression is a compile-time constant.
                    conn.execute(sqlx::AssertSqlSafe(format!(
                        "SELECT pg_advisory_lock_shared({POSTGRES_NAMESPACE_LOCK})"
                    )))
                    .await?;
                    // SAFETY: the table name is a constant; the token stays bound.
                    let valid: (bool,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT token = $1 FROM {POSTGRES_OWNERSHIP_TABLE} WHERE id = 1"
                    )))
                    .bind(token)
                    .fetch_one(&mut *conn)
                    .await?;
                    if !valid.0 {
                        return Err(sqlx::Error::Protocol(
                            "PostgreSQL storage ownership changed".to_string(),
                        ));
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .sql_context("Failed to connect to PostgreSQL")
    }

    /// Connect to a PostgreSQL database with test isolation.
    ///
    /// Creates a unique schema for this backend instance, ensuring tests
    /// don't interfere with each other when run in parallel.
    ///
    /// # Arguments
    ///
    /// * `url` - PostgreSQL connection URL (e.g., "postgres://user:pass@localhost/dbname")
    ///
    /// # Example
    ///
    /// ```ignore
    /// use eidetica::backend::database::sql::SqlxBackend;
    ///
    /// let backend = SqlxBackend::connect_postgres_isolated("postgres://localhost/eidetica").await.unwrap();
    /// // This backend uses its own isolated schema
    /// ```
    pub async fn connect_postgres_isolated(url: &str) -> Result<Self> {
        // Generate a unique schema name using UUID
        // PostgreSQL schema names must start with a letter and be lowercase
        let unique_id = uuid::Uuid::new_v4().simple().to_string();
        let schema_name = format!("test_{unique_id}");
        Self::connect_postgres_with_schema(url, Some(schema_name)).await
    }

    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub async fn test_connect_postgres_schema(url: &str, schema: String) -> Result<Self> {
        Self::connect_postgres_with_schema(url, Some(schema)).await
    }

    /// Wait until no PostgreSQL session holds `schema`'s namespace ownership lock.
    ///
    /// Dropping a backend cannot await its sessions' exit, and the server releases their
    /// locks only once they end. Lock acquisition waits on the server for at most `timeout`;
    /// the transaction-level lock is released when the statement completes.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub async fn test_await_postgres_namespace_release(
        url: &str,
        schema: &str,
        timeout: Duration,
    ) -> Result<()> {
        sqlx::any::install_default_drivers();
        let mut connection = AnyConnection::connect(url)
            .await
            .sql_context("Failed to connect to PostgreSQL")?;
        let schema = format!("\"{}\"", schema.replace('"', "\"\""));
        // SAFETY: the schema is a quoted, escaped identifier and the timeout is an integer.
        connection
            .execute(sqlx::AssertSqlSafe(format!(
                "SET search_path TO {schema}; SET lock_timeout = {}",
                timeout.as_millis().max(1)
            )))
            .await
            .sql_context("Failed to prepare PostgreSQL ownership wait")?;
        // SAFETY: the lock expression is a compile-time constant.
        let released = connection
            .execute(sqlx::AssertSqlSafe(format!(
                "SELECT pg_advisory_xact_lock({POSTGRES_NAMESPACE_LOCK})"
            )))
            .await
            .sql_context("PostgreSQL storage ownership was not released");
        let _ = connection.close().await;
        released.map(|_| ())
    }
}

#[async_trait]
impl BackendImpl for SqlxBackend {
    fn supports_private_cache_admission(&self) -> bool {
        true
    }

    async fn resolve_store_state(&self, request: &StoreStateRequest) -> Result<Option<RecordView>> {
        storage::resolve_store_state(self, request).await
    }

    async fn begin_store_state_staging(&self, request: StoreStateRequest) -> Result<StagingToken> {
        storage::begin_store_state_staging(self, request).await
    }

    async fn stage_store_state_records(
        &self,
        token: &StagingToken,
        records: RecordMutations,
    ) -> Result<()> {
        storage::stage_store_state_records(self, token, records).await
    }

    async fn publish_store_state(&self, token: StagingToken) -> Result<RecordView> {
        storage::publish_store_state(self, token).await
    }

    async fn abort_store_state(&self, token: StagingToken) -> Result<()> {
        storage::abort_store_state(self, token).await
    }

    async fn store_state_record_get(
        &self,
        view: &RecordView,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        storage::store_state_record_get(self, view, key).await
    }

    async fn store_state_record_scan(
        &self,
        view: &RecordView,
        range: &RecordRange,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<RecordPage> {
        storage::store_state_record_scan(self, view, range, after, limit).await
    }

    async fn clear_derived_store_state(&self) -> Result<()> {
        storage::clear_derived_store_state(self).await
    }

    async fn reset_local_verification(&self) -> Result<()> {
        storage::reset_local_verification(self).await
    }
    async fn get(&self, id: &ID) -> Result<Entry> {
        storage::get(self, id).await
    }

    async fn get_bounded(&self, id: &ID, max_bytes: usize) -> Result<(Entry, usize)> {
        storage::get_bounded(self, id, max_bytes).await
    }

    async fn get_verification_status(&self, id: &ID) -> Result<VerificationStatus> {
        storage::get_verification_status(self, id).await
    }

    async fn put(&self, entry: Entry) -> Result<()> {
        storage::put(self, entry).await
    }

    async fn update_verification_status(
        &self,
        id: &ID,
        verification_status: VerificationStatus,
    ) -> Result<()> {
        verified::update_verification_status(self, id, verification_status).await
    }

    async fn get_entries_by_verification_status(
        &self,
        status: VerificationStatus,
    ) -> Result<Vec<ID>> {
        storage::get_entries_by_verification_status(self, status).await
    }

    async fn snapshot(&self, tree: &ID) -> Result<Snapshot> {
        traversal::snapshot(self, tree).await.map(Snapshot::new)
    }

    async fn non_failed_snapshot(&self, tree: &ID) -> Result<Snapshot> {
        non_failed::snapshot(self, tree).await
    }

    async fn verified_snapshot(&self, tree: &ID) -> Result<Snapshot> {
        verified::verified_snapshot(self, tree).await
    }

    async fn verified_snapshot_bounded(&self, tree: &ID, max_tips: usize) -> Result<Snapshot> {
        verified::verified_snapshot_bounded(self, tree, max_tips).await
    }

    async fn verified_single_tip_contains(&self, tree: &ID, tip: &ID, member: &ID) -> Result<bool> {
        verified::verified_single_tip_contains(self, tree, tip, member).await
    }

    async fn verified_index_parents(&self, tree: &ID, id: &ID) -> Result<Option<Vec<ID>>> {
        index_parents::get(self, tree, id).await
    }

    async fn repair_verification(&self, tree: &ID) -> Result<crate::backend::VerificationRepair> {
        verified::repair_verification(self, tree).await
    }

    async fn store_snapshot(&self, tree: &ID, store: &str) -> Result<Snapshot> {
        traversal::store_snapshot(self, tree, store)
            .await
            .map(Snapshot::new)
    }

    async fn try_verified_store_boundary(
        &self,
        tree: &ID,
        store: &str,
    ) -> Result<Option<(Snapshot, Snapshot)>> {
        traversal::try_verified_store_boundary(self, tree, store, false).await
    }

    async fn try_verified_store_boundary_bounded(
        &self,
        tree: &ID,
        store: &str,
    ) -> Result<Option<(Snapshot, Snapshot)>> {
        traversal::try_verified_store_boundary(self, tree, store, true).await
    }

    async fn store_snapshot_at(
        &self,
        tree: &ID,
        store: &str,
        main_snapshot: &Snapshot,
    ) -> Result<Snapshot> {
        traversal::store_snapshot_at(self, tree, store, main_snapshot.tips())
            .await
            .map(Snapshot::new)
    }

    async fn all_roots(&self) -> Result<Vec<ID>> {
        storage::all_roots(self).await
    }

    async fn find_merge_base(
        &self,
        tree: &ID,
        store: &str,
        entry_ids: &[ID],
    ) -> Result<Option<ID>> {
        traversal::find_merge_base(self, tree, store, entry_ids).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn get_tree(&self, tree: &ID) -> Result<Vec<Entry>> {
        storage::get_tree(self, tree).await
    }

    async fn get_store(&self, tree: &ID, store: &str) -> Result<Vec<Entry>> {
        storage::get_store(self, tree, store).await
    }

    async fn get_tree_from_tips(&self, tree: &ID, tips: &[ID]) -> Result<Vec<Entry>> {
        traversal::get_tree_from_tips(self, tree, tips).await
    }

    async fn store_at(&self, tree: &ID, store: &str, snapshot: &Snapshot) -> Result<Vec<Entry>> {
        traversal::store_at(self, tree, store, snapshot.tips()).await
    }

    async fn put_blob(&self, cid: &ID, data: Vec<u8>) -> Result<()> {
        storage::put_blob(self, cid, data, None).await
    }

    async fn put_blob_accessed(&self, cid: &ID, data: Vec<u8>, clock: &dyn Clock) -> Result<()> {
        storage::put_blob(self, cid, data, Some(clock)).await
    }

    async fn get_blob(&self, cid: &ID) -> Result<Option<Vec<u8>>> {
        let blob = storage::get_blob(self, cid).await?;
        if let Some(bytes) = &blob {
            crate::backend::verify_blob_cid(cid, bytes)?;
        }
        Ok(blob)
    }

    async fn get_blob_range(
        &self,
        cid: &ID,
        range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        storage::get_blob_range(self, cid, range).await
    }

    async fn get_blob_header(&self, cid: &ID) -> Result<Option<(u64, Vec<u8>)>> {
        storage::get_blob_header(self, cid).await
    }

    async fn has_blob(&self, cid: &ID) -> Result<bool> {
        storage::has_blob(self, cid).await
    }

    async fn stamp_blob_accessed(&self, cid: &ID, now_ms: i64) -> Result<bool> {
        Ok(storage::stamp_blob_accessed(self.pool(), &cid.to_string(), now_ms).await? == 1)
    }

    async fn delete_blob(&self, cid: &ID) -> Result<bool> {
        storage::delete_blob(self, cid, None).await
    }

    async fn evict_blob(&self, observed: &crate::backend::BlobMeta) -> Result<bool> {
        storage::delete_blob(self, &observed.cid, Some(observed)).await
    }

    async fn all_blob_meta(&self) -> Result<Vec<crate::backend::BlobMeta>> {
        storage::all_blob_meta(self).await
    }

    async fn pin_blob(&self, user_id: &str, database_id: &str, blob_cid: &ID) -> Result<()> {
        storage::pin_blob(self, user_id, database_id, blob_cid).await
    }

    async fn unpin_blob(&self, user_id: &str, database_id: &str, blob_cid: &ID) -> Result<bool> {
        storage::unpin_blob(self, user_id, database_id, blob_cid).await
    }

    async fn replace_blob_pins(
        &self,
        user_id: &str,
        database_id: &str,
        wanted: &BTreeSet<ID>,
    ) -> Result<()> {
        storage::replace_blob_pins(self, user_id, database_id, wanted).await
    }

    async fn blob_pins_for(&self, user_id: &str, database_id: &str) -> Result<BTreeSet<ID>> {
        storage::blob_pins_for(self.pool(), user_id, database_id).await
    }

    async fn has_blob_pin(&self, user_id: &str, database_id: &str, blob_cid: &ID) -> Result<bool> {
        storage::has_blob_pin(self, user_id, database_id, blob_cid).await
    }

    async fn all_blob_pins(&self) -> Result<Vec<(String, String, ID)>> {
        storage::all_blob_pins(self).await
    }

    async fn pinned_cids(&self) -> Result<std::collections::HashSet<ID>> {
        storage::pinned_cids(self).await
    }

    async fn pinned_size_by_user(&self, user_id: &str) -> Result<u64> {
        storage::pinned_size_by_user(self, user_id).await
    }

    async fn get_sorted_store_parents(
        &self,
        tree_id: &ID,
        entry_id: &ID,
        store: &str,
    ) -> Result<Vec<ID>> {
        traversal::get_sorted_store_parents(self, tree_id, entry_id, store).await
    }

    async fn get_path_from_to(
        &self,
        tree_id: &ID,
        store: &str,
        from_id: Option<&ID>,
        to_ids: &[ID],
    ) -> Result<Vec<ID>> {
        traversal::get_path_from_to(self, tree_id, store, from_id, to_ids).await
    }

    async fn local_account_record(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let row: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT data FROM local_accounts WHERE name = $1")
                .bind(name)
                .fetch_optional(self.pool())
                .await
                .sql_context("Failed to read local account record")?;
        Ok(row.map(|(data,)| data))
    }

    async fn compare_exchange_local_account_record(
        &self,
        name: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        let result = if let Some(expected) = expected {
            sqlx::query("UPDATE local_accounts SET data = $1 WHERE name = $2 AND data = $3")
                .bind(replacement).bind(name).bind(expected)
                .execute(self.pool()).await
        } else {
            sqlx::query("INSERT INTO local_accounts (name, data) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING")
                .bind(name).bind(replacement)
                .execute(self.pool()).await
        }.sql_context("Failed to persist local account record")?;
        Ok(result.rows_affected() == 1)
    }

    async fn local_account_names(&self) -> Result<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as("SELECT name FROM local_accounts ORDER BY name")
            .fetch_all(self.pool())
            .await
            .sql_context("Failed to list local account names")?;
        Ok(rows.into_iter().map(|(name,)| name).collect())
    }

    async fn get_instance_metadata(&self) -> Result<Option<InstanceMetadata>> {
        storage::get_instance_metadata(self).await
    }

    async fn set_instance_metadata(&self, metadata: &InstanceMetadata) -> Result<()> {
        storage::set_instance_metadata(self, metadata).await
    }

    async fn get_instance_secrets(&self) -> Result<Option<InstanceSecrets>> {
        storage::get_instance_secrets(self).await
    }

    async fn set_instance_secrets(&self, secrets: &InstanceSecrets) -> Result<()> {
        storage::set_instance_secrets(self, secrets).await
    }
}

/// A SQLite database holding only disposable Derived Store state.
///
/// It is a [`DerivedCacheStorage`](crate::backend::DerivedCacheStorage) for
/// [`SplitBackend`](crate::backend::SplitBackend), independent of the primary
/// engine's dialect. Its format, startup validation/reclamation, publication,
/// budget/eviction and ownership sidecar are the SQLite Derived cache's. It has
/// no Entries, verification, metadata, credentials or Authoritative state.
#[cfg(feature = "sqlite")]
pub struct SqliteCache(SqlxBackend);

/// SqliteCache's unexposed, empty H.
#[cfg(feature = "sqlite")]
fn private_history_url() -> String {
    format!(
        "sqlite:file:cache_history_{}?mode=memory&cache=shared",
        uuid::Uuid::new_v4()
    )
}

#[cfg(feature = "sqlite")]
impl SqliteCache {
    /// Open, validate or create a persistent cache file with explicit bounds.
    /// Unrelated, corrupt or unsupported files are refused, never erased.
    pub async fn open(path: &Path, policy: DerivedCachePolicy) -> Result<Self> {
        Ok(Self(
            SqlxBackend::connect_sqlite_configured(
                &private_history_url(),
                Some(policy),
                Some(SqliteCacheLocation::Standalone(path)),
            )
            .await?,
        ))
    }

    /// Create a cache that exists only for this handle's lifetime.
    pub async fn in_memory(policy: DerivedCachePolicy) -> Result<Self> {
        Ok(Self(
            SqlxBackend::connect_sqlite_with_cache_policy(&private_history_url(), policy).await?,
        ))
    }

    /// Select an instance's cache beneath an existing writable directory.
    ///
    /// Initialized instances use the same `<hex-prefixed-device-key>.sqlite`
    /// name as [`SqlxBackend::open_sqlite_with_cache_dir`]. Without complete
    /// metadata (first initialization) the cache stays in memory until reopened.
    pub async fn open_for_instance(
        directory: &Path,
        metadata: Option<&InstanceMetadata>,
        policy: DerivedCachePolicy,
    ) -> Result<Self> {
        let Some(metadata) = metadata else {
            return Self::in_memory(policy).await;
        };
        if !directory.is_dir() {
            return Err(BackendError::StateInconsistency {
                reason: "SQLite cache directory must exist and be writable".into(),
            }
            .into());
        }
        Self::open(&directory.join(instance_cache_file(metadata)), policy).await
    }

    /// Whether this cache is held in memory rather than a file.
    pub fn is_in_memory(&self) -> bool {
        self.0._cache_owner.is_none()
    }

    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn testing_backend(&self) -> &SqlxBackend {
        &self.0
    }
}

#[cfg(feature = "sqlite")]
crate::backend::derived_cache_storage_via!(SqliteCache, |cache| &cache.0);

/// Namespace for SQLite database constructors.
///
/// Provides ergonomic factory methods for creating SQLite-backed storage.
/// All methods return `SqlxBackend` which implements `BackendImpl`.
///
/// # Example
///
/// ```ignore
/// use eidetica::backend::database::Sqlite;
///
/// // File-based storage
/// let backend = Sqlite::open("my_data.db").await?;
///
/// // In-memory (for testing)
/// let backend = Sqlite::in_memory().await?;
/// ```
#[cfg(feature = "sqlite")]
pub struct Sqlite;

#[cfg(feature = "sqlite")]
impl Sqlite {
    /// Open a SQLite database at the given path.
    ///
    /// Creates the database file and schema if they don't exist.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the SQLite database file
    pub async fn open<P: AsRef<std::path::Path>>(path: P) -> Result<SqlxBackend> {
        SqlxBackend::open_sqlite(path).await
    }

    /// Create an in-memory SQLite database.
    ///
    /// The database exists only for the lifetime of the returned backend.
    /// Useful for testing.
    /// Open a file with explicit derived-cache bounds before startup trim.
    pub async fn open_with_cache_policy<P: AsRef<std::path::Path>>(
        path: P,
        policy: DerivedCachePolicy,
    ) -> Result<SqlxBackend> {
        SqlxBackend::open_sqlite_with_cache_policy(path, policy).await
    }

    /// Open persistent history whose own Derived cache stays in memory, for use
    /// as a [`SplitBackend`](crate::backend::SplitBackend) primary.
    pub async fn open_with_memory_cache<P: AsRef<Path>>(
        path: P,
        policy: DerivedCachePolicy,
    ) -> Result<SqlxBackend> {
        SqlxBackend::open_sqlite_with_memory_cache(path.as_ref(), policy).await
    }

    /// Open persistent history with a custom disposable-cache file.
    pub async fn open_with_cache_path<P: AsRef<Path>>(
        path: P,
        cache_path: &Path,
        policy: DerivedCachePolicy,
    ) -> Result<SqlxBackend> {
        SqlxBackend::connect_sqlite_with_cache_path(
            &sqlite_path_url(path.as_ref())?,
            cache_path,
            policy,
        )
        .await
    }

    pub async fn in_memory() -> Result<SqlxBackend> {
        SqlxBackend::sqlite_in_memory().await
    }

    /// Connect to a SQLite database using a connection URL.
    ///
    /// # Arguments
    ///
    /// * `url` - SQLite connection URL (e.g., "sqlite:./my.db")
    pub async fn connect(url: &str) -> Result<SqlxBackend> {
        SqlxBackend::connect_sqlite(url).await
    }
}

/// Namespace for PostgreSQL database constructors.
///
/// Provides ergonomic factory methods for creating PostgreSQL-backed storage.
/// All methods return `SqlxBackend` which implements `BackendImpl`.
///
/// # Example
///
/// ```ignore
/// use eidetica::backend::database::Postgres;
///
/// // Connect to PostgreSQL
/// let backend = Postgres::connect("postgres://user:pass@localhost/mydb").await?;
///
/// // With test isolation (unique schema per instance)
/// let backend = Postgres::connect_isolated("postgres://localhost/test").await?;
/// ```
#[cfg(feature = "postgres")]
pub struct Postgres;

#[cfg(feature = "postgres")]
impl Postgres {
    /// Connect to a PostgreSQL database using a connection URL.
    ///
    /// This connects to the default (public) schema. For test isolation,
    /// use `connect_isolated()` instead.
    ///
    /// # Arguments
    ///
    /// * `url` - PostgreSQL connection URL (e.g., "postgres://user:pass@localhost/dbname")
    pub async fn connect(url: &str) -> Result<SqlxBackend> {
        SqlxBackend::connect_postgres(url).await
    }

    /// Connect with explicit derived-cache bounds before startup trim.
    pub async fn connect_with_cache_policy(
        url: &str,
        policy: DerivedCachePolicy,
    ) -> Result<SqlxBackend> {
        SqlxBackend::connect_postgres_with_cache_policy(url, policy).await
    }

    /// Connect to a PostgreSQL database with a fresh isolated test schema.
    pub async fn connect_isolated(url: &str) -> Result<SqlxBackend> {
        SqlxBackend::connect_postgres_isolated(url).await
    }
}

#[cfg(all(test, feature = "postgres"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_postgres_claim_waits_for_pool_session_locks() {
        if std::env::var("TEST_BACKEND").as_deref() != Ok("postgres") {
            return;
        }

        let url = std::env::var("TEST_POSTGRES_URL")
            .unwrap_or_else(|_| "postgres://localhost/eidetica_test".to_string());
        let mut backend = SqlxBackend::connect_postgres_isolated(&url).await.unwrap();
        // Detach a real pool session to model server-side shutdown lag after SQLx closes
        // its pool. The shared lock stays held until this test explicitly releases it.
        let mut lingering = backend.pool().acquire().await.unwrap().detach();
        let Some(StorageOwner::Postgres { _connection }) = backend._owner.take() else {
            panic!("PostgreSQL backend must hold an ownership session");
        };
        let mut owner = _connection.into_inner();
        let (owner_pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
            .fetch_one(&mut owner)
            .await
            .unwrap();
        let cleanup = tokio::spawn(release_failed_postgres_claim(backend.pool.take(), owner));

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                assert!(
                    !cleanup.is_finished(),
                    "cleanup must wait until the lingering session releases its shared lock"
                );
                let (waiting,): (bool,) = sqlx::query_as(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE pid = $1 \
                     AND locktype = 'advisory' AND mode = 'ExclusiveLock' AND NOT granted)",
                )
                .bind(owner_pid)
                .fetch_one(&mut lingering)
                .await
                .unwrap();
                if waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cleanup must reach the namespace-lock barrier");
        lingering
            .execute("SELECT pg_advisory_unlock_all()")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), cleanup)
            .await
            .expect("cleanup must finish after the lingering session releases its lock")
            .unwrap();
        let (holders,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM pg_locks WHERE pid = $1 AND locktype = 'advisory'",
        )
        .bind(owner_pid)
        .fetch_one(&mut lingering)
        .await
        .unwrap();
        assert_eq!(holders, 0, "cleanup must release the owner session's locks");
        lingering.close().await.unwrap();
    }

    #[tokio::test]
    async fn failed_postgres_initialization_releases_ownership() {
        if std::env::var("TEST_BACKEND").as_deref() != Ok("postgres") {
            return;
        }

        let url = std::env::var("TEST_POSTGRES_URL")
            .unwrap_or_else(|_| "postgres://localhost/eidetica_test".to_string());
        sqlx::any::install_default_drivers();
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        let setup = AnyPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap();
        // SAFETY: the test schema is generated solely from a UUID.
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&setup)
            .await
            .unwrap();
        // SAFETY: the only interpolated identifier is the UUID-derived test schema.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE VIEW {schema}.entries AS SELECT 1 AS value"
        )))
        .execute(&setup)
        .await
        .unwrap();

        let error =
            match SqlxBackend::connect_postgres_with_schema(&url, Some(schema.clone())).await {
                Ok(_) => panic!("the conflicting view must make schema initialization fail"),
                Err(error) => error,
            };
        assert!(
            error.to_string().contains("Malformed SQL layout"),
            "cleanup must preserve the original initialization error: {error}"
        );
        // SAFETY: the only interpolated identifier is the UUID-derived test schema.
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP VIEW {schema}.entries")))
            .execute(&setup)
            .await
            .unwrap();

        SqlxBackend::connect_postgres_with_schema(&url, Some(schema.clone()))
            .await
            .expect("failed initialization must release PostgreSQL ownership");
        // SAFETY: the only interpolated identifier is the UUID-derived test schema.
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&setup)
            .await
            .unwrap();
        setup.close().await;
    }
}

/// A publish carrying a token whose target does not match the namespace it
/// names must never disturb a ready namespace.
///
/// Both engines validate begin-time identity before winner adoption. Malformed
/// clones cannot change or discard published namespaces.
#[cfg(all(test, feature = "sqlite"))]
mod store_state_token_tests {
    use std::collections::BTreeMap;

    use super::Sqlite;
    use crate::backend::{
        BackendImpl, CacheScope, ProjectionDescriptor, StagingToken, StoreStateLifecycle,
        StoreStateRequest,
    };
    use crate::entry::ID;

    fn request(store: &str) -> StoreStateRequest {
        StoreStateRequest {
            database: ID::from_bytes("db"),
            store: store.to_string(),
            lifecycle: StoreStateLifecycle::Derived,
            scope: CacheScope::Shared,
            projection: ProjectionDescriptor {
                name: "test/opaque".to_string(),
                version: 0,
            },
            source_key: b"snapshot".to_vec(),
        }
    }

    #[tokio::test]
    async fn mismatched_target_publish_preserves_ready_namespace() {
        let backend = Sqlite::in_memory().await.unwrap();

        // Ready namespace for target A.
        let request_a = request("store-a");
        let token_a = backend
            .begin_store_state_staging(request_a.clone())
            .await
            .unwrap();
        backend
            .stage_store_state_records(
                &token_a,
                BTreeMap::from([(b"key".to_vec(), Some(b"value-a".to_vec()))]),
            )
            .await
            .unwrap();
        let view_a = backend.publish_store_state(token_a).await.unwrap();

        // Staging namespace for target B.
        let request_b = request("store-b");
        let token_b = backend
            .begin_store_state_staging(request_b.clone())
            .await
            .unwrap();
        backend
            .stage_store_state_records(
                &token_b,
                BTreeMap::from([(b"key".to_vec(), Some(b"value-b".to_vec()))]),
            )
            .await
            .unwrap();

        // A mismatched clone is refused before winner adoption; it never
        // changes either published identity or record contents.
        let bad = StagingToken {
            namespace_id: token_b.namespace_id.clone(),
            target: request_a.clone(),
        };
        assert!(backend.publish_store_state(bad).await.is_err());
        assert_eq!(backend.resolve_store_state(&request_b).await.unwrap(), None);
        assert_eq!(
            backend.resolve_store_state(&request_a).await.unwrap(),
            Some(view_a.clone())
        );
        assert_eq!(
            backend
                .store_state_record_get(&view_a, b"key")
                .await
                .unwrap(),
            Some(b"value-a".to_vec())
        );

        // Malformed clone: A's (ready) namespace id with a target that
        // resolves nowhere. The publish fails and the ready row survives the
        // guarded discard with its records intact.
        let nowhere = request("store-nowhere");
        let bad_ready = StagingToken {
            namespace_id: view_a.namespace_id.clone(),
            target: nowhere.clone(),
        };
        assert!(backend.publish_store_state(bad_ready).await.is_err());
        assert_eq!(
            backend.resolve_store_state(&request_a).await.unwrap(),
            Some(view_a.clone())
        );
        assert_eq!(
            backend
                .store_state_record_get(&view_a, b"key")
                .await
                .unwrap(),
            Some(b"value-a".to_vec())
        );
        assert_eq!(backend.resolve_store_state(&nowhere).await.unwrap(), None);
    }
}
