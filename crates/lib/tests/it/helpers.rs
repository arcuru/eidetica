use std::sync::Arc;

#[cfg(all(unix, feature = "service"))]
use std::os::unix::fs::PermissionsExt;

use eidetica::{
    Database, Error, FixedClock, Instance, NewAccount,
    account::AccountSession,
    auth::{crypto::PublicKey, types::AuthKey},
    backend::BackendImpl,
    backend::VerificationStatus,
    backend::database::InMemory,
    crdt::{Doc, doc::Value},
    entry::{Entry, ID},
    instance::backend::Backend,
    store::DocStore,
};

#[cfg(all(unix, feature = "service"))]
use {eidetica::service::ServiceServer, tokio::sync::watch};

#[cfg(all(unix, feature = "service"))]
fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("Failed to create temp dir for test daemon");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("Failed to restrict test daemon directory");
    dir
}

// Re-export tokio test macro for convenience
pub use tokio;

// Re-export TestContext for convenience
pub use crate::context::TestContext;

// ==========================
// CORE TEST FACTORIES
// ==========================
// These are the foundation for all test setup. They provide a single point of change
// for backend matrix testing via TEST_BACKEND env var.

/// Creates a local, raw backend based on `TEST_BACKEND`.
///
/// Supported values:
/// - `inmemory`, empty, or unset: InMemory backend (default)
/// - `sqlite`: SQLite in-memory backend (requires the `sqlite` feature)
/// - `postgres`: isolated PostgreSQL backend (requires the `postgres` feature;
///   `TEST_POSTGRES_URL` defaults to `postgres://localhost/eidetica_test`)
/// - `service`: local InMemory, not RPC; use [`test_instance`] and its variants
///   for service-aware fixtures.
///
/// # Panics
/// Panics for an unknown selector or if the requested SQL backend is unavailable
/// or fails to initialize.
///
/// # Example
/// ```bash
/// # Run the integration target with the default selector
/// cargo test -p eidetica --features testing --test it
///
/// # Run a raw-backend test on SQLite
/// TEST_BACKEND=sqlite cargo test -p eidetica --features testing,sqlite --test it \
///   private_cache_admission_is_shared_by_all_builds
///
/// # Run the same raw-backend test on PostgreSQL
/// TEST_BACKEND=postgres TEST_POSTGRES_URL="host=localhost dbname=eidetica_test" \
///   cargo test -p eidetica --features testing,postgres --test it \
///   private_cache_admission_is_shared_by_all_builds
///
/// # Run a service-aware test through private Unix RPC (on Unix)
/// TEST_BACKEND=service cargo test -p eidetica --features testing,service --test it \
///   test_table_basic_crud_operations
/// ```
pub async fn test_backend() -> Box<dyn BackendImpl> {
    match std::env::var("TEST_BACKEND").as_deref() {
        Ok("sqlite") => {
            #[cfg(feature = "sqlite")]
            {
                use eidetica::backend::database::Sqlite;
                Box::new(
                    Sqlite::in_memory()
                        .await
                        .expect("Failed to create SQLite backend"),
                )
            }
            #[cfg(not(feature = "sqlite"))]
            {
                panic!("TEST_BACKEND=sqlite requires the 'sqlite' feature to be enabled")
            }
        }
        Ok("postgres") => {
            #[cfg(feature = "postgres")]
            {
                use eidetica::backend::database::Postgres;
                let url = std::env::var("TEST_POSTGRES_URL")
                    .unwrap_or_else(|_| "postgres://localhost/eidetica_test".to_string());
                Box::new(
                    Postgres::connect_isolated(&url)
                        .await
                        .expect("Failed to connect to PostgreSQL"),
                )
            }
            #[cfg(not(feature = "postgres"))]
            {
                panic!("TEST_BACKEND=postgres requires the 'postgres' feature to be enabled")
            }
        }
        Ok("service") => {
            // Service mode routes top-level tests (those using
            // `test_instance()` and friends) through a real daemon; direct
            // `test_backend()` callers, however, are raw-backend subsystem
            // tests that construct an `Instance` themselves and need a
            // local `BackendImpl`. A `RemoteConnection` can't be returned
            // as one, and these tests wouldn't be exercising the wire path
            // anyway. Fall back to `InMemory` so backend internals (tips,
            // verification status, store layout) can be tested while the
            // service test backend is otherwise active.
            Box::new(InMemory::new())
        }
        Ok("inmemory") | Ok("") | Err(_) => Box::new(InMemory::new()),
        Ok(other) => {
            panic!(
                "Unknown TEST_BACKEND value: {other}. Supported: inmemory, sqlite, postgres, service"
            )
        }
    }
}

/// Creates a test Instance with a passwordless bootstrap admin.
///
/// On Unix with the `service` feature and `TEST_BACKEND=service`, connects to
/// a private in-process daemon over its Unix socket. Otherwise it uses local
/// InMemory with a [`FixedClock`], even in the SQLite and PostgreSQL lanes.
pub async fn test_instance() -> Instance {
    #[cfg(all(unix, feature = "service"))]
    {
        if std::env::var("TEST_BACKEND").as_deref() == Ok("service") {
            return test_remote_instance().await;
        }
    }
    test_local_instance().await
}

/// Always-local Instance, regardless of `TEST_BACKEND`.
///
/// Used by tests that exercise process-local subsystems (sync, device
/// keys, verification status, raw backend ops) which can't run client-side
/// against a remote daemon. Bypassing the service-backend env var here
/// keeps those tests running against a real implementation instead of
/// being skipped or failing on `OperationNotSupported`.
///
/// Bootstraps a passwordless `admin` user as the initial admin — matches
/// the historic test convention so existing `users.contains("admin")` style
/// assertions and `login_account("admin", "")` calls keep working. Tests
/// that need a specific bootstrap identity should use
/// [`test_local_instance_with_user`] instead.
pub async fn test_local_instance() -> Instance {
    let clock = Arc::new(FixedClock::default());
    let (instance, _admin) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        clock,
        NewAccount::passwordless("admin"),
    )
    .await
    .expect("Failed to create local test instance");
    instance
}

/// Local-only counterpart of `test_instance_with_user`, for subsystem
/// tests that need a logged-in user against a process-local instance
/// regardless of `TEST_BACKEND`. See [`test_local_instance`].
pub async fn test_local_instance_with_user(username: &str) -> (Instance, AccountSession) {
    let instance = test_local_instance().await;
    create_account(&instance, username, "")
        .await
        .expect("Failed to create user");
    let user = instance
        .login_account(username, "")
        .await
        .expect("Failed to login user");
    (instance, user)
}

/// Local-only counterpart of `test_instance_with_user_and_key`, for
/// subsystem tests that need a logged-in user against a process-local
/// instance regardless of `TEST_BACKEND`. See [`test_local_instance`].
pub async fn test_local_instance_with_user_and_key(
    username: &str,
    key_display_name: Option<&str>,
) -> (Instance, AccountSession, PublicKey) {
    let instance = test_local_instance().await;
    create_account(&instance, username, "")
        .await
        .expect("Failed to create user");
    let mut user = instance
        .login_account(username, "")
        .await
        .expect("Failed to login user");
    let key_id = user
        .add_private_key(key_display_name)
        .await
        .expect("Failed to add key");
    (instance, user, key_id)
}

/// Create a user via the bootstrapped admin session.
///
/// The test bootstrap uses a passwordless `admin` user (see
/// [`test_local_instance`] and [`test_remote_instance`]). This helper logs
/// in as that admin and drives [`InstanceAdmin::create_account`] —
/// the same admin path that production code uses. Returns the new user's
/// UUID, mirroring the old `Instance::create_account` signature so call sites
/// stay one-liners.
pub async fn create_account(
    instance: &Instance,
    username: &str,
    password: &str,
) -> eidetica::Result<String> {
    let admin = instance.login_account("admin", "").await?;
    let new_account = NewAccount::with_password(username, password);
    admin.admin().await?.create_account(new_account).await
}

/// List all user IDs via the bootstrapped admin session.
///
/// Replaces the removed `Instance::list_accounts` — listing users reads `_users`
/// and is an admin operation reached through [`AccountSession::admin`].
pub async fn list_accounts(instance: &Instance) -> eidetica::Result<Vec<String>> {
    let admin = instance.login_account("admin", "").await?;
    admin.admin().await?.list_accounts().await
}

/// Spawn an in-process daemon over an InMemory backend, then connect and
/// authenticate as the passwordless bootstrap user `admin`.
///
/// Each test gets its own daemon + socket directory for isolation.
/// Cleanup is handled by `Box::leak` — the server, socket dir, and
/// shutdown channel live for the process lifetime. Acceptable for test
/// code; memory is reclaimed at process exit.
///
/// Logging in as the bootstrap admin (rather than spinning up a
/// separate `test_bootstrap` user) keeps the user count identical to
/// `TEST_BACKEND=inmemory|sqlite`, so user-count assertions don't skew
/// in service mode.
#[cfg(all(unix, feature = "service"))]
async fn test_remote_instance() -> Instance {
    let dir = Box::leak(Box::new(private_tempdir()));
    let socket_path = dir.path().join("test.sock");

    let (server, _admin) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .expect("Failed to create server-side Instance");
    let service = ServiceServer::bind(server.clone(), socket_path.clone())
        .await
        .expect("Failed to bind test daemon");
    let (tx, rx) = watch::channel(());
    // Keep the shutdown channel alive so the server doesn't exit.
    let _tx = Box::leak(Box::new(tx));
    tokio::spawn(service.run(rx));

    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .expect("Failed to connect to test daemon");
    instance
        .login_account("admin", "")
        .await
        .expect("Failed to login as bootstrapped admin");

    instance
}

/// Creates an Instance with a passwordless user (most common test pattern)
///
/// Uses the same routing as [`test_instance`], then returns the Instance and
/// AccountSession for the named user.
pub async fn test_instance_with_user(username: &str) -> (Instance, AccountSession) {
    #[cfg(all(unix, feature = "service"))]
    {
        if std::env::var("TEST_BACKEND").as_deref() == Ok("service") {
            return test_remote_instance_with_user(username).await;
        }
    }
    let instance = test_instance().await;
    create_account(&instance, username, "")
        .await
        .expect("Failed to create user");
    let user = instance
        .login_account(username, "")
        .await
        .expect("Failed to login user");
    (instance, user)
}

/// Service-mode variant: spawns a daemon, creates the named user server-side,
/// connects and authenticates as that user.
#[cfg(all(unix, feature = "service"))]
async fn test_remote_instance_with_user(username: &str) -> (Instance, AccountSession) {
    let dir = Box::leak(Box::new(private_tempdir()));
    let socket_path = dir.path().join("test.sock");

    let (server, _admin) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .expect("Failed to create server-side Instance");
    let service = ServiceServer::bind(server.clone(), socket_path.clone())
        .await
        .expect("Failed to bind test daemon");
    let (tx, rx) = watch::channel(());
    let _tx = Box::leak(Box::new(tx));
    tokio::spawn(service.run(rx));

    // create_account is not available over the wire — create user server-side.
    create_account(&server, username, "")
        .await
        .expect("Failed to create user server-side");

    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .expect("Failed to connect to test daemon");
    let user = instance
        .login_account(username, "")
        .await
        .expect("Failed to login user");

    (instance, user)
}

/// Creates an Instance with a user and key, returning user and key_id for AccountSession API tests.
///
/// Uses the same routing as [`test_instance`].
///
/// The key_id is the public key (e.g., "ed25519:abc123...") which is used
/// as the SigKey when creating databases via AccountSession API.
///
/// # Returns
/// - Instance: The database instance
/// - AccountSession: Logged-in user session
/// - PublicKey: The key_id for database operations
pub async fn test_instance_with_user_and_key(
    username: &str,
    key_display_name: Option<&str>,
) -> (Instance, AccountSession, PublicKey) {
    #[cfg(all(unix, feature = "service"))]
    {
        if std::env::var("TEST_BACKEND").as_deref() == Ok("service") {
            return test_remote_instance_with_user_and_key(username, key_display_name).await;
        }
    }
    let instance = test_instance().await;
    create_account(&instance, username, "")
        .await
        .expect("Failed to create user");
    let mut user = instance
        .login_account(username, "")
        .await
        .expect("Failed to login user");

    let key_id = user
        .add_private_key(key_display_name)
        .await
        .expect("Failed to add key");

    (instance, user, key_id)
}

/// Service-mode variant: spawns daemon, creates user + key server-side,
/// connects and authenticates as that user.
#[cfg(all(unix, feature = "service"))]
async fn test_remote_instance_with_user_and_key(
    username: &str,
    key_display_name: Option<&str>,
) -> (Instance, AccountSession, PublicKey) {
    let dir = Box::leak(Box::new(private_tempdir()));
    let socket_path = dir.path().join("test.sock");

    let (server, _admin) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .expect("Failed to create server-side Instance");
    let service = ServiceServer::bind(server.clone(), socket_path.clone())
        .await
        .expect("Failed to bind test daemon");
    let (tx, rx) = watch::channel(());
    let _tx = Box::leak(Box::new(tx));
    tokio::spawn(service.run(rx));

    // Create user and add key server-side.
    create_account(&server, username, "")
        .await
        .expect("Failed to create user server-side");
    let mut server_user = server
        .login_account(username, "")
        .await
        .expect("Failed to login user server-side");
    server_user
        .add_private_key(key_display_name)
        .await
        .expect("Failed to add key server-side");

    // Connect and authenticate as the user.
    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .expect("Failed to connect to test daemon");
    let user = instance
        .login_account(username, "")
        .await
        .expect("Failed to login user");

    let key_id = user
        .get_default_key()
        .expect("AccountSession should have a default key");

    (instance, user, key_id)
}

/// Creates a tree using AccountSession API and returns (Instance, Database, key_id).
///
/// This is the preferred pattern for new tests. The key_id should be used
/// in assertions like `is_signed_by(&key_id)`.
pub async fn setup_tree_with_user_key() -> (Instance, Database, PublicKey) {
    let (instance, mut user, key_id) =
        test_instance_with_user_and_key("test_user", Some("test_key")).await;

    let mut settings = Doc::new();
    settings.set("name", "test_tree");

    let tree = user
        .create_database(settings, &key_id)
        .await
        .expect("Failed to create tree");

    (instance, tree, key_id)
}

/// Local-only variant of [`setup_tree_with_user_key`], for tests that
/// poke at backend internals (`get_verification_status`,
/// `update_verification_status`, `all_roots`, etc.) which have no wire
/// equivalent. See [`test_local_instance`].
pub async fn setup_tree_with_user_key_local() -> (Instance, Database, PublicKey) {
    let (instance, mut user, key_id) =
        test_local_instance_with_user_and_key("test_user", Some("test_key")).await;

    let mut settings = Doc::new();
    settings.set("name", "test_tree");

    let tree = user
        .create_database(settings, &key_id)
        .await
        .expect("Failed to create tree");

    (instance, tree, key_id)
}

// ==========================
// COMPATIBILITY HELPERS
// ==========================
// These maintain compatibility with existing tests while using the new AccountSession API

const DEFAULT_TEST_USER: &str = "test_user";

/// Creates a basic authenticated database with AccountSession API and default key
///
/// This replaces the old `setup_db()` pattern. Uses a default test user.
pub async fn setup_db() -> (Instance, AccountSession) {
    test_instance_with_user(DEFAULT_TEST_USER).await
}

/// Creates a basic tree using AccountSession API with default key
///
/// Note: Returns the Instance along with the Database because Database holds a weak reference.
/// If the Instance is dropped, operations on the Database will fail with InstanceDropped.
pub async fn setup_tree() -> (Instance, Database) {
    let (instance, mut user) = setup_db().await;
    let default_key = user.get_default_key().expect("Failed to get default key");

    let mut settings = Doc::new();
    settings.set("name", "test_tree");

    let tree = user
        .create_database(settings, &default_key)
        .await
        .expect("Failed to create tree for testing");
    (instance, tree)
}

/// Creates a tree with initial settings using AccountSession API
///
/// Note: Returns the Instance along with the Database because Database holds a weak reference.
/// If the Instance is dropped, operations on the Database will fail with InstanceDropped.
pub async fn setup_tree_with_settings(settings: &[(&str, &str)]) -> (Instance, Database) {
    let (instance, mut user) = setup_db().await;
    let default_key = user.get_default_key().expect("Failed to get default key");

    let mut db_settings = Doc::new();
    db_settings.set("name", "test_tree_with_settings");

    let tree = user
        .create_database(db_settings, &default_key)
        .await
        .expect("Failed to create tree");

    // Add the user settings through an operation
    let txn = tree
        .new_transaction()
        .await
        .expect("Failed to create transaction");
    {
        let settings_store = txn
            .get_store::<DocStore>("_settings")
            .await
            .expect("Failed to get settings subtree");

        for (key, value) in settings {
            settings_store
                .set(*key, *value)
                .await
                .expect("Failed to set setting");
        }
    }
    txn.commit().await.expect("Failed to commit settings");

    (instance, tree)
}

// ==========================
// ASSERTION HELPERS
// ==========================

/// Helper for common assertions around DocStore value retrieval
pub async fn assert_dict_value(store: &DocStore, key: &str, expected: &str) {
    match store
        .get(key)
        .await
        .unwrap_or_else(|_| panic!("Failed to get key {key}"))
    {
        Value::Text(value) => assert_eq!(value, expected),
        _ => panic!("Expected text value for key {key}"),
    }
}

/// Helper for checking NotFound errors
pub fn assert_key_not_found(result: Result<Value, Error>) {
    match result {
        Err(ref err) if err.is_not_found() => (), // Expected
        other => panic!("Expected NotFound error, got {other:?}"),
    }
}

// ==========================
// AUTH KEY HELPERS
// ==========================

/// Add or overwrite an auth key on a database via a settings transaction.
pub async fn add_auth_key(db: &Database, pubkey: &PublicKey, key: AuthKey) {
    let txn = db.new_transaction().await.unwrap();
    let settings = txn.get_settings().unwrap();
    settings.set_auth_key(pubkey, key).await.unwrap();
    txn.commit().await.unwrap();
}

/// Rename an auth key's display name on a database via a settings transaction.
pub async fn rename_auth_key(db: &Database, pubkey: &PublicKey, name: Option<&str>) {
    let txn = db.new_transaction().await.unwrap();
    let settings = txn.get_settings().unwrap();
    settings.rename_auth_key(pubkey, name).await.unwrap();
    txn.commit().await.unwrap();
}

/// Add or overwrite multiple auth keys on a database in a single transaction.
pub async fn add_auth_keys(db: &Database, keys: &[(&PublicKey, AuthKey)]) {
    let txn = db.new_transaction().await.unwrap();
    let settings = txn.get_settings().unwrap();
    for (pubkey, key) in keys {
        settings.set_auth_key(pubkey, key.clone()).await.unwrap();
    }
    txn.commit().await.unwrap();
}

/// Set the global auth key on a database via a settings transaction.
pub async fn set_global_auth_key(db: &Database, key: AuthKey) {
    let txn = db.new_transaction().await.unwrap();
    let settings = txn.get_settings().unwrap();
    settings.set_global_auth_key(key).await.unwrap();
    txn.commit().await.unwrap();
}

// ==========================
// TEST-ONLY VERIFICATION HELPER
// ==========================

/// Store an entry and immediately promote it to `Verified`, emulating what
/// the local validation pass does (store, then `update_verification_status`).
///
/// The production storage API no longer accepts a caller-asserted
/// verification status — `put` always stores `Unverified`. Tests that need a
/// pre-verified entry in the DAG (DAG/tip/sync fixtures that assume
/// already-validated data) use this extension instead. It exists only in the
/// test crate, so it is not part of the library's API surface.
pub trait TestVerify {
    async fn put_verified(&self, entry: eidetica::entry::Entry) -> eidetica::Result<()>;
}

// Explicit impls per concrete receiver (no blanket — a blanket over
// `BackendImpl` would coherence-conflict with the `Backend` impl). Method
// resolution auto-derefs, so these also cover `Box<_>` / `Arc<_>` wrappers.
macro_rules! impl_test_verify {
    ($ty:ty) => {
        impl TestVerify for $ty {
            async fn put_verified(&self, entry: eidetica::entry::Entry) -> eidetica::Result<()> {
                let id = entry.id();
                self.put(entry).await?;
                self.update_verification_status(
                    &id,
                    eidetica::backend::VerificationStatus::Verified,
                )
                .await
            }
        }
    };
}

impl_test_verify!(dyn BackendImpl);
impl_test_verify!(eidetica::backend::database::InMemory);

impl TestVerify for Arc<dyn Backend> {
    async fn put_verified(&self, entry: Entry) -> eidetica::Result<()> {
        self.engine().put_verified(entry).await
    }
}

/// Test-only access to a *local* instance's storage engine through the
/// `Backend` seam.
///
/// The production seam (`Arc<dyn Backend>`) deliberately exposes only the
/// operations local and remote backends share; engine-level operations
/// (verification status, raw tree dumps, cache control) live on `BackendImpl`
/// and are reached via [`Backend::local_engine`]. White-box tests poke those
/// directly, so this trait re-exposes them on the seam handle by delegating to
/// the local engine. It panics if used against a remote backend — every caller
/// is a local-only test.
///
/// Tracked for cleanup: tests should migrate to an explicit engine accessor.
/// See the "refactor white-box tests off the engine re-exposure" task.
pub trait LocalBackendTestExt {
    fn engine(&self) -> Arc<dyn BackendImpl>;
    async fn get_verification_status(&self, id: &ID) -> eidetica::Result<VerificationStatus>;
    async fn update_verification_status(
        &self,
        id: &ID,
        status: VerificationStatus,
    ) -> eidetica::Result<()>;
    async fn get_tree(&self, tree: &ID) -> eidetica::Result<Vec<Entry>>;
    async fn all_roots(&self) -> eidetica::Result<Vec<ID>>;
    async fn clear_derived_store_state(&self) -> eidetica::Result<()>;
}

impl LocalBackendTestExt for Arc<dyn Backend> {
    fn engine(&self) -> Arc<dyn BackendImpl> {
        self.local_engine().expect("test requires a local backend")
    }
    async fn get_verification_status(&self, id: &ID) -> eidetica::Result<VerificationStatus> {
        self.engine().get_verification_status(id).await
    }
    async fn update_verification_status(
        &self,
        id: &ID,
        status: VerificationStatus,
    ) -> eidetica::Result<()> {
        self.engine().update_verification_status(id, status).await
    }
    async fn get_tree(&self, tree: &ID) -> eidetica::Result<Vec<Entry>> {
        self.engine().get_tree(tree).await
    }
    async fn all_roots(&self) -> eidetica::Result<Vec<ID>> {
        self.engine().all_roots().await
    }
    async fn clear_derived_store_state(&self) -> eidetica::Result<()> {
        eidetica::instance::backend::Backend::clear_derived_store_state(self.as_ref()).await
    }
}

// Shared Doc fixtures and assertions.

/// Assert that a Doc contains the expected text values
pub fn assert_map_contains(map: &Doc, expected: &[(&str, &str)]) {
    for (key, expected_value) in expected {
        match map.get(key) {
            Some(Value::Text(actual_value)) => {
                assert_eq!(
                    actual_value, *expected_value,
                    "Value mismatch for key '{key}'"
                );
            }
            Some(other) => panic!("Expected text value for key '{key}', got: {other:?}"),
            None => panic!("Key '{key}' not found in map"),
        }
    }
}

/// Assert that a string value matches expected content
pub fn assert_text_value(value: &Value, expected: &str) {
    match value {
        Value::Text(actual) => assert_eq!(actual, expected),
        _ => panic!("Expected text value '{expected}', got {value:?}"),
    }
}

/// Assert that a nested value matches expected string
pub fn assert_nested_value(map: &Doc, path: &[&str], expected: &str) {
    let mut current = map;

    let (final_key, parents) = path.split_last().expect("Path should not be empty");
    for &key in parents {
        match current.get(key) {
            Some(Value::Doc(inner)) => current = inner,
            _ => panic!("Expected map at path segment '{key}' in path {path:?}"),
        }
    }

    match current.get(final_key) {
        Some(Value::Text(s)) => assert_eq!(s, expected, "Value mismatch at path {path:?}"),
        Some(other) => panic!("Expected text value at path {path:?}, got {other:?}"),
        None => panic!("No value found at path {path:?}"),
    }
}

/// Assert that a path is deleted (tombstone exists)
pub fn assert_path_deleted(map: &Doc, path: &[&str]) {
    let (final_key, parents) = path.split_last().expect("Path should not be empty");
    let mut current = map;
    for &key in parents {
        match current.get(key) {
            Some(Value::Doc(inner)) => current = inner,
            _ => panic!("Expected map at path segment '{key}' in path {path:?}"),
        }
    }
    assert!(
        current.is_tombstone(*final_key),
        "Expected tombstone at '{path:?}'"
    );
}

/// Create a complex nested structure for testing
pub fn create_complex_nested_structure() -> Doc {
    let mut root = Doc::new();

    root.set("top_key", "top_value");

    let mut level2 = Doc::new();
    level2.set("level2_key1", "level2_value1");
    level2.set("shared_key", "original_value");

    let mut level3 = Doc::new();
    level3.set("level3_key1", "level3_value1");
    level2.set("level3", level3);

    root.set("level2", level2);
    root
}

/// Build complex merge scenario data
pub fn build_complex_merge_data() -> (Doc, Doc) {
    let mut map1 = Doc::new();
    let mut level1a = Doc::new();
    level1a.set("key1", "value1");
    level1a.set("to_delete", "will_be_deleted");
    level1a.set("to_update", "initial_value");
    map1.set("level1", level1a);
    map1.set("top_level_key", "top_value");

    let mut map2 = Doc::new();
    let mut level1b = Doc::new();
    level1b.set("key2", "value2");
    level1b.remove("to_delete");
    level1b.set("to_update", "updated_value");
    map2.set("level1", level1b);
    map2.remove("top_level_key");
    map2.set("new_top_key", "new_top_value");

    (map1, map2)
}

/// Commit `value` under `data.key` and return the new entry ID.
pub async fn commit_data_value(db: &Database, value: &str) -> ID {
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("key", value)
        .await
        .unwrap();
    tx.commit().await.unwrap()
}

/// Receive the next watched Snapshot, failing instead of hanging.
pub async fn next_snapshot(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<eidetica::Snapshot>,
) -> eidetica::Snapshot {
    tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("watch stalled")
        .expect("watch closed")
}
