//! Helper functions for Sync testing
//!
//! This module provides utilities for testing Sync functionality including
//! setup operations, common test patterns, transport factories, and assertion helpers.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use eidetica::{
    Cluster, Database, Entry, Error, Instance, Result,
    account::{AccountSession, types::SyncSettings},
    auth::{AuthKey, Permission as AuthPermission, crypto::PublicKey},
    crdt::Doc,
    entry::ID,
    path,
    store::DocStore,
    sync::{
        DatabaseTicket, Sync,
        error::SyncError,
        handler::{SyncHandler, SyncHandlerImpl},
        peer_types::Address,
        protocol::{RequestContext, SyncRequest, SyncResponse, SyncTreeRequest},
        transports::{http::HttpTransport, iroh::IrohTransport},
    },
};
use iroh::RelayMode;

/// Transport-only fixtures must still have locally Verified custody before
/// the sync API may send them. These synthetic bodies do not test validation.
pub async fn hold_verified_entries(sync: &Sync, entries: &[Entry]) {
    use crate::helpers::TestVerify;
    let instance = sync.instance().unwrap();
    let engine = instance.backend().local_engine().unwrap();
    for entry in entries {
        engine.put_verified(entry.clone()).await.unwrap();
    }
}

// ===== SETUP HELPERS =====

/// Create an Instance with authentication key.
///
/// Sync tests exercise the process-local sync subsystem directly (creating
/// `Sync`, adding transports, managing peers); none of that is reachable
/// from a connected client because sync runs daemon-side. Bypass the
/// `TEST_BACKEND` env var here so these tests run against a local instance
/// regardless — and bootstrap a test user inline to match the previous
/// `setup_db` contract.
pub async fn setup_db() -> Instance {
    let instance = crate::helpers::test_local_instance().await;
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .expect("Failed to create test user");
    instance
}

/// Create a new Sync instance with standard setup
pub async fn setup() -> (Instance, Sync) {
    let base_db = setup_db().await;
    let sync = Sync::new(base_db.clone())
        .await
        .expect("Failed to create Sync");
    (base_db, sync)
}

/// Create Instance with initialized sync module.
///
/// Local instance — see [`setup_db`] for why sync tests bypass
/// `TEST_BACKEND`.
pub async fn setup_instance_with_initialized() -> Instance {
    let instance = setup_db().await;
    instance
        .enable_sync()
        .await
        .expect("Failed to initialize sync");
    instance
}

/// Create a test SyncHandler for transport-specific tests
///
/// Returns (Instance, Handler) where the Instance must be kept alive
/// for the handler's WeakInstance to remain valid.
pub async fn setup_test_handler() -> (Instance, Arc<dyn SyncHandler>) {
    let base_db = setup_db().await;
    let sync = Sync::new(base_db.clone())
        .await
        .expect("Failed to create Sync");
    let handler = Arc::new(SyncHandlerImpl::new(
        base_db.clone(),
        sync.sync_tree_root_id().clone(),
    ));
    (base_db, handler)
}

/// Test helper function for backward compatibility with existing tests.
/// Creates a SyncHandlerImpl from a Sync instance and delegates to it.
pub async fn handle_request(sync: &Sync, request: &SyncRequest) -> SyncResponse {
    let handler = SyncHandlerImpl::new(
        sync.instance().expect("Failed to get instance").clone(),
        sync.sync_tree_root_id().clone(),
    );
    // Create empty context for tests
    let context = RequestContext::default();
    handler.handle_request(request, &context).await
}

// ===== ASSERTION HELPERS =====

/// Assert that a setting has the expected value
pub async fn assert_setting(sync: &Sync, key: &str, expected_value: &str) {
    let actual_value = sync.get_setting(key).await.expect("Failed to get setting");
    assert_eq!(actual_value, Some(expected_value.to_string()));
}

/// Assert that a setting does not exist
pub async fn assert_setting_not_found(sync: &Sync, key: &str) {
    let actual_value = sync.get_setting(key).await.expect("Failed to get setting");
    assert_eq!(actual_value, None);
}

/// Assert that two sync instances refer to the same tree
pub fn assert_trees_equal(sync1: &Sync, sync2: &Sync) {
    assert_eq!(sync1.sync_tree_root_id(), sync2.sync_tree_root_id());
}

// ===== OPERATION HELPERS =====

/// Set multiple settings on a sync instance
pub async fn set_multiple_settings(sync: &Sync, settings: &[(&str, &str)]) {
    for (key, value) in settings {
        sync.set_setting(*key, *value)
            .await
            .unwrap_or_else(|_| panic!("Failed to set setting: {key} = {value}"));
    }
}

/// Assert multiple settings have expected values
pub async fn assert_multiple_settings(sync: &Sync, expected: &[(&str, &str)]) {
    for (key, expected_value) in expected {
        assert_setting(sync, key, expected_value).await;
    }
}

// ===== TRANSPORT TESTING HELPERS =====

/// Factory trait for setting up transport testing
///
/// This trait allows tests to work generically across different transport implementations
/// by abstracting transport creation, addressing, and configuration details.
///
/// # Examples
///
/// ```rust
/// use crate::sync::helpers::{TransportFactory, HttpTransportFactory};
///
/// async fn test_sync_with_any_transport<F: TransportFactory>(factory: F) {
///     let (db1, db2) = setup_databases().await?;
///     let sync1 = factory.create_sync(db1.backend().clone())?;
///     // ... rest of test
/// }
///
/// #[tokio::test]
/// async fn test_http_sync() {
///     test_sync_with_any_transport(HttpTransportFactory).await.unwrap();
/// }
/// ```
#[async_trait]
pub trait TransportFactory: Send + std::marker::Sync {
    /// Create a sync instance with this transport enabled
    async fn create_sync(&self, instance: Instance) -> Result<Sync>;

    /// Get the expected address format for this transport
    fn create_address(&self, server_addr: &str) -> Address;

    /// Get a display name for this transport type
    fn transport_name(&self) -> &'static str;
}

/// Factory for HTTP transport instances
pub struct HttpTransportFactory;

#[async_trait]
impl TransportFactory for HttpTransportFactory {
    async fn create_sync(&self, instance: Instance) -> Result<Sync> {
        // Go through instance.enable_sync() so the global write callback that
        // routes local commits into Sync::on_local_write is registered. Then
        // attach the test transport.
        instance.enable_sync().await?;
        let sync = instance.sync().expect("sync attached after enable_sync");
        sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
            .await?;
        Ok((*sync).clone())
    }

    fn create_address(&self, server_addr: &str) -> Address {
        Address::http(server_addr)
    }

    fn transport_name(&self) -> &'static str {
        "HTTP"
    }
}

/// Factory for Iroh transport instances (relay disabled for fast local testing)
pub struct IrohTransportFactory;

#[async_trait]
impl TransportFactory for IrohTransportFactory {
    async fn create_sync(&self, instance: Instance) -> Result<Sync> {
        instance.enable_sync().await?;
        let sync = instance.sync().expect("sync attached after enable_sync");
        sync.register_transport(
            "iroh",
            IrohTransport::builder().relay_mode(RelayMode::Disabled),
        )
        .await?;
        Ok((*sync).clone())
    }

    fn create_address(&self, server_addr: &str) -> Address {
        Address::iroh(server_addr)
    }

    fn transport_name(&self) -> &'static str {
        "Iroh (No Relays)"
    }
}

// ===== BOOTSTRAP TESTING HELPERS =====

/// Create a server instance configured for manual bootstrap approval
///
/// # Returns
/// (Instance, AccountSession, key_id, Database, Sync, tree_id)
///
/// # Implementation Note
/// This function uses the admin for sync handler operations. The device key
/// is accessed via Instance internals and will be migrated to InstanceMetadata shortly
pub async fn setup_manual_approval_server()
-> (Instance, AccountSession, PublicKey, Database, Sync, ID) {
    let (instance, mut user, key_id) =
        crate::helpers::test_local_instance_with_user_and_key("server_user", Some("server_admin"))
            .await;

    // Initialize sync
    instance
        .enable_sync()
        .await
        .expect("Failed to initialize sync");

    // Create database with manual approval (no global wildcard permission)
    let mut settings = Doc::new();
    settings.set("name", "Bootstrap Test Database");

    let device_pubkey = instance.id();

    let database = user
        .create_database(settings, &key_id)
        .await
        .expect("Failed to create database");

    // Add device key for sync handler operations
    let txn = database.new_transaction().await.unwrap();
    let settings_store = txn.get_settings().unwrap();
    settings_store
        .set_auth_key(
            &device_pubkey,
            AuthKey::active(Some("admin"), AuthPermission::Admin(0)),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();

    let tree_id = database.root_id().clone();

    // Create sync instance
    let sync = Sync::new(instance.clone())
        .await
        .expect("Failed to create sync");

    // Enable sync for this database
    enable_sync_for_instance_database(&sync, &tree_id)
        .await
        .expect("Failed to enable sync for database");

    (instance, user, key_id, database, sync, tree_id)
}

/// Create a server with global wildcard permission for automatic bootstrap approval
///
/// # Returns
/// (Instance, AccountSession, key_id, Database, Sync, tree_id)
pub async fn setup_global_wildcard_server()
-> (Instance, AccountSession, PublicKey, Database, Sync, ID) {
    let (instance, mut user, key_id) =
        crate::helpers::test_local_instance_with_user_and_key("server_user", Some("server_admin"))
            .await;

    // Initialize sync
    instance
        .enable_sync()
        .await
        .expect("Failed to initialize sync");

    // Create database with global wildcard permission
    let mut settings = Doc::new();
    settings.set("name", "Bootstrap Test Database");

    let device_pubkey = instance.id();

    let database = user
        .create_database(settings, &key_id)
        .await
        .expect("Failed to create database");

    // Add device key and global wildcard permission via follow-up transaction
    let txn = database.new_transaction().await.unwrap();
    let settings_store = txn.get_settings().unwrap();

    // Add device key for sync handler operations
    settings_store
        .set_auth_key(
            &device_pubkey,
            AuthKey::active(Some("admin"), AuthPermission::Admin(0)),
        )
        .await
        .unwrap();

    // Add global wildcard permission
    settings_store
        .set_global_auth_key(AuthKey::active(None, AuthPermission::Admin(0)))
        .await
        .unwrap();

    txn.commit().await.unwrap();
    let tree_id = database.root_id().clone();

    // Create sync instance
    let sync = Sync::new(instance.clone())
        .await
        .expect("Failed to create sync");

    // Enable sync for this database
    enable_sync_for_instance_database(&sync, &tree_id)
        .await
        .expect("Failed to enable sync for database");

    (instance, user, key_id, database, sync, tree_id)
}

/// Create a server with auto approval (auto_approve = true)
///
/// Returns (Instance, AccountSession, key_id, Database, Arc<Sync>, tree_id)
pub async fn setup_auto_approval_server()
-> (Instance, AccountSession, PublicKey, Database, Arc<Sync>, ID) {
    let (instance, user, key_id, database, tree_id, sync) =
        setup_sync_enabled_server_with_auto_approve("server_user", "server_key", "test_database")
            .await;

    (instance, user, key_id, database, sync, tree_id)
}

/// Start a sync server with common settings.
///
/// Returns an [`Address`] suitable for
/// [`sync_with_peer`](eidetica::sync::Sync::sync_with_peer).
pub async fn start_sync_server(sync: &Sync) -> Address {
    sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
        .await
        .expect("Failed to register HTTP transport");
    sync.accept_connections()
        .await
        .expect("Failed to start server");
    let addr = sync
        .get_server_address_for("http")
        .await
        .expect("Failed to get server address");
    Address::http(addr)
}

/// Create a SyncTreeRequest for bootstrap testing
/// Create a bootstrap request signed by the key it claims, as a real client sends it.
///
/// Timestamps come from [`FixedClock::default`] because test instances run on
/// that clock, not the system one.
pub fn create_signed_bootstrap_request(
    tree_id: &ID,
    signing_key: &eidetica::auth::crypto::PrivateKey,
    key_name: &str,
    permission: AuthPermission,
    server_pubkey: &PublicKey,
) -> SyncRequest {
    let our_tips: eidetica::Snapshot = Vec::new().into();
    let auth = eidetica::sync::protocol::SyncRequestAuth::sign(
        signing_key,
        server_pubkey,
        tree_id,
        &our_tips,
        &[],
        eidetica::Clock::now_millis(&eidetica::FixedClock::default()),
    );
    SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: tree_id.clone(),
        our_tips,
        peer_pubkey: None,
        requesting_key: Some(signing_key.public_key()),
        requesting_key_name: Some(key_name.to_string()),
        requested_permission: Some(permission),
        metadata: None,
        auth: Some(auth),
        dependency_path: vec![],
        bounds: None,
    })
}

pub fn create_bootstrap_request(
    tree_id: &ID,
    requesting_key: &str,
    key_name: &str,
    permission: AuthPermission,
) -> SyncRequest {
    SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: tree_id.clone(),
        our_tips: Vec::new().into(), // Empty tips = bootstrap needed
        peer_pubkey: None,
        requesting_key: Some(PublicKey::from_prefixed_string(requesting_key).unwrap()),
        requesting_key_name: Some(key_name.to_string()),
        requested_permission: Some(permission),
        metadata: None,
        auth: None,
        dependency_path: vec![],
        bounds: None,
    })
}

/// Create and submit a bootstrap request, returning the request ID
pub async fn create_pending_bootstrap_request(
    handler: &SyncHandlerImpl,
    tree_id: &ID,
    signing_key: &eidetica::auth::crypto::PrivateKey,
    key_name: &str,
    permission: AuthPermission,
    server_pubkey: &PublicKey,
) -> String {
    let request =
        create_signed_bootstrap_request(tree_id, signing_key, key_name, permission, server_pubkey);
    let context = RequestContext::default();
    let response = handler.handle_request(&request, &context).await;

    match response {
        SyncResponse::BootstrapPending { request_id, .. } => request_id,
        other => panic!("Expected BootstrapPending, got: {other:?}"),
    }
}

/// Approve a bootstrap request using an AccountSession's key
pub async fn approve_request(
    user: &AccountSession,
    sync: &Sync,
    request_id: &str,
    approver_key_id: &PublicKey,
) -> Result<()> {
    user.approve_bootstrap_request(sync, request_id, approver_key_id)
        .await
}

/// Create a standard test tree entry
pub fn create_test_tree_entry() -> Entry {
    Entry::root_builder()
        .set_subtree_data(
            "messages",
            r#"{"msg1": {"text": "Hello from test!", "timestamp": 1234567890}}"#,
        )
        .build()
        .expect("Failed to build test entry")
}

/// Assert that a response is BootstrapPending
pub fn assert_bootstrap_pending(response: &SyncResponse) -> &str {
    match response {
        SyncResponse::BootstrapPending { request_id, .. } => request_id,
        other => panic!("Expected BootstrapPending, got: {other:?}"),
    }
}

/// Assert that sync has expected number of pending requests
pub async fn assert_request_stored(sync: &Sync, expected_count: usize) {
    let pending_requests = sync
        .pending_bootstrap_requests()
        .await
        .expect("Failed to list pending requests");
    assert_eq!(
        pending_requests.len(),
        expected_count,
        "Expected {} pending requests, found {}",
        expected_count,
        pending_requests.len()
    );
}

/// Create a sync handler for testing
pub fn create_test_sync_handler(sync: &Sync) -> SyncHandlerImpl {
    SyncHandlerImpl::new(
        sync.instance().expect("Failed to get instance").clone(),
        sync.sync_tree_root_id().clone(),
    )
}

// ===== USER API HELPERS =====

/// Creates a server instance with a user, key, and bootstrap-enabled database
///
/// Uses global wildcard permission for automatic bootstrap approval.
///
/// Returns (Instance, AccountSession, key_id: PublicKey, Database, TreeId)
///
/// # Implementation Note
/// This function uses the admin for sync handler operations.
pub async fn setup_server_with_bootstrap_database(
    username: &str,
    key_name: &str,
    db_name: &str,
) -> (Instance, AccountSession, PublicKey, Database, ID) {
    let server_instance = setup_instance_with_initialized().await;
    crate::helpers::create_account(&server_instance, username, "")
        .await
        .unwrap();
    let mut server_user = server_instance.login_account(username, "").await.unwrap();
    let server_key_id = server_user.add_private_key(Some(key_name)).await.unwrap();

    let mut settings = Doc::new();
    settings.set("name", db_name);

    let server_database = server_user
        .create_database(settings, &server_key_id)
        .await
        .unwrap();
    let tree_id = server_database.root_id().clone();

    // Add global wildcard permission for automatic bootstrap approval
    set_global_wildcard_permission(&server_database)
        .await
        .unwrap();

    // Add admin to the database's auth configuration so sync handler can modify the database
    let device_pubkey = server_instance.id();

    // Add admin as Admin to the database (keyed by pubkey, name is "admin")
    let tx = server_database.new_transaction().await.unwrap();
    let settings_store = tx.get_settings().unwrap();
    let device_auth_key = AuthKey::active(Some("admin"), AuthPermission::Admin(0));
    settings_store
        .set_auth_key(&device_pubkey, device_auth_key)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Add bootstrap auto-approval policy
    set_global_wildcard_permission(&server_database)
        .await
        .unwrap();

    // Enable sync for this database
    let sync = server_instance.sync().expect("Sync should be initialized");
    server_user
        .track_database(tree_id.clone(), &server_key_id, SyncSettings::enabled())
        .await
        .unwrap();

    // Sync the user database to update combined settings
    sync.sync_account(server_user.login_id(), server_user.account().id())
        .await
        .unwrap();

    (
        server_instance,
        server_user,
        server_key_id,
        server_database,
        tree_id,
    )
}

/// Creates a client instance with an indexed user and key (for concurrent test scenarios)
///
/// Creates a user with name format "client_user_{index}" and key "client_key_{index}"
/// Returns (Instance, AccountSession, key_id: PublicKey)
pub async fn setup_indexed_client(index: usize) -> (Instance, AccountSession, PublicKey) {
    let client_instance = setup_instance_with_initialized().await;
    let client_username = format!("client_user_{index}");
    crate::helpers::create_account(&client_instance, &client_username, "")
        .await
        .unwrap();
    let mut client_user = client_instance
        .login_account(&client_username, "")
        .await
        .unwrap();

    let client_key_display_name = format!("client_key_{index}");
    let client_key_id = client_user
        .add_private_key(Some(&client_key_display_name))
        .await
        .unwrap();

    (client_instance, client_user, client_key_id)
}

/// Requests database access and establishes the database-key mapping
///
/// This helper combines the common pattern of:
/// 1. Enabling HTTP transport
/// 2. Requesting database access
/// 3. Waiting for sync completion
/// 4. Adding the database-key mapping
pub async fn request_and_map_database_access(
    instance: &mut Instance,
    user: &mut AccountSession,
    server_addr: &Address,
    tree_id: &ID,
    key_id: &PublicKey,
    permission: AuthPermission,
    sync_delay_ms: u64,
) -> Result<()> {
    {
        let client_sync = instance.sync().expect("Sync not initialized");
        client_sync
            .register_transport("http", HttpTransport::builder())
            .await?;

        let ticket = DatabaseTicket::with_addresses(tree_id.clone(), vec![server_addr.clone()]);
        user.request_database_access(
            &client_sync,
            &ticket,
            key_id,
            permission,
            SyncSettings::disabled(),
            None,
        )
        .await?;
    } // Drop Arc before sleep

    // Wait for sync to complete
    tokio::time::sleep(Duration::from_millis(sync_delay_ms)).await;

    Ok(())
}

/// Simplified version with default sync delay (100ms) and Write(5) permission
pub async fn request_database_access_default(
    instance: &mut Instance,
    user: &mut AccountSession,
    server_addr: &Address,
    tree_id: &ID,
    key_id: &PublicKey,
) -> Result<()> {
    request_and_map_database_access(
        instance,
        user,
        server_addr,
        tree_id,
        key_id,
        AuthPermission::Write(5),
        100,
    )
    .await
}

/// Sets global wildcard permission on a database for automatic bootstrap approval
///
/// # Arguments
/// * `database` - The database to configure
/// * `permission` - The permission level to grant (e.g., Write(0) allows all Write/Read requests)
///
/// # Examples
/// ```ignore
/// // Allow all Write and Read requests (but not Admin)
/// set_global_wildcard_permission_with_level(&db, Permission::Write(0))?;
///
/// // Allow only Read requests
/// set_global_wildcard_permission_with_level(&db, Permission::Read)?;
/// ```
pub async fn set_global_wildcard_permission_with_level(
    database: &Database,
    permission: AuthPermission,
) -> Result<()> {
    let tx = database.new_transaction().await?;
    let db_settings = tx.get_settings()?;
    db_settings
        .set_global_auth_key(AuthKey::active(None, permission))
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Sets global wildcard permission with Write(0) - allows all Write and Read requests
///
/// This is a convenience wrapper that sets Write(0) permission, which allows:
/// - All Write requests (Write(1), Write(5), Write(100), etc.)
/// - All Read requests
/// - But denies Admin requests.
pub async fn set_global_wildcard_permission(database: &Database) -> Result<()> {
    set_global_wildcard_permission_with_level(database, AuthPermission::Write(0)).await
}

// ===== SYNC-ENABLED DATABASE HELPERS =====

/// Creates a server with a sync-enabled database ready to serve sync requests.
///
/// This helper sets up the complete workflow:
/// - Creates instance with sync initialized
/// - Creates user with a private key
/// - Creates database
/// - Enables sync for the database in user preferences
/// - Syncs the user database to update combined settings
///
/// # Returns
/// (Instance, AccountSession, key_id, Database, tree_id, Arc<Sync>)
///
/// # Implementation Note
/// This function uses the admin for sync handler operations.
pub async fn setup_sync_enabled_server(
    username: &str,
    key_name: &str,
    db_name: &str,
) -> (Instance, AccountSession, PublicKey, Database, ID, Arc<Sync>) {
    let server_instance = setup_instance_with_initialized().await;
    crate::helpers::create_account(&server_instance, username, "")
        .await
        .unwrap();
    let mut server_user = server_instance.login_account(username, "").await.unwrap();
    let server_key_id = server_user.add_private_key(Some(key_name)).await.unwrap();

    let mut settings = Doc::new();
    settings.set("name", db_name);

    let server_database = server_user
        .create_database(settings, &server_key_id)
        .await
        .unwrap();
    let tree_id = server_database.root_id().clone();

    // Add admin to the database's auth configuration so sync handler can modify the database
    let device_pubkey = server_instance.id();

    // Add admin as Admin to the database (keyed by pubkey, name is "admin")
    let tx = server_database.new_transaction().await.unwrap();
    let settings_store = tx.get_settings().unwrap();
    let device_auth_key = AuthKey::active(Some("admin"), AuthPermission::Admin(0));
    settings_store
        .set_auth_key(&device_pubkey, device_auth_key)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Enable sync for this database
    let sync = server_instance.sync().expect("Sync should be initialized");
    server_user
        .track_database(tree_id.clone(), &server_key_id, SyncSettings::enabled())
        .await
        .unwrap();

    // Sync the user database to update combined settings
    sync.sync_account(server_user.login_id(), server_user.account().id())
        .await
        .unwrap();

    (
        server_instance,
        server_user,
        server_key_id,
        server_database,
        tree_id,
        sync,
    )
}

/// Creates a server with sync-enabled database AND bootstrap auto-approval.
///
/// Combines sync enablement with bootstrap auto-approval for bootstrap tests.
///
/// # Returns
/// (Instance, AccountSession, key_id, Database, tree_id, Arc<Sync>)
pub async fn setup_sync_enabled_server_with_auto_approve(
    username: &str,
    key_name: &str,
    db_name: &str,
) -> (Instance, AccountSession, PublicKey, Database, ID, Arc<Sync>) {
    let (instance, user, key_id, database, tree_id, sync) =
        setup_sync_enabled_server(username, key_name, db_name).await;

    // Add bootstrap auto-approval policy
    set_global_wildcard_permission(&database).await.unwrap();

    (instance, user, key_id, database, tree_id, sync)
}

/// Creates a client with sync initialized, ready to request database access.
///
/// # Returns
/// (Instance, AccountSession, key_id, Arc<Sync>)
pub async fn setup_sync_enabled_client(
    username: &str,
    key_name: &str,
) -> (Instance, AccountSession, PublicKey, Arc<Sync>) {
    let client_instance = setup_instance_with_initialized().await;
    crate::helpers::create_account(&client_instance, username, "")
        .await
        .unwrap();
    let mut client_user = client_instance.login_account(username, "").await.unwrap();
    let client_key_id = client_user.add_private_key(Some(key_name)).await.unwrap();

    let sync = client_instance.sync().expect("Sync should be initialized");

    (client_instance, client_user, client_key_id, sync)
}

/// Enable sync for a database created without the AccountSession API.
///
/// This directly updates the sync tree for databases created via instance.new_database()
/// instead of user.create_database().
///
/// TODO: This should go away eventually or be replaced by the AccountSession API
pub async fn enable_sync_for_instance_database(sync: &Sync, database_id: &ID) -> Result<()> {
    // Open the sync tree to set combined settings
    let instance = sync.instance()?;
    let signing_key = instance.signing_key()?.clone();

    let sync_database = Database::open(&instance, sync.sync_tree_root_id())
        .await?
        .with_key(signing_key);

    let tx = sync_database.new_transaction().await?;
    let database_users = tx.get_store::<DocStore>("database_users").await?;

    // Create enabled sync settings
    let settings = SyncSettings {
        sync_enabled: true,
        sync_on_commit: false,
        interval_seconds: None,
        properties: Default::default(),
    };

    let db_id_str = database_id.to_string();
    let settings_json = serde_json::to_string(&settings)
        .map_err(|e| Error::Sync(Box::new(SyncError::SerializationError(e.to_string()))))?;

    database_users
        .set_path(path!(&db_id_str, "combined_settings"), settings_json)
        .await?;

    tx.commit().await?;

    Ok(())
}

// ===== CLUSTER (multi-peer harness) HELPERS =====

/// Build a database shared across an entire [`Cluster`].
///
/// Peer 0 creates the database with a global-wildcard admin policy and serves
/// it; every other peer in the cluster bootstraps and serves it; each peer opens
/// its own handle. Returns the room id and one open [`Database`] per peer,
/// indexed by peer number.
///
/// The shared starting point for multi-peer convergence tests: after this, any
/// peer can write to its handle and the cluster can be driven to convergence via
/// [`Cluster::converge`] (or a subset via [`Cluster::exchange`]).
///
/// Auth is the test layer's choice here (admin keys for peer 0 + a global
/// wildcard so every joiner can write); the harness itself stays auth-neutral.
pub async fn cluster_shared_database(
    net: &mut Cluster,
    db_name: &str,
) -> Result<(ID, Vec<Database>)> {
    let key0 = net.peer(0).key_id().clone();
    let device0 = net.peer(0).instance().id();

    let mut settings = Doc::new();
    settings.set("name", db_name);
    let db0 = net
        .peer_mut(0)
        .account_session_mut()
        .create_database(settings, &key0)
        .await?;
    let room = db0.root_id().clone();

    eidetica::testing::add_auth_keys(
        &db0,
        &[
            (
                &key0,
                AuthKey::active(Some("admin"), AuthPermission::Admin(10)),
            ),
            (
                &device0,
                AuthKey::active(Some("device"), AuthPermission::Admin(10)),
            ),
        ],
    )
    .await?;
    eidetica::testing::set_global_auth_key(&db0, AuthKey::active(None, AuthPermission::Admin(10)))
        .await?;

    net.peer_mut(0).serve(&room).await?;

    let mut dbs = vec![db0];
    for j in 1..net.len() {
        net.bootstrap(0, j, &room, AuthPermission::Write(10))
            .await?;
        net.peer_mut(j).serve(&room).await?;
        let db = net
            .peer_mut(j)
            .account_session_mut()
            .open_database(&room)
            .await?;
        dbs.push(db);
    }
    Ok((room, dbs))
}

/// Write `value` at `key` in the database's `data` [`DocStore`] — the write side
/// of the cluster convergence tests.
pub async fn cluster_put(db: &Database, key: &str, value: &str) -> Result<()> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("data")
        .await?
        .set_string(key, value)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Read the string at `key` from the database's `data` [`DocStore`].
pub async fn cluster_get(db: &Database, key: &str) -> Result<String> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("data")
        .await?
        .get_string(key)
        .await
}

/// Deterministic xorshift64* — a self-contained, dependency-free PRNG so a seed
/// reproduces a schedule exactly. Not cryptographic; just a stable bit source
/// the simulation fuzzers ([`super::sim_schedule_tests`],
/// [`super::sim_fault_tests`]) drive their randomized schedules from. Seeded so
/// a failing run replays its exact interleaving, and clock-free so nothing here
/// reads wall time or a real RNG.
pub struct Prng(u64);

impl Prng {
    /// Creates a PRNG from `seed`, spreading it to a non-zero internal state.
    pub fn new(seed: u64) -> Self {
        // Spread the seed and force a non-zero state (xorshift fixes on zero).
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    /// Advances the state and returns the next 64-bit value.
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Returns a value in `0..n` (caller guarantees `n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// Returns a fair coin flip — `true` or `false` with equal probability.
    pub fn coin(&mut self) -> bool {
        self.next() & 1 == 0
    }
}

/// Creates a public (unauthenticated) sync-enabled database with global permission.
///
/// This is useful for testing unauthenticated sync scenarios where clients can
/// access the database without providing credentials.
///
/// # Returns
/// (Instance, AccountSession, key_id, Database, tree_id, Arc<Sync>)
///
/// # Implementation Note
/// This function uses the admin for sync handler operations.
pub async fn setup_public_sync_enabled_server(
    username: &str,
    key_name: &str,
    db_name: &str,
) -> (Instance, AccountSession, PublicKey, Database, ID, Arc<Sync>) {
    let server_instance = setup_instance_with_initialized().await;
    crate::helpers::create_account(&server_instance, username, "")
        .await
        .unwrap();
    let mut server_user = server_instance.login_account(username, "").await.unwrap();
    let server_key_id = server_user.add_private_key(Some(key_name)).await.unwrap();

    // Create database settings for public access
    let mut settings = Doc::new();
    settings.set("name", db_name);

    let device_pubkey = server_instance.id();

    let server_database = server_user
        .create_database(settings, &server_key_id)
        .await
        .unwrap();

    // Add auth keys: device key and user's key
    crate::helpers::add_auth_keys(
        &server_database,
        &[
            (
                &device_pubkey,
                AuthKey::active(Some("admin"), AuthPermission::Admin(0)),
            ),
            (
                &server_key_id,
                AuthKey::active(None, AuthPermission::Admin(0)),
            ),
        ],
    )
    .await;

    // Add global wildcard permission
    crate::helpers::set_global_auth_key(
        &server_database,
        AuthKey::active(None, AuthPermission::Read),
    )
    .await;

    let tree_id = server_database.root_id().clone();

    // Enable sync for this database
    let sync = server_instance.sync().expect("Sync should be initialized");
    server_user
        .track_database(tree_id.clone(), &server_key_id, SyncSettings::enabled())
        .await
        .unwrap();

    // Sync the user database to update combined settings
    sync.sync_account(server_user.login_id(), server_user.account().id())
        .await
        .unwrap();

    (
        server_instance,
        server_user,
        server_key_id,
        server_database,
        tree_id,
        sync,
    )
}
