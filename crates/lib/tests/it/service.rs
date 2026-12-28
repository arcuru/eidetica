//! Integration tests for the Eidetica service (daemon) mode.

#![cfg(all(unix, feature = "service"))]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use eidetica::auth::crypto::{PrivateKey, create_challenge_response, generate_keypair, sign_entry};
use eidetica::auth::types::{
    DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey, TreeReference,
};
use eidetica::backend::database::InMemory;
use eidetica::backend::{ProjectionDescriptor, StoreStateRequest, VerificationStatus};
use eidetica::crdt::Doc;
use eidetica::service::ServiceServer;
use eidetica::service::protocol::{
    Handshake, HandshakeAck, PROTOCOL_VERSION, ReadScope, ServerFrame, ServiceRequest,
    ServiceResponse, read_frame, write_frame,
};
use eidetica::store::{DocStore, PasswordStore, Table};
use eidetica::{Database, Entry, Error, Instance, NewAccount, Snapshot, WriteSource};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::UnixStream;
use tokio::sync::watch;

use crate::helpers::LocalBackendTestExt;

mod blob_transfer;
mod compatibility;
mod notifications;
mod permission_queries;
mod private_cache;
mod retirement;

/// Read the next server frame and unwrap it as a `ServiceResponse`. Tests
/// that drive the server at the raw protocol layer don't subscribe to
/// notifications, so an interleaved `Notification` would be a real bug —
/// hence the panic on the wrong variant.
async fn read_response<R: AsyncRead + Unpin>(reader: &mut R) -> ServiceResponse {
    let frame: ServerFrame = read_frame(reader).await.unwrap().unwrap();
    match frame {
        ServerFrame::Response(resp) => *resp,
        ServerFrame::Notification(n) => panic!("unexpected notification frame: {n:?}"),
    }
}

/// Start a test server with InMemory backend; returns (path, shutdown, server-side
/// Instance, tempdir guard).
///
/// The tempdir is returned so the socket directory is cleaned up when the caller
/// goes out of scope; the server-side Instance is returned so tests can observe
/// state both locally and over the wire.
async fn start_test_server() -> (PathBuf, watch::Sender<()>, Instance, TempDir) {
    let ttl = Duration::from_secs(5 * 60);
    start_test_server_with_token_ttls(ttl, ttl).await
}

/// Separate lifetimes keep staging safe from scheduler jitter when only published
/// view expiry is under test.
async fn start_test_server_with_token_ttls(
    staging_ttl: Duration,
    published_view_ttl: Duration,
) -> (PathBuf, watch::Sender<()>, Instance, TempDir) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket_path = dir.path().join("test.sock");
    let (instance, _admin) = Instance::create_backend(
        Box::new(InMemory::new()),
        eidetica::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (tx, rx) = watch::channel(());
    let server = ServiceServer::bind_with_token_idle_ttl_for_test(
        instance.clone(),
        socket_path.clone(),
        staging_ttl,
        published_view_ttl,
    )
    .await
    .unwrap();
    tokio::spawn(server.run(rx));
    (socket_path, tx, instance, dir)
}

/// Helper: log in as the bootstrap admin and create a user server-side.
async fn create_user_via_admin(server: &Instance, username: &str) {
    crate::helpers::create_account(server, username, "")
        .await
        .unwrap();
}

/// Helper: with the admin bootstrapped at instance creation, log in as admin,
/// create a test user, connect and authenticate as that user, create a
/// database, and return (client-instance, root_id, identity).
///
/// The database is created server-side so auth_settings bind the user's
/// key as Admin(0). The client authenticates via the remote connection.
async fn setup_db(
    server: &Instance,
    socket_path: &std::path::Path,
    username: &str,
) -> (Instance, eidetica::entry::ID, eidetica::auth::types::SigKey) {
    // Admin was created by Instance::open_backend bootstrap — use it to create the test user.
    crate::helpers::create_account(server, username, "")
        .await
        .unwrap();

    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let user = instance.login_account(username, "").await.unwrap();
    let pubkey = user.get_default_key().unwrap();

    // Create db server-side
    let mut server_user = server.login_account(username, "").await.unwrap();
    let mut settings = eidetica::crdt::Doc::new();
    settings.set("name", format!("{username}_db"));
    let server_key = server_user.get_default_key().unwrap();
    let db = server_user
        .create_database(settings, &server_key)
        .await
        .unwrap();
    let root_id = db.root_id().clone();

    let sigkeys = eidetica::Database::find_sigkeys(server, &root_id, &pubkey)
        .await
        .unwrap();
    let (identity, _perm) = sigkeys
        .into_iter()
        .next()
        .expect("user must have a resolved SigKey for this database");

    (instance, root_id, identity)
}

#[tokio::test]
async fn test_ml_dsa_44_service_writer() -> eidetica::Result<()> {
    use eidetica::auth::{AuthKey, crypto::SigningAlgorithm};

    let (socket, _shutdown, _server, _dir) = start_test_server().await;
    let url = format!("unix://{}", socket.display());
    let client = Instance::connect(&url).await?;
    let mut owner = client.login_account("admin", "").await?;
    let ml = owner
        .import_private_key(
            PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44)?,
            None,
        )
        .await?;
    let db = owner
        .create_database(Doc::new(), &owner.get_default_key()?)
        .await?;
    let tx = db.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&ml, AuthKey::active(None, Permission::Write(1)))
        .await?;
    tx.commit().await?;

    let signer = client
        .login_account("admin", "")
        .await?
        .acting_as(&ml, None)?;
    let connected = signer.connect(&url).await?;
    let writer = signer.open_database(&connected, db.root_id()).await?;
    let tx = writer.new_transaction().await?;
    tx.get_store::<DocStore>("data")
        .await?
        .set("message", "from remote signer")
        .await?;
    let id = tx.commit().await?;
    let entry = writer.get_entry(&id).await?;
    assert_eq!(entry.auth().key, SigKey::from_pubkey(&ml));
    assert!(writer.verify_entry_signature(&id).await?);
    Ok(())
}

#[tokio::test]
async fn test_connect_and_create_instance() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let _instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let users = crate::helpers::list_accounts(&server).await.unwrap();
    // Admin user bootstrapped at Instance creation
    assert_eq!(users.len(), 1);
    assert_eq!(users[0], "admin");
}

#[tokio::test]
async fn test_user_lifecycle() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    // Admin is bootstrapped — use it to create test user
    crate::helpers::create_account(&server, "alice", "")
        .await
        .unwrap();

    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();

    let user = instance.login_account("alice", "").await.unwrap();
    assert_eq!(user.username(), "alice");

    // Create a database server-side
    let mut server_user = server.login_account("alice", "").await.unwrap();
    let mut settings = eidetica::crdt::Doc::new();
    settings.set("name", "test_db");
    let default_key = server_user.get_default_key().unwrap();
    let db = server_user
        .create_database(settings, &default_key)
        .await
        .unwrap();

    // Verify database exists
    let _tracked = user.databases().await.unwrap();
    assert!(!db.root_id().is_empty());
}

#[tokio::test]
async fn test_error_propagation() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "err-test").await;
    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let user = instance.login_account("err-test", "").await.unwrap();

    let pubkey = user.get_default_key().unwrap();
    let root_id = eidetica::ID::from_bytes("nonexistent-db");
    let conn = remote_conn(&instance);
    let identity = eidetica::auth::types::SigKey::from_pubkey(&pubkey);
    let result = conn
        .db_get_entry(
            root_id,
            identity,
            eidetica::entry::ID::from_bytes("nonexistent"),
        )
        .await;
    assert!(result.is_err());
    assert!(result.unwrap_err().is_not_found());
}

#[tokio::test]
async fn test_unauthenticated_backend_op_rejected() {
    let (socket_path, _tx, _server, _dir) = start_test_server().await;
    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();

    let conn = remote_conn(&instance);
    let result = conn
        .db_get_entry(
            eidetica::entry::ID::default(),
            eidetica::auth::types::SigKey::default(),
            eidetica::entry::ID::from_bytes("nonexistent"),
        )
        .await;
    let err = result.expect_err("server must reject database op on unauthenticated connection");
    assert!(
        !err.is_not_found(),
        "expected auth error, got NotFound — gate not enforced; {err}"
    );
}

#[tokio::test]
async fn test_concurrent_clients() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "bob").await;

    let instance1 = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let instance2 = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();

    let _user1 = instance1.login_account("bob", "").await.unwrap();
    let user2 = instance2.login_account("bob", "").await.unwrap();
    assert_eq!(user2.username(), "bob");
}

#[tokio::test]
async fn two_service_clients_share_one_sqlite_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let database_path = dir.path().join("daemon.db");
    let socket_path = dir.path().join("daemon.sock");
    let (server, _) = Instance::connect_or_create(
        format!("sqlite:{}?mode=rwc", database_path.display()),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (tx, rx) = watch::channel(());
    let service = ServiceServer::bind(server.clone(), socket_path.clone())
        .await
        .unwrap();
    let handle = tokio::spawn(service.run(rx));

    let client1 = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let client2 = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();

    assert_eq!(client1.id(), server.id());
    assert_eq!(client2.id(), server.id());

    let mut admin1 = client1.login_account("admin", "").await.unwrap();
    let key = admin1.get_default_key().unwrap();
    let database = admin1.create_database(Doc::new(), &key).await.unwrap();
    let root_id = database.root_id().clone();
    database
        .with_transaction(|tx| async move {
            let store = tx.get_store::<DocStore>("shared").await?;
            store.set("writer", "client1").await?;
            Ok(())
        })
        .await
        .unwrap();

    let admin2 = client2.login_account("admin", "").await.unwrap();
    let database = admin2.open_database(&root_id).await.unwrap();
    let transaction = database.new_transaction().await.unwrap();
    let store = transaction.get_store::<DocStore>("shared").await.unwrap();
    assert_eq!(store.get("writer").await.unwrap(), "client1");

    drop(tx);
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_instance_connect_convenience() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "charlie").await;

    let _instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let mut users = crate::helpers::list_accounts(&server).await.unwrap();
    // `list_accounts` returns users in UUID order (random per run), so sort
    // before comparing — the set is what matters, not iteration order.
    users.sort();
    assert_eq!(users, vec!["admin", "charlie"]);
}

#[tokio::test]
async fn test_connect_or_create_only_connects_to_running_daemon() {
    let absent_dir = tempfile::tempdir().unwrap();
    let absent_socket = absent_dir.path().join("absent.sock");
    let result = Instance::connect_or_create(
        format!("unix://{}", absent_socket.display()),
        NewAccount::passwordless("unused"),
    )
    .await;
    assert!(matches!(result, Err(eidetica::Error::Io(ref e))
        if e.kind() == std::io::ErrorKind::NotFound));
    assert!(!absent_socket.exists());

    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (client, session) = Instance::connect_or_create(
        format!("unix://{}", socket_path.display()),
        NewAccount::passwordless("unused"),
    )
    .await
    .unwrap();
    assert_eq!(client.id(), server.id());
    assert!(session.is_none());
    assert_eq!(
        crate::helpers::list_accounts(&server).await.unwrap(),
        ["admin"]
    );
    assert_eq!(
        client.login_account("admin", "").await.unwrap().username(),
        "admin"
    );
}

#[tokio::test]
async fn test_instance_identity_round_trip() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let client = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();

    assert_eq!(client.id(), server.id());
}

/// Open a raw connection to the daemon and complete the protocol handshake.
async fn raw_handshake(socket_path: &PathBuf) -> (ReadHalf<UnixStream>, WriteHalf<UnixStream>) {
    let stream = UnixStream::connect(socket_path).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    write_frame(
        &mut writer,
        &Handshake {
            protocol_version: PROTOCOL_VERSION,
            protocol_revision: eidetica::service::protocol::PROTOCOL_REVISION,
        },
    )
    .await
    .unwrap();
    let _ack: HandshakeAck = read_frame(&mut reader).await.unwrap().unwrap();
    (reader, writer)
}

async fn raw_passwordless_login(
    server: &Instance,
    socket_path: &PathBuf,
    username: &str,
) -> (ReadHalf<UnixStream>, WriteHalf<UnixStream>) {
    let account = server.login_account(username, "").await.unwrap();
    let pubkey = account.get_default_key().unwrap();
    let signing_key = account.get_signing_key(&pubkey).unwrap();
    let (mut reader, mut writer) = raw_handshake(socket_path).await;

    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginAccount {
            username: username.to_string(),
        },
    )
    .await
    .unwrap();
    let resp: ServiceResponse = read_response(&mut reader).await;
    let challenge = match resp {
        ServiceResponse::TrustedLoginChallenge { challenge, .. } => challenge,
        other => panic!("expected TrustedLoginChallenge, got {other:?}"),
    };
    assert_eq!(challenge.len(), 32, "challenge must be 32 random bytes");

    let signature = create_challenge_response(&challenge, &signing_key);
    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginProve { signature },
    )
    .await
    .unwrap();
    let resp: ServiceResponse = read_response(&mut reader).await;
    assert!(matches!(resp, ServiceResponse::TrustedLoginOk));
    (reader, writer)
}

#[tokio::test]
async fn test_trusted_login_challenge_response_round_trip() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;
    raw_passwordless_login(&server, &socket_path, "alice").await;
}

#[tokio::test]
async fn test_trusted_login_unknown_user_errors() {
    let (socket_path, _tx, _server, _dir) = start_test_server().await;
    let (mut reader, mut writer) = raw_handshake(&socket_path).await;

    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginAccount {
            username: "ghost".to_string(),
        },
    )
    .await
    .unwrap();
    let resp: ServiceResponse = read_response(&mut reader).await;
    match resp {
        ServiceResponse::Error(e) => {
            assert!(
                e.message.contains("ghost") || e.kind.contains("NotFound"),
                "expected user-not-found-ish error, got {e:?}"
            );
        }
        other => panic!("expected Error, got {other:?}"),
    }
}

#[tokio::test]
async fn test_trusted_login_prove_without_user_errors() {
    let (socket_path, _tx, _server, _dir) = start_test_server().await;
    let (mut reader, mut writer) = raw_handshake(&socket_path).await;

    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginProve {
            signature: vec![0u8; 64],
        },
    )
    .await
    .unwrap();
    let resp: ServiceResponse = read_response(&mut reader).await;
    assert!(matches!(resp, ServiceResponse::Error(_)));
}

// === DatabaseOp end-to-end tests ===

/// Get a `RemoteConnection` from a client `Instance` created via `Instance::connect`.
fn remote_conn(instance: &Instance) -> eidetica::service::client::RemoteConnection {
    instance
        .remote_connection()
        .expect("test server always creates Remote backend")
}

#[tokio::test]
async fn snapshot_first_service_signer_state_without_credentials() -> eidetica::Result<()> {
    use eidetica::{
        Database, Error,
        account::AccountSigner,
        auth::types::AuthKey,
        crdt::Codec,
        state::{StateError, StateOperation},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let socket = dir.path().join("state.sock");
    let instance = crate::helpers::test_local_instance().await;
    let (owner, _) = generate_keypair();
    let (reader_key, reader_pubkey) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id().clone();
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&reader_pubkey, AuthKey::active(None, Permission::Read))
            .await
    })
    .await?;

    let refuse = Arc::new(AtomicBool::new(false));
    let running_policy = refuse.clone();
    let service = ServiceServer::bind(instance.clone(), &socket)
        .await?
        .without_credentials()
        .with_state_admission(Arc::new(move |_, op| {
            !(matches!(op, StateOperation::ReadDoc { store: "_index" })
                && running_policy.load(Ordering::Relaxed))
        }));
    let (shutdown, rx) = watch::channel(());
    let task = tokio::spawn(service.run(rx));

    let url = format!("unix://{}", socket.display());
    let unauthenticated = Instance::connect(&url).await?;
    assert!(unauthenticated.login_account("admin", "").await.is_err());
    let reader = AccountSigner::new(root.clone(), reader_key);
    let identity = reader.identity().clone();
    assert!(matches!(
        remote_conn(&unauthenticated)
            .get_store_state(root.clone(), identity.clone(), "_index".into())
            .await,
        Err(Error::State(StateError::Denied))
    ));
    let client = reader.connect(&url).await?;
    let conn = remote_conn(&client);
    let read_index = || conn.get_store_state(root.clone(), identity.clone(), "_index".into());
    assert!(serde_json::from_value::<Doc>(read_index().await?)?.is_empty());
    refuse.store(true, Ordering::Relaxed);
    assert!(matches!(
        read_index().await,
        Err(Error::State(StateError::Refused))
    ));
    refuse.store(false, Ordering::Relaxed);
    assert!(serde_json::from_value::<Doc>(read_index().await?)?.is_empty());

    // Even a writer session's own ready projection must not become engine
    // output. First prove the private projection really exists and is readable.
    let writer = AccountSigner::new(root.clone(), owner);
    let writer_client = writer.connect(&url).await?;
    let writer_conn = remote_conn(&writer_client);
    let writer_identity = writer.identity().clone();
    let mut private = Doc::new();
    private.set("not-engine-state", "private projection");
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("data")
            .await?
            .set("key", "from history")
            .await
    })
    .await?;
    let mut request = derived_request(&root, "data");
    request.projection.name = "eidetica/opaque".into();
    request.source_key = instance
        .backend()
        .store_snapshot_at(&root, "data", &db.snapshot().await?)
        .await?
        .store_cache_key_bytes();
    let bytes = private.encode()?;
    publish_remote_state(
        &writer_conn,
        &writer_identity,
        request.clone(),
        bytes.clone(),
    )
    .await;
    let view = writer_conn
        .resolve_store_state(writer_identity.clone(), request)
        .await?
        .unwrap();
    assert_eq!(
        writer_conn
            .store_state_record_get(root.clone(), writer_identity.clone(), view, vec![0])
            .await?,
        Some(bytes)
    );
    let computed = writer_conn
        .get_store_state(root.clone(), writer_identity.clone(), "data".into())
        .await?;
    let computed = serde_json::from_value::<Doc>(computed)?;
    assert_eq!(
        computed.get("key").and_then(|v| v.as_text()),
        Some("from history")
    );
    assert!(computed.get("not-engine-state").is_none());
    assert!(
        matches!(
            conn.get_store_state(root.clone(), writer_identity, "_index".into())
                .await,
            Err(Error::State(StateError::Denied))
        ),
        "a different session cannot borrow the writer identity"
    );

    let reader_pubkey = reader.key_id();
    db.with_transaction(
        |tx| async move { tx.get_settings()?.revoke_auth_key(&reader_pubkey).await },
    )
    .await?;
    // This adapter only takes a Store name, so it still needs current Read.
    assert!(matches!(
        read_index().await,
        Err(Error::State(StateError::Denied))
    ));

    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap()?;
    Ok(())
}

/// Exercise `DatabaseOp::BeginTransaction` end-to-end over the wire.
#[tokio::test]
async fn test_database_begin_transaction() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;

    let mut server_user = server.login_account("alice", "").await.unwrap();
    let mut settings = eidetica::crdt::Doc::new();
    settings.set("name", "test_db");
    let server_key = server_user.get_default_key().unwrap();
    let server_db = server_user
        .create_database(settings, &server_key)
        .await
        .unwrap();
    let root_id = server_db.root_id().clone();

    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let user = instance.login_account("alice", "").await.unwrap();

    let pubkey = user.get_default_key().unwrap();
    let sigkeys = eidetica::Database::find_sigkeys(&server, &root_id, &pubkey)
        .await
        .unwrap();
    let (identity, _perm) = sigkeys
        .into_iter()
        .next()
        .expect("admin user must have a resolved SigKey for this database");

    let conn = remote_conn(&instance);
    let ctx = conn
        .begin_transaction(
            root_id,
            identity,
            vec!["_settings".to_string()],
            ReadScope::Verified,
        )
        .await
        .unwrap();

    assert!(
        !ctx.main_parents.is_empty(),
        "TransactionContext must have at least one main parent"
    );
    for (_id, height) in &ctx.main_parents {
        assert!(*height < u64::MAX, "height must be a valid value");
    }
    assert!(
        ctx.settings_value.is_object() || ctx.settings_value.is_null(),
        "settings_value must be a JSON value, got: {:?}",
        ctx.settings_value
    );
}

/// Exercise `DatabaseOp::GetVerifiedTips`.
#[tokio::test]
async fn test_database_get_verified_tips() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;

    // Add a commit server-side so tips diverge.
    let server_user = server.login_account("alice", "").await.unwrap();
    let server_key_pub = server_user.get_default_key().unwrap();
    let server_sk = server_user.get_signing_key(&server_key_pub).unwrap();
    let db = eidetica::Database::open(&server, &root_id)
        .await
        .unwrap()
        .with_key(server_sk);
    db.with_transaction(|tx| async move {
        let store = tx.get_store::<DocStore>("entries").await?;
        store.set("hello", "world").await?;
        Ok(())
    })
    .await
    .unwrap();

    let conn = remote_conn(&instance);
    let wire_tips = conn.get_verified_tips(root_id, identity).await.unwrap();

    assert!(
        !wire_tips.is_empty(),
        "database must have at least one verified tip"
    );
}

/// Exercise `DatabaseOp::GetStoreState`.
#[tokio::test]
async fn test_database_get_store_state() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;

    let mut server_user = server.login_account("alice", "").await.unwrap();
    let mut settings = eidetica::crdt::Doc::new();
    settings.set("name", "test_db");
    let server_key = server_user.get_default_key().unwrap();
    let server_db = server_user
        .create_database(settings, &server_key)
        .await
        .unwrap();
    let root_id = server_db.root_id().clone();

    server_db
        .with_transaction(|tx| async move {
            let store = tx.get_store::<DocStore>("entries").await?;
            store.set("greeting", "hello").await?;
            store.set("count", 42).await?;
            Ok(())
        })
        .await
        .unwrap();

    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let user = instance.login_account("alice", "").await.unwrap();

    let pubkey = user.get_default_key().unwrap();
    let sigkeys = eidetica::Database::find_sigkeys(&server, &root_id, &pubkey)
        .await
        .unwrap();
    let (identity, _perm) = sigkeys
        .into_iter()
        .next()
        .expect("admin user must have a resolved SigKey for this database");

    let conn = remote_conn(&instance);
    let state = conn
        .get_store_state(root_id.clone(), identity, "entries".to_string())
        .await
        .unwrap();

    assert!(
        state.is_object() || state.is_null(),
        "get_store_state must return a JSON value, got: {:?}",
        state
    );
}

/// Exercise `DatabaseOp::GetStoreEntries`.
#[tokio::test]
async fn test_database_get_store_entries() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;

    // Write data server-side.
    let server_user = server.login_account("alice", "").await.unwrap();
    let server_key_pub = server_user.get_default_key().unwrap();
    let server_sk = server_user.get_signing_key(&server_key_pub).unwrap();
    let db = eidetica::Database::open(&server, &root_id)
        .await
        .unwrap()
        .with_key(server_sk);
    db.with_transaction(|tx| async move {
        let store = tx.get_store::<DocStore>("entries").await?;
        store.set("key", "value").await?;
        Ok(())
    })
    .await
    .unwrap();

    let conn = remote_conn(&instance);
    let tips = conn
        .get_verified_tips(root_id.clone(), identity.clone())
        .await
        .unwrap();

    let entries = conn
        .get_store_entries(
            root_id,
            identity,
            "entries".to_string(),
            tips.into_tips(),
            ReadScope::Verified,
        )
        .await
        .unwrap();

    assert!(
        !entries.is_empty(),
        "store entries must include at least one committed entry"
    );
    for w in entries.windows(2) {
        let prev_height = w[0].subtree_height("entries").unwrap_or(0);
        let next_height = w[1].subtree_height("entries").unwrap_or(0);
        assert!(
            prev_height <= next_height,
            "entries must be ordered by subtree height"
        );
    }
}

#[tokio::test]
async fn test_get_store_entries_oversized_response_keeps_connection() -> eidetica::Result<()> {
    use eidetica::{backend::BackendError, service::protocol::MAX_FRAME_SIZE};

    let (socket_path, _shutdown, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let server_user = server.login_account("alice", "").await?;
    let signing_key = server_user.get_signing_key(&server_user.get_default_key()?)?;
    let db = Database::open(&server, &root_id)
        .await?
        .with_key(signing_key);
    let store = "entries";

    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>(store)
        .await?
        .set("key", "value")
        .await?;
    let small_id = tx.commit().await?;
    let small_cut = server
        .backend()
        .store_snapshot_at(&root_id, store, &db.snapshot().await?)
        .await?;

    // Each `x` in the Doc delta becomes `120,` in the Entry's JSON byte array.
    // Two ~8.25 MiB commits therefore yield ~66 MiB on the wire in aggregate.
    for key in ["first", "second"] {
        let tx = db.new_transaction().await?;
        tx.get_store::<DocStore>(store)
            .await?
            .set(key, "x".repeat(8 * 1024 * 1024 + 256 * 1024))
            .await?;
        tx.commit().await?;
    }
    let large_cut = server
        .backend()
        .store_snapshot_at(&root_id, store, &db.snapshot().await?)
        .await?;

    // Measure the actual Entry serialization. Their sum is a lower bound on
    // the complete Entries frame, without allocating another aggregate buffer.
    let limit = MAX_FRAME_SIZE as usize;
    let mut entries_bytes = 0;
    for entry in db
        .get_store_entries(store, large_cut.tips(), ReadScope::Verified)
        .await?
    {
        let bytes = serde_json::to_vec(&entry)?.len();
        assert!(bytes < limit, "individual Entry is {bytes} bytes");
        entries_bytes += bytes;
    }
    assert!(
        entries_bytes > limit,
        "aggregate Entries are {entries_bytes} bytes"
    );

    create_user_via_admin(&server, "bob").await;
    let bob = Instance::connect(format!("unix://{}", socket_path.display())).await?;
    let bob_user = bob.login_account("bob", "").await?;
    let denied = remote_conn(&bob)
        .get_store_entries(
            root_id.clone(),
            SigKey::from_pubkey(&bob_user.get_default_key()?),
            store.into(),
            large_cut.tips().to_vec(),
            ReadScope::Verified,
        )
        .await
        .expect_err("unauthorized history must not reach the Entries writer");
    assert!(
        matches!(&denied, Error::Io(e) if e.to_string().starts_with("[auth::PermissionDenied]")),
        "expected permission denial, got {denied:?}"
    );

    let conn = remote_conn(&instance);
    let (large, small) = tokio::join!(
        biased;
        conn.get_store_entries(
            root_id.clone(),
            identity.clone(),
            store.into(),
            large_cut.into_tips(),
            ReadScope::Verified,
        ),
        conn.get_store_entries(
            root_id,
            identity,
            store.into(),
            small_cut.into_tips(),
            ReadScope::Verified,
        ),
    );
    let Err(err) = large else {
        panic!("oversized Entries response succeeded");
    };
    assert!(
        matches!(&err, Error::Backend(error) if matches!(error.as_ref(), BackendError::RecordTooLarge { .. })),
        "expected RecordTooLarge, got {err:?}"
    );
    let ids: Vec<_> = small?.iter().map(Entry::id).collect();
    assert_eq!(ids, vec![small_id]);
    Ok(())
}

#[tokio::test]
async fn test_get_store_entries_retries_late_parent() -> eidetica::Result<()> {
    use eidetica::{Error, backend::BackendError};

    let (socket_path, _shutdown, server, _dir) = start_test_server().await;
    let (alice, root, alice_identity) = setup_db(&server, &socket_path, "alice").await;
    let parent = Entry::builder(root.clone())
        .add_parent(root.clone())
        .set_height(1)
        .set_subtree_data("data", b"parent")
        .build()?;
    let parent_id = parent.id();
    let child = Entry::builder(root.clone())
        .add_parent(parent_id.clone())
        .set_height(2)
        .set_subtree_data("data", b"child")
        .add_subtree_parent("data", parent_id.clone())
        .build()?;
    let child_id = child.id();
    server.backend().put(child).await?;

    // Same tree, Store, tips and scope, but a proven key without tree access.
    create_user_via_admin(&server, "bob").await;
    let bob = Instance::connect(format!("unix://{}", socket_path.display())).await?;
    let bob_user = bob.login_account("bob", "").await?;
    let denied = remote_conn(&bob)
        .get_store_entries(
            root.clone(),
            SigKey::from_pubkey(&bob_user.get_default_key()?),
            "data".into(),
            vec![child_id.clone()],
            ReadScope::AllowUnverified,
        )
        .await
        .expect_err("AllowUnverified must not bypass the tree read gate");
    assert!(
        matches!(&denied, Error::Io(e) if e.to_string().starts_with("[auth::PermissionDenied]")),
        "expected tree read denial, got {denied:?}"
    );

    let conn = remote_conn(&alice);
    let read = || {
        conn.get_store_entries(
            root.clone(),
            alice_identity.clone(),
            "data".into(),
            vec![child_id.clone()],
            ReadScope::AllowUnverified,
        )
    };
    let err = read()
        .await
        .expect_err("the RPC returned a partial history");
    assert!(
        matches!(&err, Error::Backend(error)
            if matches!(error.as_ref(), BackendError::EntryNotFound { id } if id == &parent_id)),
        "expected missing Store parent {parent_id}, got {err:?}"
    );

    server.backend().put(parent).await?;
    let ids: Vec<_> = read().await?.iter().map(Entry::id).collect();
    assert_eq!(ids, vec![parent_id, child_id]);
    Ok(())
}

/// Exercise `DatabaseOp::SubmitSignedEntry`.
#[tokio::test]
async fn test_database_submit_signed_entry() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;

    let conn = remote_conn(&instance);
    let ctx = conn
        .begin_transaction(
            root_id.clone(),
            identity.clone(),
            vec!["submitted".to_string()],
            ReadScope::Verified,
        )
        .await
        .unwrap();

    let user = instance.login_account("alice", "").await.unwrap();
    let key = user.get_default_key().unwrap();
    let signing_key = user.get_signing_key(&key).unwrap();

    let parents: Vec<eidetica::entry::ID> =
        ctx.main_parents.iter().map(|(id, _)| id.clone()).collect();
    let entry = Entry::builder(root_id.clone())
        .set_parents(parents)
        .set_subtree_data("submitted", b"{\"submitted\":true}")
        .set_height(ctx.main_parents.iter().map(|(_, h)| *h).max().unwrap_or(0) + 1)
        .set_metadata(
            serde_json::to_vec(&serde_json::json!({
                "settings_tips": ctx.settings_tips,
                "entropy": serde_json::Value::Null,
            }))
            .unwrap(),
        )
        .build()
        .unwrap();
    let entry = entry.with_auth(|auth| auth.key = identity.clone());
    let signature = sign_entry(&entry, &signing_key).unwrap();
    let entry = entry.with_auth(|auth| auth.signature = Some(signature));
    let entry_id = entry.id();

    conn.submit_signed_entry(root_id.clone(), identity.clone(), entry)
        .await
        .unwrap();

    let entries = conn
        .get_store_entries(
            root_id.clone(),
            identity.clone(),
            "submitted".to_string(),
            vec![entry_id.clone()],
            ReadScope::AllowUnverified,
        )
        .await
        .unwrap();
    assert_eq!(entries.len(), 1, "submitted entry must be retrievable");
    assert_eq!(entries[0].id(), entry_id);

    let fetched = conn
        .db_get_entry(root_id, identity, entry_id)
        .await
        .unwrap();
    assert_eq!(fetched.id(), entries[0].id());
}

#[tokio::test]
async fn test_entry_import_embedded() {
    check_entry_import(false).await;
}

#[tokio::test]
async fn test_entry_import_connected() {
    check_entry_import(true).await;
}

async fn check_entry_import(connected: bool) {
    for insert_raw in [true, false] {
        let (socket_path, _shutdown, server, _dir) = start_test_server().await;
        let (client, root, identity) = setup_db(&server, &socket_path, "alice").await;
        let local_db = Database::open(&server, &root).await.unwrap();
        let (instance, db) = if connected {
            let db = Database::open_remote(&client, remote_conn(&client), &root, identity.clone())
                .await
                .unwrap();
            (&client, db)
        } else {
            (&server, local_db.clone())
        };

        let ctx = remote_conn(&client)
            .begin_transaction(root.clone(), identity.clone(), vec![], ReadScope::Verified)
            .await
            .unwrap();
        let user = client.login_account("alice", "").await.unwrap();
        let key = user
            .get_signing_key(&user.get_default_key().unwrap())
            .unwrap();
        let metadata = serde_json::to_vec(&serde_json::json!({
            "settings_tips": ctx.settings_tips,
            "entropy": null,
        }))
        .unwrap();
        let signed_entry = |parent: &Entry| {
            Entry::builder(root.clone())
                .set_parents(vec![parent.id()])
                .set_height(parent.height() + 1)
                .set_metadata(metadata.clone())
                .build()
                .unwrap()
                .with_auth(|auth| auth.key = identity.clone())
                .sign(&key)
                .unwrap()
        };
        let genesis = local_db.get_entry(&root).await.unwrap();
        let parent = signed_entry(&genesis);
        let child = signed_entry(&parent);
        let invalid = signed_entry(&child).with_auth(|auth| auth.signature = None);

        let write = async |entry: Entry| {
            let id = entry.id();
            if insert_raw {
                assert_eq!(db.insert_raw(entry).await?, id);
            } else {
                instance
                    .put_entry(
                        &root,
                        VerificationStatus::Unverified,
                        entry,
                        WriteSource::Local,
                    )
                    .await?;
            }
            Ok::<_, Error>(())
        };
        let check_unaccepted = |result: eidetica::Result<()>| {
            if connected {
                let error = result.expect_err("the daemon must not acknowledge unaccepted entries");
                assert!(matches!(error, Error::Transaction(error)
                    if matches!(*error, eidetica::transaction::TransactionError::EntryValidationFailed)));
            } else {
                result.expect("embedded staging does not validate entries");
            }
        };

        // The child is well signed but cannot be verified until its parent arrives.
        let before = db.snapshot().await.unwrap();
        check_unaccepted(write(child.clone()).await);
        assert_eq!(server.backend().get(&child.id()).await.unwrap(), child);
        assert_eq!(db.snapshot().await.unwrap(), before);
        assert!(
            db.clone()
                .allow_unverified()
                .snapshot()
                .await
                .unwrap()
                .contains(&child.id())
        );
        if !connected {
            assert_eq!(db.verify().await.unwrap().still_unverified, 1);
        }

        write(parent).await.unwrap();
        if !connected {
            assert_eq!(db.verify().await.unwrap().verified, 2);
        }
        let accepted = Snapshot::new(vec![child.id()]);
        assert_eq!(db.snapshot().await.unwrap(), accepted);

        // The same socket error also covers a definitive rejection.
        check_unaccepted(write(invalid.clone()).await);
        assert_eq!(server.backend().get(&invalid.id()).await.unwrap(), invalid);
        if !connected {
            assert_eq!(db.verify().await.unwrap().failed, 1);
        }
        assert_eq!(db.snapshot().await.unwrap(), accepted);
        assert_eq!(
            db.clone().allow_unverified().snapshot().await.unwrap(),
            accepted
        );
    }
}

/// Exercise encrypted store roundtrip.
#[tokio::test]
async fn test_database_encrypted_store_roundtrip() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;

    let password = "hunter2";
    let secret_data = "top-secret-value";

    // Write encrypted data server-side.
    let server_user = server.login_account("alice", "").await.unwrap();
    let server_key_pub = server_user.get_default_key().unwrap();
    let server_sk = server_user.get_signing_key(&server_key_pub).unwrap();
    let db = eidetica::Database::open(&server, &root_id)
        .await
        .unwrap()
        .with_key(server_sk);
    db.with_transaction(|tx| async move {
        let mut encrypted = tx.get_store::<PasswordStore<DocStore>>("secrets").await?;
        encrypted
            .initialize(password, eidetica::crdt::Doc::new())
            .await?;
        let inner = encrypted.inner().await?;
        inner.set("secret", secret_data).await?;
        Ok(())
    })
    .await
    .unwrap();

    let conn = remote_conn(&instance);
    let tips = conn
        .get_verified_tips(root_id.clone(), identity.clone())
        .await
        .unwrap();

    let entries = conn
        .get_store_entries(
            root_id.clone(),
            identity.clone(),
            "secrets".to_string(),
            tips.into_tips(),
            ReadScope::Verified,
        )
        .await
        .unwrap();

    assert!(
        !entries.is_empty(),
        "encrypted store entries must be retrievable"
    );

    for entry in &entries {
        let names = entry.subtrees();
        assert!(
            names.contains(&"secrets".to_string()),
            "entry must include the 'secrets' subtree"
        );
    }

    // Verify local decrypt works.
    let tx = db.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();
    encrypted.open(password).unwrap();
    let inner = encrypted.inner().await.unwrap();
    let decrypted: String = inner.get_as("secret").await.unwrap();
    assert_eq!(decrypted, secret_data, "decrypted data must match original");
}

/// Positive control: owner can read via `get_verified_tips`.
#[tokio::test]
async fn test_backend_snapshot_allowed_for_owner() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;

    let conn = remote_conn(&instance);
    let tips = conn.get_verified_tips(root_id, identity).await.unwrap();
    assert!(
        !tips.is_empty(),
        "newly created database must have at least one tip"
    );
}

/// Negative control: unauthorised user is rejected.
#[tokio::test]
async fn test_backend_snapshot_denied_for_unauthorised_user() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (_alice_inst, alice_db_id, _alice_identity) =
        setup_db(&server, &socket_path, "alice").await;

    // Create bob and try to read alice's database.
    create_user_via_admin(&server, "bob").await;
    let bob_inst = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let bob_user = bob_inst.login_account("bob", "").await.unwrap();
    let bob_key = bob_user.get_default_key().unwrap();
    let bob_identity = eidetica::auth::types::SigKey::from_pubkey(&bob_key);
    let conn = remote_conn(&bob_inst);

    let err = conn
        .get_verified_tips(alice_db_id, bob_identity)
        .await
        .expect_err("server must reject GetVerifiedTips for unauthorised user");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("permission") || msg.contains("auth"),
        "expected permission/auth error, got: {err}",
    );
}

/// D2: cross-tree read is denied via `db_get_entry`.
#[tokio::test]
async fn test_backend_get_denied_cross_tree() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (alice_inst, alice_root, alice_identity) = setup_db(&server, &socket_path, "alice").await;

    let alice_conn = remote_conn(&alice_inst);

    // Owner can read her own entry (positive control).
    alice_conn
        .db_get_entry(alice_root.clone(), alice_identity, alice_root.clone())
        .await
        .expect("owner must be able to GetEntry in her own database");

    // Bob is logged in but has no access.
    create_user_via_admin(&server, "bob").await;
    let bob_inst = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let bob_user = bob_inst.login_account("bob", "").await.unwrap();
    let bob_key = bob_user.get_default_key().unwrap();
    let bob_identity = eidetica::auth::types::SigKey::from_pubkey(&bob_key);
    let bob_conn = remote_conn(&bob_inst);

    let err = bob_conn
        .db_get_entry(alice_root.clone(), bob_identity, alice_root)
        .await
        .expect_err("GetEntry must be gated on the target database");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("permission") || msg.contains("auth"),
        "expected permission/auth denial, got: {err}",
    );
}

/// `SetInstanceMetadata` allowed for admin.
#[tokio::test]
async fn test_set_instance_metadata_allowed_for_admin() {
    let (socket_path, _tx, _server, _dir) = start_test_server().await;

    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let _admin = instance.login_account("admin", "").await.unwrap();

    let current = instance
        .backend()
        .get_instance_metadata()
        .await
        .unwrap()
        .expect("daemon must already have an InstanceMetadata record");
    instance
        .backend()
        .set_instance_metadata(&current)
        .await
        .expect("admin must be able to write back the existing metadata");
}

/// `SetInstanceMetadata` denied for non-admin.
#[tokio::test]
async fn test_set_instance_metadata_denied_for_non_admin() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "bob").await;

    let bob_inst = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let _bob = bob_inst.login_account("bob", "").await.unwrap();

    let current = bob_inst
        .backend()
        .get_instance_metadata()
        .await
        .unwrap()
        .expect("daemon must already have an InstanceMetadata record");
    let err = bob_inst
        .backend()
        .set_instance_metadata(&current)
        .await
        .expect_err("non-admin must be rejected");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("permission") || msg.contains("auth"),
        "expected permission/auth error, got: {err}",
    );
}

#[tokio::test]
async fn test_trusted_login_bad_signature_errors_and_resets() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "bob").await;

    let (mut reader, mut writer) = raw_handshake(&socket_path).await;

    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginAccount {
            username: "bob".to_string(),
        },
    )
    .await
    .unwrap();
    let resp: ServiceResponse = read_response(&mut reader).await;
    assert!(matches!(
        resp,
        ServiceResponse::TrustedLoginChallenge { .. }
    ));

    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginProve {
            signature: vec![0xAB; 64],
        },
    )
    .await
    .unwrap();
    let resp: ServiceResponse = read_response(&mut reader).await;
    assert!(matches!(resp, ServiceResponse::Error(_)));

    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginProve {
            signature: vec![0xCD; 64],
        },
    )
    .await
    .unwrap();
    let resp: ServiceResponse = read_response(&mut reader).await;
    assert!(matches!(resp, ServiceResponse::Error(_)));
}

/// End-to-end test for `RemoteDatabaseOps`.
#[tokio::test]
async fn test_remote_database_ops_e2e() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;

    // Write data server-side.
    let server_user = server.login_account("alice", "").await.unwrap();
    let server_key_pub = server_user.get_default_key().unwrap();
    let server_sk = server_user.get_signing_key(&server_key_pub).unwrap();
    let db = eidetica::Database::open(&server, &root_id)
        .await
        .unwrap()
        .with_key(server_sk);
    db.with_transaction(|tx| async move {
        let store = tx.get_store::<DocStore>("entries").await?;
        store.set("greeting", "hello from remote ops").await?;
        store.set("count", 42).await?;
        Ok(())
    })
    .await
    .unwrap();

    let conn = remote_conn(&instance);

    // Open a remote Database handle (exercises `open_remote`).
    let _remote_db =
        eidetica::Database::open_remote(&instance, conn.clone(), &root_id, identity.clone())
            .await
            .unwrap();

    let verified_tips = conn
        .get_verified_tips(root_id.clone(), identity.clone())
        .await
        .unwrap();
    assert!(
        !verified_tips.is_empty(),
        "verified tips must include at least the root entry"
    );

    // Store entries reachable via the direct DatabaseOp path.
    let entries = conn
        .get_store_entries(
            root_id.clone(),
            identity,
            "entries".to_string(),
            verified_tips.into_tips(),
            ReadScope::Verified,
        )
        .await
        .unwrap();
    assert!(!entries.is_empty(), "store entries must be reachable");
    for w in entries.windows(2) {
        let prev_height = w[0].subtree_height("entries").unwrap_or(0);
        let next_height = w[1].subtree_height("entries").unwrap_or(0);
        assert!(
            prev_height <= next_height,
            "entries must be ordered by subtree height"
        );
    }
}

/// An authenticated connection must not be able to claim an unregistered
/// identity for a database operation.
#[tokio::test]
async fn test_remote_operation_rejects_pubkey_absent_from_session_keyset() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, _identity) = setup_db(&server, &socket_path, "alice").await;

    // `setup_db` authenticated this connection as alice. This key has never
    // been registered through the session-key proof-of-possession exchange.
    let (_private_key, absent_pubkey) = generate_keypair();
    let err = remote_conn(&instance)
        .db_get_entry(
            eidetica::entry::ID::default(),
            eidetica::auth::types::SigKey::from_pubkey(&absent_pubkey),
            root_id,
        )
        .await
        .expect_err("server must reject a claimed pubkey absent from the session keyset");

    assert!(
        err.to_string().contains("not in the session keyset"),
        "expected server rejection for a pubkey absent from the session keyset, got: {err}",
    );
}
// === Change A: verification-gated SubmitSignedEntry ===
//
// `SubmitSignedEntry` requires only an *authenticated* connection (gate 1).
// The per-tree session gate and the identity cross-check are skipped for
// submit; the server's own verification pass against the tree's pinned auth
// is the boundary. Pre-Change-A, both tests below would have failed at the
// gate. Post-Change-A, the socket accepts both and the verification pass
// distinguishes the legitimate case from the unauthorized case.

/// An authenticated session may submit an entry signed by a key that's
/// `Admin` on a *different* tree (i.e., not the session's own tree). The
/// server stores it `Unverified`, verifies it against the target tree's
/// pinned auth, and promotes it to `Verified` — it lands in the target
/// tree's Verified frontier even though the submitting session has no
/// permission on that tree.
#[tokio::test]
async fn test_submit_cross_session_signed_by_tree_admin_becomes_verified() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;

    // Bob owns a database (created server-side, bob is Admin(0) on it).
    create_user_via_admin(&server, "bob").await;
    let mut server_bob = server.login_account("bob", "").await.unwrap();
    let bob_pub = server_bob.get_default_key().unwrap();
    let bob_sk = server_bob.get_signing_key(&bob_pub).unwrap();
    let mut settings = eidetica::crdt::Doc::new();
    settings.set("name", "bob_db");
    let bob_db = server_bob
        .create_database(settings, &bob_pub)
        .await
        .unwrap();
    let bob_root = bob_db.root_id().clone();
    let initial_tips = bob_db.snapshot().await.unwrap().into_tips();

    // The bootstrap admin (NOT bob) connects over the wire. Admin holds
    // Admin on `_users`/`_databases` but is *not* a member of bob's tree.
    let admin_inst = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let _admin_user = admin_inst.login_account("admin", "").await.unwrap();
    let conn = remote_conn(&admin_inst);

    // Resolve bob's SigKey in his own tree (the same shape `setup_db`
    // produces). The verifier reads `entry.auth().key` to look up bob's key
    // in the tree's auth_settings; if we left this defaulted, the resolver
    // would find no candidates and verification would fail regardless of
    // signature validity.
    let sigkeys = eidetica::Database::find_sigkeys(&server, &bob_root, &bob_pub)
        .await
        .unwrap();
    let (bob_identity, _perm) = sigkeys
        .into_iter()
        .next()
        .expect("bob must have a resolved SigKey in his own tree");

    // Pull settings_tips server-side so the entry's signed metadata pins
    // the auth state verification must validate against. Without this the
    // verifier returns `Complete(AuthSettings::new())` for a non-`_settings`
    // entry — i.e. "no auth configured" — and rejects any signed entry.
    // `transaction_context` is the same primitive the wire seam uses; here
    // we call it on the local Database since we're constructing an entry
    // that bypasses the begin_transaction wire round-trip.
    let local_bob_db = eidetica::Database::open(&server, &bob_root).await.unwrap();
    let ctx = local_bob_db
        .transaction_context(&["note".to_string()], ReadScope::Verified)
        .await
        .unwrap();
    let max_parent_height = ctx.main_parents.iter().map(|(_, h)| *h).max().unwrap_or(0);
    let parents: Vec<eidetica::entry::ID> =
        ctx.main_parents.iter().map(|(id, _)| id.clone()).collect();
    // `EntryMetadata` is `pub(crate)`; construct its JSON wire form
    // (`{settings_tips, entropy}`) directly so the verifier's deserializer
    // accepts it.
    let metadata_bytes = serde_json::to_vec(&serde_json::json!({
        "settings_tips": ctx.settings_tips,
        "entropy": serde_json::Value::Null,
    }))
    .unwrap();

    // Build the entry with an explicit height = max(parent_heights) + 1 so
    // it sorts after the genesis in the topo-sorted `get_tree` walk that
    // `verified_frontier` relies on (height-ascending, ID-tiebreaking).
    // Without this the new entry could tie at height 0 and the frontier
    // would short-circuit on the child before its parent is in the prefix.
    // Set the identity hint to bob's, then sign — signing must happen
    // after `sig.key`, `metadata`, and `height` are set because the
    // canonical signing bytes include them all.
    let entry = Entry::builder(bob_root.clone())
        .set_parents(parents)
        .set_subtree_data("note", b"{\"cross_session\":true}")
        .set_metadata(metadata_bytes)
        .set_height(max_parent_height + 1)
        .build()
        .unwrap();
    let entry = entry.with_auth(|auth| auth.key = bob_identity.clone());
    let signature = sign_entry(&entry, &bob_sk).unwrap();
    let entry = entry.with_auth(|auth| auth.signature = Some(signature));
    let entry_id = entry.id();

    conn.submit_signed_entry(bob_root.clone(), bob_identity, entry)
        .await
        .expect(
            "verification-gated submit must accept a cross-session entry validly \
             signed by the target tree's admin",
        );

    // The submitted entry is in bob's Verified frontier.
    let tips_after = bob_db.snapshot().await.unwrap().into_tips();
    assert!(
        tips_after.contains(&entry_id),
        "submitted entry must be a Verified tip; tips={tips_after:?}, entry={entry_id}"
    );
    assert!(
        !tips_after.iter().any(|t| initial_tips.contains(t)),
        "old tip must have been superseded by the submitted entry"
    );
}

struct ServiceDelegatedFixture {
    key: PrivateKey,
    delegated_root: eidetica::entry::ID,
    delegated_entries: Vec<Entry>,
    old_snapshot: Vec<eidetica::entry::ID>,
    target_root: eidetica::entry::ID,
    target_entries: Vec<Entry>,
    delegated_entry: Entry,
}

async fn service_delegated_entry_fixture(server: &Instance) -> ServiceDelegatedFixture {
    let delegated_key = PrivateKey::generate();
    let delegated_pubkey = delegated_key.public_key();
    let delegated_db = eidetica::Database::create(server, delegated_key.clone(), Doc::new())
        .await
        .unwrap();
    let old_snapshot = delegated_db.snapshot().await.unwrap().into_tips();
    let txn = delegated_db.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_name("advanced delegated authority")
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let delegated_tips = delegated_db.snapshot().await.unwrap().into_tips();

    let target_key = PrivateKey::generate();
    let target_db = eidetica::Database::create(server, target_key, Doc::new())
        .await
        .unwrap();
    let txn = target_db.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .add_delegated_tree(DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                max: Permission::Write(0),
                min: None,
            },
            tree: TreeReference {
                root: delegated_db.root_id().clone(),
                tips: old_snapshot.clone(),
            },
        })
        .await
        .unwrap();
    txn.commit().await.unwrap();

    let delegated_identity = SigKey::Delegation {
        path: vec![DelegationStep {
            tree: delegated_db.root_id().clone(),
            tips: delegated_tips,
        }],
        hint: KeyHint::from_pubkey(&delegated_pubkey),
    };
    let target = eidetica::Database::open(server, target_db.root_id())
        .await
        .unwrap()
        .with_key(eidetica::database::DatabaseKey::with_identity(
            delegated_key.clone(),
            delegated_identity,
        ));
    let txn = target.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("note")
        .await
        .unwrap()
        .set("service", "retryable")
        .await
        .unwrap();
    let entry_id = txn.commit().await.unwrap();
    let entry = server.backend().get(&entry_id).await.unwrap();
    let delegated_entries = server
        .backend()
        .get_tree(delegated_db.root_id())
        .await
        .unwrap();
    let target_entries = server
        .backend()
        .get_tree(target_db.root_id())
        .await
        .unwrap();
    ServiceDelegatedFixture {
        key: delegated_key,
        delegated_root: delegated_db.root_id().clone(),
        delegated_entries,
        old_snapshot,
        target_root: target_db.root_id().clone(),
        target_entries,
        delegated_entry: entry,
    }
}

#[tokio::test]
async fn test_submit_missing_delegated_history_stays_retryable_and_invisible() {
    let (_socket_path, _tx, server, _dir) = start_test_server().await;
    let fixture = service_delegated_entry_fixture(&server).await;
    let entry_id = fixture.delegated_entry.id();

    let receiver_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(receiver_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let receiver_socket = receiver_dir.path().join("receiver.sock");
    let (receiver, _admin) = Instance::create_backend(
        Box::new(InMemory::new()),
        eidetica::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    for entry in fixture.target_entries.clone() {
        if entry.id() == entry_id {
            continue;
        }
        let id = entry.id();
        receiver.backend().put(entry).await.unwrap();
        receiver
            .backend()
            .local_engine()
            .unwrap()
            .update_verification_status(&id, VerificationStatus::Verified)
            .await
            .unwrap();
    }
    let (shutdown, rx) = watch::channel(());
    let daemon = ServiceServer::bind(receiver.clone(), receiver_socket.clone())
        .await
        .unwrap();
    tokio::spawn(daemon.run(rx));

    let client = Instance::connect(format!("unix://{}", receiver_socket.display()))
        .await
        .unwrap();
    let _admin_user = client.login_account("admin", "").await.unwrap();
    remote_conn(&client)
        .submit_signed_entry(
            fixture.target_root.clone(),
            fixture.delegated_entry.auth().key.clone(),
            fixture.delegated_entry,
        )
        .await
        .expect_err("unsettled submission must not acknowledge a successful commit");

    assert_eq!(
        receiver
            .backend()
            .local_engine()
            .unwrap()
            .get_verification_status(&entry_id)
            .await
            .unwrap(),
        VerificationStatus::Unverified,
        "service submission must retain incomplete delegated proof for retry"
    );
    let target = eidetica::Database::open(&receiver, &fixture.target_root)
        .await
        .unwrap();
    assert!(
        !target.snapshot().await.unwrap().contains(&entry_id),
        "incomplete delegated proof must not enter the service's Verified frontier"
    );

    for entry in fixture.delegated_entries {
        receiver.backend().put(entry).await.unwrap();
    }
    eidetica::Database::open(&receiver, &fixture.delegated_root)
        .await
        .unwrap()
        .verify()
        .await
        .unwrap();
    let report = target.verify().await.unwrap();
    assert_eq!(
        report.failed, 0,
        "completed proof must not fail: {report:?}"
    );
    assert_eq!(
        receiver
            .backend()
            .local_engine()
            .unwrap()
            .get_verification_status(&entry_id)
            .await
            .unwrap(),
        VerificationStatus::Verified,
        "the service-retained entry must promote after its delegated proof arrives"
    );
    assert!(
        target.snapshot().await.unwrap().contains(&entry_id),
        "the promoted entry must enter the service's Verified frontier"
    );
    drop(shutdown);
}

#[tokio::test]
async fn test_submit_delegated_snapshot_regression_is_failed() {
    check_submit_delegated_snapshot_regression(Box::new(InMemory::new())).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_submit_delegated_snapshot_regression_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let backend = eidetica::backend::database::Sqlite::open(dir.path().join("receiver.db"))
        .await
        .unwrap();
    check_submit_delegated_snapshot_regression(Box::new(backend)).await;
}

async fn check_submit_delegated_snapshot_regression(
    backend: Box<dyn eidetica::backend::BackendImpl>,
) {
    let (_socket_path, _tx, server, _dir) = start_test_server().await;
    let fixture = service_delegated_entry_fixture(&server).await;
    let parent_id = fixture.delegated_entry.id();

    let mut target_tip = fixture
        .target_entries
        .iter()
        .find(|entry| entry.id() == parent_id)
        .unwrap()
        .clone();
    target_tip = target_tip.with_auth(|auth| {
        auth.key = SigKey::Delegation {
            path: vec![DelegationStep {
                tree: fixture.delegated_root.clone(),
                tips: fixture.old_snapshot.clone(),
            }],
            hint: KeyHint::from_pubkey(&fixture.key.public_key()),
        };
        auth.signature = None;
    });
    let metadata = target_tip.metadata().unwrap().to_vec();
    let regressed = Entry::builder(fixture.target_root.clone())
        .set_parents(vec![parent_id])
        .set_subtree_data("note", b"{\"service\":\"regressed\"}")
        .set_metadata(metadata)
        .set_height(target_tip.height() + 1)
        .set_auth(target_tip.auth().clone())
        .build()
        .unwrap();
    let signature = sign_entry(&regressed, &fixture.key).unwrap();
    let regressed = regressed.with_auth(|auth| auth.signature = Some(signature));
    let regressed_id = regressed.id();

    let receiver_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(receiver_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let receiver_socket = receiver_dir.path().join("receiver-regression.sock");
    let (receiver, _admin) =
        Instance::create_backend(backend, eidetica::NewAccount::passwordless("admin"))
            .await
            .unwrap();
    for entry in fixture.delegated_entries {
        receiver.backend().put(entry).await.unwrap();
    }
    for entry in fixture.target_entries {
        let id = entry.id();
        receiver.backend().put(entry).await.unwrap();
        receiver
            .backend()
            .local_engine()
            .unwrap()
            .update_verification_status(&id, VerificationStatus::Verified)
            .await
            .unwrap();
    }
    let (shutdown, rx) = watch::channel(());
    let daemon = ServiceServer::bind(receiver.clone(), receiver_socket.clone())
        .await
        .unwrap();
    tokio::spawn(daemon.run(rx));

    let client = Instance::connect(format!("unix://{}", receiver_socket.display()))
        .await
        .unwrap();
    let _admin_user = client.login_account("admin", "").await.unwrap();
    remote_conn(&client)
        .submit_signed_entry(fixture.target_root, regressed.auth().key.clone(), regressed)
        .await
        .expect_err("quarantined snapshot regression must report commit rejection");
    assert_eq!(
        receiver
            .backend()
            .local_engine()
            .unwrap()
            .get_verification_status(&regressed_id)
            .await
            .unwrap(),
        VerificationStatus::Failed,
        "the service must quarantine a proven snapshot regression"
    );
    drop(shutdown);
}

/// An authenticated session submitting an entry whose signer holds no key
/// on the target tree's auth: persisted for verification, but rejected in the
/// response. The server's verification pass marks it `Failed`/leaves
/// `Unverified`, so it never appears in the Verified frontier or any
/// default read. Correctness is preserved by verification, not the gate.
#[tokio::test]
async fn test_submit_unauthorized_signer_stays_invisible_in_default_reads() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;

    create_user_via_admin(&server, "bob").await;
    let mut server_bob = server.login_account("bob", "").await.unwrap();
    let bob_pub = server_bob.get_default_key().unwrap();
    let mut settings = eidetica::crdt::Doc::new();
    settings.set("name", "bob_db");
    let bob_db = server_bob
        .create_database(settings, &bob_pub)
        .await
        .unwrap();
    let bob_root = bob_db.root_id().clone();
    let initial_tips = bob_db.snapshot().await.unwrap().into_tips();

    // Admin connects and signs an entry with the *admin* key, which has no
    // auth on bob's tree.
    let admin_inst = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let admin_user = admin_inst.login_account("admin", "").await.unwrap();
    let admin_pub = admin_user.get_default_key().unwrap();
    let admin_sk = admin_user.get_signing_key(&admin_pub).unwrap();
    let conn = remote_conn(&admin_inst);

    let entry = Entry::builder(bob_root.clone())
        .set_parents(initial_tips.clone())
        .set_subtree_data("note", b"{\"unauthorized_signer\":true}")
        .build()
        .unwrap();
    let signature = sign_entry(&entry, &admin_sk).unwrap();
    let entry = entry.with_auth(|auth| auth.signature = Some(signature));
    let entry_id = entry.id();
    let admin_identity = eidetica::auth::types::SigKey::from_pubkey(&admin_pub);

    // Stored for verification, but rejection must reach the transaction caller.
    let error = conn
        .submit_signed_entry(bob_root.clone(), admin_identity, entry)
        .await
        .expect_err("verification rejection must not be reported as a successful commit");
    assert!(matches!(error, eidetica::Error::Transaction(error)
        if matches!(*error, eidetica::transaction::TransactionError::EntryValidationFailed)));

    // Bob's Verified frontier is unchanged: the unauthorized entry never
    // graduated past Unverified/Failed and is excluded from default reads.
    let tips_after = bob_db.snapshot().await.unwrap().into_tips();
    assert!(
        !tips_after.contains(&entry_id),
        "unauthorized-signer entry must NOT appear in Verified frontier; tips={tips_after:?}"
    );
    assert_eq!(
        tips_after, initial_tips,
        "Verified frontier must be unchanged after a rejected submit"
    );
}

// === Connection resilience tests ===
//
// One bad connection (abrupt drop, garbage frame, partial write) must not
// take the daemon down or poison state shared with other connections. These
// are the minimum gates documented in the service-foundation review punch
// list — extend them as the wire surface grows.

/// Confirm the daemon survives a client that disconnects without a graceful
/// shutdown after authenticating, and continues serving fresh clients with
/// shared instance state still intact.
#[tokio::test]
async fn test_daemon_survives_abrupt_client_disconnect() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;

    // Client A connects, logs in, then is dropped without any teardown.
    {
        let instance = Instance::connect(format!("unix://{}", socket_path.display()))
            .await
            .unwrap();
        let _user = instance.login_account("alice", "").await.unwrap();
        // Drop instance — the underlying UnixStream tears down without the
        // server ever seeing an EOF-after-request boundary.
    }

    // Daemon must still answer fresh connections. Anything else (a `connect`
    // hang, an authentication failure, a server crash) means abrupt drops are
    // poisoning shared state.
    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let user = instance.login_account("alice", "").await.unwrap();
    assert_eq!(user.username(), "alice");
}

/// Confirm the daemon rejects a malformed (oversized) length-prefixed frame
/// from a client without dying, and that an unrelated subsequent client can
/// still complete a real RPC.
#[tokio::test]
async fn test_daemon_survives_malformed_frame_from_client() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;

    // Raw client #1: complete the handshake, then send a length prefix that
    // exceeds `MAX_FRAME_SIZE`. `read_frame` on the server side must reject
    // and close this connection.
    {
        let (mut reader, mut writer) = raw_handshake(&socket_path).await;
        let oversize_len = eidetica::service::protocol::MAX_FRAME_SIZE + 1;
        writer
            .write_all(&oversize_len.to_be_bytes())
            .await
            .expect("write of bogus header should succeed at the socket layer");
        // The server is expected to drop the connection. Reading from the
        // half-closed stream should either return EOF (None) or an I/O error;
        // either way, the daemon must not panic or wedge.
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            read_frame::<_, ServerFrame>(&mut reader),
        )
        .await
        .expect("server must close the bad connection within the timeout");
    }

    // Daemon should still serve a fresh connection.
    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let user = instance.login_account("alice", "").await.unwrap();
    assert_eq!(user.username(), "alice");
}

/// Confirm the daemon survives a client that disconnects partway through a
/// request — specifically, a half-written length prefix followed by EOF.
/// This exercises the `read_exact` failure path inside the server's framing
/// loop.
#[tokio::test]
async fn test_daemon_survives_half_written_request_frame() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;

    {
        let (_reader, mut writer) = raw_handshake(&socket_path).await;
        // Two bytes of a four-byte length prefix, then close. The server's
        // next `read_exact(&mut [u8; 4])` should hit `UnexpectedEof`.
        writer
            .write_all(&[0x00, 0x00])
            .await
            .expect("partial write should succeed at the socket layer");
        // Dropping `writer` (the WriteHalf) doesn't close the stream — the
        // ReadHalf still holds the other half of the split. Explicit shutdown
        // forces the server-side reader to see EOF promptly.
        writer.shutdown().await.ok();
        drop(writer);
    }

    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let user = instance.login_account("alice", "").await.unwrap();
    assert_eq!(user.username(), "alice");
}

// === Store-state records over the wire ===
//
// The daemon owns the record substrate; a client resolves an opaque view and
// reads through it. Every request is rebound to the authenticated session: a
// client addresses its own user scope, and the daemon's own shared
// materializations remain readable as a fallback.

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ServiceTodo {
    title: String,
    done: bool,
}

/// Log in over the socket and return the connected client instance.
async fn login_client(socket_path: &std::path::Path, username: &str) -> Instance {
    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    instance.login_account(username, "").await.unwrap();
    instance
}

/// One derived Store-state request for a connected client.
fn derived_request(root_id: &eidetica::entry::ID, store: &str) -> StoreStateRequest {
    StoreStateRequest {
        database: root_id.clone(),
        store: store.to_string(),
        lifecycle: eidetica::backend::StoreStateLifecycle::Derived,
        scope: eidetica::backend::CacheScope::Shared,
        projection: ProjectionDescriptor {
            name: "eidetica/opaque/test".to_string(),
            version: 0,
        },
        source_key: b"tips".to_vec(),
    }
}

/// Publish one opaque record through the service staging protocol.
async fn publish_remote_state(
    conn: &eidetica::service::client::RemoteConnection,
    identity: &eidetica::auth::types::SigKey,
    request: StoreStateRequest,
    value: Vec<u8>,
) -> String {
    let root_id = request.database.clone();
    let token = conn
        .begin_store_state_staging(identity.clone(), request)
        .await
        .unwrap();
    conn.stage_store_state_records(
        root_id.clone(),
        identity.clone(),
        token.clone(),
        0,
        BTreeMap::from([(vec![0], Some(value))]),
    )
    .await
    .unwrap();
    conn.publish_store_state(root_id, identity.clone(), token)
        .await
        .unwrap()
}

#[tokio::test]
async fn remote_record_scan_counts_array_bytes_and_resumes_exclusively() -> eidetica::Result<()> {
    let (socket, _stop, server, _dir) = start_test_server().await;
    let (client, root, identity) = setup_db(&server, &socket, "alice").await;
    let conn = remote_conn(&client);
    let token = conn
        .begin_store_state_staging(identity.clone(), derived_request(&root, "rows"))
        .await?;
    let rows = [(vec![1u8], vec![7u8]), (vec![2], vec![8])];
    conn.stage_store_state_records(
        root.clone(),
        identity.clone(),
        token.clone(),
        0,
        rows.clone().map(|(k, v)| (k, Some(v))).into(),
    )
    .await?;
    let view = conn
        .publish_store_state(root.clone(), identity.clone(), token)
        .await?;
    let scan = |after, bytes| {
        conn.store_state_record_scan(
            root.clone(),
            identity.clone(),
            view.clone(),
            Default::default(),
            after,
            2,
            bytes,
        )
    };
    let one = serde_json::to_vec(&rows[..1])?.len() as u32;
    let both = serde_json::to_vec(&rows)?.len() as u32;
    // Missing even one bracket must not look like exhaustion.
    assert!(matches!(
        scan(None, one - 1).await.unwrap_err(),
        Error::Backend(error) if matches!(*error, eidetica::backend::BackendError::RecordTooLarge { .. })
    ));
    // The comma between records also counts against the page budget.
    let first = scan(None, both - 1).await?;
    assert_eq!(first.records, rows[..1]);
    assert_eq!(first.next, Some(vec![1]));
    let (other, _, other_identity) = setup_db(&server, &socket, "bob").await;
    let denied = remote_conn(&other)
        .store_state_record_scan(
            root.clone(),
            other_identity,
            view.clone(),
            Default::default(),
            first.next.clone(),
            2,
            one,
        )
        .await
        .unwrap_err();
    assert!(
        denied.to_string().contains("[auth::PermissionDenied]"),
        "{denied}"
    );
    let last = scan(first.next, one).await?;
    assert_eq!(last.records, rows[1..]);
    assert_eq!(last.next, None);
    assert_eq!(scan(None, both).await?.records, rows);
    Ok(())
}

/// A request nothing has published resolves to no view.
#[tokio::test]
async fn test_remote_store_state_miss_returns_none() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let conn = remote_conn(&instance);

    assert!(
        conn.resolve_store_state(identity, derived_request(&root_id, "never-built"))
            .await
            .unwrap()
            .is_none()
    );
}

/// A published record set is readable through a resolved view, and survives a
/// fresh connection because the daemon owns the records.
#[tokio::test]
async fn test_remote_store_state_round_trip_survives_reconnect() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let conn = remote_conn(&instance);
    let request = derived_request(&root_id, "entries");

    let view =
        publish_remote_state(&conn, &identity, request.clone(), b"materialized".to_vec()).await;
    assert_eq!(
        conn.store_state_record_get(root_id.clone(), identity.clone(), view, vec![0])
            .await
            .unwrap(),
        Some(b"materialized".to_vec())
    );

    let reconnected = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let _user = reconnected.login_account("alice", "").await.unwrap();
    let conn = remote_conn(&reconnected);
    let view = conn
        .resolve_store_state(identity.clone(), request)
        .await
        .unwrap()
        .expect("published record set must resolve on a new connection");
    assert_eq!(
        conn.store_state_record_get(root_id, identity, view, vec![0])
            .await
            .unwrap(),
        Some(b"materialized".to_vec())
    );
}

/// Published record sets are immutable: republishing the same request keeps the
/// first bytes rather than overwriting them.
#[tokio::test]
async fn test_remote_store_state_publication_is_immutable() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let conn = remote_conn(&instance);
    let request = derived_request(&root_id, "entries");

    publish_remote_state(&conn, &identity, request.clone(), b"first".to_vec()).await;
    let view = publish_remote_state(&conn, &identity, request, b"second".to_vec()).await;
    assert_eq!(
        conn.store_state_record_get(root_id, identity, view, vec![0])
            .await
            .unwrap(),
        Some(b"first".to_vec())
    );
}

/// A request naming another user's scope is refused rather than served, and a
/// client-computed record set is not visible to a different session user.
#[tokio::test]
async fn test_remote_store_state_scope_is_bound_to_the_session_user() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (alice_instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let alice_conn = remote_conn(&alice_instance);
    let request = derived_request(&root_id, "entries");
    publish_remote_state(
        &alice_conn,
        &identity,
        request.clone(),
        b"alice-only".to_vec(),
    )
    .await;

    let foreign = StoreStateRequest {
        scope: eidetica::backend::CacheScope::Login("someone-else".to_string()),
        ..request.clone()
    };
    assert!(
        alice_conn
            .resolve_store_state(identity.clone(), foreign)
            .await
            .is_err(),
        "a request naming another user's scope must be refused"
    );

    // The client asked with the shared scope; the daemon narrowed it to the
    // session user, so nothing was published into the daemon's own shared cached state.
    assert!(
        server
            .backend()
            .local_engine()
            .expect("test server is always Local")
            .resolve_store_state(&request)
            .await
            .unwrap()
            .is_none(),
        "a client publication must not land in the daemon's shared cached state"
    );
    assert!(
        alice_conn
            .resolve_store_state(identity, request)
            .await
            .unwrap()
            .is_some(),
        "the publishing session must still resolve its own record set"
    );
}

/// The daemon's own shared materializations stay readable by an authorized
/// user: a user-scope miss falls back to shared cached state.
#[tokio::test]
async fn test_remote_store_state_shared_fallback_for_daemon_materialized_state() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let request = derived_request(&root_id, "shared-fallback-store");

    // Seed the shared scope directly on the daemon's backend, as the daemon's
    // own materialization of an unencrypted store would.
    let backend = server
        .backend()
        .local_engine()
        .expect("test server is always Local");
    let token = backend
        .begin_store_state_staging(request.clone())
        .await
        .unwrap();
    backend
        .stage_store_state_records(
            &token,
            BTreeMap::from([(vec![0], Some(b"daemon-computed".to_vec()))]),
        )
        .await
        .unwrap();
    backend.publish_store_state(token).await.unwrap();

    let conn = remote_conn(&instance);
    let view = conn
        .resolve_store_state(identity.clone(), request)
        .await
        .unwrap()
        .expect("user-scope miss must fall back to the daemon's shared cached state");
    assert_eq!(
        conn.store_state_record_get(root_id, identity, view, vec![0])
            .await
            .unwrap(),
        Some(b"daemon-computed".to_vec())
    );
}

/// The daemon is byte-blind: ciphertext records round-trip verbatim.
#[tokio::test]
async fn test_remote_store_state_stores_ciphertext_verbatim() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let conn = remote_conn(&instance);
    let ciphertext = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x42, 0x42, 0x42];

    let view = publish_remote_state(
        &conn,
        &identity,
        derived_request(&root_id, "encrypted-store"),
        ciphertext.clone(),
    )
    .await;
    assert_eq!(
        conn.store_state_record_get(root_id, identity, view, vec![0])
            .await
            .unwrap(),
        Some(ciphertext)
    );
}

/// An idle private-build capability is reclaimed: the build it was staging is
/// aborted, so the token stops working and nothing was published.
#[tokio::test]
async fn test_remote_store_state_idle_staging_token_expires() {
    let (socket_path, _tx, server, _dir) =
        start_test_server_with_token_ttls(Duration::from_millis(50), Duration::from_millis(50))
            .await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let conn = remote_conn(&instance);
    let request = derived_request(&root_id, "expiring");

    let token = conn
        .begin_store_state_staging(identity.clone(), request.clone())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    assert!(
        conn.publish_store_state(root_id, identity.clone(), token)
            .await
            .is_err(),
        "an expired staging token must not publish"
    );
    assert!(
        conn.resolve_store_state(identity, request)
            .await
            .unwrap()
            .is_none(),
        "an expired build must leave no ready record set behind"
    );
}

/// A short published-view lifetime must not expire an unpublished build.
#[tokio::test]
async fn test_remote_store_state_staging_outlives_published_view_ttl() {
    let (socket_path, _tx, server, _dir) =
        start_test_server_with_token_ttls(Duration::from_secs(5 * 60), Duration::from_millis(50))
            .await;
    let (instance, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let conn = remote_conn(&instance);
    let request = derived_request(&root_id, "slow-staging");
    let token = conn
        .begin_store_state_staging(identity.clone(), request)
        .await
        .unwrap();
    conn.stage_store_state_records(
        root_id.clone(),
        identity.clone(),
        token.clone(),
        0,
        BTreeMap::from([(vec![0], Some(b"staged".to_vec()))]),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let view = conn
        .publish_store_state(root_id.clone(), identity.clone(), token)
        .await
        .expect("staging must survive the published-view lifetime");
    tokio::time::sleep(Duration::from_millis(120)).await;
    let error = conn
        .store_state_record_get(root_id, identity, view, vec![0])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        eidetica::Error::Backend(error)
            if matches!(*error, eidetica::backend::BackendError::InvalidStoreStateView)
    ));
}

// Exercise a real socket even in the SQLite CI lane. The in-memory server exposes
// operation counts, so a history walk fails here without a wall-clock threshold.
#[tokio::test]
async fn native_capture_and_warm_read_have_bounded_service_work() -> eidetica::Result<()> {
    let (socket, _shutdown, server, _dir) = start_test_server().await;
    let mut owner = server.login_account("admin", "").await?;
    let key = owner.get_default_key()?;
    let db = owner.create_database(Doc::new(), &key).await?;
    let engine = server.backend().local_engine().unwrap();
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    for depth in [0, 8, 128] {
        for i in 0..depth {
            let tx = db.new_transaction().await?;
            tx.get_store::<DocStore>("noise")
                .await?
                .set("counter", i.to_string())
                .await?;
            tx.commit().await?;
        }
        let client = Instance::connect(format!("unix://{}", socket.display())).await?;
        let conn = remote_conn(&client);
        let counts = || {
            let (loads, walks) = memory.main_history_read_counts();
            [
                conn.requests_sent(),
                loads,
                walks,
                memory.store_history_read_count(),
            ]
        };
        let before = counts();
        let user = client.login_account("admin", "").await?;
        let remote = user.open_database(db.root_id()).await?;
        let tx = remote.new_transaction().await?;
        let row = ServiceTodo {
            title: depth.to_string(),
            done: false,
        };
        tx.get_store::<Table<ServiceTodo>>("rows")
            .await?
            .set("a", row.clone())
            .await?;
        tx.commit().await?;
        let written = counts();
        let read = || async {
            remote
                .get_store_viewer::<Table<ServiceTodo>>("rows")
                .await?
                .get("a")
                .await
        };
        assert_eq!(read().await?, row);
        let warm = counts();
        assert_eq!(read().await?, row);
        let after = counts();
        // The initial write registers the Store; compare only like-for-like updates.
        if depth == 0 {
            continue;
        }
        let work: [[usize; 4]; 2] = [(before, written), (warm, after)]
            .map(|(start, end)| std::array::from_fn(|i| end[i] - start[i]));
        eprintln!("added {depth} entries, [RPCs, loads, walks, Store reads] write/read: {work:?}");
        // InMemory currently walks the main tree on commit. Guard the wire
        // cost of capture independently of that server-side linear work.
        let [[write_rpcs, _, _, _], [read_rpcs, loads, walks, history]] = work;
        // The measured span includes open_database's one native account-state
        // read to resolve current signer mappings, on top of the existing budget.
        assert!((1..=32 + 1).contains(&write_rpcs), "{work:?}");
        assert!((1..=8).contains(&read_rpcs), "{work:?}");
        assert!(loads <= 20, "{work:?}");
        assert_eq!((walks, history), (0, 0));
    }
    Ok(())
}

/// A historical `Table` read over the service publishes an addressable row
/// record set rather than falling back to a whole-`Doc` response.
#[tokio::test]
async fn test_historical_table_service_reads_use_row_record_set() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;

    let mut server_user = server.login_account("alice", "").await.unwrap();
    let key = server_user.get_default_key().unwrap();
    let database = server_user.create_database(Doc::new(), &key).await.unwrap();
    let root_id = database.root_id().clone();
    database
        .with_transaction(|transaction| async move {
            let table = transaction.get_store::<Table<ServiceTodo>>("rows").await?;
            table
                .set(
                    "a",
                    ServiceTodo {
                        title: "first".into(),
                        done: false,
                    },
                )
                .await?;
            table
                .set(
                    "b",
                    ServiceTodo {
                        title: "second".into(),
                        done: true,
                    },
                )
                .await
        })
        .await
        .unwrap();

    let engine = server.backend().local_engine().unwrap();
    let memory = engine
        .as_any()
        .downcast_ref::<InMemory>()
        .expect("test server is always InMemory");
    assert_eq!(memory.store_state_record_count(&root_id, "rows"), 0);

    let client = login_client(&socket_path, "alice").await;
    let identity = eidetica::Database::find_sigkeys(&server, &root_id, &key)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .0;
    let remote = eidetica::Database::open_remote(&client, remote_conn(&client), &root_id, identity)
        .await
        .unwrap();
    let table = remote
        .get_store_viewer::<Table<ServiceTodo>>("rows")
        .await
        .unwrap();
    assert_eq!(
        memory.store_state_record_count(&root_id, "rows"),
        0,
        "loading a remote Table must not materialize any row"
    );
    assert_eq!(table.get("a").await.unwrap().title, "first");
    assert_eq!(
        memory.store_state_record_count(&root_id, "rows"),
        2,
        "the service read must publish the row record set, not a whole Doc"
    );
    let first = table.scan_page(None, 1).await.unwrap();
    let second = table.scan_page(first.next.as_ref(), 1).await.unwrap();
    assert_eq!(first.rows[0].0, "a");
    assert_eq!(second.rows[0].0, "b");
    assert!(second.next.is_none());
}

/// A warm encrypted `Table` point read stays on the service's point-record
/// path: it neither scans the published row set nor reconstructs Store history.
#[tokio::test]
async fn test_warm_encrypted_table_service_point_read_is_lazy() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;

    let mut server_user = server.login_account("alice", "").await.unwrap();
    let key = server_user.get_default_key().unwrap();
    let database = server_user.create_database(Doc::new(), &key).await.unwrap();
    let root_id = database.root_id().clone();
    database
        .with_transaction(|transaction| async move {
            let mut encrypted = transaction
                .get_store::<PasswordStore<Table<ServiceTodo>>>("encrypted_rows")
                .await?;
            encrypted.initialize("pass", Doc::new()).await?;
            let table = encrypted.inner().await?;
            for key in ["a", "b", "c", "d"] {
                table
                    .set(
                        key,
                        ServiceTodo {
                            title: key.into(),
                            done: false,
                        },
                    )
                    .await?;
            }
            Ok(())
        })
        .await
        .unwrap();

    let identity = eidetica::Database::find_sigkeys(&server, &root_id, &key)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .0;
    let client = login_client(&socket_path, "alice").await;
    let connection = remote_conn(&client);
    let remote =
        eidetica::Database::open_remote(&client, connection.clone(), &root_id, identity.clone())
            .await
            .unwrap();

    // First use publishes the encrypted row projection into this session's
    // cache. A fresh transaction below proves the already-published path.
    let tx = remote.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<ServiceTodo>>>("encrypted_rows")
        .await
        .unwrap();
    encrypted.open("pass").unwrap();
    assert_eq!(
        encrypted
            .inner()
            .await
            .unwrap()
            .get("a")
            .await
            .unwrap()
            .title,
        "a"
    );

    let engine = server.backend().local_engine().unwrap();
    let memory = engine
        .as_any()
        .downcast_ref::<InMemory>()
        .expect("test server is always InMemory");
    assert_eq!(
        memory.store_state_record_count(&root_id, "encrypted_rows"),
        4
    );
    assert!(matches!(
        connection
            .get_store_state(root_id.clone(), identity, "encrypted_rows".into())
            .await,
        Err(eidetica::Error::State(
            eidetica::state::StateError::UnsupportedProjection
        ))
    ));
    let tx = remote.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<ServiceTodo>>>("encrypted_rows")
        .await
        .unwrap();
    encrypted.open("pass").unwrap();
    let table = encrypted.inner().await.unwrap();
    let before_records = memory.store_state_read_counts();
    let before_history = memory.store_history_read_count();
    assert_eq!(table.get("c").await.unwrap().title, "c");
    assert_eq!(
        memory.store_state_read_counts(),
        (before_records.0 + 3, before_records.1),
        "a warm point read fetches PasswordStore metadata and one table row without scanning"
    );
    assert_eq!(
        memory.store_history_read_count(),
        before_history,
        "a warm point read must not reconstruct Store history"
    );
}

/// A connected `Table` keeps reading after its published-view capability
/// expires: the stale cached view resolves transparently to a fresh view onto
/// the same published record set.
///
/// Regression net for the view/staging-token wire split: the daemon must
/// report a missing or expired published view as `InvalidStoreStateView` (not
/// `InvalidStoreStateStagingToken`) so the transaction drops its cached view
/// and re-resolves instead of surfacing the expiry to the caller.
#[tokio::test]
async fn test_connected_table_recovers_after_published_view_expiry() {
    let (socket_path, _tx, server, _dir) =
        start_test_server_with_token_ttls(Duration::from_secs(5 * 60), Duration::from_millis(50))
            .await;
    create_user_via_admin(&server, "alice").await;

    let mut server_user = server.login_account("alice", "").await.unwrap();
    let key = server_user.get_default_key().unwrap();
    let database = server_user.create_database(Doc::new(), &key).await.unwrap();
    let root_id = database.root_id().clone();
    database
        .with_transaction(|transaction| async move {
            let table = transaction.get_store::<Table<ServiceTodo>>("rows").await?;
            table
                .set(
                    "a",
                    ServiceTodo {
                        title: "first".into(),
                        done: false,
                    },
                )
                .await?;
            table
                .set(
                    "b",
                    ServiceTodo {
                        title: "second".into(),
                        done: true,
                    },
                )
                .await
        })
        .await
        .unwrap();

    let client = login_client(&socket_path, "alice").await;
    let identity = eidetica::Database::find_sigkeys(&server, &root_id, &key)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .0;
    let remote = eidetica::Database::open_remote(&client, remote_conn(&client), &root_id, identity)
        .await
        .unwrap();
    let table = remote
        .get_store_viewer::<Table<ServiceTodo>>("rows")
        .await
        .unwrap();
    assert_eq!(table.get("a").await.unwrap().title, "first");

    // The next request reclaims the idle capability while the client's cached
    // view still points at it.
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert_eq!(
        table.get("a").await.unwrap().title,
        "first",
        "a stale cached view must re-resolve instead of failing"
    );
    let page = table.scan_page(None, 2).await.unwrap();
    assert_eq!(page.rows.len(), 2);
    assert_eq!(page.rows[0].0, "a");
    assert_eq!(page.rows[1].0, "b");
}

/// A user's non-default, per-database key must be usable to open that database
/// over a service connection.
///
/// An `AccountSession` holds many keys, and `AccountSession::add_private_key` + `create_database`
/// is the ordinary way to give one database its own signing identity. The
/// resulting tree's `auth_settings` grant that per-database key and **not**
/// the user's default key, which is also the pubkey the connection logged in
/// with. Opening such a database from a connected instance must therefore
/// travel as the per-database identity end to end — including the root-entry
/// existence probe — or the daemon's per-tree gate denies a database the user
/// legitimately holds a key for.
#[tokio::test]
async fn test_open_database_with_non_login_per_database_key() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;

    // Server-side: give the database its own key, distinct from alice's
    // default (login) key, and create it under that key so the tree's auth
    // settings bind only the per-database key.
    let mut server_user = server.login_account("alice", "").await.unwrap();
    let login_key = server_user.get_default_key().unwrap();
    let per_db_key = server_user.add_private_key(Some("per-db")).await.unwrap();
    assert_ne!(
        per_db_key, login_key,
        "the per-database key must differ from the login key for this to be a real test"
    );

    let mut settings = eidetica::crdt::Doc::new();
    settings.set("name", "per_db_key_database");
    let embedded = server_user
        .create_database(settings, &per_db_key)
        .await
        .unwrap();
    let root_id = embedded.root_id().clone();

    // Commit two branches from the same snapshot so entry order is observable.
    let base = embedded.snapshot().await.unwrap();
    let mut branch_ids = Vec::new();
    for value in ["left", "right"] {
        let txn = embedded.new_transaction_at(&base).await.unwrap();
        txn.get_store::<DocStore>("data")
            .await
            .unwrap()
            .set("branch", value)
            .await
            .unwrap();
        branch_ids.push(txn.commit().await.unwrap());
    }
    let snapshot = embedded.snapshot().await.unwrap();
    assert_eq!(snapshot, eidetica::Snapshot::new(branch_ids));
    let mut expected = Vec::new();
    for id in snapshot.tips() {
        expected.push(embedded.get_entry(id).await.unwrap());
    }
    assert_eq!(embedded.get_tip_entries().await.unwrap(), expected);

    // Client: log in over the socket (session identity = the login key) and
    // open the database under the per-database key.
    let instance = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let user = instance.login_account("alice", "").await.unwrap();
    assert_eq!(
        user.get_default_key().unwrap(),
        login_key,
        "the connection's session identity is the login key"
    );
    assert_eq!(
        user.find_key(&root_id).unwrap(),
        Some(per_db_key.clone()),
        "the user tracks the database under its per-database key"
    );

    let denied = eidetica::Database::open(&instance, &root_id)
        .await
        .expect_err("plain open must not select the account's per-database key");
    assert!(
        matches!(&denied, eidetica::Error::Io(e) if e.to_string().starts_with("[auth::PermissionDenied]")),
        "expected session identity denial, got {denied:?}"
    );
    assert!(!instance.has_entry(&root_id).await);
    assert!(!instance.has_database(&root_id).await);

    let database = user
        .open_database_with_key(&root_id, &per_db_key)
        .await
        .expect("opening a database under the user's own per-database key must be permitted");

    assert_eq!(database.root_id(), &root_id);
    // The handle must be usable, not merely constructible: a read travels as
    // the per-database identity through the same gate.
    let name = database.get_name().await.unwrap();
    assert_eq!(name, "per_db_key_database");
    assert_eq!(database.snapshot().await.unwrap(), snapshot);
    for entry in &expected {
        let id = entry.id();
        assert_eq!(database.get_entry(&id).await.unwrap(), *entry);
        let result = instance.backend().get(&id).await;
        assert!(
            matches!(&result, Err(eidetica::Error::Io(e))
                if e.to_string().contains("[auth::PermissionDenied]")),
            "login identity must not read the tip: {result:?}"
        );
    }
    assert_eq!(
        database
            .get_tip_entries()
            .await
            .expect("tip hydration must use the per-database key"),
        expected
    );
    assert_eq!(database.get_entry(&root_id).await.unwrap().id(), root_id);
    assert!(!database.snapshot().await.unwrap().is_empty());

    // Replacing the transaction key does not replace the bound read identity.
    let database = database.with_key(user.get_signing_key(&login_key).unwrap());
    assert_eq!(database.get_entry(&root_id).await.unwrap().id(), root_id);
}

#[tokio::test]
async fn test_instance_boolean_lookups_hide_service_connection_failure() {
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (instance, root_id, _identity) = setup_db(&server, &socket_path, "alice").await;
    let database = eidetica::Database::open(&instance, &root_id).await.unwrap();

    assert!(instance.has_entry(&root_id).await);
    assert!(instance.has_database(&root_id).await);

    remote_conn(&instance).retire();

    assert!(!instance.has_entry(&root_id).await);
    assert!(!instance.has_database(&root_id).await);
    let entry_error = database.get_entry(&root_id).await.unwrap_err();
    let snapshot_error = database.snapshot().await.unwrap_err();
    for error in [entry_error, snapshot_error] {
        assert!(
            matches!(&error, eidetica::Error::Io(e) if e.kind() == std::io::ErrorKind::ConnectionAborted),
            "expected retired connection error, got {error:?}"
        );
    }
}

/// Negative control for `test_open_database_with_non_login_per_database_key`:
/// a key the user does not hold cannot be used to open the database.
#[tokio::test]
async fn test_open_database_with_unheld_key_is_rejected() {
    use eidetica::instance::backend::{Backend, RemoteBackend};

    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;
    create_user_via_admin(&server, "mallory").await;

    let mut alice_server = server.login_account("alice", "").await.unwrap();
    let alice_db_key = alice_server.add_private_key(Some("per-db")).await.unwrap();
    let mut settings = eidetica::crdt::Doc::new();
    settings.set("name", "alices_database");
    let database = alice_server
        .create_database(settings, &alice_db_key)
        .await
        .unwrap();
    let root_id = database.root_id().clone();
    assert_eq!(
        database
            .try_verified_store_snapshot("_settings")
            .await
            .unwrap(),
        Some(eidetica::Snapshot::from([root_id.clone()]))
    );

    let mallory_inst = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let mallory = mallory_inst.login_account("mallory", "").await.unwrap();

    let err = mallory
        .open_database_with_key(&root_id, &alice_db_key)
        .await
        .expect_err("a user must not open a database under a key they do not hold");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("key") || msg.contains("permission") || msg.contains("auth"),
        "expected a key/permission error, got: {err}",
    );
    let remote = RemoteBackend::new(remote_conn(&mallory_inst), None);
    let result = remote
        .try_verified_store_snapshot(&root_id, "_settings")
        .await;
    assert!(
        matches!(result, Err(eidetica::Error::Io(ref e))
            if e.to_string().contains("[auth::PermissionDenied]")),
        "{result:?}"
    );
}

#[tokio::test]
async fn remote_snapshot_at_preserves_missing_boundary_error() {
    use eidetica::Snapshot;
    use eidetica::entry::ID;
    use eidetica::instance::backend::{Backend, RemoteBackend};

    let (socket_path, _shutdown, server, _dir) = start_test_server().await;
    let (client, root_id, identity) = setup_db(&server, &socket_path, "alice").await;
    let remote = RemoteBackend::new(remote_conn(&client), Some(identity));

    let current = server.backend().snapshot(&root_id).await.unwrap();
    assert!(
        remote
            .store_snapshot_at(&root_id, "absent_store", &current)
            .await
            .unwrap()
            .is_empty(),
        "a complete boundary may legitimately have no entries in a store"
    );

    let unborn_root = ID::from_bytes(b"not-yet-persisted-root");
    assert!(
        remote
            .store_snapshot_at(&unborn_root, "absent_store", &Snapshot::EMPTY)
            .await
            .unwrap()
            .is_empty(),
        "genesis has an empty ancestry before its root is stored"
    );

    let missing = ID::from_bytes(b"unavailable-main-tree-ancestor");
    let error = remote
        .store_snapshot_at(&root_id, "absent_store", &Snapshot::from([missing]))
        .await
        .expect_err("an incomplete boundary cannot be reported as an empty store");
    assert!(error.is_not_found(), "{error}");
}

mod historical_signatures;

#[tokio::test]
async fn zero_budget_daemon_keeps_client_history_reads_available() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("cache.sock");
    let (server, _) = Instance::create_backend(
        Box::new(InMemory::new_with_cache_policy(
            eidetica::backend::DerivedCachePolicy {
                max_namespaces: 0,
                max_bytes: 0,
            },
        )),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let service = ServiceServer::bind(server.clone(), socket.clone())
        .await
        .unwrap();
    let (shutdown, rx) = watch::channel(());
    let task = tokio::spawn(service.run(rx));
    let (client, root, _) = setup_db(&server, &socket, "cache_reader").await;
    let user = client.login_account("cache_reader", "").await.unwrap();
    let database = user.open_database(&root).await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let doc = tx.get_store::<DocStore>("data").await.unwrap();
    doc.set("key", "history").await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        database
            .get_store_viewer::<DocStore>("data")
            .await
            .unwrap()
            .get_string("key")
            .await
            .unwrap(),
        "history"
    );
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// AccountSession's checked lookup uses the login-scoped native service path,
/// not replicated Store state or a default-filled client cache.
#[tokio::test]
async fn test_checked_tracking_lookup_service_read_scope_and_denial() {
    let (socket_path, _shutdown, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;
    let mut owner = server.login_account("alice", "").await.unwrap();
    let key = owner.get_default_key().unwrap();
    let selected = owner.create_database(Doc::new(), &key).await.unwrap();
    for _ in 0..8 {
        owner.create_database(Doc::new(), &key).await.unwrap();
    }
    let missing = eidetica::ID::from_bytes("not-tracked");
    let client = login_client(&socket_path, "alice").await;
    let user = client.login_account("alice", "").await.unwrap();
    assert!(
        user.tracked_database(selected.root_id())
            .await
            .unwrap()
            .is_some()
    );
    let snapshot = owner.account().database().snapshot().await.unwrap();
    let engine = server.backend().local_engine().unwrap();
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    let before = memory.store_state_read_counts();
    let history = memory.store_history_read_count();
    let row = user
        .tracked_database(selected.root_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.database_id, *selected.root_id());
    assert_eq!(user.tracked_database(&missing).await.unwrap(), None);
    let after = memory.store_state_read_counts();
    assert_eq!(
        after, before,
        "native lookup must not read replicated records"
    );
    let name = format!("account-state:{}", owner.login_id());
    let bytes = engine.local_account_record(&name).await.unwrap().unwrap();
    assert!(
        engine
            .compare_exchange_local_account_record(&name, Some(&bytes), b"invalid native state")
            .await
            .unwrap()
    );
    for id in [selected.root_id(), &missing] {
        assert!(
            user.tracked_database(id).await.is_err(),
            "native read failure is not absence"
        );
    }
    assert!(
        engine
            .compare_exchange_local_account_record(&name, Some(b"invalid native state"), &bytes)
            .await
            .unwrap()
    );
    assert_eq!(memory.store_history_read_count(), history);
    assert_eq!(
        owner.account().database().snapshot().await.unwrap(),
        snapshot
    );

    // Rebinding the connection cannot use a retained session to read a foreign
    // login's native state. Native login scope is separate from per-tree Auth;
    // live delegated target revocation is exercised by the test below.
    create_user_via_admin(&server, "bob").await;
    let _bob = client.login_account("bob", "").await.unwrap();
    let snapshot = owner.account().database().snapshot().await.unwrap();
    for id in [selected.root_id(), &missing] {
        let err = user
            .tracked_database(id)
            .await
            .expect_err("denial is not absence");
        // Existing service errors preserve auth failures as an IO error with
        // their module/kind prefix; this API does not redesign that contract.
        assert!(
            matches!(err, eidetica::Error::Io(ref e)
            if e.to_string().starts_with("[account::InsufficientPermissions]")),
            "{err:?}"
        );
    }
    assert_eq!(
        owner.account().database().snapshot().await.unwrap(),
        snapshot
    );
}

#[tokio::test]
async fn test_checked_tracking_lookup_service_connection_failure_is_not_absence() {
    let (socket_path, shutdown, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;
    let client = login_client(&socket_path, "alice").await;
    let mut user = client.login_account("alice", "").await.unwrap();
    let key = user.get_default_key().unwrap();
    let selected = user.create_database(Doc::new(), &key).await.unwrap();
    assert!(
        user.tracked_database(selected.root_id())
            .await
            .unwrap()
            .is_some()
    );
    let conn = remote_conn(&client);
    drop(shutdown);
    tokio::time::timeout(Duration::from_secs(2), conn.wait_closed_for_test())
        .await
        .unwrap();
    for id in [selected.root_id(), &eidetica::ID::from_bytes("not-tracked")] {
        let result = tokio::time::timeout(Duration::from_secs(2), user.tracked_database(id))
            .await
            .expect("closed connection must not hang");
        assert!(
            matches!(result, Err(eidetica::Error::Io(ref e))
            if e.kind() == std::io::ErrorKind::ConnectionAborted),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn live_delegation_service_rechecks_retained_session_identity() {
    use crate::auth::live_authority::live_delegation_pair;
    use eidetica::{
        Database,
        auth::types::{AuthKey, Permission, SigKey},
    };

    let (socket_path, _tx, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "live-member").await;
    let client = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();
    let user = client.login_account("live-member", "").await.unwrap();
    let member = user.get_default_key().unwrap();
    let (identity, target, sigkey) = live_delegation_pair(&server, &member).await;
    let txn = target.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("secret", "private target")
        .await
        .unwrap();
    let secret_entry = txn.commit().await.unwrap();
    let conn = remote_conn(&client);
    let retained = Database::open_remote(&client, conn.clone(), target.root_id(), sigkey.clone())
        .await
        .unwrap();
    assert!(!retained.snapshot().await.unwrap().is_empty());
    let retained_store = retained.get_store_viewer::<DocStore>("data").await.unwrap();
    assert_eq!(
        retained_store.try_get("secret").await.unwrap(),
        Some("private target".into())
    );
    assert_eq!(retained_store.try_get("absent").await.unwrap(), None);
    conn.db_get_entry(
        target.root_id().clone(),
        sigkey.clone(),
        secret_entry.clone(),
    )
    .await
    .unwrap();

    let txn = identity.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&member)
        .await
        .unwrap();
    txn.commit().await.unwrap();
    identity.verify().await.unwrap();
    assert!(
        retained.snapshot().await.is_err(),
        "a logged-in, identity-bound handle must lose access after accepted removal"
    );
    // Even a warmed optional reader must surface revocation, for present and
    // absent keys alike. The wire's existing auth-error mapping stays intact.
    for key in ["secret", "absent"] {
        for result in [
            retained_store.try_get(key).await,
            retained_store.try_get_path(key).await,
        ] {
            assert!(
                matches!(result, Err(eidetica::Error::Io(ref e))
                if e.to_string().contains("[auth::PermissionDenied]")),
                "{result:?}"
            );
        }
    }
    let old_claim_error = conn
        .db_get_entry(
            target.root_id().clone(),
            sigkey.clone(),
            secret_entry.clone(),
        )
        .await
        .unwrap_err();
    let outsider_error = conn
        .db_get_entry(
            target.root_id().clone(),
            SigKey::from_pubkey(&member),
            secret_entry,
        )
        .await
        .unwrap_err();
    assert_eq!(
        old_claim_error.to_string(),
        outsider_error.to_string(),
        "denial must not reveal which resolution sub-check failed"
    );

    // Public identity metadata remains readable, but cannot confer target membership.
    let public_identity = Database::open_remote(
        &client,
        conn.clone(),
        identity.root_id(),
        SigKey::from_pubkey(&member),
    )
    .await
    .unwrap();
    assert!(!public_identity.snapshot().await.unwrap().is_empty());
    let txn = target.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_auth_key(&member, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let direct = Database::open_remote(
        &client,
        conn,
        target.root_id(),
        SigKey::from_pubkey(&member),
    )
    .await
    .unwrap();
    assert!(!direct.snapshot().await.unwrap().is_empty());
    assert!(
        retained.snapshot().await.is_err(),
        "a direct grant does not repair the removed delegated path"
    );
}

#[tokio::test]
async fn test_signer_authentication_requires_fresh_proof_without_login_record() {
    let (socket_path, _tx, _server, _dir) = start_test_server().await;
    let (key, pubkey) = generate_keypair();
    let (wrong, _) = generate_keypair();
    let (mut reader, mut writer) = raw_handshake(&socket_path).await;
    write_frame(
        &mut writer,
        &ServiceRequest::SignerChallenge {
            pubkey: pubkey.clone(),
        },
    )
    .await
    .unwrap();
    let first = match read_response(&mut reader).await {
        ServiceResponse::SignerChallenge { challenge } => challenge,
        other => panic!("expected proof-only challenge, got {other:?}"),
    };
    assert_eq!(first.len(), 32);
    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginProve {
            signature: create_challenge_response(&first, &wrong),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_response(&mut reader).await,
        ServiceResponse::Error(_)
    ));
    // Failed proof consumes the challenge, even when retried with the right key.
    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginProve {
            signature: create_challenge_response(&first, &key),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_response(&mut reader).await,
        ServiceResponse::Error(_)
    ));
    write_frame(
        &mut writer,
        &ServiceRequest::SessionKeyChallenge {
            pubkey: pubkey.clone(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_response(&mut reader).await,
        ServiceResponse::Error(_)
    ));
    write_frame(&mut writer, &ServiceRequest::SignerChallenge { pubkey })
        .await
        .unwrap();
    let second = match read_response(&mut reader).await {
        ServiceResponse::SignerChallenge { challenge } => challenge,
        other => panic!("expected proof-only challenge, got {other:?}"),
    };
    assert_ne!(first, second);
    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginProve {
            signature: create_challenge_response(&second, &key),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_response(&mut reader).await,
        ServiceResponse::TrustedLoginOk
    ));
}

#[tokio::test]
async fn test_local_account_state_requires_exact_login_and_preserves_conflicts() {
    let (socket_path, _shutdown, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "local-alice").await;
    create_user_via_admin(&server, "local-bob").await;
    let alice = server.login_account("local-alice", "").await.unwrap();
    let bob = server.login_account("local-bob", "").await.unwrap();
    let native = server.backend().local_engine().unwrap();
    let alice_name = format!("account-state:{}", alice.login_id());
    let bob_name = format!("account-state:{}", bob.login_id());
    let alice_bytes = native
        .local_account_record(&alice_name)
        .await
        .unwrap()
        .unwrap();
    let bob_bytes = native
        .local_account_record(&bob_name)
        .await
        .unwrap()
        .unwrap();
    let (mut reader, mut writer) = raw_handshake(&socket_path).await;
    write_frame(
        &mut writer,
        &ServiceRequest::LocalAccountState {
            login_id: alice.login_id().to_owned(),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(read_response(&mut reader).await, ServiceResponse::Error(_)),
        "pre-auth read succeeded"
    );
    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginAccount {
            username: "local-alice".to_owned(),
        },
    )
    .await
    .unwrap();
    let challenge = match read_response(&mut reader).await {
        ServiceResponse::TrustedLoginChallenge { challenge, .. } => challenge,
        other => panic!("expected challenge, got {other:?}"),
    };
    let signer = alice
        .get_signing_key(&alice.get_default_key().unwrap())
        .unwrap();
    write_frame(
        &mut writer,
        &ServiceRequest::TrustedLoginProve {
            signature: create_challenge_response(&challenge, &signer),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_response(&mut reader).await,
        ServiceResponse::TrustedLoginOk
    ));
    for request in [
        ServiceRequest::LocalAccountState {
            login_id: bob.login_id().to_owned(),
        },
        ServiceRequest::ExchangeLocalAccountState {
            login_id: bob.login_id().to_owned(),
            expected: Some(bob_bytes.clone()),
            value: alice_bytes.clone(),
        },
        ServiceRequest::ListLocalAccounts,
        ServiceRequest::RegisterLocalAccount {
            login_id: uuid::Uuid::new_v4().to_string(),
            account_info: Box::new(alice.account_info().unwrap().clone()),
        },
    ] {
        write_frame(&mut writer, &request).await.unwrap();
        assert!(
            matches!(read_response(&mut reader).await, ServiceResponse::Error(_)),
            "foreign state or admin operation succeeded"
        );
    }
    write_frame(
        &mut writer,
        &ServiceRequest::LocalAccountState {
            login_id: alice.login_id().to_owned(),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(read_response(&mut reader).await, ServiceResponse::LocalAccountState(Some(bytes)) if bytes == alice_bytes)
    );
    for (expected, exchanged) in [(Some(vec![0]), false), (Some(alice_bytes.clone()), true)] {
        write_frame(
            &mut writer,
            &ServiceRequest::ExchangeLocalAccountState {
                login_id: alice.login_id().to_owned(),
                expected,
                value: alice_bytes.clone(),
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(read_response(&mut reader).await, ServiceResponse::LocalAccountStateExchanged(actual) if actual == exchanged)
        );
    }
    assert_eq!(
        native.local_account_record(&bob_name).await.unwrap(),
        Some(bob_bytes)
    );
    assert_eq!(
        native.local_account_record(&alice_name).await.unwrap(),
        Some(alice_bytes)
    );
    for entry in native
        .get_tree(
            &native
                .get_instance_metadata()
                .await
                .unwrap()
                .unwrap()
                .users_db,
        )
        .await
        .unwrap()
    {
        assert!(!entry.in_subtree("users"));
        assert!(!entry.in_subtree("last_login"));
    }
}

#[tokio::test]
async fn creation_registration_failure_retains_committed_root() {
    use eidetica::service::error::ServiceError;
    use eidetica::{Database, Error, account::AccountSigner, auth::crypto::verify_entry_signature};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::net::UnixListener;

    let (socket, shutdown, owner, dir) = start_test_server().await;
    let proxy_path = dir.path().join("creation-proxy.sock");
    let listener = UnixListener::bind(&proxy_path).unwrap();
    let refuse = Arc::new(AtomicBool::new(false));
    let proxy_refuse = refuse.clone();
    // Forward real daemon traffic unchanged except for one explicit handshake
    // refusal. No successful possession proof or signed commit is fabricated.
    let proxy = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(30), async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut server = UnixStream::connect(socket).await.unwrap();
            let hello: Handshake = read_frame(&mut client).await.unwrap().unwrap();
            write_frame(&mut server, &hello).await.unwrap();
            let ack: HandshakeAck = read_frame(&mut server).await.unwrap().unwrap();
            write_frame(&mut client, &ack).await.unwrap();
            while let Some(request) = read_frame::<_, ServiceRequest>(&mut client).await.unwrap() {
                if matches!(request, ServiceRequest::SessionKeyChallenge { .. })
                    && proxy_refuse.swap(false, Ordering::SeqCst)
                {
                    let response =
                        ServerFrame::Response(Box::new(ServiceResponse::Error(ServiceError {
                            module: "io".into(),
                            kind: "Io".into(),
                            message: "fixture registration refusal".into(),
                        })));
                    write_frame(&mut client, &response).await.unwrap();
                    continue;
                }
                write_frame(&mut server, &request).await.unwrap();
                loop {
                    let frame: ServerFrame = read_frame(&mut server).await.unwrap().unwrap();
                    write_frame(&mut client, &frame).await.unwrap();
                    if matches!(frame, ServerFrame::Response(_)) {
                        break;
                    }
                }
            }
        })
        .await
        .unwrap();
    });
    let client = Instance::connect(format!("unix://{}", proxy_path.display()))
        .await
        .unwrap();
    let mut user = client.login_account("admin", "").await.unwrap();
    let key = user.add_private_key(Some("creation-repair")).await.unwrap();
    let signer = user.get_signing_key(&key).unwrap().clone();
    let engine = owner.backend().local_engine().unwrap();

    // Both public entry points preserve the inner constructor's root context.
    for via_account in [false, true] {
        let before = engine.all_roots().await.unwrap();
        refuse.store(true, Ordering::SeqCst);
        // Use a fresh key per creation so registration cannot hit the client cache.
        let signing_key = if via_account {
            let key = user.add_private_key(None).await.unwrap();
            user.get_signing_key(&key).unwrap().clone()
        } else {
            signer.clone()
        };
        let pubkey = signing_key.public_key();
        let result = if via_account {
            user.create_database(Doc::new(), &pubkey).await
        } else {
            Database::create(&client, signing_key.clone(), Doc::new()).await
        };
        let error = result.unwrap_err();
        assert!(
            !refuse.load(Ordering::SeqCst),
            "registration fault was not reached"
        );
        let id = error
            .created_database_id()
            .expect("committed repair ID")
            .clone();
        let Error::DatabaseCreation { source, .. } = error else {
            unreachable!()
        };
        assert!(matches!(*source, Error::Io(_)));
        assert!(source.to_string().contains("fixture registration refusal"));
        let created: Vec<_> = engine
            .all_roots()
            .await
            .unwrap()
            .into_iter()
            .filter(|root| !before.contains(root))
            .collect();
        assert_eq!(created, vec![id.clone()]);
        verify_entry_signature(&owner.backend().get(&id).await.unwrap(), &pubkey).unwrap();
        assert!(user.tracked_database(&id).await.unwrap().is_none());
        // Login authority alone is not authority over the new root.
        assert!(Database::open(&client, &id).await.is_err());
        let reopened = AccountSigner::new(id.clone(), signing_key)
            .open_database(&client, &id)
            .await
            .unwrap();
        assert_eq!(reopened.root_id(), &id);
        reopened
            .new_transaction()
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert_eq!(engine.all_roots().await.unwrap().len(), before.len() + 1);
    }
    // Explicitly end the proxy task; RemoteConnection's reader retains its socket.
    proxy.abort();
    assert!(proxy.await.unwrap_err().is_cancelled());
    shutdown.send(()).unwrap();
}

/// A disconnected service must not enable settings/default fallback.
#[tokio::test]
async fn test_docstore_optional_service_connection_failure() {
    let (socket_path, shutdown, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "alice").await;
    let client = login_client(&socket_path, "alice").await;
    let mut user = client.login_account("alice", "").await.unwrap();
    let key = user.get_default_key().unwrap();
    let database = user.create_database(Doc::new(), &key).await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("key", "value")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let viewer = database.get_store_viewer::<DocStore>("data").await.unwrap();
    assert_eq!(viewer.try_get("key").await.unwrap(), Some("value".into()));
    assert_eq!(viewer.try_get("absent").await.unwrap(), None);
    let conn = remote_conn(&client);
    drop(shutdown);
    tokio::time::timeout(Duration::from_secs(2), conn.wait_closed_for_test())
        .await
        .unwrap();
    for key in ["key", "absent"] {
        for result in [viewer.try_get(key).await, viewer.try_get_path(key).await] {
            assert!(
                matches!(result, Err(eidetica::Error::Io(ref e))
                if e.kind() == std::io::ErrorKind::ConnectionAborted),
                "{result:?}"
            );
        }
    }
}

/// A valid session/signature does not authorize malformed Store edges. The
/// daemon retains submitted bytes but owns their acceptance decision.
#[tokio::test]
async fn test_submit_signed_entry_validates_store_membership_and_height() {
    let (socket_path, _shutdown, server, _dir) = start_test_server().await;
    let (client, root, identity) = setup_db(&server, &socket_path, "store-writer").await;
    let user = server.login_account("store-writer", "").await.unwrap();
    let signing_key = user
        .get_signing_key(&user.get_default_key().unwrap())
        .unwrap();
    let db = eidetica::Database::open(&server, &root)
        .await
        .unwrap()
        .with_key(signing_key.clone());
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("k", "v")
        .await
        .unwrap();
    let parent_id = tx.commit().await.unwrap();
    let parent = db.get_entry(&parent_id).await.unwrap();
    for (parents, height, expected) in [
        (vec![], None, VerificationStatus::Verified),
        (
            vec![parent_id.clone()],
            Some(parent.subtree_height("data").unwrap()),
            VerificationStatus::Failed,
        ),
        (
            vec![parent_id.clone()],
            Some(100),
            VerificationStatus::Verified,
        ),
    ] {
        let entry = Entry::builder(root.clone())
            .set_parents(vec![parent_id.clone()])
            .set_height(parent.height() + 1)
            .set_metadata(parent.metadata().unwrap().to_vec())
            .set_subtree_parents("data", parents)
            .set_subtree_height("data", height)
            .set_subtree_data("data", b"{}")
            .build()
            .unwrap()
            .with_auth(|auth| auth.key = identity.clone())
            .sign(&signing_key)
            .unwrap();
        let id = entry.id();
        let submit = remote_conn(&client)
            .submit_signed_entry(root.clone(), identity.clone(), entry.clone())
            .await;
        if expected == VerificationStatus::Verified {
            submit.unwrap();
        } else {
            let error = submit.expect_err("an invalid Store edge must fail the submit");
            assert!(matches!(error, eidetica::Error::Transaction(error)
                if matches!(*error, eidetica::transaction::TransactionError::EntryValidationFailed)));
        }
        assert_eq!(
            server.backend().get_verification_status(&id).await.unwrap(),
            expected
        );
        assert_eq!(server.backend().get(&id).await.unwrap(), entry);
        assert_eq!(
            db.snapshot().await.unwrap().contains(&id),
            expected == VerificationStatus::Verified
        );
    }
}

/// The real SubmitSignedEntry and remote read paths preserve the Store fork
/// even when its two tips are a main ancestor and descendant.
#[tokio::test]
async fn test_service_store_main_descendant_keeps_unconsumed_tip() {
    use eidetica::{Database, Snapshot};

    let (socket, _shutdown, server, _dir) = start_test_server().await;
    let (client, root, identity) = setup_db(&server, &socket, "branch-writer").await;
    let user = server.login_account("branch-writer", "").await.unwrap();
    let key = user
        .get_signing_key(&user.get_default_key().unwrap())
        .unwrap();
    let db = Database::open(&server, &root)
        .await
        .unwrap()
        .with_key(key.clone());
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("a", "a")
        .await
        .unwrap();
    let a = tx.commit().await.unwrap();
    let first = db.get_entry(&a).await.unwrap();
    let conn = remote_conn(&client);
    let mut main_parent = a.clone();
    let mut tips = Vec::new();
    for (offset, name) in [(1, "b"), (2, "c")] {
        let mut data = Doc::new();
        data.set(name, name);
        let entry = Entry::builder(root.clone())
            .set_parents(vec![main_parent])
            .set_height(first.height() + offset)
            .set_metadata(first.metadata().unwrap().to_vec())
            .set_subtree_parents("data", vec![a.clone()])
            .set_subtree_data("data", serde_json::to_vec(&data).unwrap())
            .build()
            .unwrap()
            .with_auth(|auth| auth.key = identity.clone())
            .sign(&key)
            .unwrap();
        let id = entry.id();
        conn.submit_signed_entry(root.clone(), identity.clone(), entry)
            .await
            .unwrap();
        assert_eq!(
            server.backend().get_verification_status(&id).await.unwrap(),
            VerificationStatus::Verified
        );
        main_parent = id.clone();
        tips.push(id);
    }
    let remote = Database::open_remote(&client, conn.clone(), &root, identity.clone())
        .await
        .unwrap();
    assert_eq!(
        remote.snapshot().await.unwrap(),
        Snapshot::from([main_parent.clone()])
    );
    assert_eq!(
        conn.store_snapshot_at(
            root.clone(),
            identity.clone(),
            "data".into(),
            vec![main_parent]
        )
        .await
        .unwrap(),
        Snapshot::from(tips.clone())
    );
    let context = conn
        .begin_transaction(
            root.clone(),
            identity.clone(),
            vec!["data".into()],
            ReadScope::Verified,
        )
        .await
        .unwrap();
    assert_eq!(
        Snapshot::from(
            context.subtree_parents["data"]
                .iter()
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>()
        ),
        Snapshot::from(tips)
    );
    for _ in 0..2 {
        let view = remote.get_store_viewer::<DocStore>("data").await.unwrap();
        for name in ["a", "b", "c"] {
            assert_eq!(
                view.get(name).await.unwrap(),
                eidetica::crdt::doc::Value::Text(name.into())
            );
        }
    }
}

// === Content-addressed blob storage over the service wire ===

#[tokio::test]
async fn test_blob_round_trip_over_service() {
    // put_blob on a remote (daemon-backed) instance submits over the wire;
    // get_blob fetches it back. Routing through the backend seam makes the
    // blob API work transparently on a connected instance.
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (client, _root, _identity) = setup_db(&server, &socket_path, "blobuser").await;

    let data = b"blob bytes over the wire".to_vec();
    let cid = client.put_blob(data.clone()).await.unwrap();

    let got = client.get_blob(&cid).await.unwrap();
    assert_eq!(got.as_deref(), Some(data.as_slice()));

    // The store is global/unscoped: the daemon holds it under the same CID.
    let server_side = server.get_blob_local(&cid).await.unwrap();
    assert_eq!(server_side.as_deref(), Some(data.as_slice()));

    // Known-CID reads also work for bytes put directly on the daemon.
    let local_data = b"stored on the daemon first".to_vec();
    let local_cid = server.put_blob(local_data.clone()).await.unwrap();
    assert_eq!(
        client.get_blob(&local_cid).await.unwrap().as_deref(),
        Some(local_data.as_slice())
    );
    crate::instance::blob_storage::assert_blob_ref_recency(
        &client,
        &server,
        &local_cid,
        &local_data,
    )
    .await;
}

#[tokio::test]
async fn test_blob_ops_require_authentication() {
    // Blob ops are gated by an authenticated connection (no per-tree gate, but
    // not anonymous). An un-logged-in connection is rejected.
    let (socket_path, _tx, _server, _dir) = start_test_server().await;
    let client = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();

    let put_err = client
        .put_blob(b"x".to_vec())
        .await
        .expect_err("unauthenticated put_blob must be rejected");
    assert!(
        put_err
            .to_string()
            .contains("requires an authenticated connection"),
        "expected an auth error, got: {put_err}"
    );

    let missing = eidetica::entry::ID::from_bytes(b"x");
    let get_err = client
        .get_blob(&missing)
        .await
        .expect_err("unauthenticated get_blob must be rejected");
    assert!(
        get_err
            .to_string()
            .contains("requires an authenticated connection"),
        "expected an auth error, got: {get_err}"
    );
    let reference = eidetica::BlobRef::new(missing.clone(), 1);
    let ref_err = client.get_blob_ref(&reference).await.unwrap_err();
    assert!(
        ref_err
            .to_string()
            .contains("requires an authenticated connection")
    );
    let range_err = client.get_blob_range(&missing, 0..1).await.unwrap_err();
    assert!(
        range_err
            .to_string()
            .contains("requires an authenticated connection")
    );
}

#[tokio::test]
async fn test_blob_range_over_service() {
    // A connected client gets a true windowed read: the daemon serves only the
    // requested range (`GetBlobRange`), never the whole blob, and the bytes
    // match what an embedded instance reads from its own engine.
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (client, _root, _identity) = setup_db(&server, &socket_path, "blobuser").await;

    // Larger than the inline threshold so the range is a genuine window.
    let data: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let cid = client.put_blob(data.clone()).await.unwrap();

    let range = 10_000u64..25_000u64;
    let got = client.get_blob_range(&cid, range.clone()).await.unwrap();
    assert_eq!(
        got.as_deref(),
        Some(&data[range.start as usize..range.end as usize]),
        "client range read must equal the blob slice"
    );

    // Parity: the embedded (server-side) instance reads the identical window.
    let server_side = server.get_blob_range(&cid, range).await.unwrap();
    assert_eq!(got, server_side, "remote range read must match embedded");

    // An over-long `end` clamps to the blob tail, same as a local read.
    let tail = client
        .get_blob_range(&cid, 39_000..1_000_000)
        .await
        .unwrap();
    assert_eq!(tail.as_deref(), Some(&data[39_000..]));

    // Missing blob → None (not an error).
    let missing = eidetica::entry::ID::from_bytes(b"never stored");
    assert!(
        client
            .get_blob_range(&missing, 0..10)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_blob_gc_requires_authentication() {
    // GC over the wire is gated by an authenticated connection, like
    // GetBlob/PutBlob.
    let (socket_path, _tx, _server, _dir) = start_test_server().await;
    let client = Instance::connect(format!("unix://{}", socket_path.display()))
        .await
        .unwrap();

    let gc_err = client
        .gc_blobs(eidetica::GcOptions {
            max_total_bytes: None,
            min_age_ms: 0,
        })
        .await
        .expect_err("unauthenticated gc_blobs must be rejected");
    assert!(
        gc_err
            .to_string()
            .contains("requires an authenticated connection"),
        "expected an auth error, got: {gc_err}"
    );
}

#[tokio::test]
async fn test_blob_too_large_for_one_frame_is_refused_not_hung() {
    // A stored blob under the size cap can still encode past one service frame
    // (JSON spends up to four bytes per blob byte). The daemon must refuse it
    // with an error instead of dropping the connection, and the blob stays
    // readable in windows.
    let (socket_path, _tx, server, _dir) = start_test_server().await;
    let (client, _root, _identity) = setup_db(&server, &socket_path, "blobuser").await;

    // All three-digit elements put the array exactly one encoded byte over
    // budget. Both this request and its response still fit the outer frame.
    let mut data = vec![200u8; 63 * 1024 * 1024 / 4];
    #[cfg(feature = "testing")]
    let sent_before = remote_conn(&client).requests_sent();
    let result = tokio::time::timeout(Duration::from_secs(30), client.put_blob(data.clone()))
        .await
        .expect("an oversized request must not hang the client");
    let err = result.unwrap_err();
    assert!(matches!(err, eidetica::Error::Io(e) if e.kind() == std::io::ErrorKind::InvalidData));
    #[cfg(feature = "testing")]
    assert_eq!(remote_conn(&client).requests_sent(), sent_before);
    let cid = eidetica::ID::from_bytes(&data);
    assert_eq!(server.get_blob(&cid).await.unwrap(), None);

    // A raw authenticated client bypasses SDK preflight, but not daemon admission.
    let (mut reader, mut writer) = raw_passwordless_login(&server, &socket_path, "blobuser").await;
    let response = tokio::time::timeout(Duration::from_secs(30), async {
        write_frame(
            &mut writer,
            &ServiceRequest::PutBlob {
                cid: cid.clone(),
                data: data.clone(),
            },
        )
        .await
        .expect("request fits the outer frame");
        read_response(&mut reader).await
    })
    .await
    .expect("daemon must answer an over-budget put");
    assert!(
        matches!(response, ServiceResponse::Error(e) if e.message.contains("JSON array budget"))
    );
    assert_eq!(server.get_blob(&cid).await.unwrap(), None);
    write_frame(&mut writer, &ServiceRequest::GetBlob { cid: cid.clone() })
        .await
        .unwrap();
    assert!(matches!(
        read_response(&mut reader).await,
        ServiceResponse::Blob(None)
    ));

    // The locally rejected request must not retire this authenticated socket.
    data[0] = 99; // Exactly at the JSON array budget.
    let fitting_cid = client.put_blob(data.clone()).await.unwrap();
    let engine = server.backend().engine();
    let old = 1;
    let accessed = async |cid: &eidetica::ID| {
        engine
            .all_blob_meta()
            .await
            .unwrap()
            .into_iter()
            .find(|meta| &meta.cid == cid)
            .unwrap()
            .last_accessed
    };
    assert!(
        accessed(&fitting_cid).await > old,
        "fitting put stamps recency"
    );
    engine.touch_blob_accessed(&fitting_cid, old).await.unwrap();
    assert_eq!(
        client.get_blob(&fitting_cid).await.unwrap().as_deref(),
        Some(data.as_slice())
    );
    assert!(
        accessed(&fitting_cid).await > old,
        "fitting whole read refreshes recency"
    );

    data[0] = 200;
    assert_eq!(server.put_blob(data.clone()).await.unwrap(), cid);
    engine.touch_blob_accessed(&cid, old).await.unwrap();
    assert!(client.put_blob(data.clone()).await.is_err());
    assert_eq!(
        accessed(&cid).await,
        old,
        "refused retry must not stamp recency"
    );

    let err = tokio::time::timeout(Duration::from_secs(30), client.get_blob(&cid))
        .await
        .expect("an oversized blob response must not hang the client")
        .expect_err("an oversized blob response must be refused");
    assert!(
        matches!(
            err,
            eidetica::Error::Backend(ref e)
                if matches!(**e, eidetica::backend::BackendError::BlobResponseTooLarge { .. })
        ),
        "expected BlobResponseTooLarge, got: {err}"
    );
    let after_whole_refusal = accessed(&cid).await;
    engine.touch_blob_accessed(&cid, old).await.unwrap();

    let reference = eidetica::BlobRef::new(cid.clone(), data.len() as u64);
    let err = tokio::time::timeout(Duration::from_secs(30), client.get_blob_ref(&reference))
        .await
        .expect("an oversized checked blob response must not hang the client")
        .expect_err("an oversized checked blob response must be refused");
    assert!(matches!(err, eidetica::Error::Backend(e)
        if matches!(*e, eidetica::backend::BackendError::BlobResponseTooLarge { .. })));
    let after_ref_refusal = accessed(&cid).await;
    engine.touch_blob_accessed(&cid, old).await.unwrap();

    let err = tokio::time::timeout(
        Duration::from_secs(30),
        client.get_blob_range(&cid, 0..u64::MAX),
    )
    .await
    .expect("an oversized range response must not hang the client")
    .expect_err("an oversized range response must be refused");
    assert!(
        matches!(
            err,
            eidetica::Error::Backend(ref e)
                if matches!(**e, eidetica::backend::BackendError::BlobResponseTooLarge { .. })
        ),
        "expected BlobResponseTooLarge, got: {err}"
    );
    let after_range_refusal = accessed(&cid).await;

    // The connection survives, and a window of the same blob is readable.
    engine.touch_blob_accessed(&cid, old).await.unwrap();
    let window = client
        .get_blob_range(&cid, 1_000..2_000)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(window, data[1_000..2_000]);
    assert!(
        accessed(&cid).await > old,
        "fitting range read refreshes recency"
    );

    assert_eq!(
        (after_whole_refusal, after_ref_refusal, after_range_refusal),
        (old, old, old),
        "refused responses (whole, reference, range) must not refresh recency"
    );
}

/// Both embedded and connected reads verify stored content, including a
/// windowed range whose persisted Bao outboard no longer matches the file.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_blob_corrupted_disk_refused_locally_and_over_service() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket_path = dir.path().join("test.sock");
    let backend = eidetica::backend::database::Sqlite::open(dir.path().join("test.db"))
        .await
        .unwrap();
    let (instance, _admin) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let (_tx, rx) = watch::channel(());
    let server = ServiceServer::bind(instance.clone(), socket_path.clone())
        .await
        .unwrap();
    tokio::spawn(server.run(rx));
    let (client, _root, _identity) = setup_db(&instance, &socket_path, "blobuser").await;

    let mut data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let cid = instance.put_blob(data.clone()).await.unwrap();
    // Prove a positive window before changing the file behind the backend.
    assert_eq!(
        client.get_blob_range(&cid, 40_000..40_123).await.unwrap(),
        Some(data[40_000..40_123].to_vec())
    );
    data[40_000] ^= 0xff;
    let file = crate::helpers::only_blob_file(&dir.path().join("test.db.blobs"));
    std::fs::write(file, &data).unwrap();

    for (reader, remote) in [(&instance, false), (&client, true)] {
        let err = reader
            .get_blob(&cid)
            .await
            .expect_err("corrupt whole read must fail");
        if remote {
            // The service's generic error envelope preserves module/kind in
            // the message for variants without typed client reconstruction.
            assert!(
                matches!(err, eidetica::Error::Io(ref io)
                    if io.to_string().starts_with("[backend::BlobHashMismatch]")),
                "{err:?}"
            );
        } else {
            assert!(
                matches!(err, eidetica::Error::Backend(ref b)
                if matches!(**b, eidetica::backend::BackendError::BlobHashMismatch { .. })),
                "{err:?}"
            );
        }
        let err = reader
            .get_blob_range(&cid, 40_000..40_123)
            .await
            .expect_err("corrupt window must fail");
        if remote {
            assert!(
                matches!(err, eidetica::Error::Io(ref io)
                    if io.to_string().starts_with("[backend::BlobStreamInvalid]")),
                "{err:?}"
            );
        } else {
            assert!(
                matches!(err, eidetica::Error::Backend(ref b)
                if matches!(**b, eidetica::backend::BackendError::BlobStreamInvalid { .. })),
                "{err:?}"
            );
        }
        // A different, intact window remains readable without whole-loading.
        assert_eq!(
            reader.get_blob_range(&cid, 70_000..70_123).await.unwrap(),
            Some(data[70_000..70_123].to_vec())
        );
    }
}

#[tokio::test]
async fn test_blob_gc_unowned_over_service() {
    let (socket, _tx, server, _dir) = start_test_server().await;
    let (client, _, _) = setup_db(&server, &socket, "blobuser").await;
    let cid = client.put_blob(b"cache bytes".to_vec()).await.unwrap();
    server.backend().clear_derived_store_state().await.unwrap();
    assert_eq!(
        client
            .gc_blobs(eidetica::GcOptions::default())
            .await
            .unwrap()
            .evicted_count,
        0
    );
    assert_eq!(
        client.get_blob(&cid).await.unwrap(),
        Some(b"cache bytes".to_vec())
    );
    let report = client
        .gc_blobs(eidetica::GcOptions {
            min_age_ms: 0,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(report.evicted_count, 1);
    assert_eq!(report.reclaimed_bytes, 11);
    assert!(client.get_blob(&cid).await.unwrap().is_none());
    assert!(server.get_blob(&cid).await.unwrap().is_none());
}
