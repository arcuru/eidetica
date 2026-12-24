//! Tests for the instance module.

use super::*;
use crate::{
    Error, NewAccount,
    account::{AccountSession, SyncSettings, local_state},
    backend::database::InMemory,
    crdt::Doc,
    store::DocStore,
};
use std::{path::Path, time::Duration};
use tokio::{sync::Notify, task::JoinHandle, time::timeout};

async fn save_in_memory_backend(instance: &Instance, path: &Path) -> Result<(), Error> {
    let backend = instance.require_local_engine().expect("local backend");
    let in_memory = backend
        .as_any()
        .downcast_ref::<InMemory>()
        .expect("Expected in-memory backend");
    in_memory.save_to_file(path)
}

async fn load_in_memory_backend(path: &Path) -> Result<InMemory, Error> {
    InMemory::load_from_file(path).await
}

/// List users via an admin AccountSession.
///
/// `Instance::list_accounts` was removed — listing users reads `_users` and is
/// an admin operation reached through [`AccountSession::admin`].
async fn list_accounts_via(admin: &AccountSession) -> Result<Vec<String>, Error> {
    admin.admin().await?.list_accounts().await
}

/// Convenience: create a fresh instance with `admin` (passwordless) as the
/// initial admin user. Mirrors the test-harness default and gives every test
/// a logged-in admin to play with.
async fn instance_with_admin() -> Result<(Instance, AccountSession), Error> {
    Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin")).await
}

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct SyncStartupPause {
    scanned: Notify,
    resume: Notify,
}

tokio::task_local! {
    static SYNC_STARTUP_PAUSE: Arc<SyncStartupPause>;
}

pub(super) async fn pause_sync_startup() {
    if let Ok(pause) = SYNC_STARTUP_PAUSE.try_with(Arc::clone) {
        pause.scanned.notify_one();
        pause.resume.notified().await;
    }
}

async fn paused_sync_startup(
    instance: &Instance,
) -> (Arc<SyncStartupPause>, JoinHandle<Result<()>>) {
    let instance = instance.clone();
    let pause = Arc::new(SyncStartupPause::default());
    let task = tokio::spawn(
        SYNC_STARTUP_PAUSE.scope(pause.clone(), async move { instance.enable_sync().await }),
    );
    timeout(STARTUP_TIMEOUT, pause.scanned.notified())
        .await
        .expect("initial scan did not reach the publication barrier");
    (pause, task)
}

#[tokio::test]
async fn concurrent_enable_sync_publishes_once_even_if_first_is_cancelled() -> Result<()> {
    for cancel in [false, true] {
        let (instance, _) = instance_with_admin().await?;
        let (pause, first) = paused_sync_startup(&instance).await;
        let root = instance
            .backend()
            .get_instance_metadata()
            .await?
            .unwrap()
            .sync_db
            .expect("initial settings tree was not persisted");
        assert!(instance.sync().is_none());
        assert!(
            instance
                .inner
                .global_write_callbacks
                .lock()
                .unwrap()
                .is_empty()
        );

        let second = instance.enable_sync();
        tokio::pin!(second);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(second.as_mut().poll(cx)))
                .await
                .is_pending(),
            "a competing enable completed before the initializer published"
        );
        if cancel {
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            assert!(instance.sync().is_none());
            assert!(
                instance
                    .inner
                    .global_write_callbacks
                    .lock()
                    .unwrap()
                    .is_empty()
            );
        } else {
            pause.resume.notify_one();
            timeout(STARTUP_TIMEOUT, first).await.unwrap().unwrap()?;
        }
        timeout(STARTUP_TIMEOUT, second).await.unwrap()?;

        let sync = instance.sync().expect("sync coordinator was not published");
        assert_eq!(sync.sync_tree_root_id(), &root);
        instance.enable_sync().await?;
        assert!(Arc::ptr_eq(&sync, &instance.sync().unwrap()));
        assert_eq!(
            instance.inner.global_write_callbacks.lock().unwrap().len(),
            1
        );
    }
    Ok(())
}

async fn instance_with_disabled_sync_target() -> Result<(Instance, AccountSession, ID)> {
    let (instance, mut admin) = instance_with_admin().await?;
    let key = admin.get_default_key()?;
    let target = admin.create_database(Doc::new(), &key).await?;
    Ok((instance, admin, target.root_id().clone()))
}

async fn assert_sync_startup_observes_edit(
    instance: &Instance,
    login_id: &str,
    target: &ID,
    edit: impl Future<Output = Result<()>>,
) -> Result<()> {
    let (pause, startup) = paused_sync_startup(instance).await;
    let target_key = target.to_string();
    let cas_committed = async {
        loop {
            let state = local_state::read(instance, login_id).await?;
            if state.databases[&target_key].sync_settings.sync_enabled {
                return Ok::<_, Error>(());
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::pin!(edit);
    tokio::select! {
        result = &mut edit => panic!("preference edit returned before startup published: {result:?}"),
        result = timeout(STARTUP_TIMEOUT, cas_committed) => result.expect("native CAS did not commit")?,
    }
    assert!(instance.sync().is_none());
    pause.resume.notify_one();
    timeout(STARTUP_TIMEOUT, startup).await.unwrap().unwrap()?;
    timeout(STARTUP_TIMEOUT, edit).await.unwrap()?;

    // Native persistence alone is not enough: the finished startup must have
    // the new preference in the projection consumed by the sync engine.
    let sync = instance.sync().unwrap();
    let policy: String = sync
        .sync_tree()
        .get_store_viewer::<DocStore>("database_users")
        .await?
        .get_path_as(crate::path!(&target_key, "combined_settings"))
        .await?;
    let policy: SyncSettings = serde_json::from_str(&policy).unwrap();
    assert!(policy.sync_enabled);
    assert_eq!(policy.interval_seconds, Some(90));
    Ok(())
}

#[tokio::test]
async fn embedded_preference_edit_after_initial_scan_reaches_sync() -> Result<()> {
    let (instance, mut admin, target) = instance_with_disabled_sync_target().await?;
    let login_id = admin.login_id().to_owned();
    let edit = admin.set_sync_preferences(&target, true, true, Some(90));
    assert_sync_startup_observes_edit(&instance, &login_id, &target, edit).await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
#[cfg_attr(miri, ignore)] // Unix sockets
async fn service_preference_edit_after_initial_scan_reaches_sync() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let (instance, _, target) = instance_with_disabled_sync_target().await?;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("sync-startup.sock");
    let service = crate::service::ServiceServer::bind(instance.clone(), &socket).await?;
    let (shutdown, wait) = tokio::sync::watch::channel(());
    let service_task = tokio::spawn(service.run(wait));

    let client = Instance::connect_unix_socket(socket, Arc::new(crate::SystemClock)).await?;
    client.enable_sync().await?;
    assert!(client.sync().is_none());
    let mut admin = client.login_account("admin", "").await?;
    let login_id = admin.login_id().to_owned();
    let edit = admin.set_sync_preferences(&target, true, true, Some(90));
    assert_sync_startup_observes_edit(&instance, &login_id, &target, edit).await?;

    let _ = shutdown.send(());
    service_task.await.unwrap()?;
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Argon2 password hashing is extremely slow under Miri
async fn test_create_user() -> Result<(), Error> {
    let (instance, admin) = instance_with_admin().await?;

    // Admin creates a password-protected user via the admin path.
    let alice_uuid = admin
        .admin()
        .await?
        .create_account(NewAccount::with_password("alice", "password123"))
        .await?;
    assert!(!alice_uuid.is_empty());

    // Verify both users appear in list.
    let users = list_accounts_via(&admin).await?;
    assert_eq!(users.len(), 2, "Should have 2 users (admin + alice)");
    assert!(users.contains(&"admin".to_string()), "Admin should exist");
    assert!(users.contains(&"alice".to_string()), "Alice should exist");

    // Confirm alice can log in with her password.
    let alice_reloaded = instance.login_account("alice", "password123").await?;
    assert_eq!(alice_reloaded.username(), "alice");
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Argon2 password hashing is extremely slow under Miri
async fn test_login_user() -> Result<(), Error> {
    // Bootstrap alice as the initial admin with a password.
    let (instance, _alice) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::with_password("alice", "password123"),
    )
    .await?;

    // Correct password should work.
    let user = instance.login_account("alice", "password123").await?;
    assert_eq!(user.username(), "alice");

    // Invalid password should fail.
    let result = instance.login_account("alice", "wrong_password").await;
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn test_new_database() {
    // Bootstrap "test" as the initial user.
    let (_instance, mut user) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("test"))
            .await
            .expect("Failed to create test instance");

    let key_id = user.add_private_key(None).await.unwrap();

    let mut settings = Doc::new();
    settings.set("name", "test_db");
    let database = user.create_database(settings, &key_id).await.unwrap();
    assert_eq!(database.get_name().await.unwrap(), "test_db");
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
#[cfg_attr(miri, ignore)] // Unix sockets
async fn test_service_commit_uses_signing_client_clock() -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    use crate::{FixedClock, service::ServiceServer};

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("timestamp.sock");
    let server_clock = Arc::new(FixedClock::new(8_000));
    let _server_hold = server_clock.hold();
    let (server, _) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        server_clock.clone(),
        NewAccount::passwordless("admin"),
    )
    .await?;
    let daemon = ServiceServer::bind(server.clone(), socket.clone()).await?;
    let (shutdown, wait) = tokio::sync::watch::channel(());
    let server_task = tokio::spawn(daemon.run(wait));

    let clock = Arc::new(FixedClock::new(2_000));
    let _hold = clock.hold();
    let client = Instance::connect_unix_socket(socket, clock.clone()).await?;
    let mut account = client.login_account("admin", "").await?;
    let (db, _) = account.new_database().build().await?;
    let tx = db.new_transaction().await?;
    tx.get_settings()?.set_entry_timestamps(true).await?;
    tx.get_store::<crate::store::DocStore>("content")
        .await?
        .set("message", "hello")
        .await?;
    let id = tx.commit().await?;
    let entry = db.get_entry(&id).await?;
    assert_eq!(entry.committed_at_ms(), Some(2_000));
    assert_eq!(
        server.get(&id).await?.canonical_bytes()?,
        entry.canonical_bytes()?
    );
    assert_eq!(
        server
            .require_local_engine()?
            .get_verification_status(&id)
            .await?,
        crate::backend::VerificationStatus::Verified,
    );
    assert_eq!(
        db.try_verified_store_snapshot("content").await?,
        Some(crate::Snapshot::from([id]))
    );

    drop(client);
    let _ = shutdown.send(());
    server_task.await.unwrap()?;
    Ok(())
}

#[tokio::test]
async fn test_create_database_with_default_settings() {
    let (_instance, mut user) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("test"))
            .await
            .expect("Failed to create test instance");

    let key_id = user.add_private_key(None).await.unwrap();
    let database = user.create_database(Doc::new(), &key_id).await.unwrap();

    // Database should have a valid root_id
    assert!(!database.root_id().is_empty());

    // Database should be loadable via user
    let loaded = user.open_database(database.root_id()).await.unwrap();
    assert_eq!(loaded.root_id(), database.root_id());
}

#[tokio::test]
async fn test_new_database_without_key_fails() -> Result<(), Error> {
    let (_instance, mut user) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("test"))
            .await?;

    // Database creation requires a valid signing key.
    let mut settings = Doc::new();
    settings.set("name", "test_db");

    // This should fail with a nonexistent key_id.
    let (_, fake_key) = crate::auth::generate_keypair();
    let result = user.create_database(settings, &fake_key).await;
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn test_instance_load_new_backend() -> Result<(), Error> {
    use crate::clock::FixedClock;

    // Initialise a fresh backend with alice as initial user, with an
    // injectable clock for deterministic timestamps.
    let (_instance, user) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        Arc::new(FixedClock::default()),
        NewAccount::passwordless("alice"),
    )
    .await?;

    assert_eq!(user.username(), "alice");
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_instance_load_existing_backend() -> Result<(), Error> {
    use crate::clock::FixedClock;

    // Use a temporary file path for testing
    let temp_dir = std::env::temp_dir();
    let path = temp_dir.join("eidetica_test_instance_load.json");

    // Create an instance and user, then save the backend
    let (instance1, mut user1) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        Arc::new(FixedClock::default()),
        NewAccount::passwordless("bob"),
    )
    .await?;

    // Get the default key (earliest created key)
    let default_key = user1.get_default_key()?;

    // Create a user database to verify it persists
    let mut settings = Doc::new();
    settings.set("name", "bob_database");
    user1.create_database(settings, &default_key).await?;

    // Save the backend to file
    save_in_memory_backend(&instance1, &path).await?;

    // Drop the first instance
    drop(instance1);
    drop(user1);

    // Load a new backend from the saved file — Instance::open_backend is load-only
    // and must find existing metadata.
    let backend2 = load_in_memory_backend(&path).await?;
    let instance2 =
        Instance::open_backend_with_clock(Box::new(backend2), Arc::new(FixedClock::default()))
            .await?;

    // Verify the bob user still exists.
    let bob = instance2.login_account("bob", "").await?;
    let users = list_accounts_via(&bob).await?;
    assert_eq!(users.len(), 1, "Should have 1 user (bob)");
    assert!(users.contains(&"bob".to_string()), "Bob should exist");

    // Verify we can login the existing user
    let user2 = instance2.login_account("bob", "").await?;
    assert_eq!(user2.username(), "bob");

    // Clean up the temporary file
    if path.exists() {
        std::fs::remove_file(&path).ok();
    }

    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_instance_load_device_id_persistence() -> Result<(), Error> {
    // Test that device_id remains the same across reloads
    let temp_dir = std::env::temp_dir();
    let path = temp_dir.join("eidetica_test_device_id.json");

    // Create instance and get device_id
    let (instance1, _user) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await?;
    let device_id1 = instance1.id().to_string();

    // Save backend
    save_in_memory_backend(&instance1, &path).await?;
    drop(instance1);

    // Load backend and verify device_id is the same
    let backend2 = load_in_memory_backend(&path).await?;
    let instance2 = Instance::open_backend(Box::new(backend2)).await?;
    let device_id2 = instance2.id().to_string();

    assert_eq!(
        device_id1, device_id2,
        "Device ID should persist across reloads"
    );

    // Clean up
    if path.exists() {
        std::fs::remove_file(&path).ok();
    }

    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Argon2 password hashing is extremely slow under Miri
async fn test_instance_load_with_password_protected_users() -> Result<(), Error> {
    // Test that password-protected users work correctly after reload
    let temp_dir = std::env::temp_dir();
    let path = temp_dir.join("eidetica_test_password_users.json");

    // Bootstrap a password-protected user as initial admin.
    let (instance1, user1) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::with_password("secure_alice", "secret123"),
    )
    .await?;
    assert_eq!(user1.username(), "secure_alice");
    drop(user1);

    // Save backend
    save_in_memory_backend(&instance1, &path).await?;
    drop(instance1);

    // Reload and verify password still works
    let backend2 = load_in_memory_backend(&path).await?;
    let instance2 = Instance::open_backend(Box::new(backend2)).await?;

    // Correct password should work
    let user2 = instance2.login_account("secure_alice", "secret123").await?;
    assert_eq!(user2.username(), "secure_alice");

    // Wrong password should fail
    let result = instance2
        .login_account("secure_alice", "wrong_password")
        .await;
    assert!(result.is_err(), "Login with wrong password should fail");

    // An empty password must not unlock a nonempty-password account
    let result = instance2.login_account("secure_alice", "").await;
    assert!(
        result.is_err(),
        "Empty password must not unlock a nonempty-password account"
    );

    // Clean up
    if path.exists() {
        std::fs::remove_file(&path).ok();
    }

    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Argon2 password hashing is extremely slow under Miri
async fn test_instance_load_multiple_users() -> Result<(), Error> {
    // Test that multiple users persist correctly
    let temp_dir = std::env::temp_dir();
    let path = temp_dir.join("eidetica_test_multiple_users.json");

    // Bootstrap admin and let admin create the other users.
    let (instance1, admin1) = instance_with_admin().await?;
    let admin_view = admin1.admin().await?;
    admin_view
        .create_account(NewAccount::passwordless("alice"))
        .await?;
    admin_view
        .create_account(NewAccount::with_password("bob", "bobpass"))
        .await?;
    admin_view
        .create_account(NewAccount::passwordless("charlie"))
        .await?;
    admin_view
        .create_account(NewAccount::with_password("diana", "dianapass"))
        .await?;

    // Verify all users can login
    instance1.login_account("alice", "").await?;
    instance1.login_account("bob", "bobpass").await?;
    instance1.login_account("charlie", "").await?;
    instance1.login_account("diana", "dianapass").await?;

    // Save backend
    save_in_memory_backend(&instance1, &path).await?;
    drop(admin1);
    drop(instance1);

    // Reload and verify all users still exist and can login
    let backend2 = load_in_memory_backend(&path).await?;
    let instance2 = Instance::open_backend(Box::new(backend2)).await?;
    let admin2 = instance2.login_account("admin", "").await?;

    let users = list_accounts_via(&admin2).await?;
    assert_eq!(
        users.len(),
        5,
        "All 5 users (admin + 4 created) should be present after reload"
    );
    assert!(users.contains(&"admin".to_string()), "Admin should exist");
    assert!(users.contains(&"alice".to_string()));
    assert!(users.contains(&"bob".to_string()));
    assert!(users.contains(&"charlie".to_string()));
    assert!(users.contains(&"diana".to_string()));

    // Verify login still works for all users
    instance2.login_account("alice", "").await?;
    instance2.login_account("bob", "bobpass").await?;
    instance2.login_account("charlie", "").await?;
    instance2.login_account("diana", "dianapass").await?;

    // Clean up
    if path.exists() {
        std::fs::remove_file(&path).ok();
    }

    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_instance_load_user_databases_persist() -> Result<(), Error> {
    use crate::clock::FixedClock;

    // Test that user-created databases persist across reloads
    let temp_dir = std::env::temp_dir();
    let path = temp_dir.join("eidetica_test_user_dbs.json");

    // Bootstrap eve as the initial user.
    let (instance1, mut user1) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        Arc::new(FixedClock::default()),
        NewAccount::passwordless("eve"),
    )
    .await?;

    // Get the default key (earliest created key)
    let default_key = user1.get_default_key()?;

    // Create multiple databases
    let mut settings1 = Doc::new();
    settings1.set("name", "database_one");
    settings1.set("purpose", "testing");
    let db1 = user1.create_database(settings1, &default_key).await?;
    let db1_root = db1.root_id().clone();

    let mut settings2 = Doc::new();
    settings2.set("name", "database_two");
    settings2.set("purpose", "production");
    let db2 = user1.create_database(settings2, &default_key).await?;
    let db2_root = db2.root_id().clone();

    drop(db1);
    drop(db2);
    drop(user1);

    // Save backend
    save_in_memory_backend(&instance1, &path).await?;
    drop(instance1);

    // Reload and verify databases still exist
    let backend2 = load_in_memory_backend(&path).await?;
    let instance2 =
        Instance::open_backend_with_clock(Box::new(backend2), Arc::new(FixedClock::default()))
            .await?;
    let user2 = instance2.login_account("eve", "").await?;

    // Load databases by root_id and verify their settings
    let loaded_db1 = user2.open_database(&db1_root).await?;
    assert_eq!(loaded_db1.get_name().await?, "database_one");
    let settings1_doc = loaded_db1.get_settings().await?;
    assert_eq!(settings1_doc.get_string("purpose").await?, "testing");

    let loaded_db2 = user2.open_database(&db2_root).await?;
    assert_eq!(loaded_db2.get_name().await?, "database_two");
    let settings2_doc = loaded_db2.get_settings().await?;
    assert_eq!(settings2_doc.get_string("purpose").await?, "production");

    // Clean up
    if path.exists() {
        std::fs::remove_file(&path).ok();
    }

    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_instance_load_idempotency() -> Result<(), Error> {
    use crate::clock::FixedClock;

    // Test that loading the same backend multiple times gives consistent results
    let temp_dir = std::env::temp_dir();
    let path = temp_dir.join("eidetica_test_idempotency.json");

    // Create and save initial state
    let (instance1, _frank) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        Arc::new(FixedClock::default()),
        NewAccount::passwordless("frank"),
    )
    .await?;
    let device_id1 = instance1.id().to_string();

    save_in_memory_backend(&instance1, &path).await?;
    drop(instance1);

    // Load the same backend multiple times and verify consistency
    for i in 0..3 {
        let backend = load_in_memory_backend(&path).await?;
        let instance =
            Instance::open_backend_with_clock(Box::new(backend), Arc::new(FixedClock::default()))
                .await?;

        // Device ID should be the same every time
        let device_id = instance.id().to_string();
        assert_eq!(
            device_id, device_id1,
            "Device ID should be consistent on reload {i}"
        );

        // AccountSession list should be the same (just frank).
        let user = instance.login_account("frank", "").await?;
        assert_eq!(user.username(), "frank");
        let users = list_accounts_via(&user).await?;
        assert_eq!(users.len(), 1, "Should have 1 user (frank)");
        assert!(users.contains(&"frank".to_string()), "Frank should exist");

        drop(user);
        drop(instance);
    }

    // Clean up
    if path.exists() {
        std::fs::remove_file(&path).ok();
    }

    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_instance_load_new_vs_existing() -> Result<(), Error> {
    use crate::clock::FixedClock;

    // Test the difference between loading new and existing backends
    let temp_dir = std::env::temp_dir();
    let path = temp_dir.join("eidetica_test_new_vs_existing.json");

    // Create first instance with grace as initial user.
    let (instance1, _grace) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        Arc::new(FixedClock::default()),
        NewAccount::passwordless("grace"),
    )
    .await?;
    let device_id1 = instance1.id().to_string();

    save_in_memory_backend(&instance1, &path).await?;
    drop(instance1);

    // Load existing backend
    let backend2 = load_in_memory_backend(&path).await?;
    let instance2 =
        Instance::open_backend_with_clock(Box::new(backend2), Arc::new(FixedClock::default()))
            .await?;
    let device_id2 = instance2.id().to_string();

    // Device ID should match (existing backend)
    assert_eq!(device_id1, device_id2);

    // Grace should still exist (existing backend).
    let grace = instance2.login_account("grace", "").await?;
    let users = list_accounts_via(&grace).await?;
    assert_eq!(users.len(), 1, "Should have 1 user (grace)");
    assert!(users.contains(&"grace".to_string()), "Grace should exist");
    drop(instance2);

    // Create a separate fresh instance (different backend) — distinct device id.
    let (instance3, henry) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        Arc::new(FixedClock::default()),
        NewAccount::passwordless("henry"),
    )
    .await?;
    let device_id3 = instance3.id().to_string();

    // Device ID should be different (new backend).
    assert_ne!(device_id1, device_id3);

    // Only the initial user (henry) should exist on the new backend.
    let users = list_accounts_via(&henry).await?;
    assert_eq!(users.len(), 1, "Should have 1 user (henry)");
    assert!(users.contains(&"henry".to_string()), "Henry should exist");

    // Clean up
    if path.exists() {
        std::fs::remove_file(&path).ok();
    }

    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_instance_create_strict_fails_on_existing() -> Result<(), Error> {
    // Test that Instance::create_backend() fails on already-initialized backend.
    use crate::clock::FixedClock;

    let temp_dir = std::env::temp_dir();
    let path = temp_dir.join("eidetica_test_create_strict.json");

    // Create first instance with alice as initial user.
    let (instance1, _alice) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        Arc::new(FixedClock::default()),
        NewAccount::passwordless("alice"),
    )
    .await?;

    // Save backend
    save_in_memory_backend(&instance1, &path).await?;
    drop(instance1);

    // Try to create() on the existing backend - should fail.
    let backend2 = load_in_memory_backend(&path).await?;
    let result =
        Instance::create_backend(Box::new(backend2), NewAccount::passwordless("bob")).await;
    assert!(result.is_err(), "create() should fail on existing backend");

    // Verify error type
    if let Err(err) = result {
        if let crate::Error::Instance(ref instance_err) = err {
            assert!(
                instance_err.is_already_exists(),
                "Error should be InstanceAlreadyExists"
            );
        } else {
            panic!("Expected Instance error");
        }
    }

    // Verify open() still works on the existing backend.
    let backend3 = load_in_memory_backend(&path).await?;
    let instance3 =
        Instance::open_backend_with_clock(Box::new(backend3), Arc::new(FixedClock::default()))
            .await?;
    let alice = instance3.login_account("alice", "").await?;
    let users = list_accounts_via(&alice).await?;
    assert_eq!(users.len(), 1, "Should have 1 user (alice)");
    assert!(users.contains(&"alice".to_string()), "Alice should exist");

    // Clean up
    if path.exists() {
        std::fs::remove_file(&path).ok();
    }

    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses SystemTime for timestamps in create_account
async fn test_instance_create_on_fresh_backend() -> Result<(), Error> {
    // Test that Instance::create_backend() succeeds on fresh backend.
    let (instance, bob) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("bob"))
            .await?;
    assert_eq!(bob.username(), "bob");

    // Bob can immediately log back in.
    let bob_reloaded = instance.login_account("bob", "").await?;
    assert_eq!(bob_reloaded.username(), "bob");

    Ok(())
}

#[tokio::test]
async fn test_instance_open_fails_on_empty_backend() -> Result<(), Error> {
    // `Instance::open_backend` is load-only. An empty backend must error with
    // NotInitialized rather than auto-bootstrapping.
    let backend = InMemory::new();
    let result = Instance::open_backend(Box::new(backend)).await;
    let err = result.expect_err("open() must reject an uninitialised backend");

    if let crate::Error::Instance(boxed) = &err {
        assert!(
            matches!(boxed.as_ref(), InstanceError::NotInitialized),
            "Expected InstanceError::NotInitialized, got {err:?}"
        );
    } else {
        panic!("Expected an Instance error, got {err:?}");
    }
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_memory_url_snapshot_round_trip_via_flush() -> Result<(), Error> {
    // Verifies the `memory:///path.json` URL roundtrip: bootstrap, write
    // snapshot via flush(), reload from snapshot, login as the persisted
    // user. Exercises the URL dispatcher, the snapshot path tracking, and
    // `Instance::flush`.

    let temp_dir = tempfile::tempdir().unwrap();
    let snapshot = temp_dir.path().join("snap.json");
    let url = format!("memory://{}", snapshot.display());

    // First run: file doesn't exist yet → bootstrap fresh, persist on flush.
    let (instance, alice) =
        Instance::connect_or_create(&url, NewAccount::passwordless("alice")).await?;
    let alice = alice.expect("memory:// URL with new snapshot path should bootstrap");
    assert_eq!(alice.username(), "alice");
    drop(alice);
    instance.flush()?;
    assert!(
        snapshot.exists(),
        "flush() should have written the snapshot"
    );
    // The instance is still fully usable after flush — flush is a
    // checkpoint, not a shutdown.
    let _ = instance.login_account("alice", "").await?;
    drop(instance);

    // Second run: file exists → load and yield None for the user.
    let (instance2, maybe_user) =
        Instance::connect_or_create(&url, NewAccount::passwordless("alice")).await?;
    assert!(
        maybe_user.is_none(),
        "load arm should not produce a fresh user"
    );
    let alice2 = instance2.login_account("alice", "").await?;
    assert_eq!(alice2.username(), "alice");
    drop(alice2);

    // Flushing again with no new writes still leaves a valid snapshot.
    instance2.flush()?;
    assert!(snapshot.exists());

    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_flush_surfaces_io_error() -> Result<(), Error> {
    // flush() must surface I/O errors via Result. Drop's safety net will
    // fail the same way and log via tracing::error!; we don't observe Drop
    // here — the contract is just "flush returns the error".

    let temp_dir = tempfile::tempdir().unwrap();
    let bad_path = temp_dir.path().join("missing-dir").join("snap.json");
    let url = format!("memory://{}", bad_path.display());

    let (instance, alice) =
        Instance::connect_or_create(&url, NewAccount::passwordless("alice")).await?;
    let _ = alice.expect("fresh bootstrap");

    let flush_err = instance.flush().expect_err("flush should fail");
    // Walk the source chain to confirm the underlying cause is an I/O error;
    // the top-level Display is the BackendError shell ("File I/O error")
    // and doesn't include the underlying message.
    let mut found_io = false;
    let mut src: Option<&(dyn std::error::Error + 'static)> = Some(&flush_err);
    while let Some(e) = src {
        if e.downcast_ref::<std::io::Error>().is_some() {
            found_io = true;
            break;
        }
        src = e.source();
    }
    assert!(
        found_io,
        "expected an underlying io::Error in the chain, got: {flush_err}",
    );
    // Sanity: the file we tried to write is still absent.
    assert!(!bad_path.exists(), "snapshot file should not exist");
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_memory_url_drop_fallback_writes_snapshot() -> Result<(), Error> {
    // Verifies the Drop fallback: if the caller drops without calling
    // flush(), the snapshot is still written (best-effort, errors logged).

    let temp_dir = tempfile::tempdir().unwrap();
    let snapshot = temp_dir.path().join("drop-snap.json");
    let url = format!("memory://{}", snapshot.display());

    let (instance, alice) =
        Instance::connect_or_create(&url, NewAccount::passwordless("alice")).await?;
    let _ = alice.expect("fresh bootstrap");
    // Drop instance and the user (drop the AccountSession first so its Instance handle
    // releases). No flush() — we exercise the Drop path.
    drop(instance);

    assert!(
        snapshot.exists(),
        "Drop fallback should have written the snapshot"
    );
    // Snapshot should round-trip: opening with strict `connect` succeeds.
    let _reloaded = Instance::connect(&url).await?;
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_connect_or_create_rejects_foreign_data() -> Result<(), Error> {
    // A pre-existing JSON file that parses into `SerializableDatabase` but
    // carries no instance metadata must not be silently bootstrapped over —
    // the next snapshot would overwrite the caller's file. Documents the
    // safety contract called out in connect_or_create_impl.
    let temp_dir = tempfile::tempdir().unwrap();
    let snapshot = temp_dir.path().join("foreign.json");
    std::fs::write(
        &snapshot,
        r#"{"entries":{},"verification_status":{},"tips":{}}"#,
    )
    .unwrap();

    let url = format!("memory://{}", snapshot.display());
    let err = Instance::connect_or_create(&url, NewAccount::passwordless("alice"))
        .await
        .expect_err("foreign data must not be bootstrapped over");
    let msg = format!("{err}");
    assert!(msg.contains("foreign data"), "{msg}");
    assert!(msg.contains("snapshot file"), "{msg}");
    // File must be unchanged — refusal is the whole point.
    let on_disk = std::fs::read_to_string(&snapshot).unwrap();
    assert!(on_disk.contains("\"entries\""), "{on_disk}");
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_connect_strict_missing_snapshot_errors() -> Result<(), Error> {
    // Strict `connect` against a snapshot URL whose file doesn't exist must
    // surface `InvalidSnapshot` with a message pointing at `connect_or_create`,
    // not the generic `NotInitialized` an empty backend would otherwise produce.
    let temp_dir = tempfile::tempdir().unwrap();
    let missing = temp_dir.path().join("not-there.json");
    let url = format!("memory://{}", missing.display());

    let err = Instance::connect(&url)
        .await
        .expect_err("missing snapshot must error");
    let msg = format!("{err}");
    assert!(msg.contains("does not exist"), "{msg}");
    assert!(msg.contains("connect_or_create"), "{msg}");
    assert!(
        !missing.exists(),
        "strict connect must not create the snapshot file"
    );
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_flush_keeps_snapshot_armed_for_drop() -> Result<(), Error> {
    // `flush()` is reentrant: it must NOT take/clear the snapshot path, so
    // the Drop safety net still fires after a successful flush. We prove
    // this by flushing, deleting the on-disk file, then dropping — the
    // file must reappear (Drop rewrote it).
    let temp_dir = tempfile::tempdir().unwrap();
    let snapshot = temp_dir.path().join("rearm.json");
    let url = format!("memory://{}", snapshot.display());

    let (instance, alice) =
        Instance::connect_or_create(&url, NewAccount::passwordless("alice")).await?;
    drop(alice.expect("fresh bootstrap"));

    instance.flush()?;
    assert!(snapshot.exists(), "flush should have written the snapshot");

    std::fs::remove_file(&snapshot).unwrap();
    assert!(!snapshot.exists(), "precondition: file should be gone");

    drop(instance);

    assert!(
        snapshot.exists(),
        "Drop must rewrite snapshot — the path stays armed after flush()"
    );
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_roundtrip_after_flush() -> Result<(), Error> {
    // Round-trip via explicit flush() (rather than relying on the Drop
    // fallback as `test_memory_url_drop_fallback_writes_snapshot` does).
    // Confirms the load arm of strict `connect` finds metadata that
    // `flush()` wrote.
    let temp_dir = tempfile::tempdir().unwrap();
    let snapshot = temp_dir.path().join("roundtrip.json");
    let url = format!("memory://{}", snapshot.display());

    let initial_device_id = {
        let (instance, alice) =
            Instance::connect_or_create(&url, NewAccount::passwordless("alice")).await?;
        drop(alice.expect("fresh bootstrap"));
        instance.flush()?;
        // Drop after this scope — but we already have the persisted state.
        instance.id().to_string()
    };

    let reloaded = Instance::connect(&url).await?;
    assert_eq!(
        reloaded.id().to_string(),
        initial_device_id,
        "device id must survive flush + reload"
    );
    // The persisted user is still there.
    let alice = reloaded.login_account("alice", "").await?;
    assert_eq!(alice.username(), "alice");
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_concurrent_flushes_are_serialized() -> Result<(), Error> {
    // Many concurrent flush() calls must all succeed and leave a valid
    // snapshot on disk. Without the snapshot_write_lock they would race
    // on the shared `<path>.tmp`; the test fails by either returning an
    // error from one of the flushes or leaving a corrupted snapshot that
    // a subsequent `connect` can't load.
    let temp_dir = tempfile::tempdir().unwrap();
    let snapshot = temp_dir.path().join("concurrent.json");
    let url = format!("memory://{}", snapshot.display());

    let (instance, alice) =
        Instance::connect_or_create(&url, NewAccount::passwordless("alice")).await?;
    drop(alice.expect("fresh bootstrap"));

    let mut handles = Vec::with_capacity(16);
    for _ in 0..16 {
        let inst = instance.clone();
        // `flush()` is sync (std::fs::write + a std::sync::Mutex held
        // across the I/O), so we contend across blocking threads rather
        // than awaiting in async tasks.
        handles.push(tokio::task::spawn_blocking(move || inst.flush()));
    }
    for handle in handles {
        handle
            .await
            .expect("flush task panicked")
            .expect("concurrent flush failed");
    }

    // No leftover staging tempfile.
    let mut tmp_path = snapshot.clone().into_os_string();
    tmp_path.push(".tmp");
    assert!(
        !std::path::Path::new(&tmp_path).exists(),
        "staging file `{}` should be cleaned up after the last rename",
        std::path::Path::new(&tmp_path).display()
    );

    // Drop the instance so its own Drop-time write happens before reload.
    drop(instance);

    // The on-disk snapshot must still be a well-formed, fully-initialised
    // instance.
    let reloaded = Instance::connect(&url).await?;
    let _alice = reloaded.login_account("alice", "").await?;
    Ok(())
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Uses file I/O which Miri doesn't support
async fn test_open_or_create_fresh_and_existing() -> Result<(), Error> {
    let temp_dir = std::env::temp_dir();
    let path = temp_dir.join("eidetica_test_open_or_create.json");

    // Fresh: should return Some(AccountSession) for the just-created initial user.
    let (instance1, maybe_user) = Instance::connect_or_create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("alice"),
    )
    .await?;
    let alice = maybe_user.expect("fresh backend should yield the initial user");
    assert_eq!(alice.username(), "alice");

    save_in_memory_backend(&instance1, &path).await?;
    drop(alice);
    drop(instance1);

    // Existing: should return None (caller logs in explicitly).
    let backend2 = load_in_memory_backend(&path).await?;
    let (instance2, maybe_user) = Instance::connect_or_create_backend(
        Box::new(backend2),
        // The supplied NewAccount is unused on the existing-instance branch;
        // we still have to provide one because the signature requires it.
        NewAccount::passwordless("alice"),
    )
    .await?;
    assert!(
        maybe_user.is_none(),
        "existing instance should not produce a NewAccount"
    );

    // Login should still work for the persisted alice.
    let alice2 = instance2.login_account("alice", "").await?;
    assert_eq!(alice2.username(), "alice");

    // Clean up
    if path.exists() {
        std::fs::remove_file(&path).ok();
    }

    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_sqlite_in_memory_url_round_trip() -> Result<(), Error> {
    // sqlx's URI-filename form is the canonical in-memory sqlite URL.
    // Verifies the URL parser accepts the single-colon form and the
    // backend's `is_in_memory` detection sees `:memory:`, so the pool
    // keeps a connection alive long enough for the round trip.
    let url = "sqlite:file::memory:?cache=shared";
    let (instance, alice) =
        Instance::connect_or_create(url, NewAccount::passwordless("alice")).await?;
    let alice = alice.expect("fresh in-memory sqlite should bootstrap");
    assert_eq!(alice.username(), "alice");

    // Schema setup + a real login round-trip across pool connections.
    let alice2 = instance.login_account("alice", "").await?;
    assert_eq!(alice2.username(), "alice");
    Ok(())
}

#[tokio::test]
#[cfg(feature = "sqlite")]
async fn remote_ingest_propagates_operational_storage_failure() -> Result<()> {
    use crate::{auth::crypto::PrivateKey, backend::database::Sqlite};
    let (source, _) = instance_with_admin().await?;
    let database = Database::create(&source, PrivateKey::generate(), Doc::new()).await?;
    let entries = source
        .require_local_engine()?
        .get_tree(database.root_id())
        .await?;
    let backend = Sqlite::in_memory().await?;
    let pool = backend.pool().clone();
    let (recipient, _) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("recipient")).await?;
    pool.close().await;
    let error = recipient
        .put_remote_entries(database.root_id(), entries)
        .await
        .expect_err("a storage outage must not become a successful empty verification report");
    assert!(matches!(error, Error::Backend(ref error) if error.is_sql_error()));
    Ok(())
}
