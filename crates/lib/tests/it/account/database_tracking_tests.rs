//! Tests for AccountSession database tracking functionality

use eidetica::{
    Database, Error, ID, Instance, NewAccount, Result,
    account::types::SyncSettings,
    auth::{
        crypto::generate_keypair,
        types::{AuthKey, Permission},
    },
    backend::database::InMemory,
    crdt::Doc,
};

use super::helpers::{login_account, setup_instance};
use crate::helpers::set_global_auth_key;

/// Test tracking a database
#[tokio::test]
async fn test_track_database() -> Result<()> {
    // Create instance with a database that has global permissions
    let instance = setup_instance().await;

    // Create a user
    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let user_key = user.get_default_key()?;

    // Create a database with global Write permission
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "shared_db");

    let db = Database::create(&instance, alice_key, db_settings).await?;

    // Add global Write permission (signing key is already Admin(0))
    set_global_auth_key(&db, AuthKey::active(None, Permission::Write(10))).await;
    let db_id = db.root_id().clone();

    // Track the database
    // Add a database to the test user, which uses the global permissions
    user.track_database(db_id.clone(), &user_key, SyncSettings::enabled())
        .await?;

    // Verify it was added
    let tracked_dbs = user.databases().await?;
    assert_eq!(tracked_dbs.len(), 1);
    assert_eq!(tracked_dbs[0].database_id, db_id);
    assert_eq!(tracked_dbs[0].key_id, user_key);
    assert!(tracked_dbs[0].sync_settings.sync_enabled);

    Ok(())
}

/// Test that tracking a database with no available SigKey returns an error
#[tokio::test]
async fn test_track_database_no_sigkey_error() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let user_key = user.get_default_key()?;

    // Create a database without global permissions (user has no access)
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "private_db");

    let db = Database::create(&instance, alice_key, db_settings).await?;
    let db_id = db.root_id().clone();

    // Try to add database - should fail because user has no SigKey
    let result = user
        .track_database(db_id, &user_key, SyncSettings::disabled())
        .await;
    assert!(result.is_err());

    Ok(())
}

/// Test listing tracked databases
#[tokio::test]
async fn test_list_databases() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let user_key = user.get_default_key()?;

    // Initially should be empty
    assert_eq!(user.databases().await?.len(), 0);

    // Create and add multiple databases
    for i in 0..3 {
        let (alice_key, _) = generate_keypair();

        let mut db_settings = Doc::new();
        db_settings.set("name", format!("db_{i}"));

        let db = Database::create(&instance, alice_key, db_settings).await?;

        // Add global Write permission (signing key is already Admin(0))
        set_global_auth_key(&db, AuthKey::active(None, Permission::Write(10))).await;

        user.track_database(db.root_id().clone(), &user_key, SyncSettings::disabled())
            .await?;
    }

    // Should now have 3 databases
    let tracked = user.databases().await?;
    assert_eq!(tracked.len(), 3);

    Ok(())
}

/// Test getting a specific tracked database
#[tokio::test]
async fn test_get_tracked_database() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let user_key = user.get_default_key()?;

    // Create database
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "test_db");

    let db = Database::create(&instance, alice_key, db_settings).await?;
    let db_id = db.root_id().clone();

    // Add global Write permission (signing key is already Admin(0))
    set_global_auth_key(&db, AuthKey::active(None, Permission::Write(10))).await;

    // Add database
    user.track_database(
        db_id.clone(),
        &user_key,
        SyncSettings::on_commit().with_interval(30),
    )
    .await?;

    // Get preferences
    let retrieved = user.database(&db_id).await?;
    assert_eq!(retrieved.database_id, db_id);
    assert_eq!(retrieved.key_id, user_key);
    assert!(retrieved.sync_settings.sync_enabled);
    assert!(retrieved.sync_settings.sync_on_commit);
    assert_eq!(retrieved.sync_settings.interval_seconds, Some(30));

    Ok(())
}

/// Test updating a tracked database (upsert behavior)
#[tokio::test]
async fn test_update_tracked_database() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let user_key = user.get_default_key()?;

    // Create database
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "test_db");

    let db = Database::create(&instance, alice_key, db_settings).await?;
    let db_id = db.root_id().clone();

    // Add global Write permission (signing key is already Admin(0))
    set_global_auth_key(&db, AuthKey::active(None, Permission::Write(10))).await;

    // Add database with initial settings
    user.track_database(db_id.clone(), &user_key, SyncSettings::disabled())
        .await?;

    // Update by calling track_database again (upsert)
    user.track_database(
        db_id.clone(),
        &user_key,
        SyncSettings::on_commit().with_interval(60),
    )
    .await?;

    // Verify updates succeeded
    let retrieved = user.database(&db_id).await?;
    assert!(retrieved.sync_settings.sync_enabled);
    assert!(retrieved.sync_settings.sync_on_commit);
    assert_eq!(retrieved.sync_settings.interval_seconds, Some(60));

    Ok(())
}

/// Test untracking a database
#[tokio::test]
async fn test_untrack_database() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let user_key = user.get_default_key()?;

    // Create database
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "test_db");

    let db = Database::create(&instance, alice_key, db_settings).await?;
    let db_id = db.root_id().clone();

    // Add global Write permission (signing key is already Admin(0))
    set_global_auth_key(&db, AuthKey::active(None, Permission::Write(10))).await;

    // Add database
    user.track_database(db_id.clone(), &user_key, SyncSettings::disabled())
        .await?;
    assert_eq!(user.databases().await?.len(), 1);

    // Remove database
    user.untrack_database(&db_id).await?;
    assert_eq!(user.databases().await?.len(), 0);

    // Try to get preferences for removed database - should fail
    let result = user.database(&db_id).await;
    assert!(result.is_err());

    Ok(())
}

/// Test that user can open a tracked database
#[tokio::test]
async fn test_load_tracked_database() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let user_key = user.get_default_key()?;

    // Create database with global permission
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "test_db");

    let db = Database::create(&instance, alice_key, db_settings).await?;
    let db_id = db.root_id().clone();

    // Add global Write permission (signing key is already Admin(0))
    set_global_auth_key(&db, AuthKey::active(None, Permission::Write(10))).await;

    // Add to user's tracked databases
    user.track_database(db_id.clone(), &user_key, SyncSettings::disabled())
        .await?;

    // Open the database
    let loaded_db = user.open_database(&db_id).await?;
    assert_eq!(loaded_db.root_id(), &db_id);
    assert_eq!(loaded_db.get_name().await?, "test_db");

    Ok(())
}

/// Test updating tracked database with valid key change (auto-creates mapping)
#[tokio::test]
async fn test_update_tracked_valid_key_change() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let key1 = user.get_default_key()?;

    // Add a second key to the user
    let key2 = user.add_private_key(Some("Second Key")).await?;

    // Create database with global permission
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "test_db");

    let db = Database::create(&instance, alice_key, db_settings).await?;
    let db_id = db.root_id().clone();

    // Add global Write permission (signing key is already Admin(0))
    set_global_auth_key(&db, AuthKey::active(None, Permission::Write(10))).await;

    // Add database with key1
    user.track_database(db_id.clone(), &key1, SyncSettings::disabled())
        .await?;

    // Update preferences to use key2 - should succeed and auto-create mapping
    user.track_database(
        db_id.clone(),
        &key2,
        SyncSettings::on_commit().with_interval(120),
    )
    .await?;

    // Verify the update
    let retrieved = user.database(&db_id).await?;
    assert_eq!(retrieved.key_id, key2);
    assert!(retrieved.sync_settings.sync_enabled);
    assert!(retrieved.sync_settings.sync_on_commit);
    assert_eq!(retrieved.sync_settings.interval_seconds, Some(120));

    Ok(())
}

/// Test updating tracked database with non-existent key fails
#[tokio::test]
async fn test_update_tracked_nonexistent_key_fails() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let user_key = user.get_default_key()?;

    // Create database with global permission
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "test_db");

    let db = Database::create(&instance, alice_key, db_settings).await?;
    let db_id = db.root_id().clone();

    // Add global Write permission (signing key is already Admin(0))
    set_global_auth_key(&db, AuthKey::active(None, Permission::Write(10))).await;

    // Add database
    user.track_database(db_id.clone(), &user_key, SyncSettings::disabled())
        .await?;

    // Try to update with non-existent key - should fail with KeyNotFound
    let (_, fake_key_id) = generate_keypair();
    let result = user
        .track_database(db_id.clone(), &fake_key_id, SyncSettings::disabled())
        .await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("Key not found"));

    Ok(())
}

/// Test updating tracked database with key that has no database access fails
#[tokio::test]
async fn test_update_tracked_no_access_fails() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let key1 = user.get_default_key()?;

    // Add a second key
    let key2 = user.add_private_key(Some("Second Key")).await?;

    // Create database WITHOUT global permission - only alice has access
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "private_db");

    let db = Database::create(&instance, alice_key.clone(), db_settings).await?;
    let db_id = db.root_id().clone();

    // Give key1 explicit access by adding it to the database
    let tx = db.new_transaction().await?;
    let settings_store = tx.get_settings()?;
    settings_store
        .set_auth_key(
            &key1,
            AuthKey::active(Some("user_key1"), Permission::Write(5)),
        )
        .await?;
    tx.commit().await?;

    // Add database using key1
    user.track_database(db_id.clone(), &key1, SyncSettings::disabled())
        .await?;

    // Try to update to key2 which has NO access to database - should fail
    let result = user
        .track_database(db_id.clone(), &key2, SyncSettings::disabled())
        .await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("No SigKey found"));

    Ok(())
}

/// Test updating tracked database auto-creates mapping for key with global access
#[tokio::test]
async fn test_update_tracked_auto_creates_mapping() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let key1 = user.get_default_key()?;

    // Add a second key
    let key2 = user.add_private_key(Some("Second Key")).await?;

    // Create database with global permission (both keys can access)
    let (alice_key, _) = generate_keypair();

    let mut db_settings = Doc::new();
    db_settings.set("name", "test_db");

    let db = Database::create(&instance, alice_key, db_settings).await?;
    let db_id = db.root_id().clone();

    // Add global Write permission (signing key is already Admin(0))
    set_global_auth_key(&db, AuthKey::active(None, Permission::Write(10))).await;

    // Add database with key1 (creates mapping via global permission)
    user.track_database(db_id.clone(), &key1, SyncSettings::disabled())
        .await?;

    // Update to key2 - should succeed and auto-create mapping
    // key2 CAN access the database (via global permission), mapping will be auto-created
    // Should succeed - auto-creates the mapping
    user.track_database(
        db_id.clone(),
        &key2,
        SyncSettings::enabled().with_interval(90),
    )
    .await?;

    // Verify the update succeeded
    let retrieved = user.database(&db_id).await?;
    assert_eq!(retrieved.key_id, key2);
    assert!(retrieved.sync_settings.sync_enabled);
    assert_eq!(retrieved.sync_settings.interval_seconds, Some(90));

    // Verify the mapping was auto-created (global permission)
    let mapping = user.key_mapping(&key2, &db_id)?;
    assert!(
        mapping.as_ref().map(|s| s.is_global()).unwrap_or(false),
        "Expected global permission mapping, got: {:?}",
        mapping
    );

    Ok(())
}

#[tokio::test]
async fn test_is_sync_enabled_returns_false_for_untracked_database() -> Result<()> {
    let instance = setup_instance().await;

    crate::helpers::create_account(&instance, "test_user", "").await?;
    let user = login_account(&instance, "test_user", "").await;
    let (signing_key, _) = generate_keypair();
    let database = Database::create(&instance, signing_key, Doc::new()).await?;

    assert!(!user.is_sync_enabled(database.root_id()).await?);
    Ok(())
}

/// Split GUI bookkeeping uses the same observed-state rule as native join,
/// including when the Account is accessed through the service backend.
#[tokio::test]
async fn split_access_bookkeeping_preserves_intervening_tracked_row() -> Result<()> {
    let instance = setup_instance().await;
    crate::helpers::create_account(&instance, "test_user", "").await?;
    let mut user = login_account(&instance, "test_user", "").await;
    let key = user.get_default_key()?;
    let other_key = user.add_private_key(Some("other")).await?;
    let db = user.create_database(Doc::new(), &key).await?;
    let tx = db.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(
            &other_key,
            AuthKey::active(Some("other"), Permission::Write(5)),
        )
        .await?;
    tx.commit().await?;
    let original = user.database(db.root_id()).await?;
    let mapping_before = user.key_mapping(&other_key, db.root_id())?;
    let error = user
        .record_database_access_if_unchanged(
            db.root_id(),
            &other_key,
            SyncSettings::enabled(),
            Err(eidetica::sync::SyncError::BootstrapPending {
                request_id: "pending".to_string(),
                message: "wait".to_string(),
            }
            .into()),
            Some(original.clone()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, eidetica::Error::Sync(e) if matches!(*e, eidetica::sync::SyncError::BootstrapPending { .. }))
    );
    assert_eq!(user.database(db.root_id()).await?, original);
    assert_eq!(user.key_mapping(&other_key, db.root_id())?, mapping_before);
    let changed_settings = SyncSettings::disabled().with_interval(71);
    user.track_database(db.root_id().clone(), &other_key, changed_settings.clone())
        .await?;
    let changed = user.database(db.root_id()).await?;
    user.record_database_access_if_unchanged(
        db.root_id(),
        &key,
        SyncSettings::enabled(),
        Ok(()),
        Some(original),
    )
    .await?;
    assert_eq!(user.database(db.root_id()).await?, changed);
    assert_eq!(changed.key_id, other_key);
    assert_eq!(changed.sync_settings, changed_settings);
    assert_eq!(
        user.open_database_with_key(db.root_id(), &other_key)
            .await?
            .current_permission()
            .await?,
        Permission::Write(5)
    );
    Ok(())
}

#[tokio::test]
async fn store_tip_listing_survives_relocking_but_not_inventory_changes() -> Result<()> {
    use eidetica::account::AccountError;

    let instance = setup_instance().await;
    crate::helpers::create_account(&instance, "reader", "").await?;
    let mut user = login_account(&instance, "reader", "").await;
    let key = user.get_default_key()?;
    let db = user.create_database(Doc::new(), &key).await?;
    let tx = db.new_transaction().await?;
    tx.get_store::<eidetica::store::DocStore>("content")
        .await?
        .set("v", 1)
        .await?;
    let tip = tx.commit().await?;
    let user = tokio::sync::Mutex::new(user);
    let listing = user.lock().await.store_tip_listing().await?;
    let roots: Vec<_> = listing.databases().map(|row| &row.database_id).collect();
    assert_eq!(roots, [db.root_id()]);

    for _ in 0..2 {
        let guard = user.lock().await;
        let tips = listing
            .try_verified_store_tips(&guard, roots[0], "content")
            .await?
            .expect("verified content tips");
        assert_eq!(tips.len(), 1);
        assert_eq!(tips[0].id, tip);
    }

    user.lock().await.untrack_database(roots[0]).await?;
    let guard = user.lock().await;
    assert!(
        matches!(listing.try_verified_store_tips(&guard, roots[0], "content").await,
        Err(Error::Account(e)) if matches!(*e, AccountError::StaleInventory))
    );
    assert_eq!(guard.store_tip_listing().await?.databases().count(), 0);
    Ok(())
}

#[tokio::test]
async fn store_tip_listing_rejects_another_login_to_the_same_account() -> Result<()> {
    use eidetica::account::AccountError;

    let instance = setup_instance().await;
    crate::helpers::create_account(&instance, "reader", "").await?;
    let mut user = login_account(&instance, "reader", "").await;
    let key = user.get_default_key()?;
    let db = user.create_database(Doc::new(), &key).await?;
    let other = login_account(&instance, "reader", "").await;
    assert_eq!(user.login_id(), other.login_id());
    let listing = user.store_tip_listing().await?;
    assert!(
        listing
            .try_verified_store_tips(&user, db.root_id(), "_settings")
            .await?
            .is_some()
    );
    assert!(matches!(
        listing.try_verified_store_tips(&other, db.root_id(), "_settings").await,
        Err(Error::Account(e)) if matches!(*e, AccountError::StaleInventory)
    ));
    Ok(())
}

#[tokio::test]
async fn store_tip_listing_rechecks_caller_account_read() -> Result<()> {
    use eidetica::account::{AccountSession, AccountSigner};

    let instance = crate::helpers::test_local_instance().await;
    let (admin, _) = generate_keypair();
    let (reader, key) = generate_keypair();
    let account = Database::create(&instance, admin, Doc::new()).await?;
    let target = Database::create(&instance, reader.clone(), Doc::new()).await?;
    let tx = account.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&key, AuthKey::active(Some("reader"), Permission::Read))
        .await?;
    tx.commit().await?;
    let signer = AccountSigner::new(account.root_id().clone(), reader);
    let mut caller = AccountSession::from_signer(&instance, signer.clone()).await?;
    caller
        .track_database(target.root_id(), &key, SyncSettings::disabled())
        .await?;
    let listing = caller.store_tip_listing().await?;
    assert!(
        listing
            .try_verified_store_tips(&caller, target.root_id(), "_settings")
            .await?
            .is_some()
    );
    let tx = account.new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&key).await?;
    tx.commit().await?;
    assert!(
        signer
            .try_verified_store_tips(&instance, target.root_id(), "_settings")
            .await?
            .is_some()
    );
    assert!(
        listing
            .try_verified_store_tips(&caller, target.root_id(), "_settings")
            .await
            .unwrap_err()
            .is_permission_denied()
    );
    assert!(caller.store_tip_listing().await.is_err());
    Ok(())
}

/// The checked lookup never substitutes an absent row for invalid data.
#[tokio::test]
async fn test_checked_tracking_lookup_preserves_absence_and_decode_failure() -> Result<()> {
    // Raw native-record fault injection needs an embedded backend. The service
    // suite independently checks the connected lookup and scope boundary.
    let instance = crate::helpers::test_local_instance().await;
    crate::helpers::create_account(&instance, "reader", "").await?;
    let mut user = login_account(&instance, "reader", "").await;
    let key = user.get_default_key()?;
    let missing = ID::from_bytes("not-tracked");
    let before = user.account().database().snapshot().await?;
    assert_eq!(user.tracked_database(&missing).await?, None);
    assert_eq!(user.find_key(&missing)?, None);
    assert_eq!(user.account().database().snapshot().await?, before);

    let db = user.create_database(Doc::new(), &key).await?;
    for settings in [
        SyncSettings::disabled(),
        SyncSettings::on_commit().with_interval(37),
    ] {
        user.track_database(db.root_id(), &key, settings.clone())
            .await?;
        let before = user.account().database().snapshot().await?;
        let mapping = user.key_mapping(&key, db.root_id())?;
        let row = user.tracked_database(db.root_id()).await?.unwrap();
        assert_eq!(row.database_id, *db.root_id());
        assert_eq!(row.key_id, key);
        assert_eq!(row.sync_settings, settings);
        assert_eq!(user.key_mapping(&key, db.root_id())?, mapping);
        assert_eq!(user.account().database().snapshot().await?, before);
    }

    // Native state is one typed record, not independently decoded Table rows.
    // Corrupt storage must remain an error for both present and absent IDs.
    let native = instance.backend().local_engine().unwrap();
    let name = format!("account-state:{}", user.login_id());
    let original = native.local_account_record(&name).await?.unwrap();
    let mut state: serde_json::Value = serde_json::from_slice(&original)?;
    state["databases"][db.root_id().to_string()] = serde_json::json!("not a tracked row");
    let malformed = serde_json::to_vec(&state)?;
    assert!(
        native
            .compare_exchange_local_account_record(&name, Some(&original), &malformed)
            .await?
    );
    let before = user.account().database().snapshot().await?;
    for id in [db.root_id(), &missing] {
        assert!(matches!(user.tracked_database(id).await,
            Err(Error::Account(e)) if matches!(e.as_ref(), eidetica::account::AccountError::InvalidLocalState)));
    }
    assert!(user.databases().await.is_err());
    assert!(matches!(user.store_tip_listing().await,
        Err(Error::Account(e)) if matches!(*e, eidetica::account::AccountError::InvalidLocalState)));
    assert_eq!(user.account().database().snapshot().await?, before);
    assert_eq!(
        native.local_account_record(&name).await?,
        Some(malformed.clone())
    );

    assert!(
        native
            .compare_exchange_local_account_record(&name, Some(&malformed), &original)
            .await?
    );
    user.untrack_database(db.root_id()).await?;
    assert_eq!(user.tracked_database(db.root_id()).await?, None);
    assert_eq!(user.account().database().snapshot().await?, before);
    Ok(())
}

#[tokio::test]
async fn test_checked_tracking_lookup_uses_native_state_without_replicated_reads() -> Result<()> {
    // Embedded instrumentation is independent of wire timing.
    let (instance, mut user) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("reader"),
    )
    .await?;
    let key = user.get_default_key()?;
    let selected = user.create_database(Doc::new(), &key).await?;
    let missing = ID::from_bytes("not-tracked");
    let engine = instance.backend().local_engine().unwrap();
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    for total in [1, 8, 32] {
        while user.databases().await?.len() < total {
            user.create_database(Doc::new(), &key).await?;
        }
        // The native record is the positive control: tracking exists without
        // materializing or enumerating replicated Store state.
        let name = format!("account-state:{}", user.login_id());
        let bytes = engine.local_account_record(&name).await?.unwrap();
        let state: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(state["databases"].as_object().unwrap().len(), total);
        let before = memory.store_state_read_counts();
        let history = memory.store_history_read_count();
        let snapshot = user.account().database().snapshot().await?;
        assert!(user.tracked_database(selected.root_id()).await?.is_some());
        assert_eq!(user.tracked_database(&missing).await?, None);
        assert_eq!(user.account().database().snapshot().await?, snapshot);
        let after = memory.store_state_read_counts();
        let reads = (after.0 - before.0, after.1 - before.1);
        assert_eq!(
            reads,
            (0, 0),
            "native lookup must not read replicated records"
        );
        assert_eq!(memory.store_history_read_count(), history);
        println!(
            "checked tracking: tracked={total}, point_reads={}, scan_pages={}",
            reads.0, reads.1
        );
    }
    let before = memory.store_state_read_counts();
    assert_eq!(user.databases().await?.len(), 32);
    assert_eq!(memory.store_state_read_counts(), before);
    let name = format!("account-state:{}", user.login_id());
    let bytes = engine.local_account_record(&name).await?.unwrap();
    assert!(
        engine
            .compare_exchange_local_account_record(&name, Some(&bytes), b"invalid native state")
            .await?
    );
    assert!(
        user.tracked_database(selected.root_id()).await.is_err(),
        "positive control: lookup reaches native storage"
    );
    assert!(
        engine
            .compare_exchange_local_account_record(&name, Some(b"invalid native state"), &bytes)
            .await?
    );
    Ok(())
}
