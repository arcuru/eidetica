use eidetica::{Database, crdt::Doc, store::Table};

use super::helpers::{login_account, setup_instance_with_user};

#[tokio::test]
async fn account_local_keys_and_activation_never_write_account_entries() {
    let (instance, name) = setup_instance_with_user("local-state", "password").await;
    let mut user = login_account(&instance, &name, "password").await;
    let root_key = user.get_default_key().unwrap();
    let account = Database::open(&instance, user.account().id())
        .await
        .unwrap()
        .with_key(user.get_signing_key(&root_key).unwrap());
    let initial = account.snapshot().await.unwrap();
    let key = user
        .add_private_key(Some("installation-only"))
        .await
        .unwrap();
    let database = user.create_database(Doc::new(), &key).await.unwrap();
    database.share().await.unwrap();
    assert!(database.is_shared().await.unwrap());
    user.set_reference("app", "root", database.root_id())
        .await
        .unwrap();
    let reference_snapshot = account.snapshot().await.unwrap();
    assert_ne!(
        initial, reference_snapshot,
        "portable references still replicate"
    );
    database.stop_sharing().await.unwrap();
    assert!(!database.is_shared().await.unwrap());
    assert_eq!(
        reference_snapshot,
        account.snapshot().await.unwrap(),
        "local choices must not author Account entries"
    );
    // Inspect full history, not only current fields: no keys/unlock or local
    // preference store was ever authored, including during first login.
    assert!(
        user.backend()
            .store_at(
                account.root_id(),
                "keys",
                &account.snapshot().await.unwrap()
            )
            .await
            .unwrap()
            .is_empty(),
        "private-key records replicated in Account history"
    );
    assert!(
        account
            .get_store_viewer::<Table<eidetica::account::TrackedDatabase>>("databases")
            .await
            .unwrap()
            .search(|_| true)
            .await
            .unwrap()
            .is_empty()
    );
    let id = database.root_id().clone();
    let actual = user.get_signing_key(&key).unwrap().public_key();
    user.logout().unwrap();
    let user = login_account(&instance, &name, "password").await;
    assert_eq!(user.get_signing_key(&key).unwrap().public_key(), actual);
    assert!(!user.database(&id).await.unwrap().sync_settings.sync_enabled);
    assert_eq!(user.reference("app", "root").await.unwrap(), Some(id));
}

#[tokio::test]
async fn account_login_directory_has_no_replicated_unlock_history() {
    use eidetica::{Instance, NewAccount, backend::database::InMemory};
    let (instance, admin) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::with_password("admin", "personal-password"),
    )
    .await
    .unwrap();
    admin
        .admin()
        .await
        .unwrap()
        .create_account(NewAccount::with_password("app", "app-password"))
        .await
        .unwrap();
    let app = instance.login_account("app", "app-password").await.unwrap();
    assert_ne!(
        app.get_default_key().unwrap(),
        admin.get_default_key().unwrap()
    );
    assert!(
        instance
            .login_account("app", "personal-password")
            .await
            .is_err()
    );
    let backend = instance.backend().local_engine().unwrap();
    for entry in backend
        .get_tree(
            &backend
                .get_instance_metadata()
                .await
                .unwrap()
                .unwrap()
                .users_db,
        )
        .await
        .unwrap()
    {
        assert!(
            !entry.in_subtree("users"),
            "login credentials were authored into immutable history"
        );
        assert!(
            !entry.in_subtree("last_login"),
            "local access log was replicated"
        );
    }
    assert!(
        backend
            .local_account_names()
            .await
            .unwrap()
            .iter()
            .any(|name| name == "login:app")
    );
}

// The observer corrupts only fixture-local bookkeeping, not Auth or genesis.
// Repair uses the returned ID; the observer's independently found ID is only an assertion.
async fn creation_failure_retains_committed_root(
    owner: &eidetica::Instance,
    client: &eidetica::Instance,
    user: &mut eidetica::AccountSession,
) {
    use eidetica::{Error, auth::crypto::verify_entry_signature};
    use std::error::Error as _;

    let key = user
        .add_private_key(Some("partial-creation"))
        .await
        .unwrap();
    let engine = owner.backend().local_engine().unwrap();
    let record = format!("account-state:{}", user.login_id());
    let original = engine.local_account_record(&record).await.unwrap().unwrap();
    let before = engine.all_roots().await.unwrap();
    let error = user
        .create_database_with_init(Doc::new(), &key, async |_| {
            assert!(
                engine
                    .compare_exchange_local_account_record(&record, Some(&original), b"{")
                    .await?
            );
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(
        engine
            .compare_exchange_local_account_record(&record, Some(b"{"), &original)
            .await
            .unwrap()
    );

    let id = error
        .created_database_id()
        .expect("committed repair ID")
        .clone();
    let created: Vec<_> = engine
        .all_roots()
        .await
        .unwrap()
        .into_iter()
        .filter(|root| !before.contains(root))
        .collect();
    assert_eq!(created, vec![id.clone()]);
    let Error::DatabaseCreation { source, .. } = &error else {
        panic!("missing creation context: {error:?}");
    };
    assert!(
        source
            .to_string()
            .contains("Invalid installation-local account state")
    );
    assert_eq!(error.source().unwrap().to_string(), source.to_string());
    assert!(error.to_string().contains(&id.to_string()));
    assert!(user.tracked_database(&id).await.unwrap().is_none());
    let genesis = owner.backend().get(&id).await.unwrap();
    verify_entry_signature(&genesis, &key).unwrap();
    assert!(verify_entry_signature(&genesis, &user.get_default_key().unwrap()).is_err());

    // The reported ID grants neither tracking nor a key mapping. Repair is explicit,
    // using the already-held key through the ordinary signer/permission path.
    assert!(user.open_database(&id).await.is_err());
    let reopened = user
        .acting_as(&key, None)
        .unwrap()
        .open_database(client, &id)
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

#[tokio::test]
async fn embedded_creation_failure_retains_committed_root() {
    let (owner, name) =
        super::helpers::setup_local_instance_with_user("partial-creation", "").await;
    let mut user = login_account(&owner, &name, "").await;
    creation_failure_retains_committed_root(&owner, &owner, &mut user).await;
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn service_creation_failure_retains_committed_root() {
    use eidetica::{Instance, NewAccount, backend::database::InMemory, service::ServiceServer};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("creation.sock");
    let (owner, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("partial-creation"),
    )
    .await
    .unwrap();
    let server = ServiceServer::bind(owner.clone(), &socket).await.unwrap();
    let (shutdown, receiver) = tokio::sync::watch::channel(());
    let task = tokio::spawn(server.run(receiver));
    let client = Instance::connect(format!("unix://{}", socket.display()))
        .await
        .unwrap();
    let mut user = client.login_account("partial-creation", "").await.unwrap();
    creation_failure_retains_committed_root(&owner, &client, &mut user).await;
    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[cfg(any(feature = "sqlite", all(unix, feature = "service")))]
async fn retained_native_open(
    owner: &eidetica::Instance,
    first: &eidetica::Instance,
    second: &eidetica::Instance,
) -> eidetica::Result<()> {
    use eidetica::{
        Error, account::AccountError, auth::SigKey, auth::crypto::verify_entry_signature,
        store::DocStore,
    };

    let mut writer = first.login_account("retained-native", "").await?;
    let early = second.login_account("retained-native", "").await?;
    let direct_key = writer.get_default_key()?;
    let direct_db = writer.create_database(Doc::new(), &direct_key).await?;
    let direct_root = direct_db.root_id();
    assert_eq!(early.find_key(direct_root)?, None);
    assert_eq!(
        early.open_database(direct_root).await?.root_id(),
        direct_root
    );
    assert_eq!(early.find_key(direct_root)?, Some(direct_key));
    writer.untrack_database(direct_root).await?;

    let key = writer.add_private_key(Some("target signer")).await?;
    let reader = second.login_account("retained-native", "").await?;
    assert_eq!(writer.login_id(), reader.login_id());
    assert_eq!(reader.get_signing_key(&key)?.public_key(), key);

    let created = writer.create_database(Doc::new(), &key).await?;
    let root = created.root_id();
    writer.set_reference("app", "later", root).await?;
    assert_eq!(reader.reference("app", "later").await?, Some(root.clone()));
    assert_eq!(reader.find_key(root)?, None, "no intervening native read");
    let opened = reader.open_reference("app", "later").await?.unwrap();
    assert_eq!(opened.root_id(), root);
    let tx = opened.new_transaction().await?;
    tx.get_store::<DocStore>("data")
        .await?
        .set("state", "written")
        .await?;
    let entry_id = tx.commit().await?;
    let entry = opened.get_entry(&entry_id).await?;
    let direct = SigKey::from_pubkey(&key);
    verify_entry_signature(&entry, &key)?;
    assert_eq!(entry.auth().key, direct);
    assert_eq!(
        reader.find_key(root)?,
        Some(key.clone()),
        "open updates the synchronous view"
    );
    assert!(
        reader
            .databases()
            .await?
            .iter()
            .any(|row| &row.database_id == root)
    );
    assert_eq!(reader.key_mapping(&key, root)?, Some(direct.clone()));

    // A mapping is not authority. This tree grants K directly, not through
    // the global identity. Explicit open must not fall back to the old mapping.
    let denied = SigKey::global(&key);
    writer.map_key(&key, root, denied.clone()).await?;
    let remapped = reader.open_database_with_key(root, &key).await;
    if second.backend().local_engine().is_some() {
        // Embedded open constructs a handle without authorizing its signer.
        assert!(remapped?.current_permission().await.is_err());
    } else {
        assert!(remapped.is_err(), "Unix open must enforce target Read");
    }
    assert_eq!(reader.key_mapping(&key, root)?, Some(denied));
    assert!(opened.current_permission().await?.can_admin());

    writer.map_key(&key, root, direct.clone()).await?;
    let tips = reader.try_verified_store_tips(root, "data").await?.unwrap();
    assert_eq!(tips.len(), 1);
    assert_eq!(tips[0].id, entry_id);
    assert_eq!(reader.key_mapping(&key, root)?, Some(direct));

    // There is no public unmap API: remove the mapping in the synthetic native
    // fixture, separately from untracking (which intentionally preserves mappings).
    writer.untrack_database(root).await?;
    assert!(matches!(reader.try_verified_store_tips(root, "data").await,
        Err(Error::Account(error)) if matches!(*error, AccountError::DatabaseNotTracked { .. })));
    assert_eq!(reader.find_key(root)?, Some(key.clone()));
    let engine = owner.backend().local_engine().unwrap();
    let record = format!("account-state:{}", writer.login_id());
    let before = engine.local_account_record(&record).await?.unwrap();
    let mut after: serde_json::Value = serde_json::from_slice(&before).unwrap();
    assert!(
        after["keys"][key.to_string()]["database_sigkeys"]
            .as_object_mut()
            .unwrap()
            .remove(&root.to_string())
            .is_some()
    );
    let after = serde_json::to_vec(&after).unwrap();
    assert!(
        engine
            .compare_exchange_local_account_record(&record, Some(&before), &after)
            .await?
    );
    assert!(reader.databases().await?.is_empty());
    assert_eq!(reader.find_key(root)?, None);
    assert_eq!(reader.key_mapping(&key, root)?, None);
    assert!(matches!(reader.open_reference("app", "later").await,
        Err(Error::Account(error)) if matches!(*error, AccountError::NoKeyForDatabase { .. })));
    assert!(matches!(reader.open_database_with_key(root, &key).await,
        Err(Error::Account(error)) if matches!(*error, AccountError::NoSigKeyMapping { .. })));
    assert!(opened.current_permission().await?.can_admin());
    let unheld = writer.add_private_key(Some("added after login")).await?;
    let other = writer.create_database(Doc::new(), &unheld).await?;
    assert!(reader.tracked_database(other.root_id()).await?.is_some());
    assert_eq!(reader.find_key(other.root_id())?, None);
    assert!(
        matches!(reader.open_database_with_key(other.root_id(), &unheld).await,
        Err(Error::Account(error)) if matches!(*error, AccountError::KeyNotFound { .. }))
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn retained_embedded() -> eidetica::Result<()> {
    use eidetica::{Instance, NewAccount, backend::database::Sqlite};

    let (owner, _) = Instance::create_backend(
        Box::new(Sqlite::in_memory().await?),
        NewAccount::passwordless("retained-native"),
    )
    .await?;
    retained_native_open(&owner, &owner, &owner).await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn retained_unix() -> eidetica::Result<()> {
    use eidetica::{Instance, NewAccount, backend::database::InMemory, service::ServiceServer};
    use std::os::unix::fs::PermissionsExt;

    let (owner, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("retained-native"),
    )
    .await?;
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let socket = dir.path().join("retained.sock");
    let server = ServiceServer::bind(owner.clone(), &socket).await?;
    let (shutdown, receiver) = tokio::sync::watch::channel(());
    let task = tokio::spawn(server.run(receiver));
    let url = format!("unix://{}", socket.display());
    let first = Instance::connect(&url).await?;
    let second = Instance::connect(&url).await?;
    let result = retained_native_open(&owner, &first, &second).await;
    drop((first, second));
    shutdown.send(()).unwrap();
    task.await.unwrap()?;
    result
}
