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

#[tokio::test]
async fn detached_restore_merges_alias_mappings_without_merging_custody() -> eidetica::Result<()> {
    use eidetica::{
        Error, FixedClock, Instance, NewAccount,
        account::AccountError,
        auth::{AuthKey, AuthSettings, Permission, SigKey},
        backend::{BackendImpl, database::InMemory},
    };
    use serde_json::Value;
    use std::sync::Arc;
    use zeroize::Zeroizing;

    const OWNER: &str = "owner";
    const ALIAS: &str = "alias";
    const OWNER_PASSWORD: &str = "owner-password";
    const ALIAS_PASSWORD: &str = "alias-password";
    let password_for = |name: &str| -> eidetica::Result<Zeroizing<String>> {
        let password = match name {
            OWNER => OWNER_PASSWORD,
            ALIAS => ALIAS_PASSWORD,
            _ => panic!("unexpected restore login {name}"),
        };
        Ok(Zeroizing::new(password.to_owned()))
    };

    // The aliases describe the same key identically, but have different last logins.
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let hold = clock.hold();
    let (instance, mut owner) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        clock.clone(),
        NewAccount::with_password(OWNER, OWNER_PASSWORD),
    )
    .await?;
    let device = instance.id();
    let account = owner.account().id().clone();
    let owner_id = owner.login_id().to_owned();
    let shared = owner.get_default_key()?;
    let signer = owner.get_signing_key(&shared)?;
    let alias_id = owner
        .admin()
        .await?
        .register_account_login(
            &account,
            signer.clone(),
            NewAccount::with_password(ALIAS, ALIAS_PASSWORD),
        )
        .await?;
    drop(hold);
    clock.advance(10_000);
    let mut alias = instance.login_account(ALIAS, ALIAS_PASSWORD).await?;
    let private = alias.add_private_key(Some("alias only")).await?;

    let mut auth = AuthSettings::new();
    auth.add_key(
        &shared,
        AuthKey::active(Some("shared"), Permission::Admin(0)),
    )?;
    let mut settings = Doc::new();
    settings.set("auth", auth.as_doc().clone());
    let common = Database::create(&instance, signer.clone(), settings).await?;
    let left = Database::create(&instance, signer.clone(), Doc::new()).await?;
    let right = Database::create(&instance, signer, Doc::new()).await?;
    let named = SigKey::from_name("shared");
    let direct = SigKey::from_pubkey(&shared);
    for (login, target) in [(&mut owner, &left), (&mut alias, &right)] {
        login
            .map_key(&shared, common.root_id(), named.clone())
            .await?;
        login
            .map_key(&shared, target.root_id(), direct.clone())
            .await?;
    }
    assert_eq!(owner.key_mapping(&shared, right.root_id())?, None);
    assert_eq!(alias.key_mapping(&shared, left.root_id())?, None);
    let [common, left, right] = [common, left, right].map(|target| target.root_id().clone());

    let temp = tempfile::tempdir()?;
    let path = temp.path().join("native.json");
    instance.snapshot_to_path(&path)?;
    let source = Zeroizing::new(std::fs::read(&path)?);
    drop((owner, alias, instance));

    let mut wrong_requested = false;
    let wrong = InMemory::prepare_managed_account_restore(&source, |name| {
        if name == ALIAS {
            wrong_requested = true;
            Ok(Zeroizing::new("wrong-password".to_owned()))
        } else {
            password_for(name)
        }
    })
    .await;
    assert!(
        wrong_requested && wrong.is_err(),
        "wrong password must hold restore"
    );

    let mut requests = 0;
    let interrupted = InMemory::prepare_managed_account_restore(&source, |name| {
        requests += 1;
        if requests == 2 {
            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
        }
        password_for(name)
    })
    .await;
    assert_eq!(requests, 2);
    assert!(
        interrupted.is_err(),
        "second password cancellation must hold restore"
    );

    let prepared = InMemory::prepare_managed_account_restore(&source, password_for).await?;
    let backend: InMemory = serde_json::from_slice(&prepared)?;
    assert!(backend.uses_managed_local_account_state());
    let restored = Instance::open_backend(Box::new(backend)).await?;
    assert_eq!(restored.id(), device);

    let mut native: Value = serde_json::from_slice(&source)?;
    let native_record =
        |name: &str| serde_json::from_value::<Vec<u8>>(native["local_accounts"][name].clone());
    let engine = restored.backend().local_engine().unwrap();
    // Read custody before logging in again, which legitimately updates last_login.
    for (name, id, timestamp) in [
        (OWNER, &owner_id, 1_700_000_000_i64),
        (ALIAS, &alias_id, 1_700_000_010),
    ] {
        let login = format!("login:{name}");
        assert!(engine.local_account_record(&login).await? == Some(native_record(&login)?));
        let state = format!("account-state:{id}");
        assert!(engine.local_account_record(&state).await?.is_none());
        let old: Value = serde_json::from_slice(&native_record(&state)?)?;
        let new: Value = serde_json::from_slice(
            &engine
                .local_account_record(&format!("account-credentials:{id}"))
                .await?
                .expect("restored custody"),
        )?;
        assert_eq!(old["last_login"].as_i64(), Some(timestamp));
        assert_eq!(new["last_login"], old["last_login"]);
        assert!(
            new["credentials"] == old["credentials"],
            "changed bundle for {name}"
        );
    }

    let owner = restored.login_account(OWNER, OWNER_PASSWORD).await?;
    let alias = restored.login_account(ALIAS, ALIAS_PASSWORD).await?;
    for (login, id) in [(&owner, &owner_id), (&alias, &alias_id)] {
        assert_eq!(login.login_id(), id);
        assert_eq!(login.account().id(), &account);
        assert_eq!(login.get_default_key()?, shared);
        for (root, mapping) in [(&common, &named), (&left, &direct), (&right, &direct)] {
            assert_eq!(login.key_mapping(&shared, root)?.as_ref(), Some(mapping));
            assert_eq!(login.open_database(root).await?.root_id(), root);
        }
    }
    assert_eq!(owner.list_keys()?, std::slice::from_ref(&shared));
    assert!(owner.get_signing_key(&private).is_err());
    assert_eq!(alias.get_signing_key(&private)?.public_key(), private);
    drop((owner, alias, restored));

    // Change only one of the identical mappings; both identities grant access.
    let state = format!("account-state:{alias_id}");
    let mut alias_state: Value = serde_json::from_slice(&native_record(&state)?)?;
    alias_state["keys"][shared.to_string()]["database_sigkeys"][common.to_string()] = Value::Null;
    native["local_accounts"][&state] = serde_json::to_value(serde_json::to_vec(&alias_state)?)?;
    let conflict = Zeroizing::new(serde_json::to_vec(&native)?);
    let result = InMemory::prepare_managed_account_restore(&conflict, password_for).await;
    assert!(matches!(result, Err(Error::Account(error))
        if matches!(*error, AccountError::OfflineRestoreHeld { ref account_id, reason: "conflicting working-state rows" }
            if account_id == &account)));
    assert!(std::fs::read(path)?.as_slice() == source.as_slice());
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
