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

async fn retained_session_opens_later_reference(
    creator: &mut eidetica::AccountSession,
    observer: &eidetica::AccountSession,
    extra: &eidetica::auth::crypto::PublicKey,
    synchronous_before_barrier: bool,
) -> eidetica::ID {
    use eidetica::{auth::crypto::verify_entry_signature, store::DocStore};

    assert_eq!(creator.account().id(), observer.account().id());
    assert!(observer.get_signing_key(extra).is_ok());
    let target = creator.create_database(Doc::new(), extra).await.unwrap();
    if synchronous_before_barrier {
        assert_eq!(
            observer.find_key(target.root_id()).unwrap().as_ref(),
            Some(extra),
            "an acknowledged embedded managed write refreshed the peer's view"
        );
    }
    creator
        .set_reference("app", "later", target.root_id())
        .await
        .unwrap();
    assert_eq!(
        observer.reference("app", "later").await.unwrap().as_ref(),
        Some(target.root_id()),
        "the ordinary catalog already sees the target"
    );
    // No refresh, callback drain, retry, or re-login before the open.
    let opened = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        observer.open_reference("app", "later"),
    )
    .await
    .expect("retained open stalled")
    .expect("a retained session must open a newly mapped target")
    .unwrap();
    let tx = opened.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("message", "retained session")
        .await
        .unwrap();
    let entry = tx.commit().await.unwrap();
    verify_entry_signature(&opened.get_entry(entry).await.unwrap(), extra).unwrap();

    // Explicit read-and-install barrier for synchronous lookup compatibility.
    assert!(
        observer
            .databases()
            .await
            .unwrap()
            .iter()
            .any(|row| row.database_id == *target.root_id())
    );
    assert_eq!(
        observer.find_key(target.root_id()).unwrap().as_ref(),
        Some(extra)
    );
    target.root_id().clone()
}

/// A fresh Instance whose storage was switched to managed local
/// Account state before initialization: the only supported activation.
async fn managed_local_instance() -> eidetica::Instance {
    use eidetica::{Instance, NewAccount, backend::LocalAccountStateFormat};
    let backend = crate::helpers::test_backend().await;
    backend
        .activate_managed_local_account_state()
        .await
        .unwrap();
    let (instance, _admin) = Instance::create_backend(backend, NewAccount::passwordless("admin"))
        .await
        .expect("managed storage initializes and bootstraps its admin");
    assert_eq!(
        instance
            .backend()
            .local_engine()
            .unwrap()
            .local_account_state_format()
            .await
            .unwrap(),
        LocalAccountStateFormat::Managed
    );
    instance
}

async fn user_with_key(
    managed: bool,
    username: &str,
) -> (
    eidetica::Instance,
    eidetica::AccountSession,
    eidetica::auth::crypto::PublicKey,
) {
    if !managed {
        return crate::helpers::test_local_instance_with_user_and_key(username, None).await;
    }
    let instance = managed_local_instance().await;
    crate::helpers::create_account(&instance, username, "")
        .await
        .unwrap();
    let mut user = instance.login_account(username, "").await.unwrap();
    let key = user.add_private_key(None).await.unwrap();
    (instance, user, key)
}

async fn retained_embedded(managed: bool) {
    let (instance, mut creator, extra) = user_with_key(managed, "mapping-owner").await;
    let observer = instance.login_account("mapping-owner", "").await.unwrap();
    retained_session_opens_later_reference(&mut creator, &observer, &extra, managed).await;
}

#[tokio::test]
async fn retained_embedded_session_opens_later_reference() {
    retained_embedded(false).await;
}

#[tokio::test]
async fn managed_retained_embedded_session_opens_later_reference() {
    retained_embedded(true).await;
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn retained_unix_session_opens_later_reference() {
    retained_unix(false).await;
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn managed_retained_unix_session_opens_later_reference() {
    retained_unix(true).await;
}

#[cfg(all(unix, feature = "service"))]
async fn retained_unix(managed: bool) {
    use eidetica::{Instance, service::ServiceServer};
    use std::os::unix::fs::PermissionsExt;

    let (owner, _, extra) = user_with_key(managed, "mapping-owner").await;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = directory.path().join("state.sock");
    let server = ServiceServer::bind(owner, &socket).await.unwrap();
    let (shutdown, receiver) = tokio::sync::watch::channel(());
    let task = tokio::spawn(server.run(receiver));
    let url = format!("unix://{}", socket.display());
    let creator_client = Instance::connect(&url).await.unwrap();
    let observer_client = Instance::connect(&url).await.unwrap();
    let mut creator = creator_client
        .login_account("mapping-owner", "")
        .await
        .unwrap();
    let observer = observer_client
        .login_account("mapping-owner", "")
        .await
        .unwrap();
    let target =
        retained_session_opens_later_reference(&mut creator, &observer, &extra, false).await;
    if managed {
        // Exercise a separate write after the immediate-open and inventory
        // barriers. Nothing on the observer socket can actively refresh this
        // mapping: the existing DB watch is the only source of progress.
        let passive = creator.create_database(Doc::new(), &extra).await.unwrap();
        wait_for_passive_view(|| {
            observer.find_key(passive.root_id()).ok().flatten().as_ref() == Some(&extra)
        })
        .await;
        let replacement = observer_client
            .login_account("mapping-owner", "")
            .await
            .unwrap();
        assert!(
            observer.find_key(&target).is_err(),
            "a prior proof's view must be retired"
        );
        assert_eq!(replacement.find_key(&target).unwrap(), Some(extra));
    }
    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[cfg(all(unix, feature = "service"))]
async fn wait_for_passive_view(mut ready: impl FnMut() -> bool) {
    use std::time::Duration;
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        while !ready() {
            tick.tick().await;
        }
    })
    .await
    .expect("the retained Unix session did not observe the write");
}

async fn managed_permission_fixture() -> (eidetica::Instance, eidetica::AccountSession) {
    use eidetica::{
        Instance, NewAccount,
        auth::{AuthKey, Permission, crypto::PrivateKey},
        backend::{BackendImpl, database::InMemory},
    };

    let backend = InMemory::new();
    backend
        .activate_managed_local_account_state()
        .await
        .unwrap();
    let (instance, owner) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let observer_key = PrivateKey::generate();
    let tx = owner.account().database().new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(
            &observer_key.public_key(),
            AuthKey::active(None, Permission::Admin(5)),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    owner
        .admin()
        .await
        .unwrap()
        .register_account_login(
            owner.account().id(),
            observer_key,
            NewAccount::passwordless("observer"),
        )
        .await
        .unwrap();
    (instance, owner)
}

#[tokio::test]
async fn managed_key_import_preserves_existing_account_mapping() {
    use eidetica::auth::crypto::PrivateKey;

    let (instance, mut owner) = managed_permission_fixture().await;
    let mut alias = instance.login_account("observer", "").await.unwrap();
    let app_key = PrivateKey::generate();
    let key = owner
        .import_private_key(app_key.clone(), Some("app"))
        .await
        .unwrap();
    let target = owner.create_database(Doc::new(), &key).await.unwrap();
    assert_eq!(owner.find_key(target.root_id()).unwrap(), Some(key.clone()));
    assert_eq!(alias.find_key(target.root_id()).unwrap(), None);

    // The caller supplies the same app key to a second bundle. Custody
    // changes for this login, but no Account-wide mapping should change.
    alias.import_private_key(app_key, None).await.unwrap();
    for login in [&owner, &alias] {
        assert_eq!(login.find_key(target.root_id()).unwrap(), Some(key.clone()));
        login.open_database(target.root_id()).await.unwrap();
    }
}

#[tokio::test]
async fn managed_database_creation_keeps_each_login_default() {
    use eidetica::{
        FixedClock, Instance, NewAccount,
        auth::{Permission, crypto::PrivateKey},
    };

    let backend = crate::helpers::test_backend().await;
    backend
        .activate_managed_local_account_state()
        .await
        .unwrap();
    let clock = std::sync::Arc::new(FixedClock::default());
    let _hold = clock.hold();
    let (instance, owner) = Instance::create_backend_with_clock(
        backend,
        clock.clone(),
        NewAccount::passwordless("owner"),
    )
    .await
    .unwrap();
    let owner_key = owner.get_default_key().unwrap();
    clock.advance(1_000); // The owner's flagged description sorts first.
    let other = PrivateKey::generate();
    let other_key = other.public_key();
    set_account_permission(&owner, &other_key, Permission::Admin(5)).await;
    owner
        .admin()
        .await
        .unwrap()
        .register_account_login(
            owner.account().id(),
            other,
            NewAccount::passwordless("other"),
        )
        .await
        .unwrap();
    let mut alias = instance.login_account("other", "").await.unwrap();
    alias
        .import_private_key(owner.get_signing_key(&owner_key).unwrap(), None)
        .await
        .unwrap();
    assert_eq!(alias.account().id(), owner.account().id());
    assert_eq!(
        alias.list_keys().unwrap(),
        vec![owner_key.clone(), other_key.clone()]
    );
    assert_eq!(alias.get_default_key().unwrap(), other_key);
    alias.create_database(Doc::new(), &owner_key).await.unwrap();
    assert_eq!(alias.get_default_key().unwrap(), other_key);
    assert_eq!(owner.get_default_key().unwrap(), owner_key);
}

async fn set_account_permission(
    owner: &eidetica::AccountSession,
    key: &eidetica::auth::crypto::PublicKey,
    permission: eidetica::auth::Permission,
) {
    let tx = owner.account().database().new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(key, eidetica::auth::AuthKey::active(None, permission))
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn managed_partial_key_import_repair_unix() {
    use eidetica::{Instance, service::ServiceServer};
    use std::os::unix::fs::PermissionsExt;

    let (instance, owner) = managed_permission_fixture().await;
    let held = eidetica::auth::crypto::PrivateKey::generate();
    let target = Database::create(&instance, held.clone(), Doc::new())
        .await
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = directory.path().join("repair.sock");
    let server = ServiceServer::bind(instance, &socket).await.unwrap();
    let (shutdown, receiver) = tokio::sync::watch::channel(());
    let task = tokio::spawn(server.run(receiver));
    let client = Instance::connect(&format!("unix://{}", socket.display()))
        .await
        .unwrap();
    let observer = client.login_account("observer", "").await.unwrap();
    repair_partial_import(&owner, &client, observer, &held, &target).await;
    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

async fn repair_partial_import(
    owner: &eidetica::AccountSession,
    instance: &eidetica::Instance,
    mut login: eidetica::AccountSession,
    held: &eidetica::auth::crypto::PrivateKey,
    target: &Database,
) {
    use eidetica::{
        Error,
        account::AccountError,
        auth::{Permission, SigKey},
    };

    let name = login.username().to_owned();
    let root = login.get_default_key().unwrap();
    let key = held.public_key();
    let sigkey = SigKey::from_pubkey(&key);
    set_account_permission(owner, &root, Permission::Read).await;
    let error = login
        .import_private_key(held.clone(), Some("pending description"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Account(err) if matches!(err.as_ref(), AccountError::KeyMetadataIncomplete { key_id, .. } if key_id == &key.to_string()))
    );
    login.logout().unwrap();
    let mut login = instance.login_account(&name, "").await.unwrap();
    let engine = owner.backend().local_engine().unwrap();
    let record = format!("account-credentials:{}", login.login_id());
    let before = engine.local_account_record(&record).await.unwrap().unwrap();
    assert_eq!(login.get_signing_key(&key).unwrap().public_key(), key);
    assert_eq!(login.key_mapping(&key, target.root_id()).unwrap(), None);
    let error = login
        .repair_key_metadata(&key, Some("read-only"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Account(err) if matches!(*err, AccountError::InsufficientPermissions))
    );

    set_account_permission(owner, &root, Permission::Write(5)).await;
    let error = login
        .repair_key_metadata(&owner.get_default_key().unwrap(), None)
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Account(err) if matches!(*err, AccountError::KeyNotFound { .. }))
    );
    let error = login
        .import_private_key(held.clone(), None)
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Account(err) if matches!(*err, AccountError::KeyAlreadyExists { .. }))
    );
    assert!(
        login
            .map_key(&key, target.root_id(), sigkey.clone())
            .await
            .is_err()
    );

    login
        .repair_key_metadata(&key, Some("recovered"))
        .await
        .unwrap();
    assert_eq!(login.key_display_name(&key), Some("recovered"));
    assert_eq!(login.key_mapping(&key, target.root_id()).unwrap(), None);
    login
        .map_key(&key, target.root_id(), sigkey.clone())
        .await
        .unwrap();
    login
        .repair_key_metadata(&key, Some("must not overwrite"))
        .await
        .unwrap();
    assert_eq!(login.key_display_name(&key), Some("recovered"));
    assert_eq!(
        login.key_mapping(&key, target.root_id()).unwrap(),
        Some(sigkey)
    );
    assert_eq!(
        login
            .open_database(target.root_id())
            .await
            .unwrap()
            .root_id(),
        target.root_id()
    );
    set_account_permission(owner, &root, Permission::Read).await;
    let error = login.repair_key_metadata(&key, None).await.unwrap_err();
    assert!(
        matches!(error, Error::Account(err) if matches!(*err, AccountError::InsufficientPermissions))
    );
    assert!(engine.local_account_record(&record).await.unwrap().unwrap() == before);
}

async fn revoke_mapping_authority(
    owner: &eidetica::AccountSession,
    observer: &mut eidetica::AccountSession,
) -> (eidetica::Database, eidetica::auth::crypto::PublicKey) {
    use eidetica::auth::SigKey;

    let key = observer.get_default_key().unwrap();
    let target = observer.create_database(Doc::new(), &key).await.unwrap();
    assert_eq!(
        observer.key_mapping(&key, target.root_id()).unwrap(),
        Some(SigKey::from_pubkey(&key))
    );
    // Only the Account's authorization changes, not its working state or the
    // app database's Auth. The author of the revoke retains its authority.
    let tx = owner.account().database().new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .revoke_auth_key(&key)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (target, key)
}

async fn assert_mapping_authority_retired(
    observer: &eidetica::AccountSession,
    target: &eidetica::Database,
    key: &eidetica::auth::crypto::PublicKey,
) {
    assert!(observer.open_database(target.root_id()).await.is_err());
    assert!(observer.databases().await.is_err());
    assert!(observer.find_key(target.root_id()).is_err());
    assert!(observer.key_mapping(key, target.root_id()).is_err());
    assert!(target.current_permission().await.unwrap().can_write());
}

#[tokio::test]
async fn managed_embedded_mapping_view_retires_on_account_permission_change() {
    let (instance, owner) = managed_permission_fixture().await;
    let mut observer = instance.login_account("observer", "").await.unwrap();
    let (target, key) = revoke_mapping_authority(&owner, &mut observer).await;
    assert!(
        observer.find_key(target.root_id()).is_err(),
        "Account-only commit must retire the embedded view on return"
    );
    assert_mapping_authority_retired(&observer, &target, &key).await;
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn managed_unix_mapping_view_retires_on_account_permission_change() {
    use eidetica::{Instance, service::ServiceServer};
    use std::os::unix::fs::PermissionsExt;

    let (instance, owner) = managed_permission_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("permissions.sock");
    let server = ServiceServer::bind(instance, &socket).await.unwrap();
    let (shutdown, receiver) = tokio::sync::watch::channel(());
    let task = tokio::spawn(server.run(receiver));
    let client = Instance::connect(format!("unix://{}", socket.display()))
        .await
        .unwrap();
    let mut observer = client.login_account("observer", "").await.unwrap();
    let (target, key) = revoke_mapping_authority(&owner, &mut observer).await;
    wait_for_passive_view(|| observer.find_key(target.root_id()).is_err()).await;
    assert_mapping_authority_retired(&observer, &target, &key).await;
    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Every Entry of every root on `instance`, as raw subtree and metadata bytes.
async fn all_entry_bytes(instance: &eidetica::Instance) -> Vec<Vec<u8>> {
    let engine = instance.backend().local_engine().unwrap();
    let mut bytes = Vec::new();
    for root in engine.all_roots().await.unwrap() {
        for entry in engine.get_tree(&root).await.unwrap() {
            for name in entry.subtrees() {
                match entry.data(&name) {
                    Ok(data) => bytes.push(data.to_vec()),
                    // A Store edge can remain in history without data.
                    Err(eidetica::Error::Store(error)) if error.is_not_found() => {}
                    Err(error) => panic!("could not inspect Entry subtree: {error}"),
                }
            }
            bytes.extend(entry.metadata().cloned());
        }
    }
    bytes
}

fn contains(haystack: &[Vec<u8>], needle: &str) -> bool {
    contains_bytes(haystack, needle.as_bytes())
}

fn contains_bytes(haystack: &[Vec<u8>], needle: &[u8]) -> bool {
    assert!(!needle.is_empty());
    haystack
        .iter()
        .any(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
}

/// Two logins with disjoint keys for one Account on one Instance share its
/// working set: a login sees the other's tracking without relogin, never
/// selects a key it does not hold, and no credential reaches any Entry.
#[tokio::test]
async fn managed_logins_sharing_an_account_share_working_state_not_keys() {
    use eidetica::{
        NewAccount,
        account::SyncSettings,
        auth::{AuthKey, Permission, crypto::PrivateKey},
    };

    let instance = managed_local_instance().await;
    const PASSWORD: &str = "fixture-password-must-stay-out-of-entries";
    crate::helpers::create_account(&instance, "owner", PASSWORD)
        .await
        .unwrap();
    let mut owner = instance.login_account("owner", PASSWORD).await.unwrap();
    let owner_key = owner.get_default_key().unwrap();
    let second_key = PrivateKey::generate();
    let second_public = second_key.public_key();
    let tx = owner.account().database().new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(&second_public, AuthKey::active(None, Permission::Admin(5)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let admin = instance.login_account("admin", "").await.unwrap();
    admin
        .admin()
        .await
        .unwrap()
        .register_account_login(
            owner.account().id(),
            second_key.clone(),
            NewAccount::passwordless("owner-laptop"),
        )
        .await
        .unwrap();
    // Logged in before the target exists.
    let mut second = instance.login_account("owner-laptop", "").await.unwrap();
    assert_eq!(second.account().id(), owner.account().id());
    assert_eq!(second.list_keys().unwrap(), vec![second_public.clone()]);

    let target = owner.create_database(Doc::new(), &owner_key).await.unwrap();
    let tracked = second.databases().await.unwrap();
    assert!(
        tracked
            .iter()
            .any(|row| row.database_id == *target.root_id()),
        "the other login's tracking is visible without relogin"
    );
    // The owner's mapping names a key this login does not hold: inert.
    assert_eq!(second.find_key(target.root_id()).unwrap(), None);
    assert!(second.open_database(target.root_id()).await.is_err());
    assert!(second.get_signing_key(&owner_key).is_err());

    // A local mapping cannot grant the other key access to the target.
    use eidetica::auth::SigKey;
    second
        .map_key(
            &second_public,
            target.root_id(),
            SigKey::from_pubkey(&second_public),
        )
        .await
        .unwrap();
    assert_eq!(
        second.find_key(target.root_id()).unwrap(),
        Some(second_public.clone())
    );
    assert!(second.open_database(target.root_id()).await.is_err());
    assert!(
        second
            .map_key(
                &owner_key,
                target.root_id(),
                SigKey::from_pubkey(&owner_key)
            )
            .await
            .is_err()
    );
    second
        .track_database(target.root_id(), &second_public, SyncSettings::disabled())
        .await
        .unwrap_err(); // second_key has no Auth on the target
    // A read-only login can retain custody even when it cannot publish the
    // new key's description. Recover the same key on relogin, not a new one.
    let held = PrivateKey::generate();
    let held_id = held.public_key();
    let held_target = Database::create(&instance, held.clone(), Doc::new())
        .await
        .unwrap();
    repair_partial_import(&owner, &instance, second, &held, &held_target).await;
    assert!(owner.get_signing_key(&held_id).is_err());
    owner.logout().unwrap();
    let owner = instance.login_account("owner", PASSWORD).await.unwrap();
    assert_eq!(owner.list_keys().unwrap(), vec![owner_key.clone()]);
    assert_eq!(
        owner.find_key(target.root_id()).unwrap(),
        Some(owner_key.clone())
    );

    let history = all_entry_bytes(&instance).await;
    // Positive control: the scan reads local working-state rows.
    assert!(contains(&history, &target.root_id().to_string()));
    assert!(!contains(&history, PASSWORD));
    let engine = instance.backend().local_engine().unwrap();
    let raw = engine
        .local_account_record(&format!("account-credentials:{}", owner.login_id()))
        .await
        .unwrap()
        .unwrap();
    let private: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let bundle = &private["credentials"]["bundle"];
    let salt = bundle["salt"]
        .as_str()
        .expect("private envelope positive control");
    assert!(!contains(&history, salt));
    for field in ["nonce", "ciphertext"] {
        let raw: Vec<u8> = serde_json::from_value(bundle[field].clone())
            .expect("private envelope positive control");
        assert!(
            !contains_bytes(&history, &raw),
            "raw credential field in an Entry: {field}"
        );
        assert!(
            !contains(&history, &bundle[field].to_string()),
            "serialized credential field in an Entry: {field}"
        );
    }
    for key in [owner.get_signing_key(&owner_key).unwrap(), second_key, held] {
        assert!(
            !contains(&history, &key.to_prefixed_string()),
            "private key bytes in an Entry"
        );
    }
}

/// Parent, child and sibling Accounts on one Instance keep separate working
/// sets; nothing is inherited through ancestry or a shared user.
#[tokio::test]
async fn managed_parent_child_and_sibling_accounts_are_isolated() {
    use eidetica::NewAccount;

    let instance = managed_local_instance().await;
    let mut parent = instance.login_account("admin", "").await.unwrap();
    let personal = parent.get_default_key().unwrap();
    let owner = parent.create_identity("owner", &personal).await.unwrap();
    parent
        .admin()
        .await
        .unwrap()
        .provision_owned_app("notes", &owner, NewAccount::passwordless("notes-local"))
        .await
        .unwrap();
    parent
        .admin()
        .await
        .unwrap()
        .provision_owned_app("sibling", &owner, NewAccount::passwordless("sibling"))
        .await
        .unwrap();

    let mut child = instance.login_account("notes-local", "").await.unwrap();
    let mut sibling = instance.login_account("sibling", "").await.unwrap();
    let parent_db = parent.create_database(Doc::new(), &personal).await.unwrap();
    let child_key = child.get_default_key().unwrap();
    let child_db = child.create_database(Doc::new(), &child_key).await.unwrap();
    let sibling_key = sibling.get_default_key().unwrap();
    let sibling_db = sibling
        .create_database(Doc::new(), &sibling_key)
        .await
        .unwrap();

    let ids = |rows: Vec<eidetica::account::TrackedDatabase>| {
        rows.into_iter()
            .map(|row| row.database_id)
            .collect::<Vec<_>>()
    };
    let parent_rows = ids(parent.databases().await.unwrap());
    let child_rows = ids(child.databases().await.unwrap());
    let sibling_rows = ids(sibling.databases().await.unwrap());
    assert!(parent_rows.contains(parent_db.root_id()));
    assert!(!parent_rows.contains(child_db.root_id()));
    assert!(!parent_rows.contains(sibling_db.root_id()));
    assert_eq!(child_rows, vec![child_db.root_id().clone()]);
    assert_eq!(sibling_rows, vec![sibling_db.root_id().clone()]);
    for (session, foreign) in [
        (&child, parent_db.root_id()),
        (&sibling, child_db.root_id()),
        (&parent, sibling_db.root_id()),
    ] {
        assert_eq!(session.find_key(foreign).unwrap(), None);
    }
}

#[tokio::test]
async fn offline_restore_combines_only_compatible_rows_and_preserves_alias_custody() {
    use eidetica::{
        FixedClock, Instance, NewAccount,
        account::{AccountError, SyncSettings},
        backend::database::InMemory,
    };
    use zeroize::Zeroizing;

    let clock = std::sync::Arc::new(FixedClock::default());
    let _hold = clock.hold(); // Identical descriptions of the common key in both native rows.
    let (source, mut first) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        clock.clone(),
        NewAccount::with_password("first", "first-fixture"),
    )
    .await
    .unwrap();
    let common = first.get_default_key().unwrap();
    first
        .admin()
        .await
        .unwrap()
        .register_account_login(
            first.account().id(),
            first.get_signing_key(&common).unwrap(),
            NewAccount::with_password("second", "second-fixture"),
        )
        .await
        .unwrap();
    let mut second = source
        .login_account("second", "second-fixture")
        .await
        .unwrap();
    let extra = first.add_private_key(Some("first only")).await.unwrap();
    let private_target = first.create_database(Doc::new(), &extra).await.unwrap();
    let shared = second.create_database(Doc::new(), &common).await.unwrap();
    let settings = second
        .tracked_database(shared.root_id())
        .await
        .unwrap()
        .unwrap()
        .sync_settings;
    first
        .track_database(shared.root_id(), &common, settings.clone())
        .await
        .unwrap();
    let engine = source.backend().local_engine().unwrap();
    let image = || serde_json::to_vec(engine.as_any().downcast_ref::<InMemory>().unwrap()).unwrap();
    let native = image();
    let passwords = |name: &str| Ok(Zeroizing::new(format!("{name}-fixture")));
    assert!(
        InMemory::prepare_managed_account_restore(&native, |_| Ok(Zeroizing::new(
            "wrong".to_string()
        )))
        .await
        .is_err()
    );
    let prepared = InMemory::prepare_managed_account_restore(&native, passwords)
        .await
        .unwrap();
    let restored = Instance::open_backend(Box::new(
        serde_json::from_slice::<InMemory>(&prepared).unwrap(),
    ))
    .await
    .unwrap();
    assert_eq!(restored.id(), source.id());
    let imported = restored.backend().local_engine().unwrap();
    let history = all_entry_bytes(&restored).await;
    assert!(contains(&history, &private_target.root_id().to_string()));
    for login in [&first, &second] {
        let directory = format!("login:{}", login.username());
        assert!(
            engine.local_account_record(&directory).await.unwrap()
                == imported.local_account_record(&directory).await.unwrap()
        );
        let old = format!("account-state:{}", login.login_id());
        let new = format!("account-credentials:{}", login.login_id());
        assert!(imported.local_account_record(&old).await.unwrap().is_none());
        let original: serde_json::Value =
            serde_json::from_slice(&engine.local_account_record(&old).await.unwrap().unwrap())
                .unwrap();
        let private: serde_json::Value =
            serde_json::from_slice(&imported.local_account_record(&new).await.unwrap().unwrap())
                .unwrap();
        assert!(
            original["credentials"] == private["credentials"]
                && original["last_login"] == private["last_login"]
        );
        let bundle = &private["credentials"]["bundle"];
        assert!(!contains(&history, bundle["salt"].as_str().unwrap()));
        for field in ["ciphertext", "nonce"] {
            let bytes: Vec<u8> = serde_json::from_value(bundle[field].clone()).unwrap();
            assert!(!contains_bytes(&history, &bytes));
            assert!(!contains(&history, &bundle[field].to_string()));
        }
    }
    let restored_first = restored
        .login_account("first", "first-fixture")
        .await
        .unwrap();
    let restored_second = restored
        .login_account("second", "second-fixture")
        .await
        .unwrap();
    assert_eq!(
        restored_first.list_keys().unwrap(),
        first.list_keys().unwrap()
    );
    assert_eq!(restored_second.list_keys().unwrap(), vec![common.clone()]);
    assert_eq!(
        restored_first
            .open_database(private_target.root_id())
            .await
            .unwrap()
            .root_id(),
        private_target.root_id()
    );
    assert!(
        restored_second
            .tracked_database(private_target.root_id())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        restored_second
            .open_database(private_target.root_id())
            .await
            .is_err()
    );
    assert!(
        restored_second
            .open_database(shared.root_id())
            .await
            .is_ok()
    );

    // Source remains native. Change exactly one preference on one alias.
    // Do not pick a winner, union flags, or return a partly converted image.
    first
        .track_database(
            shared.root_id(),
            &common,
            SyncSettings {
                sync_enabled: !settings.sync_enabled,
                ..settings
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(InMemory::prepare_managed_account_restore(&image(), passwords).await,
        Err(eidetica::Error::Account(error)) if matches!(*error, AccountError::OfflineRestoreHeld { ref account_id, reason: "conflicting working-state rows" } if account_id == first.account().id()))
    );
    assert!(
        source
            .login_account("second", "second-fixture")
            .await
            .unwrap()
            .get_signing_key(&extra)
            .is_err()
    );
}
