//! Reference writes use the caller-held Account signer, not the target key or login.

use std::collections::BTreeSet;

use eidetica::{
    AccountSession, Database, Error, ID, Instance, NewAccount,
    account::AccountSigner,
    auth::{
        AuthError,
        crypto::{PublicKey, generate_keypair, verify_entry_signature},
        types::{
            AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds,
            SigKey, TreeReference,
        },
    },
    backend::database::InMemory,
    crdt::Doc,
    store::DocStore,
};

const APP: &str = "app";
const ALIAS: &str = "target";

async fn roots(server: &Instance) -> BTreeSet<ID> {
    server
        .backend()
        .local_engine()
        .unwrap()
        .all_roots()
        .await
        .unwrap()
        .into_iter()
        .collect()
}

fn permission_denied(error: &Error) -> bool {
    matches!(error, Error::Auth(e) if matches!(e.as_ref(), AuthError::PermissionDenied { .. }))
}

fn missing_direct_grant(error: &Error) -> bool {
    matches!(error, Error::Auth(e) if matches!(e.as_ref(), AuthError::KeyNotFound { .. }))
}

async fn assert_preallocation_failure(
    server: &Instance,
    owner: &AccountSession,
    caller: &mut AccountSession,
    expected: fn(&Error) -> bool,
    case: &str,
) {
    let before = roots(server).await;
    let account = owner.account().database();
    let snapshot = account.snapshot().await.unwrap();
    let alias = owner.reference(APP, ALIAS).await.unwrap();
    let keys = caller.list_keys().unwrap();
    let tracked = caller.databases().await.unwrap();

    let error = caller.check_reference_write(APP, ALIAS).await.unwrap_err();
    assert!(expected(&error), "{case} preflight: {error:?}");
    let error = caller
        .new_database()
        .name(case)
        .with_reference(APP, ALIAS)
        .initialize_store::<DocStore, _, _>("seed", |_| async {
            panic!("a denied build ran its genesis initializer")
        })
        .build()
        .await
        .unwrap_err();
    assert!(expected(&error), "{case} build: {error:?}");
    assert!(error.created_database_id().is_none(), "{case}: {error:?}");
    assert_eq!(roots(server).await, before, "{case} allocated a root");
    assert_eq!(caller.list_keys().unwrap(), keys, "{case} generated a key");
    assert_eq!(caller.databases().await.unwrap(), tracked);
    assert_eq!(owner.reference(APP, ALIAS).await.unwrap(), alias);
    assert_eq!(account.snapshot().await.unwrap(), snapshot);
}

async fn build_and_check_signatures(
    owner: &AccountSession,
    caller: &mut AccountSession,
    signer: &PublicKey,
    identity: &SigKey,
    name: &str,
) -> (ID, PublicKey) {
    let account = owner.account().database();
    let before = account.snapshot().await.unwrap();
    caller.check_reference_write(APP, ALIAS).await.unwrap();
    assert_eq!(account.snapshot().await.unwrap(), before);

    let (target, key) = caller
        .new_database()
        .name(name)
        .with_reference(APP, ALIAS)
        .build()
        .await
        .unwrap();
    let root = target.root_id();
    assert_eq!(
        owner.reference(APP, ALIAS).await.unwrap().as_ref(),
        Some(root)
    );
    assert_ne!(signer, &key);
    let genesis = target.get_entry(root).await.unwrap();
    assert!(genesis.is_root());
    assert_eq!(genesis.id_ref(), root);
    assert_eq!(genesis.auth().key, SigKey::from_pubkey(&key));
    verify_entry_signature(&genesis, &key).unwrap();
    assert!(verify_entry_signature(&genesis, signer).is_err());

    let after = account.snapshot().await.unwrap();
    assert_ne!(after, before);
    assert_eq!(after.tips().len(), 1);
    let link = account.get_entry(after.tips()[0].clone()).await.unwrap();
    assert!(link.in_subtree("refs:app"));
    assert_eq!(&link.auth().key, identity);
    verify_entry_signature(&link, signer).unwrap();
    assert!(verify_entry_signature(&link, &key).is_err());
    (root.clone(), key)
}

async fn assert_authority_read_failure(
    server: &Instance,
    caller: &mut AccountSession,
    fault_root: ID,
    expected_cause: &str,
) {
    let engine = server.backend().local_engine().unwrap();
    let backend = engine.as_any().downcast_ref::<InMemory>().unwrap();
    let before = roots(server).await;
    let keys = caller.list_keys().unwrap();
    let tracked = caller.databases().await.unwrap();
    backend.testing_fail_verified_snapshot_for(Some(fault_root));
    let check = caller.check_reference_write(APP, ALIAS).await;
    let build = caller
        .new_database()
        .with_reference(APP, ALIAS)
        .initialize_store::<DocStore, _, _>("seed", |_| async {
            panic!("an authority read failure ran the genesis initializer")
        })
        .build()
        .await;
    backend.testing_fail_verified_snapshot_for(None);

    assert_eq!(caller.list_keys().unwrap(), keys);
    assert_eq!(caller.databases().await.unwrap(), tracked);
    assert_eq!(
        roots(server).await,
        before,
        "authority failure allocated a root"
    );
    for error in [check.unwrap_err(), build.unwrap_err()] {
        assert!(error.created_database_id().is_none());
        assert!(
            matches!(&error, Error::Io(cause) if cause.to_string() == expected_cause),
            "expected the authority-read cause, got {error:?}"
        );
    }
}

async fn exercise_reference_writes(
    server: &Instance,
    client: &Instance,
    owner: &AccountSession,
) -> (AccountSession, AccountSession) {
    // On the wire, the owner login stays active on this very connection.
    // from_signer proves each caller's distinct key without replacing that login.
    let logged_in = client.login_account("owner", "").await.unwrap();
    assert!(!logged_in.login_id().is_empty());
    assert_eq!(logged_in.account().id(), owner.account().id());
    logged_in.check_reference_write(APP, ALIAS).await.unwrap();

    let account = owner.account().database();
    let (direct_key, direct_id) = generate_keypair();
    let (member_key, member_id) = generate_keypair();
    let identity = Database::create(server, generate_keypair().0, Doc::new())
        .await
        .unwrap();
    let tx = identity.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(&member_id, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let tips = identity.snapshot().await.unwrap().into_tips();

    let tx = account.new_transaction().await.unwrap();
    let settings = tx.get_settings().unwrap();
    // Preserve Read for the revoked direct key and for the member without a
    // delegation path. Both can open the Account but must not be able to link.
    settings
        .set_global_auth_key(AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    settings
        .set_auth_key(&direct_id, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    settings
        .add_delegated_tree(DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                max: Permission::Write(2),
                min: None,
            },
            tree: TreeReference {
                root: identity.root_id().clone(),
                tips: tips.clone(),
            },
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    owner
        .set_reference(APP, ALIAS, identity.root_id())
        .await
        .unwrap();

    let direct = AccountSigner::new(account.root_id().clone(), direct_key);
    let mut caller = AccountSession::from_signer(client, direct.clone())
        .await
        .unwrap();
    assert!(caller.login_id().is_empty());
    assert_eq!(caller.get_default_key().unwrap(), direct_id);
    assert_eq!(
        caller.reference(APP, ALIAS).await.unwrap().as_ref(),
        Some(identity.root_id())
    );
    assert_preallocation_failure(server, owner, &mut caller, permission_denied, "read-only").await;

    // An unlisted key can still read via the wildcard, but only an explicit
    // global hint can use the wildcard to sign the resulting reference Entry.
    let tx = account.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_global_auth_key(AuthKey::active(None, Permission::Write(1)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (unlisted_key, unlisted_id) = generate_keypair();
    let unlisted = AccountSigner::new(account.root_id().clone(), unlisted_key);
    let mut implicit = AccountSession::from_signer(client, unlisted.clone())
        .await
        .unwrap();
    assert_eq!(
        implicit.reference(APP, ALIAS).await.unwrap(),
        Some(identity.root_id().clone())
    );
    let missing = if client.backend().local_engine().is_some() {
        missing_direct_grant
    } else {
        permission_denied
    };
    assert_preallocation_failure(server, owner, &mut implicit, missing, "implicit global").await;
    let global = SigKey::global(&unlisted_id);
    let mut explicit = AccountSession::from_signer(client, unlisted.with_identity(global.clone()))
        .await
        .unwrap();
    build_and_check_signatures(
        owner,
        &mut explicit,
        &unlisted_id,
        &global,
        "explicit global",
    )
    .await;

    let tx = account.new_transaction().await.unwrap();
    let settings = tx.get_settings().unwrap();
    settings
        .set_global_auth_key(AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    settings
        .set_auth_key(&direct_id, AuthKey::active(None, Permission::Write(1)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (direct_root, target_key) =
        build_and_check_signatures(owner, &mut caller, &direct_id, direct.identity(), "direct")
            .await;

    let member = AccountSigner::new(account.root_id().clone(), member_key);
    let mut omitted = AccountSession::from_signer(client, member.clone())
        .await
        .unwrap();
    assert_preallocation_failure(server, owner, &mut omitted, missing, "omitted delegation").await;
    let path = SigKey::Delegation {
        path: vec![DelegationStep {
            tree: identity.root_id().clone(),
            tips,
        }],
        hint: KeyHint::from_pubkey(&member_id),
    };
    let mut stale = AccountSession::from_signer(client, member.clone().with_identity(path.clone()))
        .await
        .unwrap();
    let tx = identity.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(&member_id, AuthKey::active(None, Permission::Write(1)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // Live authority now permits Write (clamped by the delegation max bound),
    // but the configured path still pins the Read grant. Neither
    // reference-write check may refresh those tips.
    if client.backend().local_engine().is_some() {
        assert_eq!(
            stale
                .account()
                .database()
                .current_permission()
                .await
                .unwrap(),
            Permission::Write(2)
        );
    }
    assert_preallocation_failure(
        server,
        owner,
        &mut stale,
        permission_denied,
        "Read-era path",
    )
    .await;
    let before = account.snapshot().await.unwrap();
    let error = stale
        .set_reference(APP, ALIAS, &direct_root)
        .await
        .unwrap_err();
    assert!(permission_denied(&error), "Read-era link: {error:?}");
    assert_eq!(account.snapshot().await.unwrap(), before);

    let SigKey::Delegation { mut path, hint } = path else {
        unreachable!();
    };
    path[0].tips = identity.snapshot().await.unwrap().into_tips();
    let path = SigKey::Delegation { path, hint };
    let mut delegated = AccountSession::from_signer(client, member.with_identity(path.clone()))
        .await
        .unwrap();
    delegated.check_reference_write(APP, ALIAS).await.unwrap();
    let expected_cause = if client.backend().local_engine().is_some() {
        "injected Verified frontier read failure"
    } else {
        "[io::Io] I/O error: could not read live delegated authority"
    };
    assert_authority_read_failure(
        server,
        &mut delegated,
        identity.root_id().clone(),
        expected_cause,
    )
    .await;
    let (linked, _) =
        build_and_check_signatures(owner, &mut delegated, &member_id, &path, "delegated").await;
    assert_ne!(linked, direct_root);

    // The initializer runs after the builder's check but before target genesis.
    // Commit the revocation on the Account and capture its resulting frontier.
    let before = roots(server).await;
    let (capture, mut revoked) = tokio::sync::oneshot::channel();
    let admin_db = account.clone();
    let revoked_key = direct_id.clone();
    let error = caller
        .new_database()
        .name("late revocation")
        .with_key(target_key.clone())
        .with_reference(APP, ALIAS)
        .initialize_store::<DocStore, _, _>("seed", move |seed| async move {
            let tx = admin_db.new_transaction().await?;
            tx.get_settings()?.revoke_auth_key(&revoked_key).await?;
            let revocation = tx.commit().await?;
            capture.send(revocation).unwrap();
            seed.set("phase", "after-revocation").await
        })
        .build()
        .await
        .unwrap_err();
    let known_root = error.created_database_id().cloned();
    let Error::DatabaseCreation { root_id, source } = error else {
        panic!("expected a committed root and a link error: {error:?}");
    };
    let root_id = *root_id;
    assert_eq!(known_root.as_ref(), Some(&root_id));
    assert!(permission_denied(&source), "late link: {source:?}");
    let revocation = revoked
        .try_recv()
        .expect("initializer must commit the revocation");
    let mut expected_roots = before;
    assert!(expected_roots.insert(root_id.clone()));
    assert_eq!(roots(server).await, expected_roots);
    let genesis = server
        .backend()
        .local_engine()
        .unwrap()
        .get(&root_id)
        .await
        .unwrap();
    assert!(genesis.is_root());
    assert_eq!(genesis.id_ref(), &root_id);
    assert!(genesis.in_subtree("seed"));
    verify_entry_signature(&genesis, &target_key).unwrap();
    assert_eq!(
        caller
            .tracked_database(&root_id)
            .await
            .unwrap()
            .unwrap()
            .key_id,
        target_key
    );
    let recovered = caller.open_database(&root_id).await.unwrap();
    assert_eq!(recovered.root_id(), &root_id);
    assert_eq!(
        recovered.current_permission().await.unwrap(),
        Permission::Admin(0)
    );

    // A separate set_reference call cannot reuse the earlier successful check.
    let denied = caller
        .set_reference(APP, ALIAS, &root_id)
        .await
        .unwrap_err();
    assert!(
        permission_denied(&denied),
        "direct link after revoke: {denied:?}"
    );
    assert_eq!(account.snapshot().await.unwrap().tips(), &[revocation]);
    assert_eq!(owner.reference(APP, ALIAS).await.unwrap(), Some(linked));
    assert_preallocation_failure(server, owner, &mut caller, permission_denied, "revoked").await;

    // Revoke the member on the authority tree without changing the Account's
    // delegation grant. A retained path must not keep its previous Write.
    let tx = identity.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .revoke_auth_key(&member_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let revoked_denial = if client.backend().local_engine().is_some() {
        |error: &Error| matches!(error, Error::Auth(e) if matches!(e.as_ref(), AuthError::SigningKeyMismatch { .. }))
    } else {
        permission_denied
    };
    assert_preallocation_failure(
        server,
        owner,
        &mut delegated,
        revoked_denial,
        "revoked delegation",
    )
    .await;
    let owner_signer = owner
        .acting_as(&owner.get_default_key().unwrap(), None)
        .unwrap();
    let owner_caller = AccountSession::from_signer(client, owner_signer)
        .await
        .unwrap();
    (owner_caller, caller)
}

#[tokio::test]
async fn test_account_reference_write_embedded() {
    let (server, owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    exercise_reference_writes(&server, &server, &owner).await;
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn test_account_reference_write_connected() {
    use eidetica::auth::types::KeyStatus;
    use eidetica::service::ServiceServer;
    use std::os::unix::fs::PermissionsExt;

    let (server, owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("service.sock");
    let service = ServiceServer::bind(server.clone(), &path).await.unwrap();
    let (shutdown, rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(service.run(rx));
    let client = Instance::connect(format!("unix://{}", path.display()))
        .await
        .unwrap();
    let (mut caller, mut revoked) = exercise_reference_writes(&server, &client, &owner).await;

    // The retained signer no longer has even Read once wildcard Read is revoked.
    let account = owner.account().database();
    let tx = account.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_global_auth_key(AuthKey::new(None, Permission::Read, KeyStatus::Revoked))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let read_error = revoked.reference(APP, ALIAS).await.unwrap_err();
    assert!(
        matches!(&read_error, Error::Io(e) if e.to_string().contains("[auth::PermissionDenied]")),
        "ordinary Read denial: {read_error:?}"
    );

    for session in [&mut revoked, &mut caller] {
        assert_authority_read_failure(
            &server,
            session,
            account.root_id().clone(),
            "[io::Io] I/O error: could not read live target authority",
        )
        .await;
    }
    assert!(permission_denied(
        &revoked.check_reference_write(APP, ALIAS).await.unwrap_err()
    ));
    caller.check_reference_write(APP, ALIAS).await.unwrap();
    client.remote_connection().unwrap().retire();
    assert_preallocation_failure(
        &server,
        &owner,
        &mut caller,
        |error| matches!(error, Error::Io(e) if e.kind() == std::io::ErrorKind::ConnectionAborted),
        "retired connection",
    )
    .await;

    drop(shutdown);
    task.await.unwrap().unwrap();
}
