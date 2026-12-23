//! Explicit genesis authority uses the same native validator as remote ingest.

use crate::helpers::{LocalBackendTestExt, test_backend, test_instance, test_local_instance};
use eidetica::{
    Database, Entry, Error, ID, Instance, NewAccount, Snapshot,
    auth::{
        AuthSettings,
        crypto::{PrivateKey, verify_entry_signature},
        types::{
            AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, KeyStatus, Permission,
            PermissionBounds, SigKey, TreeReference,
        },
    },
    backend::VerificationStatus,
    constants::SETTINGS,
    crdt::{Codec, Doc, doc::Value},
    database::{
        DatabaseKey,
        scoped::{Decision, Need, Rejection, Selection},
    },
    store::DocStore,
};

fn settings(auth: AuthSettings) -> Doc {
    let mut settings = Doc::new();
    settings.set("auth", auth.as_doc().clone());
    settings
}

fn delegation(root: &ID, tips: Vec<ID>) -> DelegatedTreeRef {
    DelegatedTreeRef {
        tree: TreeReference {
            root: root.clone(),
            tips,
        },
        permission_bounds: PermissionBounds {
            max: Permission::Admin(0),
            min: None,
        },
    }
}

fn delegated_identity(reference: &DelegatedTreeRef, signer: &PrivateKey) -> SigKey {
    delegated_path(&[reference], signer)
}

fn delegated_path(references: &[&DelegatedTreeRef], signer: &PrivateKey) -> SigKey {
    SigKey::Delegation {
        path: references
            .iter()
            .map(|reference| DelegationStep {
                tree: reference.tree.root.clone(),
                tips: reference.tree.tips.clone(),
            })
            .collect(),
        hint: KeyHint::from_pubkey(&signer.public_key()),
    }
}

fn raw_genesis(auth: AuthSettings, signer: Option<(&PrivateKey, SigKey)>) -> Entry {
    let entry = Entry::root_builder()
        .set_metadata(br#"{"settings_tips":[],"entropy":null}"#)
        .set_subtree_data(SETTINGS, settings(auth).encode().unwrap())
        .build()
        .unwrap();
    match signer {
        Some((key, identity)) => entry
            .with_auth(|auth| auth.key = identity)
            .sign(key)
            .unwrap(),
        None => entry,
    }
}

async fn ingest(instance: &Instance, entry: Entry) -> VerificationStatus {
    let id = entry.id();
    instance.backend().put(entry).await.unwrap();
    Database::open(instance, &id)
        .await
        .unwrap()
        .verify()
        .await
        .unwrap();
    instance
        .backend()
        .get_verification_status(&id)
        .await
        .unwrap()
}

#[tokio::test]
async fn explicit_direct_genesis_preserves_stronger_owner() {
    let instance = test_instance().await;
    let owner = PrivateKey::generate();
    let app = PrivateKey::generate();
    let mut auth = AuthSettings::new();
    auth.add_key(
        &owner.public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )
    .unwrap();
    auth.add_key(
        &app.public_key(),
        AuthKey::active(None, Permission::Admin(20)),
    )
    .unwrap();
    let db = Database::create(&instance, app.clone(), settings(auth))
        .await
        .unwrap();
    let genesis = db.get_entry(db.root_id()).await.unwrap();
    verify_entry_signature(&genesis, &app.public_key()).unwrap();
    assert!(verify_entry_signature(&genesis, &owner.public_key()).is_err());
    assert_eq!(
        db.current_permission().await.unwrap(),
        Permission::Admin(20)
    );
    let txn = db.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&owner.public_key())
        .await
        .unwrap();
    assert!(
        txn.commit().await.is_err(),
        "genesis must not confer a creator bypass"
    );
}

#[tokio::test]
async fn raw_delegation_only_genesis_requires_signature() {
    let instance = test_local_instance().await;
    let owner = PrivateKey::generate();
    let identity = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    let reference = delegation(
        identity.root_id(),
        identity.snapshot().await.unwrap().into_tips(),
    );
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(reference).unwrap();
    assert_eq!(
        ingest(&instance, raw_genesis(auth, None)).await,
        VerificationStatus::Failed
    );
}

#[tokio::test]
async fn raw_delegation_only_genesis_accepts_verified_signer() {
    let instance = test_local_instance().await;
    let owner = PrivateKey::generate();
    let identity = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    let reference = delegation(
        identity.root_id(),
        identity.snapshot().await.unwrap().into_tips(),
    );
    let sigkey = delegated_identity(&reference, &owner);
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(reference).unwrap();
    assert_eq!(
        ingest(&instance, raw_genesis(auth, Some((&owner, sigkey)))).await,
        VerificationStatus::Verified
    );
}

async fn write_data(db: &Database) -> ID {
    let txn = db.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("written", "by selected signer")
        .await
        .unwrap();
    txn.commit().await.unwrap()
}

/// Build an untrusted child on exactly the current causal settings frontier.
async fn raw_child(
    instance: &Instance,
    db: &Database,
    store: &str,
    delta: Doc,
    signer: Option<(&PrivateKey, SigKey)>,
) -> Entry {
    let snapshot = db.snapshot().await.unwrap();
    let tips = snapshot.tips().to_vec();
    assert_eq!(tips.len(), 1, "fixture keeps a linear Verified history");
    let parent = db.get_entry(&tips[0]).await.unwrap();
    let settings_tips = instance
        .backend()
        .store_snapshot_at(db.root_id(), SETTINGS, &snapshot)
        .await
        .unwrap()
        .into_tips();
    let store_tips = instance
        .backend()
        .store_snapshot_at(db.root_id(), store, &snapshot)
        .await
        .unwrap()
        .into_tips();
    let metadata =
        serde_json::to_vec(&serde_json::json!({"settings_tips": settings_tips, "entropy": null}))
            .unwrap();
    let entry = Entry::builder(db.root_id().clone())
        .set_parents(tips)
        .set_height(parent.height() + 1)
        .set_metadata(metadata)
        .set_subtree_parents(store, store_tips)
        .set_subtree_data(store, delta.encode().unwrap())
        .build()
        .unwrap();
    match signer {
        Some((key, identity)) => entry
            .with_auth(|auth| auth.key = identity)
            .sign(key)
            .unwrap(),
        None => entry,
    }
}

async fn ingest_child(instance: &Instance, db: &Database, entry: Entry) -> VerificationStatus {
    let id = entry.id();
    instance.backend().put(entry).await.unwrap();
    db.verify().await.unwrap();
    instance
        .backend()
        .get_verification_status(&id)
        .await
        .unwrap()
}

#[tokio::test]
async fn unsigned_first_delegation_requires_independent_source_proof() {
    use eidetica::{
        Snapshot,
        database::scoped::{Decision, Need, Rejection, Selection},
    };
    let (instance, _) = Instance::create_backend(
        crate::helpers::test_backend().await,
        eidetica::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let source = Database::create(&instance, PrivateKey::generate(), Doc::new())
        .await
        .unwrap();
    let root = raw_genesis(AuthSettings::new(), None);
    let id = root.id();
    assert_eq!(ingest(&instance, root).await, VerificationStatus::Verified);
    let db = Database::open(&instance, &id).await.unwrap();
    let first = |references: &[DelegatedTreeRef]| {
        let mut auth = AuthSettings::new();
        for reference in references {
            auth.add_delegated_tree(reference.clone()).unwrap();
        }
        Entry::builder(id.clone())
            .add_parent(id.clone())
            .set_height(1)
            .set_metadata(
                serde_json::to_vec(&serde_json::json!({"settings_tips": [id], "entropy": null}))
                    .unwrap(),
            )
            .set_subtree_parents(SETTINGS, vec![id.clone()])
            .set_subtree_data(SETTINGS, settings(auth).encode().unwrap())
            .build()
            .unwrap()
    };
    let at_source = |tip| first(&[delegation(source.root_id(), vec![tip])]);
    let valid = at_source(source.root_id().clone());
    let foreign = at_source(id.clone());
    let missing = at_source(ID::from_bytes("missing"));
    for entry in [&valid, &foreign, &missing] {
        instance.backend().put(entry.clone()).await.unwrap();
    }
    let cut = Snapshot::from([valid.id(), foreign.id(), missing.id()]);
    let before = db.verify_scoped(&cut, Selection::All).await.unwrap();
    assert!(
        matches!(before.entries[&valid.id()].shared, Decision::Pending(_)),
        "unexpected verdict: {:?}",
        before.entries[&valid.id()].shared
    );
    source
        .verify_scoped(&source.snapshot().await.unwrap(), Selection::All)
        .await
        .unwrap();
    let after = db.verify_scoped(&cut, Selection::All).await.unwrap();
    assert_eq!(after.entries[&valid.id()].shared, Decision::Accepted);
    assert!(matches!(
        after.entries[&foreign.id()].shared,
        Decision::Invalid(_)
    ));
    assert!(matches!(
        after.entries[&missing.id()].shared,
        Decision::Pending(_)
    ));
    db.verify().await.unwrap();
    for (entry, expected) in [
        (valid, VerificationStatus::Verified),
        (foreign, VerificationStatus::Failed),
        (missing, VerificationStatus::Unverified),
    ] {
        assert_eq!(
            instance
                .backend()
                .get_verification_status(&entry.id())
                .await
                .unwrap(),
            expected
        );
    }

    let x = ID::from_bytes("missing delegation root x");
    let y = ID::from_bytes("missing delegation root y");
    let both_missing = first(&[
        delegation(&x, vec![x.clone()]),
        delegation(&y, vec![y.clone()]),
    ]);
    let both_missing_id = both_missing.id();
    instance.backend().put(both_missing).await.unwrap();
    let cut = Snapshot::from([both_missing_id.clone()]);
    let mut needs = [x.clone(), y]
        .into_iter()
        .map(|root| Need::Shared {
            database: root.clone(),
            entry: root,
        })
        .collect::<Vec<_>>();
    needs.sort_unstable();
    let expected = Decision::Pending(needs);
    let report = db.verify_scoped(&cut, Selection::All).await.unwrap();
    let repeated = db.verify_scoped(&cut, Selection::All).await.unwrap();
    for observation in [&report, &repeated] {
        assert_eq!(observation.entries[&both_missing_id].shared, expected);
    }
    assert_eq!(report.revision().unwrap(), repeated.revision().unwrap());

    let other_source = Database::create(&instance, PrivateKey::generate(), Doc::new())
        .await
        .unwrap();
    // Swap which root has the foreign tip, and combine both tips on one root.
    for mixed in [
        first(&[
            delegation(source.root_id(), vec![x.clone()]),
            delegation(other_source.root_id(), vec![id.clone()]),
        ]),
        first(&[
            delegation(source.root_id(), vec![id.clone()]),
            delegation(other_source.root_id(), vec![x.clone()]),
        ]),
        first(&[delegation(source.root_id(), vec![x, id.clone()])]),
    ] {
        let mixed_id = mixed.id();
        instance.backend().put(mixed).await.unwrap();
        let cut = Snapshot::from([mixed_id.clone()]);
        let report = db.verify_scoped(&cut, Selection::All).await.unwrap();
        assert_eq!(
            report.entries[&mixed_id].shared,
            Decision::Invalid(Rejection::HistoricalAuthority)
        );
    }
}

#[tokio::test]
async fn legacy_verified_genesis_cannot_override_shared_rejection() {
    use eidetica::database::scoped::{Decision, Selection};
    let (instance, account) = Instance::create_backend(
        crate::helpers::test_backend().await,
        eidetica::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let owner = PrivateKey::generate();
    let signer =
        eidetica::account::AccountSigner::new(account.account().id().clone(), owner.clone());
    let mut auth = AuthSettings::new();
    auth.add_key(
        &owner.public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )
    .unwrap();
    // Native lookup ignores a malformed optional name; scoped policy rejects it.
    auth.as_doc_mut()
        .set(format!("keys.{}.name", owner.public_key()), 42i64);
    let root = raw_genesis(
        auth,
        Some((&owner, SigKey::from_pubkey(&owner.public_key()))),
    );
    let id = root.id();
    assert_eq!(ingest(&instance, root).await, VerificationStatus::Verified);
    let db = Database::open(&instance, &id)
        .await
        .unwrap()
        .with_key(owner);
    let legacy = db.snapshot().await.unwrap();
    let report = db.verify_scoped(&legacy, Selection::All).await.unwrap();
    assert!(matches!(report.entries[&id].shared, Decision::Invalid(_)));
    assert_eq!(db.snapshot().await.unwrap(), legacy);
    let indexed = signer
        .try_verified_store_tips(&instance, &id, SETTINGS)
        .await
        .unwrap();
    let live = db.current_permission().await;
    assert!(
        indexed.is_none() && live.is_err(),
        "indexed={indexed:?}, live={live:?}"
    );
}

/// The same tests use a genuinely connected instance under TEST_BACKEND=service.
#[tokio::test]
async fn explicit_delegation_only_uses_actual_lower_priority_signer() {
    let instance = test_instance().await;
    let owner = PrivateKey::generate();
    let app = PrivateKey::generate();
    let identity = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    crate::helpers::add_auth_keys(
        &identity,
        &[(
            &app.public_key(),
            AuthKey::active(Some("app"), Permission::Admin(20)),
        )],
    )
    .await;
    let reference = delegation(
        identity.root_id(),
        identity.snapshot().await.unwrap().into_tips(),
    );
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(reference.clone()).unwrap();
    let mut sigkey = delegated_identity(&reference, &app);
    // A name-only hint must not select the service connection's login signer.
    *sigkey.hint_mut() = KeyHint::from_name("app");
    let db = Database::create_with_init(
        &instance,
        DatabaseKey::with_identity(app.clone(), sigkey),
        settings(auth.clone()),
        async |txn| {
            txn.get_store::<DocStore>("config")
                .await?
                .set("initial", "value")
                .await?;
            Ok(())
        },
    )
    .await
    .unwrap();
    let genesis = db.get_entry(db.root_id()).await.unwrap();
    verify_entry_signature(&genesis, &app.public_key()).unwrap();
    assert!(verify_entry_signature(&genesis, &owner.public_key()).is_err());
    assert_eq!(genesis.auth().key.hint().pubkey, Some(app.public_key()));
    assert!(matches!(genesis.auth().key, SigKey::Delegation { .. }));
    assert_eq!(
        db.get_settings()
            .await
            .unwrap()
            .auth_snapshot()
            .await
            .unwrap()
            .as_doc(),
        auth.as_doc()
    );
    // Real commits exercise server-side native validation on connected instances.
    let child = write_data(&db).await;
    verify_entry_signature(&db.get_entry(&child).await.unwrap(), &app.public_key()).unwrap();

    // A direct grant at a permitted lower priority is allowed, but removing the
    // stronger owner-bearing delegation is not, even through a whole Auth map.
    let txn = db.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_auth_key(
            &PrivateKey::generate().public_key(),
            AuthKey::active(None, Permission::Write(30)),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let txn = db.new_transaction().await.unwrap();
    txn.get_store::<DocStore>(SETTINGS)
        .await
        .unwrap()
        .set("auth", Doc::atomic())
        .await
        .unwrap();
    assert!(txn.commit().await.is_err());
    write_data(&db).await;
}

#[tokio::test]
async fn explicit_mixed_genesis_has_no_direct_creator_bypass() {
    let instance = test_instance().await;
    let owner = PrivateKey::generate();
    let app = PrivateKey::generate();
    let identity = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    let reference = delegation(
        identity.root_id(),
        identity.snapshot().await.unwrap().into_tips(),
    );
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(reference.clone()).unwrap();
    auth.add_key(
        &app.public_key(),
        AuthKey::active(None, Permission::Admin(20)),
    )
    .unwrap();
    let db = Database::create(&instance, app.clone(), settings(auth.clone()))
        .await
        .unwrap();
    assert_eq!(
        db.get_settings()
            .await
            .unwrap()
            .auth_snapshot()
            .await
            .unwrap()
            .as_doc(),
        auth.as_doc()
    );
    assert_eq!(
        db.current_permission().await.unwrap(),
        Permission::Admin(20)
    );
    write_data(&db).await;
    let txn = db.new_transaction().await.unwrap();
    let mut weakened = reference.clone();
    weakened.permission_bounds.max = Permission::Write(20);
    txn.get_settings()
        .unwrap()
        .add_delegated_tree(weakened)
        .await
        .unwrap();
    assert!(
        txn.commit().await.is_err(),
        "app must not change stronger delegation"
    );
    // The owner can act through the pre-existing Identity without a new direct grant.
    let owner_identity = delegated_identity(&reference, &owner);
    let acting = eidetica::account::AccountSigner::new(
        db.root_id().clone(),
        DatabaseKey::with_identity(owner.clone(), owner_identity),
    );
    let owner_db = acting.open_database(&instance, db.root_id()).await.unwrap();
    let id = write_data(&owner_db).await;
    verify_entry_signature(&owner_db.get_entry(id).await.unwrap(), &owner.public_key()).unwrap();
}

#[tokio::test]
async fn explicit_auth_never_falls_back_on_unauthorized_or_invalid_configuration() {
    let instance = test_instance().await;
    let signer = PrivateKey::generate();
    for key in [
        AuthKey::active(None, Permission::Read),
        AuthKey::active(None, Permission::Write(0)),
        AuthKey::new(None, Permission::Admin(0), KeyStatus::Revoked),
    ] {
        let mut auth = AuthSettings::new();
        auth.add_key(&signer.public_key(), key).unwrap();
        assert!(
            Database::create(&instance, signer.clone(), settings(auth))
                .await
                .is_err()
        );
    }
    let mut auth = AuthSettings::new();
    auth.add_key(
        &PrivateKey::generate().public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )
    .unwrap();
    assert!(
        Database::create(&instance, signer.clone(), settings(auth))
            .await
            .is_err()
    );
    for value in [Value::Doc(Doc::new()), "invalid".into()] {
        let mut initial = Doc::new();
        initial.set("auth", value);
        assert!(
            Database::create(&instance, signer.clone(), initial)
                .await
                .is_err()
        );
    }
    let mut deleted = Doc::new();
    deleted.set("auth", Doc::new());
    deleted.remove("auth");
    assert!(
        Database::create(&instance, signer.clone(), deleted)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn explicit_delegation_rejects_wrong_key_path_revocation_and_write_bounds() {
    let instance = test_instance().await;
    let owner = PrivateKey::generate();
    let revoked = PrivateKey::generate();
    let identity = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    crate::helpers::add_auth_keys(
        &identity,
        &[(
            &revoked.public_key(),
            AuthKey::active(None, Permission::Admin(20)),
        )],
    )
    .await;
    let txn = identity.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&revoked.public_key())
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let reference = delegation(
        identity.root_id(),
        identity.snapshot().await.unwrap().into_tips(),
    );
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(reference.clone()).unwrap();
    for key in [revoked, PrivateKey::generate()] {
        let supplied =
            DatabaseKey::with_identity(key.clone(), delegated_identity(&reference, &key));
        assert!(
            Database::create(&instance, supplied, settings(auth.clone()))
                .await
                .is_err()
        );
    }
    let supplied = DatabaseKey::with_identity(
        PrivateKey::generate(),
        delegated_identity(&reference, &owner),
    );
    assert!(
        Database::create(&instance, supplied, settings(auth.clone()))
            .await
            .is_err()
    );
    // Even a separately authorized direct key must not rescue an invalid path.
    auth.add_key(
        &owner.public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )
    .unwrap();
    let wrong_reference = delegation(&ID::from_bytes("foreign-root"), reference.tree.tips.clone());
    let supplied =
        DatabaseKey::with_identity(owner.clone(), delegated_identity(&wrong_reference, &owner));
    assert!(
        Database::create(&instance, supplied, settings(auth))
            .await
            .is_err()
    );
    let mut bounded = reference.clone();
    bounded.permission_bounds.max = Permission::Write(20);
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(bounded).unwrap();
    let supplied =
        DatabaseKey::with_identity(owner.clone(), delegated_identity(&reference, &owner));
    assert!(
        Database::create(&instance, supplied, settings(auth))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn raw_genesis_missing_unverified_and_foreign_proof_is_not_authority() {
    let source = test_local_instance().await;
    let owner = PrivateKey::generate();
    let identity = Database::create(&source, owner.clone(), Doc::new())
        .await
        .unwrap();
    let reference = delegation(
        identity.root_id(),
        identity.snapshot().await.unwrap().into_tips(),
    );
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(reference.clone()).unwrap();
    let entry = raw_genesis(
        auth.clone(),
        Some((&owner, delegated_identity(&reference, &owner))),
    );
    let receiver = test_local_instance().await;
    let key = DatabaseKey::with_identity(owner.clone(), delegated_identity(&reference, &owner));
    let missing = Database::create(&receiver, key.clone(), settings(auth.clone()))
        .await
        .unwrap_err();
    assert!(matches!(missing, Error::Auth(ref e) if e.is_delegated_tree_unsynced()));
    assert_eq!(
        ingest(&receiver, entry.clone()).await,
        VerificationStatus::Unverified
    );
    let proof = identity.get_entry(identity.root_id()).await.unwrap();
    receiver.backend().put(proof).await.unwrap();
    let unverified = Database::create(&receiver, key.clone(), settings(auth.clone()))
        .await
        .unwrap_err();
    assert!(matches!(unverified, Error::Auth(ref e) if e.is_delegated_tree_unsynced()));
    assert_eq!(
        ingest(&receiver, entry.clone()).await,
        VerificationStatus::Unverified
    );
    // Only an actual verification of the proof permits promotion on retry.
    Database::open(&receiver, identity.root_id())
        .await
        .unwrap()
        .verify()
        .await
        .unwrap();
    assert_eq!(ingest(&receiver, entry).await, VerificationStatus::Verified);
    let created = Database::create(&receiver, key, settings(auth))
        .await
        .unwrap();
    write_data(&created).await;

    let foreign = Database::create(&source, owner.clone(), Doc::new())
        .await
        .unwrap();
    let mut wrong = reference.clone();
    wrong.tree.tips = vec![foreign.root_id().clone()];
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(wrong.clone()).unwrap();
    assert_eq!(
        ingest(
            &source,
            raw_genesis(auth, Some((&owner, delegated_identity(&wrong, &owner))))
        )
        .await,
        VerificationStatus::Failed
    );
    let mut empty = reference;
    empty.tree.tips.clear();
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(empty.clone()).unwrap();
    assert_eq!(
        ingest(
            &source,
            raw_genesis(auth, Some((&owner, delegated_identity(&empty, &owner))))
        )
        .await,
        VerificationStatus::Failed
    );
}

#[tokio::test]
async fn raw_delegation_only_descendants_and_owner_mutations() {
    let instance = test_local_instance().await;
    let owner = PrivateKey::generate();
    let app = PrivateKey::generate();
    let identity = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    crate::helpers::add_auth_keys(
        &identity,
        &[(
            &app.public_key(),
            AuthKey::active(None, Permission::Admin(20)),
        )],
    )
    .await;
    let reference = delegation(
        identity.root_id(),
        identity.snapshot().await.unwrap().into_tips(),
    );
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(reference.clone()).unwrap();
    let sigkey = delegated_identity(&reference, &app);
    let root = raw_genesis(auth, Some((&app, sigkey.clone())));
    let root_id = root.id();
    assert_eq!(ingest(&instance, root).await, VerificationStatus::Verified);
    let db = Database::open(&instance, &root_id).await.unwrap();
    let unsigned = raw_child(&instance, &db, "data", Doc::new(), None).await;
    let valid = raw_child(
        &instance,
        &db,
        "data",
        Doc::new(),
        Some((&app, sigkey.clone())),
    )
    .await;
    assert_eq!(
        ingest_child(&instance, &db, unsigned).await,
        VerificationStatus::Failed
    );
    assert_eq!(
        ingest_child(&instance, &db, valid).await,
        VerificationStatus::Verified
    );
    let mut delta = Doc::new();
    // A whole-map atomic replacement cannot resurrect genesis rules.
    let mut empty_auth = Doc::atomic();
    empty_auth.set("keys", Doc::new());
    delta.set("auth", empty_auth);
    let forged = raw_child(
        &instance,
        &db,
        SETTINGS,
        delta,
        Some((&app, sigkey.clone())),
    )
    .await;
    assert_eq!(
        ingest_child(&instance, &db, forged).await,
        VerificationStatus::Failed
    );
    let mut promotion = Doc::new();
    promotion.set(
        format!("auth.keys.{}", app.public_key()),
        AuthKey::active(None, Permission::Admin(0)),
    );
    let forged = raw_child(&instance, &db, SETTINGS, promotion, Some((&app, sigkey))).await;
    assert_eq!(
        ingest_child(&instance, &db, forged).await,
        VerificationStatus::Failed
    );
}

#[tokio::test]
async fn explicit_mixed_genesis_requires_verified_owner_pointer_even_for_direct_signer() {
    let instance = test_instance().await;
    let signer = PrivateKey::generate();
    let identity = Database::create(&instance, signer.clone(), Doc::new())
        .await
        .unwrap();
    let foreign = Database::create(&instance, signer.clone(), Doc::new())
        .await
        .unwrap();
    for tips in [
        vec![ID::from_bytes("missing-proof")],
        vec![foreign.root_id().clone()],
        vec![],
    ] {
        let mut auth = AuthSettings::new();
        auth.add_key(
            &signer.public_key(),
            AuthKey::active(None, Permission::Admin(20)),
        )
        .unwrap();
        auth.add_delegated_tree(delegation(identity.root_id(), tips))
            .unwrap();
        assert!(
            Database::create(&instance, signer.clone(), settings(auth))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn test_scoped_mixed_genesis_checks_signer_despite_missing_pointer() {
    let instance = test_local_instance().await;
    let owner = PrivateKey::generate();
    let reader = PrivateKey::generate();
    let unknown = PrivateKey::generate();
    let identity = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    let unrelated = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    let valid_path = delegation(identity.root_id(), vec![identity.root_id().clone()]);
    let foreign_path = delegation(identity.root_id(), vec![unrelated.root_id().clone()]);
    identity
        .verify_scoped(
            &Snapshot::from([identity.root_id().clone()]),
            Selection::All,
        )
        .await
        .unwrap();

    let withheld = raw_child(
        &instance,
        &unrelated,
        "data",
        Doc::new(),
        Some((&owner, SigKey::from_pubkey(&owner.public_key()))),
    )
    .await;
    let missing_pointer = delegation(unrelated.root_id(), vec![withheld.id()]);
    let pointer_need = Need::Shared {
        database: unrelated.root_id().clone(),
        entry: withheld.id(),
    };
    let mut policy = AuthSettings::new();
    policy
        .add_key(
            &owner.public_key(),
            AuthKey::active(None, Permission::Admin(0)),
        )
        .unwrap();
    policy
        .add_key(
            &reader.public_key(),
            AuthKey::active(None, Permission::Read),
        )
        .unwrap();
    policy.add_delegated_tree(valid_path.clone()).unwrap();

    let cases = [
        (
            "authorized direct signer",
            &owner,
            SigKey::from_pubkey(&owner.public_key()),
            true,
        ),
        (
            "authorized delegated signer",
            &owner,
            delegated_identity(&valid_path, &owner),
            true,
        ),
        (
            "unknown direct signer",
            &unknown,
            SigKey::from_pubkey(&unknown.public_key()),
            false,
        ),
        (
            "read-only direct signer",
            &reader,
            SigKey::from_pubkey(&reader.public_key()),
            false,
        ),
        (
            "foreign delegated claim",
            &owner,
            delegated_identity(&foreign_path, &owner),
            false,
        ),
    ];
    // First establish each signer's verdict without the unrelated pointer.
    for with_missing in [false, true] {
        let mut auth = policy.clone();
        if with_missing {
            auth.add_delegated_tree(missing_pointer.clone()).unwrap();
        }
        let mut actual = Vec::new();
        let mut expected = Vec::new();
        for (label, signer, sigkey, authorized) in &cases {
            let entry = raw_genesis(auth.clone(), Some((signer, sigkey.clone())));
            verify_entry_signature(&entry, &signer.public_key()).unwrap();
            let id = entry.id();
            instance.backend().put(entry).await.unwrap();
            let db = Database::open(&instance, &id).await.unwrap();
            let report = db
                .verify_scoped(&Snapshot::from([id.clone()]), Selection::All)
                .await
                .unwrap();
            actual.push((*label, report.entries[&id].shared.clone()));
            expected.push((
                *label,
                match (*authorized, with_missing) {
                    (false, _) => Decision::Invalid(Rejection::HistoricalAuthority),
                    (true, false) => Decision::Accepted,
                    (true, true) => Decision::Pending(vec![pointer_need.clone()]),
                },
            ));
        }
        assert_eq!(
            actual, expected,
            "unrelated pointer missing: {with_missing}"
        );
    }

    // A missing signer snapshot adds a requirement, not a replacement for
    // the configured pointer. Arrival of just one does not authorize a write.
    let claim = raw_child(
        &instance,
        &identity,
        "data",
        Doc::new(),
        Some((&owner, SigKey::from_pubkey(&owner.public_key()))),
    )
    .await;
    let path = delegation(identity.root_id(), vec![claim.id()]);
    policy.add_delegated_tree(missing_pointer).unwrap();
    let entry = raw_genesis(policy, Some((&owner, delegated_identity(&path, &owner))));
    let id = entry.id();
    instance.backend().put(entry).await.unwrap();
    let db = Database::open(&instance, &id).await.unwrap();
    let cut = Snapshot::from([id.clone()]);
    let mut needs = vec![
        pointer_need.clone(),
        Need::Shared {
            database: identity.root_id().clone(),
            entry: claim.id(),
        },
    ];
    needs.sort_unstable();
    for (source, child, expected) in [
        (&identity, claim, Decision::Pending(needs)),
        (&unrelated, withheld, Decision::Pending(vec![pointer_need])),
    ] {
        let report = db.verify_scoped(&cut, Selection::All).await.unwrap();
        assert_eq!(report.entries[&id].shared, expected);
        let tip = child.id();
        instance.backend().put(child).await.unwrap();
        source
            .verify_scoped(&Snapshot::from([tip]), Selection::All)
            .await
            .unwrap();
    }
    let report = db.verify_scoped(&cut, Selection::All).await.unwrap();
    assert_eq!(report.entries[&id].shared, Decision::Accepted);
}

async fn scoped_auth_instance() -> Instance {
    Instance::create_backend(test_backend().await, NewAccount::passwordless("admin"))
        .await
        .unwrap()
        .0
}

async fn scoped_shared(db: &Database, id: &ID) -> Decision {
    db.verify_scoped(&Snapshot::from([id.clone()]), Selection::All)
        .await
        .unwrap()
        .entries[id]
        .shared
        .clone()
}

async fn scoped_database(
    instance: &Instance,
    signer: &PrivateKey,
    references: impl IntoIterator<Item = DelegatedTreeRef>,
) -> Database {
    let mut auth = AuthSettings::new();
    auth.add_key(
        &signer.public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )
    .unwrap();
    for reference in references {
        auth.add_delegated_tree(reference).unwrap();
    }
    let db = Database::create(instance, signer.clone(), settings(auth))
        .await
        .unwrap();
    assert_eq!(scoped_shared(&db, db.root_id()).await, Decision::Accepted);
    db
}

fn shared_need(db: &Database, entry: &Entry) -> Need {
    Need::Shared {
        database: db.root_id().clone(),
        entry: entry.id(),
    }
}

#[tokio::test]
async fn test_scoped_delegation_checks_later_claim_floors_with_first_hop_missing() {
    let instance = scoped_auth_instance().await;
    let owner = PrivateKey::generate();
    let direct = SigKey::from_pubkey(&owner.public_key());
    let leaf = scoped_database(&instance, &owner, []).await;
    let older = delegation(leaf.root_id(), vec![leaf.root_id().clone()]);
    let middle = scoped_database(&instance, &owner, [older.clone()]).await;
    let advanced = write_data(&leaf).await;
    assert_eq!(scoped_shared(&leaf, &advanced).await, Decision::Accepted);
    let current = delegation(leaf.root_id(), vec![advanced.clone()]);
    // The direct pointer sets a floor for this root even when the signer
    // reaches it through the middle database instead.
    let destination = scoped_database(
        &instance,
        &owner,
        [
            delegation(middle.root_id(), vec![middle.root_id().clone()]),
            current.clone(),
        ],
    )
    .await;

    let withheld_middle = raw_child(
        &instance,
        &middle,
        "data",
        Doc::new(),
        Some((&owner, direct.clone())),
    )
    .await;
    let withheld_leaf =
        raw_child(&instance, &leaf, "data", Doc::new(), Some((&owner, direct))).await;
    let first = delegation(middle.root_id(), vec![withheld_middle.id()]);
    let incomplete = delegation(leaf.root_id(), vec![withheld_leaf.id()]);
    let first_need = shared_need(&middle, &withheld_middle);
    let mut both_needs = vec![first_need.clone(), shared_need(&leaf, &withheld_leaf)];
    both_needs.sort_unstable();
    let invalid = Decision::Invalid(Rejection::HistoricalAuthority);

    // This Settings update adds an absent target alongside the known unmet
    // target; the provisional floor must not hide the proven regression.
    let mut mixed = Doc::new();
    mixed.set(
        format!("auth.delegations.{}", leaf.root_id()),
        delegation(leaf.root_id(), vec![advanced, withheld_leaf.id()]),
    );
    let mut cases = Vec::new();
    for (label, later, store, delta, expected) in [
        (
            "older complete claim",
            &older,
            "data",
            Doc::new(),
            invalid.clone(),
        ),
        (
            "mixed missing and unmet targets",
            &older,
            SETTINGS,
            mixed.clone(),
            invalid,
        ),
        (
            "complete claim covering the floor",
            &current,
            "data",
            Doc::new(),
            Decision::Pending(vec![first_need]),
        ),
        (
            "incomplete later claim",
            &incomplete,
            "data",
            Doc::new(),
            Decision::Pending(both_needs.clone()),
        ),
        (
            "incomplete later claim with mixed targets",
            &incomplete,
            SETTINGS,
            mixed,
            Decision::Pending(both_needs),
        ),
    ] {
        let signer = delegated_path(&[&first, later], &owner);
        let entry = raw_child(
            &instance,
            &destination,
            store,
            delta,
            Some((&owner, signer)),
        )
        .await;
        cases.push((label, entry, expected));
    }
    let mut retry = Vec::new();
    let mut verdicts = Vec::new();
    for (label, entry, expected) in cases {
        verify_entry_signature(&entry, &owner.public_key()).unwrap();
        let id = entry.id();
        instance.backend().put(entry).await.unwrap();
        let actual = scoped_shared(&destination, &id).await;
        if matches!(expected, Decision::Pending(_)) {
            retry.push(id);
        }
        verdicts.push((label, actual, expected));
    }
    for (label, actual, expected) in verdicts {
        assert_eq!(actual, expected, "{label}");
    }
    for (source, entry) in [(&middle, withheld_middle), (&leaf, withheld_leaf)] {
        let id = entry.id();
        instance.backend().put(entry).await.unwrap();
        assert_eq!(scoped_shared(source, &id).await, Decision::Accepted);
    }
    for id in retry {
        assert_eq!(scoped_shared(&destination, &id).await, Decision::Accepted);
    }
}

#[tokio::test]
async fn test_scoped_delegation_checks_known_root_behind_absent_tip() {
    let instance = scoped_auth_instance().await;
    let owner = PrivateKey::generate();
    let direct = SigKey::from_pubkey(&owner.public_key());
    for valid in [true, false] {
        let mut policy = AuthSettings::new();
        policy
            .add_key(
                &owner.public_key(),
                AuthKey::active(
                    None,
                    if valid {
                        Permission::Admin(0)
                    } else {
                        Permission::Read
                    },
                ),
            )
            .unwrap();
        let root = raw_genesis(policy, Some((&owner, direct.clone())));
        let root_id = root.id();
        instance.backend().put(root).await.unwrap();
        let source = Database::open(&instance, &root_id).await.unwrap();
        let invalid = Decision::Invalid(Rejection::HistoricalAuthority);
        assert_eq!(
            scoped_shared(&source, &root_id).await,
            if valid {
                Decision::Accepted
            } else {
                invalid.clone()
            }
        );

        let withheld = Entry::builder(root_id.clone())
            .set_parents(vec![root_id.clone()])
            .set_height(1)
            .set_metadata(
                serde_json::to_vec(&serde_json::json!({
                    "settings_tips": [root_id], "entropy": null
                }))
                .unwrap(),
            )
            .set_subtree_data("data", Doc::new().encode().unwrap())
            .build()
            .unwrap()
            .with_auth(|auth| auth.key = direct.clone())
            .sign(&owner)
            .unwrap();
        let mut auth = AuthSettings::new();
        auth.add_key(
            &owner.public_key(),
            AuthKey::active(None, Permission::Admin(0)),
        )
        .unwrap();
        // The configured pointer names only the missing tip, not the root as a tip.
        auth.add_delegated_tree(delegation(source.root_id(), vec![withheld.id()]))
            .unwrap();
        let dependent = raw_genesis(auth, Some((&owner, direct.clone())));
        let id = dependent.id();
        instance.backend().put(dependent).await.unwrap();
        let destination = Database::open(&instance, &id).await.unwrap();
        assert_eq!(
            scoped_shared(&destination, &id).await,
            if valid {
                Decision::Pending(vec![shared_need(&source, &withheld)])
            } else {
                invalid
            },
            "source root accepted: {valid}"
        );
        if valid {
            let tip = withheld.id();
            instance.backend().put(withheld).await.unwrap();
            assert_eq!(scoped_shared(&source, &tip).await, Decision::Accepted);
            assert_eq!(scoped_shared(&destination, &id).await, Decision::Accepted);
        }
    }
}

#[tokio::test]
async fn test_scoped_delegation_checks_cumulative_permission_before_missing_proof() {
    let instance = scoped_auth_instance().await;
    let owner = PrivateKey::generate();
    let grantee = PrivateKey::generate();
    let leaf = scoped_database(&instance, &owner, []).await;
    let withheld = raw_child(
        &instance,
        &leaf,
        "data",
        Doc::new(),
        Some((&owner, SigKey::from_pubkey(&owner.public_key()))),
    )
    .await;
    let claim = delegation(leaf.root_id(), vec![withheld.id()]);
    let pending = Decision::Pending(vec![shared_need(&leaf, &withheld)]);
    let mut grant = Doc::new();
    grant.set(
        format!("auth.keys.{}", grantee.public_key()),
        AuthKey::active(None, Permission::Admin(10)),
    );
    let mut cases = Vec::new();
    for (store, delta, insufficient) in [
        ("data", Doc::new(), Permission::Read),
        // Admin(20) can write Settings, but cannot add an Admin(10) grant.
        (SETTINGS, grant, Permission::Admin(20)),
    ] {
        let permissive = Permission::Admin(0);
        for (outer_max, inner_max) in [
            (insufficient, permissive),
            (permissive, insufficient),
            (permissive, permissive),
        ] {
            let mut inner = delegation(leaf.root_id(), vec![leaf.root_id().clone()]);
            inner.permission_bounds.max = inner_max;
            let middle = scoped_database(&instance, &owner, [inner]).await;
            let mut outer = delegation(middle.root_id(), vec![middle.root_id().clone()]);
            outer.permission_bounds.max = outer_max;
            let destination = scoped_database(&instance, &owner, [outer.clone()]).await;
            let signer = delegated_path(&[&outer, &claim], &owner);
            let entry = raw_child(
                &instance,
                &destination,
                store,
                delta.clone(),
                Some((&owner, signer)),
            )
            .await;
            cases.push((store, outer_max, inner_max, destination, entry));
        }
    }
    let mut retry = Vec::new();
    for (store, outer_max, inner_max, destination, entry) in cases {
        verify_entry_signature(&entry, &owner.public_key()).unwrap();
        let id = entry.id();
        instance.backend().put(entry).await.unwrap();
        let allowed = outer_max.min(inner_max) == Permission::Admin(0);
        assert_eq!(
            scoped_shared(&destination, &id).await,
            if allowed {
                pending.clone()
            } else {
                Decision::Invalid(Rejection::HistoricalAuthority)
            },
            "{store}: outer cap {outer_max:?}, inner cap {inner_max:?}"
        );
        if allowed {
            retry.push((destination, id));
        }
    }

    let tip = withheld.id();
    instance.backend().put(withheld).await.unwrap();
    assert_eq!(scoped_shared(&leaf, &tip).await, Decision::Accepted);
    for (destination, id) in retry {
        assert_eq!(scoped_shared(&destination, &id).await, Decision::Accepted);
    }
}

#[tokio::test]
async fn raw_direct_and_mixed_genesis_protect_owner_after_bootstrap() {
    let instance = test_local_instance().await;
    let owner = PrivateKey::generate();
    let app = PrivateKey::generate();
    let identity = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    let reference = delegation(
        identity.root_id(),
        identity.snapshot().await.unwrap().into_tips(),
    );
    for mixed in [false, true] {
        let mut auth = AuthSettings::new();
        auth.add_key(
            &app.public_key(),
            AuthKey::active(None, Permission::Admin(20)),
        )
        .unwrap();
        if mixed {
            auth.add_delegated_tree(reference.clone()).unwrap();
        } else {
            auth.add_key(
                &owner.public_key(),
                AuthKey::active(None, Permission::Admin(0)),
            )
            .unwrap();
        }
        let sigkey = SigKey::from_pubkey(&app.public_key());
        let root = raw_genesis(auth, Some((&app, sigkey.clone())));
        let id = root.id();
        assert_eq!(ingest(&instance, root).await, VerificationStatus::Verified);
        let db = Database::open(&instance, &id).await.unwrap();
        let mut replacement = Doc::atomic();
        replacement.set(
            format!("keys.{}", app.public_key()),
            AuthKey::active(None, Permission::Admin(0)),
        );
        let mut delta = Doc::new();
        delta.set("auth", replacement);
        let forged = raw_child(
            &instance,
            &db,
            SETTINGS,
            delta,
            Some((&app, sigkey.clone())),
        )
        .await;
        assert_eq!(
            ingest_child(&instance, &db, forged).await,
            VerificationStatus::Failed
        );
        let good = raw_child(&instance, &db, "data", Doc::new(), Some((&app, sigkey))).await;
        assert_eq!(
            ingest_child(&instance, &db, good).await,
            VerificationStatus::Verified
        );
    }
}
