//! State domain behavior without a transport or credentials adapter.

use eidetica::{
    Database, DatabaseKey, Error, ID, Instance, NewAccount, Snapshot,
    auth::{
        crypto::generate_keypair,
        types::{
            AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds,
            SigKey, TreeReference,
        },
    },
    backend::{VerificationStatus, database::InMemory},
    crdt::Doc,
    state::{ReadContext, ReadScope, StateError, StateOperation, StateReader},
    store::{DocStore, PasswordStore, Table},
};

#[tokio::test]
async fn snapshot_first_read_and_staged_overlays_keep_one_cut() -> eidetica::Result<()> {
    let (instance, _) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let (owner, _) = generate_keypair();
    let key = DatabaseKey::new(owner.clone());
    let mut settings = Doc::new();
    settings.set("name", "base");
    let db = Database::create(&instance, owner, settings).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("data")
            .await?
            .set("base", "old")
            .await?;
        tx.get_store::<DocStore>("unrequested")
            .await?
            .set("key", "another store")
            .await
    })
    .await?;
    let reader = StateReader::new(&instance, &key);
    let engine = instance.backend().local_engine().unwrap();
    engine.clear_derived_store_state().await?;
    let memory = engine.as_any().downcast_ref::<InMemory>();
    let before = memory.map(InMemory::store_history_read_count);
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    if let (Some(memory), Some(before)) = (memory, before) {
        // Cold capture reads only auth Settings; a named read below is the
        // positive control that this backend counter detects other folds.
        assert_eq!(memory.store_history_read_count() - before, 1);
    }

    let tx = db.new_transaction_at(cut.snapshot()).await?;
    let clone = tx.clone();
    clone.get_settings()?.set_name("staged").await?;
    let store = clone.get_store::<DocStore>("data").await?;
    assert!(store.delete_literal("base").await?);
    store.set("local", "only staged").await?;
    clone
        .get_store::<DocStore>("local-store")
        .await?
        .set("value", "staged")
        .await?;

    let writer = db.clone();
    tokio::spawn(async move {
        writer
            .with_transaction(|tx| async move {
                tx.get_settings()?.set_name("advanced").await?;
                tx.get_store::<DocStore>("data")
                    .await?
                    .set("base", "new")
                    .await
            })
            .await
    })
    .await
    .unwrap()?;
    assert_ne!(
        reader.capture(db.root_id(), ReadScope::Verified).await?,
        cut
    );
    let before = memory.map(InMemory::store_history_read_count);
    let computed = reader.read_doc(&cut, "data").await?;
    if let (Some(memory), Some(before)) = (memory, before) {
        assert!(memory.store_history_read_count() - before >= 2);
    }
    assert_eq!(computed.context, cut);
    assert_eq!(computed.store, "data");
    assert_eq!(
        computed.value.get("base").and_then(|v| v.as_text()),
        Some("old")
    );
    assert!(computed.value.get("local").is_none());
    assert_eq!(
        reader
            .read_doc(&cut, "_settings")
            .await?
            .value
            .get("name")
            .and_then(|v| v.as_text()),
        Some("base")
    );
    assert!(
        reader
            .read_doc(&cut, "_index")
            .await?
            .value
            .get("local-store")
            .is_none()
    );
    assert_eq!(tx.get_settings()?.get_name().await?, "staged");
    assert!(tx.get_index().await?.get_entry("local-store").await.is_ok());
    let staged = tx.get_store::<DocStore>("data").await?.get_all().await?;
    assert!(staged.get("base").is_none());
    assert!(staged.get("local").is_some());

    // Commit still uses the captured main parents and pre-write signing pin.
    let id = tx.commit().await?;
    assert_eq!(db.get_entry(&id).await?.parents()?, cut.snapshot().tips());
    assert!(db.verify_entry_signature(id).await?);
    Ok(())
}

#[tokio::test]
async fn snapshot_first_checks_read_at_the_requested_or_latest_cut() -> eidetica::Result<()> {
    let (instance, _) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let (owner, _) = generate_keypair();
    let (member, pubkey) = generate_keypair();
    let key = DatabaseKey::new(member.clone());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let foreign = Database::create(&instance, member, Doc::new()).await?;
    let foreign_tips = foreign.snapshot().await?;
    let owner_key = DatabaseKey::new(owner);
    let admin = StateReader::new(&instance, &owner_key);
    let reader = StateReader::new(&instance, &key);
    let before_joining = admin.capture(db.root_id(), ReadScope::Verified).await?;
    assert!(matches!(
        reader.capture(db.root_id(), ReadScope::Verified).await,
        Err(Error::State(StateError::Denied))
    ));
    assert!(matches!(
        admin
            .capture(&ID::from_bytes("missing-db"), ReadScope::Verified)
            .await,
        Err(Error::State(StateError::Denied))
    ));
    db.with_transaction(|tx| async move {
        let settings = tx.get_settings()?;
        settings
            .set_auth_key(&pubkey, AuthKey::active(None, Permission::Read))
            .await?;
        settings.set_name("while a member").await
    })
    .await?;
    let pubkey = key.public_key();
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert!(reader.read_doc(&cut, "_index").await?.value.is_empty());
    // No grant at the requested cut, but current Read is enough.
    let computed = reader.read_doc(&before_joining, "_settings").await?;
    assert_eq!(computed.context, before_joining);
    assert_ne!(
        computed.value.get("name").and_then(|v| v.as_text()),
        Some("while a member")
    );

    let refuse = |_: &ID, op: StateOperation<'_>| {
        !matches!(
            op,
            StateOperation::Capture | StateOperation::ReadDoc { store: "_index" }
        )
    };
    let refusing = StateReader::new(&instance, &key).with_admission(Some(&refuse));
    assert!(matches!(
        refusing.capture(db.root_id(), ReadScope::Verified).await,
        Err(Error::State(StateError::Refused))
    ));
    assert!(matches!(
        refusing.read_doc(&cut, "_index").await,
        Err(Error::State(StateError::Refused))
    ));
    assert!(refusing.read_doc(&cut, "_settings").await.is_ok());

    for invalid in [Snapshot::EMPTY, foreign_tips.clone()] {
        let context = ReadContext::at(db.root_id().clone(), invalid, ReadScope::Verified);
        assert!(matches!(
            reader.read_doc(&context, "_index").await,
            Err(Error::State(StateError::InvalidBoundary))
        ));
    }
    let unavailable = ReadContext::at(
        db.root_id().clone(),
        Snapshot::from([ID::from_bytes("missing-tip")]),
        ReadScope::Verified,
    );
    assert!(matches!(
        reader.read_doc(&unavailable, "_index").await,
        Err(Error::State(StateError::UnavailableHistory))
    ));

    let tx = db
        .clone()
        .with_key(key.clone())
        .new_transaction_at(cut.snapshot())
        .await?;
    tx.get_settings()?
        .set_auth_key(&pubkey, AuthKey::active(None, Permission::Admin(0)))
        .await?;
    tx.get_store::<DocStore>("unauthorized")
        .await?
        .set("key", "must not commit")
        .await?;
    assert!(tx.commit().await.unwrap_err().is_permission_denied());
    db.with_transaction(|tx| async move {
        let settings = tx.get_settings()?;
        settings.revoke_auth_key(&pubkey).await?;
        settings.set_name("after leaving").await
    })
    .await?;
    // Historical Read is sufficient for this exact cut, not discovery of
    // the latest boundary or a read at a cut without a grant.
    let computed = reader.read_doc(&cut, "_settings").await?;
    assert_eq!(computed.context, cut);
    assert_eq!(
        computed.value.get("name").and_then(|v| v.as_text()),
        Some("while a member")
    );
    for scope in [ReadScope::Verified, ReadScope::AllowUnverified] {
        assert!(matches!(
            reader.capture(db.root_id(), scope).await,
            Err(Error::State(StateError::Denied))
        ));
    }
    let latest = admin.capture(db.root_id(), ReadScope::Verified).await?;
    let diagnostic = ReadContext::at(
        db.root_id().clone(),
        cut.snapshot().clone(),
        ReadScope::AllowUnverified,
    );
    let wrong_tree = ReadContext::at(db.root_id().clone(), foreign_tips, ReadScope::Verified);
    for denied in [before_joining, latest, diagnostic, wrong_tree] {
        assert!(matches!(
            reader.read_doc(&denied, "_settings").await,
            Err(Error::State(StateError::Denied))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn snapshot_first_delegated_read_uses_the_committed_pointer() -> eidetica::Result<()> {
    let instance = crate::helpers::test_local_instance().await;
    let (owner, _) = generate_keypair();
    let (member, pubkey) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let delegated = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let delegated_root = delegated.root_id().clone();
    let admin_key = DatabaseKey::new(owner);
    let admin = StateReader::new(&instance, &admin_key);
    let point_at = |snapshot: Snapshot| {
        let pointer = DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                min: None,
                max: Permission::Read,
            },
            tree: TreeReference {
                root: delegated_root.clone(),
                tips: snapshot.into_tips(),
            },
        };
        db.with_transaction(
            |tx| async move { tx.get_settings()?.add_delegated_tree(pointer).await },
        )
    };
    point_at(delegated.snapshot().await?).await?;
    let ungranted = admin.capture(db.root_id(), ReadScope::Verified).await?;
    let member_pubkey = pubkey.clone();
    delegated
        .with_transaction(|tx| async move {
            tx.get_settings()?
                .set_auth_key(&member_pubkey, AuthKey::active(None, Permission::Read))
                .await
        })
        .await?;
    let granted_tips = delegated.snapshot().await?;
    let identity = SigKey::Delegation {
        path: vec![DelegationStep {
            tree: delegated_root.clone(),
            tips: granted_tips.clone().into_tips(),
        }],
        hint: KeyHint::from_pubkey(&pubkey),
    };
    let key = DatabaseKey::with_identity(member, identity.clone());
    let reader = StateReader::new(&instance, &key);
    // Neither the live grant nor the caller's tip hint can stand in for adoption.
    assert!(matches!(
        reader.capture(db.root_id(), ReadScope::Verified).await,
        Err(Error::State(StateError::Denied))
    ));
    assert!(matches!(
        reader.read_doc(&ungranted, "_settings").await,
        Err(Error::State(StateError::Denied))
    ));

    point_at(granted_tips.clone()).await?;
    let granted = admin.capture(db.root_id(), ReadScope::Verified).await?;
    assert_eq!(
        reader.capture(db.root_id(), ReadScope::Verified).await?,
        granted
    );
    // The adopted current grant also permits a cut that predates the grant.
    assert_eq!(
        reader.read_doc(&ungranted, "_settings").await?.context,
        ungranted
    );

    // Withhold verification evidence without removing the signed Settings bytes
    // or the target's pointer. Previously authorized results must not be reused.
    let backend = instance.backend().local_engine().unwrap();
    let [grant_tip] = granted_tips.tips() else {
        panic!("expected the single granting entry");
    };
    backend
        .update_verification_status(grant_tip, VerificationStatus::Unverified)
        .await?;
    assert_eq!(
        admin.capture(db.root_id(), ReadScope::Verified).await?,
        granted
    );
    assert!(matches!(
        reader.capture(db.root_id(), ReadScope::Verified).await,
        Err(Error::State(StateError::Denied))
    ));
    assert!(matches!(
        reader.read_doc(&granted, "_settings").await,
        Err(Error::State(StateError::Denied))
    ));
    delegated.verify().await?;
    assert_eq!(
        reader.capture(db.root_id(), ReadScope::Verified).await?,
        granted
    );

    delegated
        .with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&pubkey).await })
        .await?;
    // The target still adopts the granting Identity frontier. Capture and a
    // read at that exact cut can use it, but the current grant fallback cannot.
    assert_eq!(
        reader.capture(db.root_id(), ReadScope::Verified).await?,
        granted
    );
    assert!(matches!(
        reader.read_doc(&ungranted, "_settings").await,
        Err(Error::State(StateError::Denied))
    ));
    assert_eq!(
        reader.read_doc(&granted, "_settings").await?.context,
        granted
    );

    // A data commit does not advance the parent's identity pin.
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("data")
            .await?
            .set("v", "before pin advance")
            .await
    })
    .await?;
    let before_advance = admin.capture(db.root_id(), ReadScope::Verified).await?;
    assert_eq!(
        reader.capture(db.root_id(), ReadScope::Verified).await?,
        before_advance
    );
    assert_eq!(
        reader
            .read_doc(&before_advance, "data")
            .await?
            .value
            .get("v")
            .and_then(|v| v.as_text()),
        Some("before pin advance")
    );

    point_at(delegated.snapshot().await?).await?;
    let advanced = admin.capture(db.root_id(), ReadScope::Verified).await?;
    assert!(matches!(
        reader.capture(db.root_id(), ReadScope::Verified).await,
        Err(Error::State(StateError::Denied))
    ));
    assert!(matches!(
        reader.read_doc(&advanced, "data").await,
        Err(Error::State(StateError::Denied))
    ));
    assert_eq!(
        reader.read_doc(&before_advance, "data").await?.context,
        before_advance
    );
    // The caller's delegation hint names a grant, but only the committed
    // pointer of the requested cut can make that grant relevant.
    assert!(matches!(
        reader.read_doc(&ungranted, "_index").await,
        Err(Error::State(StateError::Denied))
    ));
    assert_eq!(reader.read_doc(&granted, "_index").await?.context, granted);

    let impostor = DatabaseKey::with_identity(generate_keypair().0, identity);
    assert!(matches!(
        StateReader::new(&instance, &impostor)
            .read_doc(&before_advance, "data")
            .await,
        Err(Error::State(StateError::Denied))
    ));
    let foreign = Database::create(&instance, admin_key.signing_key().clone(), Doc::new()).await?;
    let foreign_cut = admin
        .capture(foreign.root_id(), ReadScope::Verified)
        .await?;
    assert!(matches!(
        reader.read_doc(&foreign_cut, "_settings").await,
        Err(Error::State(StateError::Denied))
    ));
    Ok(())
}

#[tokio::test]
async fn snapshot_first_capture_never_promotes_raw_history() -> eidetica::Result<()> {
    let instance = crate::helpers::test_local_instance().await;
    let (owner, _) = generate_keypair();
    let key = DatabaseKey::new(owner.clone());
    let db = Database::create(&instance, owner, Doc::new()).await?;
    let engine = instance.backend().local_engine().unwrap();
    let reader = StateReader::new(&instance, &key);
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    let raw = db
        .insert_raw(
            eidetica::Entry::builder(db.root_id().clone())
                .set_parents(cut.snapshot().tips().to_vec())
                .build()?,
        )
        .await?;
    assert_eq!(
        reader.capture(db.root_id(), ReadScope::Verified).await?,
        cut
    );
    let diagnostic = reader
        .capture(db.root_id(), ReadScope::AllowUnverified)
        .await?;
    assert_eq!(diagnostic.snapshot().tips(), std::slice::from_ref(&raw));
    assert_eq!(
        engine.get_verification_status(&raw).await?,
        VerificationStatus::Unverified
    );
    assert!(matches!(
        reader.read_doc(&diagnostic, "_index").await,
        Err(Error::State(StateError::UnsupportedProjection))
    ));
    let mislabeled = ReadContext::at(
        db.root_id().clone(),
        diagnostic.snapshot().clone(),
        ReadScope::Verified,
    );
    assert!(matches!(
        reader.read_doc(&mislabeled, "_index").await,
        Err(Error::State(StateError::InvalidBoundary))
    ));
    Ok(())
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Turn {
    seq: u64,
    text: String,
}

/// Rows of a Table's Doc projection, in primary-key order.
fn table_rows(doc: &Doc) -> Vec<(String, Turn)> {
    let mut rows: Vec<_> = doc
        .iter()
        .map(|(key, value)| {
            let row = serde_json::from_str(value.as_text().expect("Table row text"))
                .expect("Table row JSON");
            (key.clone(), row)
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

/// The cold native oracle: a fresh transaction at the cut, without derived state.
async fn native_rows(
    db: &Database,
    engine: &dyn eidetica::backend::BackendImpl,
    cut: &ReadContext,
) -> eidetica::Result<Vec<(String, Turn)>> {
    engine.clear_derived_store_state().await?;
    let tx = db.new_transaction_at(cut.snapshot()).await?;
    tx.get_store::<Table<Turn>>("transcript")
        .await?
        .search(|_| true)
        .await
}

async fn write_noise(db: &Database, n: usize) -> eidetica::Result<()> {
    for i in 0..n {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>("noise")
                .await?
                .set("counter", i.to_string())
                .await
        })
        .await?;
    }
    Ok(())
}

async fn write_turn(tx: &eidetica::Transaction, seq: u64) -> eidetica::Result<()> {
    tx.get_store::<Table<Turn>>("transcript")
        .await?
        .insert(Turn {
            seq,
            text: format!("turn {seq}"),
        })
        .await?;
    Ok(())
}

#[tokio::test]
async fn store_read_at_an_old_cut_skips_unrelated_history() -> eidetica::Result<()> {
    const NOISE: usize = 40;
    let (instance, _) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let (owner, _) = generate_keypair();
    let key = DatabaseKey::new(owner.clone());
    let db = Database::create(&instance, owner, Doc::new()).await?;
    let reader = StateReader::new(&instance, &key);
    let before_registration = reader.capture(db.root_id(), ReadScope::Verified).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<PasswordStore<DocStore>>("private").await?;
        tx.get_store::<Table<Turn>>("empty").await?;
        Ok(())
    })
    .await?;
    for seq in 0..3 {
        write_noise(&db, NOISE / 4).await?;
        let tx = db.new_transaction().await?;
        write_turn(&tx, seq).await?;
        tx.commit().await?;
    }
    write_noise(&db, NOISE / 4).await?;
    let engine = instance.backend().local_engine().unwrap();
    let memory = engine.as_any().downcast_ref::<InMemory>();

    let a = reader.capture(db.root_id(), ReadScope::Verified).await?;
    let at_a = reader.read_doc(&a, "transcript").await?.value;
    let rows = table_rows(&at_a);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows, native_rows(&db, &*engine, &a).await?);
    assert!(matches!(
        reader.read_doc(&before_registration, "transcript").await,
        Err(Error::State(StateError::StoreNotFound))
    ));
    assert!(matches!(
        reader.read_doc(&a, "private").await,
        Err(Error::State(StateError::UnsupportedProjection))
    ));
    assert!(reader.read_doc(&a, "empty").await?.value.is_empty());

    // Advance only an unrelated Store; the transcript frontier is unchanged.
    write_noise(&db, 1).await?;
    let b = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert_ne!(a, b);
    let at_b = reader.read_doc(&b, "transcript").await?;
    assert_eq!(at_b.context, b);
    assert_eq!(at_b.value, at_a);
    assert_eq!(rows, native_rows(&db, &*engine, &b).await?);

    let before = memory.map(InMemory::main_history_read_counts);
    let again = reader.read_doc(&a, "transcript").await?;
    if let (Some(memory), Some((loads, walks))) = (memory, before) {
        let (after_loads, after_walks) = memory.main_history_read_counts();
        eprintln!(
            "old-cut reread: {} entry loads, {} historical traversals",
            after_loads - loads,
            after_walks - walks
        );
        // The old cut is one entry behind: neither the cut's ancestry nor the
        // unrelated history under it is traversed. Settings authorization and
        // the reachability check of the cut itself stay small.
        assert_eq!(after_walks - walks, 0, "historical main traversal");
        assert!(
            after_loads - loads < NOISE / 2,
            "loaded {} main entries",
            after_loads - loads
        );
    }
    assert_eq!(again.context, a);
    assert_eq!(again.value, at_a);
    assert_eq!(
        table_rows(&again.value),
        native_rows(&db, &*engine, &a).await?
    );

    // Fork the transcript after B and advance past it: old cuts keep their
    // rows, and the forked cut includes both branches once.
    let left = db.new_transaction_at(b.snapshot()).await?;
    let right = db.new_transaction_at(b.snapshot()).await?;
    write_turn(&left, 10).await?;
    write_turn(&right, 11).await?;
    left.commit().await?;
    right.commit().await?;
    let c = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert_eq!(c.snapshot().len(), 2);
    write_noise(&db, 1).await?;
    let at_c = table_rows(&reader.read_doc(&c, "transcript").await?.value);
    assert_eq!(at_c.len(), 5);
    assert_eq!(at_c, native_rows(&db, &*engine, &c).await?);
    // A current Store frontier with newer rows cannot stand in for A or B.
    for old in [&a, &b] {
        assert_eq!(reader.read_doc(old, "transcript").await?.value, at_a);
    }
    Ok(())
}
