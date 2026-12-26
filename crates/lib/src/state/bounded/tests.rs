use std::time::Duration;

use super::*;
use crate::{
    Database, Instance, NewAccount, Registered,
    auth::{
        AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey,
        TreeReference, crypto::generate_keypair,
    },
    backend::database::InMemory,
    constants::INDEX,
    crdt::{Codec, Doc, doc::List},
    database::DatabaseKey,
    store::{DocStore, PasswordStore},
};

pub(super) fn limits() -> CaptureLimits {
    CaptureLimits {
        max_tips: 64,
        max_entries: 32,
        max_bytes: 64 * 1024,
        max_discovered: 32,
        max_edges: 64,
        deadline: Instant::now() + Duration::from_secs(10),
    }
}

pub(super) async fn instance() -> Result<Instance> {
    let backend: Box<dyn BackendImpl> = match std::env::var("TEST_BACKEND").as_deref() {
        #[cfg(feature = "sqlite")]
        Ok("sqlite") => Box::new(crate::backend::database::Sqlite::in_memory().await?),
        #[cfg(feature = "postgres")]
        Ok("postgres") => Box::new(
            crate::backend::database::Postgres::connect_isolated(
                &std::env::var("TEST_POSTGRES_URL").expect("Postgres test URL is required"),
            )
            .await?,
        ),
        // This seam is local-only, including when the integration suite uses RPC.
        _ => Box::new(InMemory::new()),
    };
    Ok(
        Instance::create_backend(backend, NewAccount::passwordless("admin"))
            .await?
            .0,
    )
}

async fn compare(reader: &StateReader<'_>, db: &Database, allowed: bool) -> Result<()> {
    let native = reader.capture(db.root_id(), ReadScope::Verified).await;
    let bounded = reader.capture_bounded(db.root_id(), limits()).await;
    if allowed {
        assert_eq!(bounded?, native?);
    } else {
        assert!(
            matches!(native, Err(Error::State(StateError::Denied))),
            "{native:?}"
        );
        assert!(
            matches!(bounded, Err(Error::State(StateError::Denied))),
            "{bounded:?}"
        );
    }
    Ok(())
}

pub(super) async fn compare_doc_error(
    reader: &StateReader<'_>,
    context: &ReadContext,
    store: &str,
    expected: StateError,
) {
    let native = reader.read_doc(context, store).await;
    let bounded = reader.read_doc_bounded(context, store, limits()).await;
    assert!(
        matches!(native, Err(Error::State(ref error)) if *error == expected)
            && matches!(bounded, Err(Error::State(ref error)) if *error == expected),
        "read {store}: expected {expected:?}, got native {native:?}, bounded {bounded:?}"
    );
}

async fn settings_sibling(
    instance: &Instance,
    db: &Database,
    key: &DatabaseKey,
    parent: &ID,
    height: u64,
    delta: Doc,
) -> Result<ID> {
    // Each sibling writes Settings against the same signed pre-write frontier.
    let metadata = serde_json::to_vec(&serde_json::json!({
        "settings_tips": [parent],
        "entropy": null,
    }))?;
    let entry = Entry::builder(db.root_id().clone())
        .set_parents(vec![parent.clone()])
        .set_metadata(metadata)
        .set_height(height)
        .set_subtree_parents(SETTINGS, vec![parent.clone()])
        .set_subtree_data(SETTINGS, delta.encode()?)
        .build()?
        .with_auth(|auth| auth.key = key.identity().clone())
        .sign(key.signing_key())?;
    let id = entry.id();
    instance
        .put_remote_entries(db.root_id(), vec![entry])
        .await?;
    assert_eq!(
        instance
            .require_local_engine()?
            .get_verification_status(&id)
            .await?,
        VerificationStatus::Verified
    );
    Ok(id)
}

#[tokio::test]
async fn target_settings_fork_and_merge_use_height_order() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let (member, pubkey) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let owner = DatabaseKey::new(owner);
    let key = DatabaseKey::new(member);
    let reader = StateReader::new(&instance, &key);
    compare(&reader, &db, false).await?;

    let root = db.root_id();
    let entry = instance.require_local_engine()?.get(root).await?;
    let main = entry.height();
    let mut grant = Doc::new();
    grant.set(
        format!("auth.keys.{pubkey}"),
        AuthKey::active(None, Permission::Read),
    );
    let mut removal = Doc::new();
    removal.remove(format!("auth.keys.{pubkey}"));
    // Verified Settings inherit main height. Insert the winning grant first
    // so reading in insertion order would instead end with the tombstone.
    let grant_tip = settings_sibling(&instance, &db, &owner, root, main + 2, grant).await?;
    let other_tip = settings_sibling(&instance, &db, &owner, root, main + 1, removal).await?;
    let fork = Snapshot::from([grant_tip, other_tip.clone()]);
    assert_eq!(db.snapshot().await?, fork);
    compare(&reader, &db, true).await?;

    // A caller claiming the whole fork cannot bypass the committed pointer
    // to the removal branch. Adopt the whole fork to see the winning grant.
    let delegator = Database::create(&instance, owner.signing_key().clone(), Doc::new()).await?;
    point_at(&delegator, root, Snapshot::from([other_tip])).await?;
    let identity = delegated_identity(root, fork.clone(), &pubkey);
    let delegated = StateReader::from_proven_signer(&instance, pubkey.clone(), &identity);
    compare(&delegated, &delegator, false).await?;
    point_at(&delegator, root, fork).await?;
    compare(&delegated, &delegator, true).await?;

    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&pubkey, AuthKey::active(None, Permission::Read))
            .await
    })
    .await?;
    assert_eq!(db.snapshot().await?.len(), 1);
    compare(&reader, &db, true).await
}

fn delegated_identity(
    root: &ID,
    snapshot: Snapshot,
    key: &crate::auth::crypto::PublicKey,
) -> SigKey {
    SigKey::Delegation {
        path: vec![DelegationStep {
            tree: root.clone(),
            tips: snapshot.into_tips(),
        }],
        hint: KeyHint::from_pubkey(key),
    }
}

async fn point_at(db: &Database, root: &ID, snapshot: Snapshot) -> Result<()> {
    let pointer = DelegatedTreeRef {
        permission_bounds: PermissionBounds {
            min: None,
            max: Permission::Read,
        },
        tree: TreeReference {
            root: root.clone(),
            tips: snapshot.into_tips(),
        },
    };
    db.with_transaction(|tx| async move { tx.get_settings()?.add_delegated_tree(pointer).await })
        .await
}

#[tokio::test]
async fn delegated_capture_requires_adopted_verified_history() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let (member, pubkey) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let child = Database::create(&instance, owner, Doc::new()).await?;
    point_at(&db, child.root_id(), child.snapshot().await?).await?;
    let grant_key = pubkey.clone();
    child
        .with_transaction(|tx| async move {
            tx.get_settings()?
                .set_auth_key(&grant_key, AuthKey::active(None, Permission::Read))
                .await
        })
        .await?;
    let grant = child.snapshot().await?;
    let key = DatabaseKey::with_identity(
        member,
        delegated_identity(child.root_id(), grant.clone(), &pubkey),
    );
    let reader = StateReader::new(&instance, &key);
    compare(&reader, &db, false).await?;
    point_at(&db, child.root_id(), grant.clone()).await?;
    compare(&reader, &db, true).await?;
    let granted = reader.capture(db.root_id(), ReadScope::Verified).await?;

    let result = reader
        .capture_bounded(
            db.root_id(),
            CaptureLimits {
                max_entries: 3,
                ..limits()
            },
        )
        .await;
    assert!(
        matches!(result, Err(Error::State(StateError::Limit))),
        "{result:?}"
    );
    let backend = instance.require_local_engine()?;
    backend
        .update_verification_status(&grant.tips()[0], VerificationStatus::Unverified)
        .await?;
    compare(&reader, &db, false).await?;
    child.verify().await?;
    compare(&reader, &db, true).await?;

    child
        .with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&pubkey).await })
        .await?;
    compare(&reader, &db, true).await?;
    point_at(&db, child.root_id(), child.snapshot().await?).await?;
    compare(&reader, &db, false).await?;

    let latest = ReadContext::at(
        db.root_id().clone(),
        db.snapshot().await?,
        ReadScope::Verified,
    );
    compare_doc_error(&reader, &latest, SETTINGS, StateError::Denied).await;
    // Current Read is gone, but the pinned target still adopts the grant.
    let native = reader.read_doc(&granted, SETTINGS).await?;
    let bounded = reader
        .read_doc_bounded(&granted, SETTINGS, limits())
        .await?;
    assert_eq!(bounded.context, granted);
    assert_eq!(bounded.store, SETTINGS);
    assert_eq!(bounded.value, native.value);
    Ok(())
}

#[tokio::test]
async fn target_settings_height_above_signed_range_is_refused() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    let root = db.root_id();
    for height in [i64::MAX as u64, i64::MAX as u64 + 1] {
        settings_sibling(&instance, &db, &key, root, height, Doc::new()).await?;
        if height == i64::MAX as u64 {
            compare(&reader, &db, true).await?;
        }
    }
    let result = reader.capture_bounded(root, limits()).await;
    assert!(
        matches!(result, Err(Error::State(StateError::Refused))),
        "{result:?}"
    );
    Ok(())
}

// Foreign raw Settings references must not shadow the owning tree's tip.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sql_current_store_index_equivalence_probe() -> Result<()> {
    let (source, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("source"),
    )
    .await?;
    let (owner, _) = generate_keypair();
    let target = Database::create(&source, owner.clone(), Doc::new()).await?;
    let root = target.root_id();
    let entry = source.require_local_engine()?.get(root).await?;
    let key = DatabaseKey::new(owner.clone());
    for foreign_arrives_first in [false, true] {
        let (replica, _) = Instance::create_backend(
            Box::new(crate::backend::database::Sqlite::in_memory().await?),
            NewAccount::passwordless("replica"),
        )
        .await?;
        let foreign = Database::create(&replica, owner.clone(), Doc::new()).await?;
        let pending = Entry::builder(foreign.root_id().clone())
            .set_parents(vec![foreign.root_id().clone()])
            .set_height(1)
            .set_subtree_parents(SETTINGS, vec![root.clone()])
            .build()?;
        let insert_target = || replica.put_remote_entries(root, vec![entry.clone()]);
        if foreign_arrives_first {
            foreign.insert_raw(pending).await?;
            insert_target().await?;
        } else {
            insert_target().await?;
            foreign.insert_raw(pending).await?;
        }
        let backend = replica.require_local_engine()?;
        let cut = Snapshot::from([root.clone()]);
        assert_eq!(backend.snapshot(root).await?, cut);
        assert_eq!(backend.verified_snapshot_bounded(root, 1).await?, cut);
        assert_eq!(
            backend.get_verification_status(root).await?,
            VerificationStatus::Verified
        );
        let reader = StateReader::new(&replica, &key);
        let native = reader.capture(root, ReadScope::Verified).await;
        let bounded = reader.capture_bounded(root, limits()).await;
        let settings_tips = backend.store_snapshot_at(root, SETTINGS, &cut).await?;
        assert_eq!(
            settings_tips, cut,
            "foreign_arrives_first={foreign_arrives_first}"
        );
        let expected = ReadContext::at(root.clone(), cut, ReadScope::Verified);
        assert_eq!(
            native?, expected,
            "foreign_arrives_first={foreign_arrives_first}"
        );
        assert_eq!(
            bounded?, expected,
            "foreign_arrives_first={foreign_arrives_first}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn capture_caps_and_admission() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("payload")
            .await?
            .set("data", "payload")
            .await
    })
    .await?;
    compare(&reader, &db, true).await?;
    for cap in [
        CaptureLimits {
            max_tips: 0,
            ..limits()
        },
        CaptureLimits {
            max_discovered: 1,
            ..limits()
        },
        CaptureLimits {
            max_edges: 0,
            ..limits()
        },
        CaptureLimits {
            max_bytes: 1,
            ..limits()
        },
        CaptureLimits {
            deadline: Instant::now(),
            ..limits()
        },
    ] {
        let result = reader.capture_bounded(db.root_id(), cap).await;
        assert!(
            matches!(result, Err(Error::State(StateError::Limit))),
            "{result:?}"
        );
    }
    let admit = |_: &ID, op: StateOperation<'_>| !matches!(op, StateOperation::Capture);
    let reader = reader.with_admission(Some(&admit));
    assert!(matches!(
        reader.capture_bounded(db.root_id(), limits()).await,
        Err(Error::State(StateError::Refused))
    ));
    assert!(matches!(
        reader.capture(db.root_id(), ReadScope::Verified).await,
        Err(Error::State(StateError::Refused))
    ));
    Ok(())
}

#[tokio::test]
async fn bounded_store_difference_refuses_before_read_work() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    let context = reader.capture(db.root_id(), ReadScope::Verified).await?;
    let root = db.root_id().clone();
    let admit = move |database: &ID, operation: StateOperation<'_>| {
        database != &root || !matches!(operation, StateOperation::StoreDifference { store: "x" })
    };
    let reader = reader.with_admission(Some(&admit));

    // The first budget checkpoint would return Limit before touching history.
    let expired = CaptureLimits {
        deadline: Instant::now(),
        ..limits()
    };
    for (store, expected) in [("x", StateError::Refused), ("other", StateError::Limit)] {
        let result = reader
            .read_store_difference(&context, store, &Snapshot::EMPTY, expired)
            .await;
        assert!(
            matches!(&result, Err(Error::State(error)) if *error == expected),
            "{store}: expected {expected:?}, got {result:?}"
        );
    }
    Ok(())
}

#[test]
fn bounded_store_difference_limits_the_live_prefix_frontier() -> Result<()> {
    const WIDTH: usize = 8;
    let root = Entry::root_builder()
        .set_subtree_data("x", b"base")
        .build()?;
    let siblings = (0..WIDTH)
        .map(|i| {
            Entry::builder(root.id())
                .set_parents(vec![root.id()])
                .set_height(1)
                .set_subtree_parents("x", vec![root.id()])
                .set_subtree_data("x", i.to_le_bytes())
                .build()
        })
        .collect::<Result<Vec<_>>>()?;
    let parents: Vec<_> = siblings.iter().map(Entry::id).collect();
    let merge = Entry::builder(root.id())
        .set_parents(parents.clone())
        .set_height(2)
        .set_subtree_parents("x", parents)
        .build()?;
    let frontier = Snapshot::from([merge.id()]);
    let mut entries = siblings;
    entries.extend([merge, root]);

    let limits = CaptureLimits {
        max_tips: WIDTH,
        max_edges: 4 * WIDTH,
        ..limits()
    };
    // Both runs can pay for all parent edges and the singleton final frontier.
    // A prior tip charge leaves too little room to hold all siblings at once.
    for remaining_tips in [WIDTH, WIDTH - 1] {
        let mut budget = CaptureBudget(limits, Some(remaining_tips));
        let ordered = budget.store_order(&mut entries, "x")?;
        let result = budget.prefix(ordered, "x", &Snapshot::EMPTY);
        if remaining_tips == WIDTH {
            assert_eq!(result?, (0, frontier.clone()));
            assert_eq!(budget.0.max_edges, 0);
            assert_eq!(budget.1, Some(WIDTH - 1));
        } else {
            assert!(
                matches!(result, Err(Error::State(StateError::Limit))),
                "{result:?}"
            );
        }
    }
    Ok(())
}

async fn dotted_store_registration(db: &Database, literal: bool) -> Result<Doc> {
    let mut row = Doc::new();
    row.set("type", DocStore::type_id());
    row.set("config", Doc::new());
    let mut index = Doc::new();
    if literal {
        index.set_literal("plugin.name", row.clone());
    } else {
        index.set("plugin.name", row.clone());
    }
    // Stage raw Index deltas to model both persisted forms, including a
    // historical conflict that normal Store registration refuses to create.
    let tx = db.new_transaction().await?;
    tx.update_subtree(INDEX, index.encode()?).await?;
    tx.update_subtree("plugin.name", Doc::new().encode()?)
        .await?;
    tx.commit().await?;
    Ok(row)
}

#[tokio::test]
async fn bounded_store_difference_accepts_a_literal_dotted_registration() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    let registration = dotted_store_registration(&db, true).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("plugin.name.child").await?;
        Ok(())
    })
    .await?;
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    let selected = reader
        .read_store_difference(&cut, "plugin.name", &Snapshot::EMPTY, limits())
        .await?;
    assert_eq!(selected.registration, registration);
    assert!(selected.registration_is_literal);
    assert_eq!(selected.entries.len(), 1);
    assert_eq!(
        selected.frontier,
        Snapshot::from([selected.entries[0].id()])
    );

    // A namespace alone is not a competing declaration, but a malformed
    // type marker still must not make the selector choose a winner.
    let mut index = Doc::new();
    index.set("plugin.name.type", Doc::new());
    let tx = db.new_transaction().await?;
    tx.update_subtree(INDEX, index.encode()?).await?;
    tx.commit().await?;
    let malformed = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert!(matches!(
        reader
            .read_store_difference(&malformed, "plugin.name", &Snapshot::EMPTY, limits())
            .await,
        Err(Error::State(StateError::UnsupportedProjection))
    ));
    Ok(())
}

#[tokio::test]
async fn bounded_store_difference_refuses_conflicting_dotted_registrations() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    let registration = dotted_store_registration(&db, false).await?;
    let legacy_cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    dotted_store_registration(&db, true).await?;
    let conflict_cut = reader.capture(db.root_id(), ReadScope::Verified).await?;

    // The pinned Index still has only the legacy registration.
    let selected = reader
        .read_store_difference(&legacy_cut, "plugin.name", &Snapshot::EMPTY, limits())
        .await?;
    assert_eq!(selected.registration, registration);
    assert!(!selected.registration_is_literal);
    assert_eq!(&selected.frontier, legacy_cut.snapshot());
    assert_eq!(selected.entries.len(), 1);

    let conflict = reader
        .read_store_difference(&conflict_cut, "plugin.name", &Snapshot::EMPTY, limits())
        .await;
    assert!(
        matches!(
            conflict,
            Err(Error::State(StateError::UnsupportedProjection))
        ),
        "{conflict:?}"
    );
    Ok(())
}

#[tokio::test]
async fn bounded_store_difference_validates_native_registration_metadata() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    let mut index = Doc::new();
    for (name, field, text) in [
        ("config-text", "config", "not a Doc"),
        ("settings-text", "settings", "not a Doc"),
        ("bad-height", "settings.height_strategy", "not a strategy"),
        ("legacy-empty", "config", "{}"),
    ] {
        let mut row = Doc::new();
        row.set("type", DocStore::type_id());
        row.set(field, text);
        index.set(name, row);
    }
    let tx = db.new_transaction().await?;
    tx.update_subtree(INDEX, index.encode()?).await?;
    tx.commit().await?;
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    let native = db
        .new_transaction_at(cut.snapshot())
        .await?
        .get_index()
        .await?;
    for name in ["config-text", "settings-text", "bad-height"] {
        assert!(native.get_entry(name).await.is_err());
        let result = reader
            .read_store_difference(&cut, name, &Snapshot::EMPTY, limits())
            .await
            .map(|_| ());
        assert!(
            matches!(result, Err(Error::State(StateError::UnsupportedProjection))),
            "{name}: {result:?}"
        );
    }
    assert_eq!(native.get_entry("legacy-empty").await?.config, Doc::new());
    let difference = reader
        .read_store_difference(&cut, "legacy-empty", &Snapshot::EMPTY, limits())
        .await?;
    assert_eq!(
        difference
            .registration
            .get("config")
            .and_then(|v| v.as_text()),
        Some("{}")
    );
    Ok(())
}

#[tokio::test]
async fn bounded_store_difference_excludes_rows_inside_store_config() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    let name = "plugin.config.child";
    let mut row = Doc::new();
    row.set("type", DocStore::type_id());
    let mut index = Doc::new();
    index.set("plugin.type", DocStore::type_id());
    index.set(name, row.clone());
    let tx = db.new_transaction().await?;
    tx.update_subtree(INDEX, index.encode()?).await?;
    tx.commit().await?;
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    let config_only = reader
        .read_store_difference(&cut, name, &Snapshot::EMPTY, limits())
        .await;

    let mut index = Doc::new();
    index.set_literal(name, row.clone());
    let tx = db.new_transaction().await?;
    tx.update_subtree(INDEX, index.encode()?).await?;
    tx.update_subtree(name, Doc::new().encode()?).await?;
    tx.commit().await?;
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    let literal = reader
        .read_store_difference(&cut, name, &Snapshot::EMPTY, limits())
        .await;
    assert!(matches!(
        config_only,
        Err(Error::State(StateError::StoreNotFound))
    ));
    let literal = literal?;
    assert_eq!(literal.registration, row);
    assert_eq!(literal.entries.len(), 1);
    Ok(())
}

#[test]
fn bounded_store_difference_requires_a_closed_replay_prefix() -> Result<()> {
    let root = Entry::root_builder()
        .set_subtree_data("x", b"base")
        .build()?;
    let sibling = |value: &[u8]| {
        Entry::builder(root.id())
            .set_parents(vec![root.id()])
            .set_height(1)
            .set_subtree_parents("x", vec![root.id()])
            .set_subtree_data("x", value.to_vec())
            .build()
    };
    let mut entries = [sibling(b"p")?, sibling(b"q")?, root.clone()];
    let mut budget = CaptureBudget(limits(), Some(64));
    let ordered = budget.store_order(&mut entries, "x")?;
    let both = Snapshot::from([ordered[1].id(), ordered[2].id()]);
    // The later sibling alone cannot be extended by appending the earlier one.
    let late = Snapshot::from([ordered[2].id()]);
    assert_eq!(budget.prefix(ordered, "x", &late)?, (0, both.clone()));
    let common = Snapshot::from([root.id()]);
    assert_eq!(budget.prefix(ordered, "x", &common)?, (1, both));
    assert!(matches!(
        budget.store_order(&mut entries[1..], "x"),
        Err(Error::State(StateError::UnavailableHistory))
    ));
    Ok(())
}

#[tokio::test]
async fn bounded_store_difference_transfers_only_canonical_encrypted_entries() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    let password = "test password";
    let write_noise = |value| {
        db.with_transaction(move |tx| async move {
            tx.get_store::<DocStore>("noise")
                .await?
                .set("value", value)
                .await
        })
    };

    let tx = db.new_transaction().await?;
    let mut encrypted = tx.get_store::<PasswordStore<DocStore>>("x").await?;
    encrypted.initialize(password, Doc::new()).await?;
    encrypted.inner().await?.set("value", "first").await?;
    let first = tx.commit().await?;
    let base = Snapshot::from([first.clone()]);
    write_noise("between").await?;

    let tx = db.new_transaction().await?;
    let mut encrypted = tx.get_store::<PasswordStore<DocStore>>("x").await?;
    encrypted.open(password)?;
    encrypted.inner().await?.set("value", "later").await?;
    let later = tx.commit().await?;
    let frontier = Snapshot::from([later.clone()]);
    write_noise("after").await?;
    let context = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert_ne!(context.snapshot(), &frontier);

    // Use the committed X entries as the oracle, not another difference read.
    let backend = instance.require_local_engine()?;
    let first_entry = backend.get(&first).await?;
    let later_entry = backend.get(&later).await?;
    let delta = reader
        .read_store_difference(&context, "x", &base, limits())
        .await?;
    assert_eq!(delta.base, base);
    assert_eq!(delta.frontier, frontier);
    assert_eq!(delta.entries.as_slice(), std::slice::from_ref(&later_entry));

    let unchanged = reader
        .read_store_difference(&context, "x", &frontier, limits())
        .await?;
    assert_eq!(unchanged.base, frontier);
    assert_eq!(unchanged.frontier, frontier);
    assert!(unchanged.entries.is_empty());

    let empty = Snapshot::default();
    let cold = reader
        .read_store_difference(&context, "x", &empty, limits())
        .await?;
    assert_eq!(cold.base, empty);
    assert_eq!(cold.frontier, frontier);
    assert_eq!(cold.entries, vec![first_entry, later_entry]);

    let mut small = limits();
    small.max_entries = 1;
    assert!(matches!(
        reader
            .read_store_difference(&context, "x", &frontier, small)
            .await,
        Err(Error::State(StateError::Limit))
    ));
    let stranger = DatabaseKey::new(generate_keypair().0);
    assert!(matches!(
        StateReader::new(&instance, &stranger)
            .read_store_difference(&context, "x", &frontier, limits())
            .await,
        Err(Error::State(StateError::Denied))
    ));
    Ok(())
}

#[tokio::test]
async fn bounded_doc_reads_a_b_a_at_a_pinned_cut_without_walking_the_prefix() -> Result<()> {
    const PREFIX: usize = 64;
    const MAX_ENTRIES: usize = 24;
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    for i in 0..PREFIX {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>("noise")
                .await?
                .set("counter", i.to_string())
                .await
        })
        .await?;
    }
    for (store, value) in [("a", "first"), ("b", "other"), ("a", "last")] {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>(store)
                .await?
                .set("value", value)
                .await
        })
        .await?;
    }
    // Setup uses native Capture: bounded Capture would have to walk the prefix.
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("noise")
            .await?
            .set("counter", "advanced")
            .await
    })
    .await?;
    let latest = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert_ne!(latest, cut);

    #[cfg(feature = "testing")]
    let backend = instance.require_local_engine()?;
    #[cfg(feature = "testing")]
    let memory = backend.as_any().downcast_ref::<InMemory>();

    let strict_limits = || CaptureLimits {
        max_entries: MAX_ENTRIES,
        ..limits()
    };
    for (store, expected) in [("a", "last"), ("b", "other"), ("a", "last")] {
        let native = reader.read_doc(&cut, store).await?;
        #[cfg(feature = "testing")]
        let before = memory.map(InMemory::main_history_read_counts);
        let bounded = reader
            .read_doc_bounded(&cut, store, strict_limits())
            .await?;
        #[cfg(feature = "testing")]
        if let (Some(memory), Some((loads, walks))) = (memory, before) {
            let (after_loads, after_walks) = memory.main_history_read_counts();
            assert_eq!(after_walks - walks, 0, "{store}: full main ancestry walk");
            assert!(
                (1..=MAX_ENTRIES).contains(&(after_loads - loads)),
                "{store}: too many point loads"
            );
        }
        assert_eq!(bounded.context, cut);
        assert_eq!(bounded.store, store);
        assert_eq!(bounded.value, native.value);
        assert_eq!(
            bounded.value.get("value").and_then(|v| v.as_text()),
            Some(expected)
        );
    }
    // The same budget cannot materialize the Store that owns the long prefix.
    let result = reader
        .read_doc_bounded(&latest, "noise", strict_limits())
        .await;
    assert!(
        matches!(result, Err(Error::State(StateError::Limit))),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn store_order_repartitions_the_full_cut_and_shares_edge_budget() -> Result<()> {
    const PAYLOAD: &str = "payload";
    let index_only = Entry::root_builder()
        .set_subtree_height(INDEX, Some(0))
        .build()?;
    let root = index_only.id();
    let first = Entry::builder(root.clone())
        .set_parents(vec![root.clone()])
        .set_subtree_height(PAYLOAD, Some(0))
        .build()?;
    let middle = Entry::builder(root.clone())
        .set_parents(vec![first.id()])
        .set_subtree_parents(INDEX, vec![root.clone()])
        .set_subtree_height(INDEX, Some(1))
        .set_subtree_parents(PAYLOAD, vec![first.id()])
        .set_subtree_height(PAYLOAD, Some(1))
        .build()?;

    // One Index edge and two payload edges. The Index-only Entry is in the
    // main cut, but cannot satisfy a payload parent lookup.
    for (parent, height, max_edges, expected_error) in [
        (middle.id(), 2, 3, None),
        (middle.id(), 2, 2, Some(StateError::Limit)),
        (root.clone(), 2, 3, Some(StateError::UnavailableHistory)),
        (middle.id(), 1, 3, Some(StateError::UnavailableHistory)),
    ] {
        let last = Entry::builder(root.clone())
            .set_parents(vec![middle.id()])
            .set_subtree_parents(PAYLOAD, vec![parent])
            .set_subtree_height(PAYLOAD, Some(height))
            .build()?;
        let payload_order = [first.id(), middle.id(), last.id()];
        let mut entries = [last, middle.clone(), first.clone(), index_only.clone()];
        let mut budget = CaptureBudget(
            CaptureLimits {
                max_edges,
                ..limits()
            },
            None,
        );
        let index = budget.store_order(&mut entries, INDEX)?;
        assert_eq!(
            index.iter().map(Entry::id).collect::<Vec<_>>(),
            [root.clone(), middle.id()]
        );
        let payload = budget.store_order(&mut entries, PAYLOAD);
        if let Some(expected) = expected_error {
            assert!(
                matches!(payload, Err(Error::State(error)) if error == expected),
                "expected {expected:?}, got {payload:?}"
            );
        } else {
            assert_eq!(
                payload?.iter().map(Entry::id).collect::<Vec<_>>(),
                payload_order
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn bounded_historical_doc_read_after_unrelated_store_registration() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("a")
            .await?
            .set("value", "first A")
            .await
    })
    .await?;
    let value = "x".repeat(64 * 1024);
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("a")
            .await?
            .set("value", value)
            .await
    })
    .await?;
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    // One pass over the 64 KiB Entry plus overhead fits; two do not.
    let one_pass = || CaptureLimits {
        max_bytes: 96 * 1024,
        ..limits()
    };
    reader.read_doc_bounded(&cut, "a", one_pass()).await?;

    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("b").await?;
        Ok(())
    })
    .await?;
    let latest = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert_ne!(cut, latest);
    reader.read_doc_bounded(&latest, "a", one_pass()).await?;
    reader.read_doc_bounded(&latest, "b", one_pass()).await?;

    // One suffix edge, two pinned main edges followed and then checked,
    // and one Store parent checked. Settings and the pinned Index have no edges.
    const EXACT_EDGES: usize = 6;
    let edge_limits = |max_edges| CaptureLimits {
        max_edges,
        ..one_pass()
    };
    let native = reader.read_doc(&cut, "a").await?;
    let bounded = reader
        .read_doc_bounded(&cut, "a", edge_limits(EXACT_EDGES))
        .await
        .expect("historical Index and Store share one pinned traversal");
    assert_eq!(bounded.context, cut);
    assert_eq!(bounded.store, "a");
    assert_eq!(bounded.value, native.value);
    let one_short = reader
        .read_doc_bounded(&cut, "a", edge_limits(EXACT_EDGES - 1))
        .await;
    assert!(
        matches!(one_short, Err(Error::State(StateError::Limit))),
        "one edge short: {:?}",
        one_short.map(|doc| doc.store)
    );
    assert!(matches!(
        reader.read_doc_bounded(&cut, "b", one_pass()).await,
        Err(Error::State(StateError::StoreNotFound))
    ));

    let result = reader
        .read_doc_bounded(
            &cut,
            "a",
            CaptureLimits {
                max_entries: 4, // Settings, suffix and only two of three pinned Entries
                ..one_pass()
            },
        )
        .await;
    assert!(
        matches!(result, Err(Error::State(StateError::Limit))),
        "{result:?}"
    );

    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("b")
            .await?
            .set("value", "later B")
            .await
    })
    .await?;
    let later = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert_ne!(later, latest);
    let native_b = reader.read_doc(&later, "b").await?;
    let bounded_b = reader.read_doc_bounded(&later, "b", one_pass()).await?;
    assert_eq!(bounded_b.context, later);
    assert_eq!(bounded_b.store, "b");
    assert_eq!(bounded_b.value, native_b.value);
    assert_eq!(
        bounded_b.value.get("value").and_then(|v| v.as_text()),
        Some("later B")
    );

    let pinned_a = reader.read_doc_bounded(&cut, "a", one_pass()).await?;
    assert_eq!(pinned_a.context, cut);
    assert_eq!(pinned_a.store, "a");
    assert_eq!(pinned_a.value, reader.read_doc(&cut, "a").await?.value);
    assert_eq!(pinned_a.value, bounded.value);
    Ok(())
}

#[tokio::test]
async fn dotted_store_classification_uses_the_pinned_index() -> Result<()> {
    let instance = instance().await?;
    let owner = DatabaseKey::new(generate_keypair().0);
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let reader = StateReader::new(&instance, &owner);
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("legacy.notes")
            .await?
            .set("value", "kept")
            .await
    })
    .await?;
    for i in 0..8 {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>("noise")
                .await?
                .set("value", i.to_string())
                .await
        })
        .await?;
    }
    let absent = reader.capture(db.root_id(), ReadScope::Verified).await?;
    db.with_transaction(|tx| async move {
        tx.get_index()
            .await?
            .set_literal_entry("team.notes", "test:notes", Doc::new())
            .await
    })
    .await?;
    let literal = reader.capture(db.root_id(), ReadScope::Verified).await?;

    // This budget fits the indexed lookup, but not a walk of the noise prefix.
    let indexed_only = || CaptureLimits {
        max_entries: 8,
        ..limits()
    };
    assert!(matches!(
        reader
            .read_doc_bounded(&literal, "team.notes", indexed_only())
            .await,
        Err(Error::State(StateError::UnsupportedProjection))
    ));

    // A metadata-only update introduces the other spelling without writing Store data.
    db.with_transaction(|tx| async move {
        tx.get_index()
            .await?
            .set_entry("team.notes", DocStore::type_id(), Doc::new())
            .await
    })
    .await?;
    let ambiguous = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert!(matches!(
        reader
            .read_doc_bounded(&ambiguous, "team.notes", indexed_only())
            .await,
        Err(Error::State(StateError::UnsupportedProjection))
    ));
    assert!(matches!(
        reader
            .read_doc_bounded(&literal, "team.notes", indexed_only())
            .await,
        Err(Error::State(StateError::Limit))
    ));

    for (cut, expected) in [
        (&absent, StateError::StoreNotFound),
        (&literal, StateError::UnsupportedProjection),
        (&ambiguous, StateError::UnsupportedProjection),
    ] {
        compare_doc_error(&reader, cut, "team.notes", expected).await;
        let supported = reader
            .read_doc_bounded(cut, "legacy.notes", limits())
            .await?;
        assert_eq!(supported.value.get_as::<&str>("value"), Some("kept"));
    }
    Ok(())
}

#[tokio::test]
async fn projection_paths_reject_aliases_and_registry_config() -> Result<()> {
    let instance = instance().await?;
    let owner = DatabaseKey::new(generate_keypair().0);
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let reader = StateReader::new(&instance, &owner);
    db.with_transaction(|tx| async move {
        let mut config = Doc::new();
        config.set("type", DocStore::type_id());
        config.set("notes.type", DocStore::type_id());
        let index = tx.get_index().await?;
        index.set_entry("a", DocStore::type_id(), config).await?;
        index
            .set_entry("a.0", DocStore::type_id(), Doc::new())
            .await?;
        let mut row = Doc::new();
        row.set("type", DocStore::type_id());
        let mut list = List::new();
        list.push(row);
        tx.get_store::<DocStore>(INDEX)
            .await?
            .set("list", list)
            .await?;
        tx.get_store::<DocStore>("config.notes")
            .await?
            .set("text", "valid first segment")
            .await
    })
    .await?;
    let historical = reader.capture(db.root_id(), ReadScope::Verified).await?;
    let outsider = DatabaseKey::new(generate_keypair().0);
    let outsider = StateReader::new(&instance, &outsider);
    let check = |cut| {
        let reader = &reader;
        let outsider = &outsider;
        async move {
            for name in ["a.", ".a", "a..0", "a.config", "a.config.notes", "list.0"] {
                compare_doc_error(reader, cut, name, StateError::UnsupportedProjection).await;
                compare_doc_error(outsider, cut, name, StateError::Denied).await;
            }
            for (name, expected) in [
                ("a..0", StateError::StoreNotFound),
                ("list.0", StateError::UnsupportedProjection),
            ] {
                let difference = reader
                    .read_store_difference(cut, name, &Snapshot::EMPTY, limits())
                    .await;
                assert!(
                    matches!(difference, Err(Error::State(err)) if err == expected),
                    "{name}: {difference:?}"
                );
            }
            compare_doc_error(reader, cut, "a.missing", StateError::StoreNotFound).await;
            for name in ["a", "a.0", "config.notes"] {
                reader
                    .read_store_difference(cut, name, &Snapshot::EMPTY, limits())
                    .await?;
                let native = reader.read_doc(cut, name).await?;
                let bounded = reader.read_doc_bounded(cut, name, limits()).await?;
                assert_eq!(bounded.value, native.value);
                if name == "config.notes" {
                    assert_eq!(
                        bounded.value.get_as::<&str>("text"),
                        Some("valid first segment")
                    );
                }
            }
            Ok::<_, Error>(())
        }
    };
    check(&historical).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("new.registration").await?;
        Ok(())
    })
    .await?;
    let latest = reader.capture(db.root_id(), ReadScope::Verified).await?;
    assert_ne!(latest, historical);
    // The new registration makes the current Index unusable for this cut.
    check(&historical).await?;
    Ok(())
}

#[tokio::test]
async fn bounded_doc_read_distinguishes_empty_and_missing_only_after_authorization() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let owner = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &owner);
    let before_registration = reader.capture(db.root_id(), ReadScope::Verified).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("empty").await?;
        Ok(())
    })
    .await?;
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    compare_doc_error(
        &reader,
        &before_registration,
        "empty",
        StateError::StoreNotFound,
    )
    .await;
    let native = reader.read_doc(&cut, "empty").await?;
    let bounded = reader.read_doc_bounded(&cut, "empty", limits()).await?;
    assert_eq!(bounded.context, cut);
    assert_eq!(bounded.store, "empty");
    assert_eq!(bounded.value, native.value);
    assert!(bounded.value.is_empty());

    let invalid = ReadContext::at(db.root_id().clone(), Snapshot::EMPTY, ReadScope::Verified);
    compare_doc_error(&reader, &invalid, "empty", StateError::InvalidBoundary).await;
    let outsider = DatabaseKey::new(generate_keypair().0);
    let outsider = StateReader::new(&instance, &outsider);
    for (context, store) in [(&cut, "empty"), (&cut, "missing"), (&invalid, "empty")] {
        compare_doc_error(&outsider, context, store, StateError::Denied).await;
    }
    // Settings fits, but proving an unrelated cut requires another Entry.
    let unknown = ReadContext::at(
        db.root_id().clone(),
        Snapshot::from([ID::from_dagcbor_bytes(b"unknown cut")]),
        ReadScope::Verified,
    );
    let tight = CaptureLimits {
        max_entries: 1,
        ..limits()
    };
    for context in [&cut, &unknown] {
        let result = outsider.read_doc_bounded(context, SETTINGS, tight).await;
        assert!(
            matches!(result, Err(Error::State(StateError::Denied))),
            "{result:?}"
        );
    }
    let result = reader.read_doc_bounded(&unknown, SETTINGS, tight).await;
    assert!(
        matches!(result, Err(Error::State(StateError::Limit))),
        "{result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn bounded_doc_classifies_unreached_cut_tips_like_native() -> Result<()> {
    let instance = instance().await?;
    let owner = DatabaseKey::new(generate_keypair().0);
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let reader = StateReader::new(&instance, &owner);
    let root = db.root_id();
    let foreign = Database::create(&instance, owner.clone(), Doc::new()).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("advance").await?;
        Ok(())
    })
    .await?;
    let latest = reader.capture(root, ReadScope::Verified).await?;
    let tip = &latest.snapshot().tips()[0];
    assert_ne!(tip, root);
    let context =
        |tips: Vec<ID>| ReadContext::at(root.clone(), Snapshot::new(tips), ReadScope::Verified);
    let missing = ID::from_dagcbor_bytes(b"absent State tip");
    let absent = context(vec![missing.clone()]);
    let outsider = DatabaseKey::new(generate_keypair().0);
    let outsider = StateReader::new(&instance, &outsider);
    for (cut, expected) in [
        (&absent, StateError::UnavailableHistory),
        (
            &context(vec![tip.clone(), missing.clone()]),
            StateError::UnavailableHistory,
        ),
        (
            &context(vec![foreign.root_id().clone()]),
            StateError::InvalidBoundary,
        ),
        (
            &context(vec![missing.clone(), foreign.root_id().clone()]),
            StateError::InvalidBoundary,
        ),
    ] {
        compare_doc_error(&reader, cut, SETTINGS, expected).await;
        compare_doc_error(&outsider, cut, SETTINGS, StateError::Denied).await;
    }

    // Settings and the two-entry suffix fit exactly; the unresolved probe does not.
    let tight = || CaptureLimits {
        max_entries: 3,
        ..limits()
    };
    assert!(matches!(
        reader.read_doc_bounded(&absent, SETTINGS, tight()).await,
        Err(Error::State(StateError::Limit))
    ));
    assert!(matches!(
        outsider.read_doc_bounded(&absent, SETTINGS, tight()).await,
        Err(Error::State(StateError::Denied))
    ));

    // The current tip hides the root on the suffix walk, but both are reachable.
    let redundant = context(vec![root.clone(), tip.clone()]);
    let native = reader.read_doc(&redundant, SETTINGS).await?;
    let bounded = reader
        .read_doc_bounded(&redundant, SETTINGS, limits())
        .await?;
    assert_eq!(bounded.context, redundant);
    assert_eq!(bounded.value, native.value);

    let raw = db
        .insert_raw(
            Entry::builder(root.clone())
                .add_parent(tip.clone())
                .build()?,
        )
        .await?;
    let backend = instance.require_local_engine()?;
    assert_eq!(
        backend.get_verification_status(&raw).await?,
        VerificationStatus::Unverified
    );
    compare_doc_error(
        &reader,
        &context(vec![raw.clone()]),
        SETTINGS,
        StateError::InvalidBoundary,
    )
    .await;
    compare_doc_error(
        &reader,
        &context(vec![raw, missing]),
        SETTINGS,
        StateError::UnavailableHistory,
    )
    .await;
    Ok(())
}

#[tokio::test]
async fn bounded_doc_read_caps_and_admission() -> Result<()> {
    let instance = instance().await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("payload").await?;
        Ok(())
    })
    .await?;
    let before_payload = reader.capture(db.root_id(), ReadScope::Verified).await?;
    // Put the large delta in its own entry so the Index can fit the byte cap.
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("payload")
            .await?
            .set("data", "x".repeat(16 * 1024))
            .await
    })
    .await?;
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    reader.read_doc_bounded(&cut, "payload", limits()).await?;
    // The same Entry contributes to the index and payload. Both fit alone,
    // but the second load cannot reuse the first load's byte allowance.
    let backend = instance.require_local_engine()?;
    let (_, root_size) = backend.get_bounded(db.root_id(), usize::MAX).await?;
    let (_, delta_size) = backend
        .get_bounded(&cut.snapshot().tips()[0], usize::MAX)
        .await?;
    for (name, cap) in [
        (
            "cumulative bytes",
            CaptureLimits {
                max_bytes: root_size + delta_size,
                ..limits()
            },
        ),
        (
            "cumulative entries",
            CaptureLimits {
                max_entries: 2,
                ..limits()
            },
        ),
        (
            "frontiers",
            CaptureLimits {
                max_tips: 8,
                ..limits()
            },
        ),
        (
            "discovery",
            CaptureLimits {
                max_discovered: 2,
                ..limits()
            },
        ),
        (
            "bytes",
            CaptureLimits {
                max_bytes: 8 * 1024,
                ..limits()
            },
        ),
        (
            "deadline",
            CaptureLimits {
                deadline: Instant::now(),
                ..limits()
            },
        ),
    ] {
        let result = reader.read_doc_bounded(&cut, "payload", cap).await;
        assert!(
            matches!(result, Err(Error::State(StateError::Limit))),
            "{name}: {result:?}"
        );
    }
    // Reaching this previous cut crosses the latest Entry's main parent edge.
    let result = reader
        .read_doc_bounded(
            &before_payload,
            SETTINGS,
            CaptureLimits {
                max_edges: 0,
                ..limits()
            },
        )
        .await;
    assert!(
        matches!(result, Err(Error::State(StateError::Limit))),
        "edges: {result:?}"
    );

    let root = db.root_id().clone();
    let admit = move |database: &ID, operation: StateOperation<'_>| {
        database != &root || !matches!(operation, StateOperation::ReadDoc { store: "payload" })
    };
    let reader = reader.with_admission(Some(&admit));
    compare_doc_error(&reader, &cut, "payload", StateError::Refused).await;
    assert!(
        reader
            .read_doc_bounded(&cut, SETTINGS, limits())
            .await
            .is_ok()
    );
    assert!(matches!(
        reader
            .read_doc_bounded(
                &cut,
                "payload",
                CaptureLimits {
                    deadline: Instant::now(),
                    ..limits()
                }
            )
            .await,
        Err(Error::State(StateError::Refused))
    ));
    Ok(())
}
