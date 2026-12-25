use std::time::Duration;

use super::*;
use crate::{
    Database, Instance, NewAccount,
    auth::{
        AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey,
        TreeReference, crypto::generate_keypair,
    },
    backend::database::InMemory,
    constants::INDEX,
    crdt::{Codec, Doc, doc::List},
    database::DatabaseKey,
    store::{DocStore, Registered},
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
async fn store_parents_rejects_disjoint_target_and_child_grants() -> Result<()> {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await?;
    let (owner, _) = generate_keypair();
    let (_, member) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let child = Database::create(&instance, owner, Doc::new()).await?;
    let floor = child.snapshot().await?;
    point_at(&db, child.root_id(), floor.clone()).await?;
    let identity = delegated_identity(child.root_id(), floor, &member);
    let reader = StateReader::from_proven_signer(&instance, member.clone(), &identity);
    let cut = ReadContext::at(
        db.root_id().clone(),
        db.snapshot().await?,
        ReadScope::Verified,
    );
    let backend = instance.require_local_engine()?;
    let memory = backend.as_any().downcast_ref::<InMemory>().unwrap();
    let (entered, release) = memory.pause_bounded_read(cut.snapshot().tips()[0].clone());
    let read = reader.read_store_parents_bounded(&cut, SETTINGS, limits());
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => panic!("missed target load: {result:?}"),
        ready = entered => ready.unwrap(),
    }
    // The target was sampled. Remove its delegation *before* granting Read
    // in the child, so no instant could authorize this signer.
    let tx = db.new_transaction().await?;
    assert!(
        tx.get_settings()?
            .as_doc_store()
            .delete(format!("auth.delegations.{}", child.root_id()))
            .await?
    );
    tx.commit().await?;
    child
        .with_transaction(|tx| async move {
            tx.get_settings()?
                .set_auth_key(&member, AuthKey::active(None, Permission::Read))
                .await
        })
        .await?;
    release.send(()).unwrap();
    let result = read.await;
    assert!(
        matches!(result, Err(Error::State(StateError::Denied))),
        "{result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn store_doc_rejects_child_revocation_during_authority_read() -> Result<()> {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await?;
    let (owner, _) = generate_keypair();
    let (_, member) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let child = Database::create(&instance, owner, Doc::new()).await?;
    let grant_key = member.clone();
    child
        .with_transaction(|tx| async move {
            tx.get_settings()?
                .set_auth_key(&grant_key, AuthKey::active(None, Permission::Read))
                .await
        })
        .await?;
    let grant = child.snapshot().await?;
    point_at(&db, child.root_id(), grant.clone()).await?;
    let identity = delegated_identity(child.root_id(), grant.clone(), &member);
    let reader = StateReader::from_proven_signer(&instance, member.clone(), &identity);
    let cut = ReadContext::at(
        db.root_id().clone(),
        db.snapshot().await?,
        ReadScope::Verified,
    );
    // Target and child twice each, plus delegation floor and requested cut.
    let bounded = |max_tips| ReadLimits {
        max_tips,
        ..limits()
    };
    reader
        .read_store_doc_bounded(&cut, SETTINGS, bounded(6))
        .await?;
    assert!(matches!(
        reader
            .read_store_doc_bounded(&cut, SETTINGS, bounded(5))
            .await,
        Err(Error::State(StateError::Limit))
    ));
    let backend = instance.require_local_engine()?;
    let memory = backend.as_any().downcast_ref::<InMemory>().unwrap();
    let (entered, release) = memory.pause_bounded_read(grant.tips()[0].clone());
    let read = reader.read_store_doc_bounded(&cut, SETTINGS, limits());
    tokio::pin!(read);
    tokio::select! {
        _ = &mut read => panic!("missed child load"),
        ready = entered => ready.unwrap(),
    }
    child
        .with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&member).await })
        .await?;
    release.send(()).unwrap();
    assert!(matches!(read.await, Err(Error::State(StateError::Denied))));
    Ok(())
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
    // Transaction preparation uses live delegation, not the State pointer.
    let before = ReadContext::at(
        db.root_id().clone(),
        db.snapshot().await?,
        ReadScope::Verified,
    );
    let native = db.clone().with_key(key.clone());
    assert_eq!(native.current_permission().await?, Permission::Read);
    assert_eq!(
        reader
            .read_store_parents_bounded(&before, SETTINGS, limits())
            .await?,
        db.ops()
            .store_snapshot_at(db.root_id(), SETTINGS, before.snapshot())
            .await?
    );
    assert_eq!(
        reader
            .read_store_doc_bounded(&before, SETTINGS, limits())
            .await?
            .value,
        native
            .new_transaction_at(before.snapshot())
            .await?
            .get_full_state::<Doc>(SETTINGS)
            .await?
    );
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
    // Neither the stale adopted pointer nor the pinned grant authorizes this.
    assert!(native.current_permission().await.is_err());
    assert!(matches!(
        reader
            .read_store_doc_bounded(&granted, SETTINGS, limits())
            .await,
        Err(Error::State(StateError::Denied))
    ));
    assert!(matches!(
        reader
            .read_store_parents_bounded(&granted, SETTINGS, limits())
            .await,
        Err(Error::State(StateError::Denied))
    ));
    point_at(&db, child.root_id(), child.snapshot().await?).await?;
    compare(&reader, &db, false).await?;

    let latest = ReadContext::at(
        db.root_id().clone(),
        db.snapshot().await?,
        ReadScope::Verified,
    );
    compare_doc_error(&reader, &latest, SETTINGS, StateError::Denied).await;
    // Current Read is gone, but the pinned target still adopts the grant.
    assert!(matches!(
        reader
            .read_store_parents_bounded(&granted, SETTINGS, limits())
            .await,
        Err(Error::State(StateError::Denied))
    ));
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
            compare_doc_error(reader, cut, "a.missing", StateError::StoreNotFound).await;
            for name in ["a", "a.0", "config.notes"] {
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
async fn bounded_reads_classify_unreached_cut_tips_like_native() -> Result<()> {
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
        assert!(matches!(
            reader.read_store_parents_bounded(cut, SETTINGS, limits()).await,
            Err(Error::State(error)) if error == expected
        ));
        assert!(matches!(
            outsider
                .read_store_parents_bounded(cut, SETTINGS, limits())
                .await,
            Err(Error::State(StateError::Denied))
        ));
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
async fn bounded_store_parents_match_native_at_pinned_and_forked_cuts() -> Result<()> {
    const PAYLOAD: &str = "payload";
    const UNWRITTEN: &str = "unwritten";
    let instance = instance().await?;
    let owner = DatabaseKey::new(generate_keypair().0);
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let reader = StateReader::new(&instance, &owner);
    let root = db.root_id();

    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>(PAYLOAD)
        .await?
        .set("base", "base")
        .await?;
    let base = Snapshot::from([tx.commit().await?]);

    let tx = db.new_transaction_at(&base).await?;
    tx.get_store::<DocStore>(PAYLOAD)
        .await?
        .set("first", "first")
        .await?;
    let first = tx.commit().await?;
    // Advance main without advancing payload, so its frontier is not the main cut.
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("other")
        .await?
        .set("value", "other")
        .await?;
    let other = tx.commit().await?;
    let pinned = reader.capture(root, ReadScope::Verified).await?;
    assert_eq!(pinned.snapshot(), &Snapshot::from([other.clone()]));

    let tx = db.new_transaction_at(&base).await?;
    tx.get_store::<DocStore>(PAYLOAD)
        .await?
        .set("sibling", "later")
        .await?;
    let sibling = tx.commit().await?;
    let latest = reader.capture(root, ReadScope::Verified).await?;
    assert_eq!(latest.snapshot(), &Snapshot::from([other, sibling.clone()]));

    let pinned_payload = db
        .ops()
        .store_snapshot_at(root, PAYLOAD, pinned.snapshot())
        .await?;
    let latest_payload = db
        .ops()
        .store_snapshot_at(root, PAYLOAD, latest.snapshot())
        .await?;
    assert_eq!(pinned_payload, Snapshot::from([first.clone()]));
    assert_eq!(latest_payload, Snapshot::from([first, sibling]));
    assert_ne!(pinned_payload, latest_payload);
    assert_eq!(
        reader
            .read_store_parents_bounded(&pinned, PAYLOAD, limits())
            .await?,
        pinned_payload
    );

    for store in [INDEX, SETTINGS, UNWRITTEN] {
        let native = db
            .ops()
            .store_snapshot_at(root, store, pinned.snapshot())
            .await?;
        assert_eq!(native.is_empty(), store == UNWRITTEN, "{store}: {native:?}");
        let bounded = reader
            .read_store_parents_bounded(&pinned, store, limits())
            .await?;
        assert_eq!(bounded, native, "{store}");
    }

    // The current anchor, its recheck and the requested cut count separately.
    let exact_tips = 3 * latest.snapshot().len() + latest_payload.len();
    let tip_limits = |max_tips| ReadLimits {
        max_tips,
        ..limits()
    };
    assert_eq!(
        reader
            .read_store_parents_bounded(&latest, PAYLOAD, tip_limits(exact_tips))
            .await?,
        latest_payload
    );
    let one_short = reader
        .read_store_parents_bounded(&latest, PAYLOAD, tip_limits(exact_tips - 1))
        .await;
    assert!(
        matches!(one_short, Err(Error::State(StateError::Limit))),
        "one tip short: {one_short:?}"
    );
    Ok(())
}

#[tokio::test]
async fn bounded_store_doc_matches_native_without_registry_at_exact_cut() -> Result<()> {
    const RAW: &str = "raw";
    const REGISTERED: &str = "registered";
    const MALFORMED: &str = "malformed";
    let instance = instance().await?;
    let owner = DatabaseKey::new(generate_keypair().0);
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let reader = StateReader::new(&instance, &owner);
    let base = reader.capture(db.root_id(), ReadScope::Verified).await?;

    // Like Account.reference, the ordinary path must see historical data
    // even when no registration exists, and distinguish it from absence.
    let mut original = Doc::new();
    original.set("reference", "first");
    let tx = db.new_transaction_at(base.snapshot()).await?;
    tx.update_subtree(RAW, original.encode()?).await?;
    tx.get_store::<DocStore>(REGISTERED)
        .await?
        .set("value", "registered")
        .await?;
    tx.update_subtree(MALFORMED, b"not a Doc").await?;
    let written = tx.commit().await?;
    let pinned = reader.capture(db.root_id(), ReadScope::Verified).await?;

    // The current auth fold and pinned Doc fold each walk both Entries, then
    // reload one contributor. The Doc fold cannot reset the auth byte budget.
    let backend = instance.require_local_engine()?;
    let (_, root_bytes) = backend.get_bounded(db.root_id(), usize::MAX).await?;
    let (_, written_bytes) = backend.get_bounded(&written, usize::MAX).await?;
    let charged_bytes = 3 * (root_bytes + written_bytes);
    let with_bytes = |max_bytes| ReadLimits {
        max_bytes,
        ..limits()
    };
    assert_eq!(
        reader
            .read_store_doc_bounded(&pinned, RAW, with_bytes(charged_bytes))
            .await?
            .value,
        original
    );
    assert!(matches!(
        reader
            .read_store_doc_bounded(&pinned, RAW, with_bytes(charged_bytes - 1))
            .await,
        Err(Error::State(StateError::Limit))
    ));

    let mut later = Doc::new();
    later.set("sibling", "later");
    let tx = db.new_transaction_at(base.snapshot()).await?;
    tx.update_subtree(RAW, later.encode()?).await?;
    tx.commit().await?;
    let latest = reader.capture(db.root_id(), ReadScope::Verified).await?;

    let native_base = db.new_transaction_at(base.snapshot()).await?;
    let absent = reader.read_store_doc_bounded(&base, RAW, limits()).await?;
    assert_eq!(absent.context, base);
    assert_eq!(absent.value, native_base.get_full_state::<Doc>(RAW).await?);
    assert!(absent.value.is_empty());

    let native_pinned = db.new_transaction_at(pinned.snapshot()).await?;
    for store in [RAW, REGISTERED, SETTINGS, INDEX] {
        let bounded = reader
            .read_store_doc_bounded(&pinned, store, limits())
            .await?;
        assert_eq!(bounded.context, pinned);
        assert_eq!(bounded.store, store);
        assert_eq!(
            bounded.value,
            native_pinned.get_full_state::<Doc>(store).await?
        );
        assert!(!bounded.value.is_empty(), "{store}");
        if store == RAW {
            assert_eq!(bounded.value, original);
        }
    }
    assert_eq!(latest.snapshot().len(), 2);
    let native_latest = db.new_transaction_at(latest.snapshot()).await?;
    let bounded = reader
        .read_store_doc_bounded(&latest, RAW, limits())
        .await?;
    assert_eq!(
        bounded.value,
        native_latest.get_full_state::<Doc>(RAW).await?
    );
    assert_eq!(bounded.value, original.merge(&later)?);

    assert!(matches!(
        native_pinned.get_full_state::<Doc>(MALFORMED).await,
        Err(Error::Serialize(_))
    ));
    assert!(matches!(
        reader
            .read_store_doc_bounded(&pinned, MALFORMED, limits())
            .await,
        Err(Error::Serialize(_))
    ));
    compare_doc_error(&reader, &base, RAW, StateError::StoreNotFound).await;
    compare_doc_error(&reader, &pinned, RAW, StateError::StoreNotFound).await;
    assert_eq!(
        reader
            .read_doc_bounded(&pinned, REGISTERED, limits())
            .await?
            .value,
        native_pinned.get_full_state::<Doc>(REGISTERED).await?
    );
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
