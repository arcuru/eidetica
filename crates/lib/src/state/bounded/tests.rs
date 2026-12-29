use std::time::Duration;

use super::*;
use crate::{
    Database, Instance, NewAccount,
    auth::{
        AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey,
        TreeReference, crypto::generate_keypair,
    },
    backend::database::InMemory,
    crdt::{Codec, Doc},
    database::DatabaseKey,
    store::DocStore,
};

#[cfg(feature = "sqlite")]
pub(super) mod cold;

fn limits() -> CaptureLimits {
    CaptureLimits {
        max_tips: 8,
        max_entries: 32,
        max_bytes: 64 * 1024,
        max_discovered: 32,
        max_edges: 64,
        deadline: Instant::now() + Duration::from_secs(10),
    }
}

async fn instance() -> Result<Instance> {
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
    compare(&reader, &db, false).await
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
