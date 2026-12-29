use std::{os::unix::fs::PermissionsExt, time::Duration};

use super::{IndexedAuthority, lookup, require_read, with_member};
use crate::{
    Database, Entry, Error, ID, Instance, NewAccount, PrivateKey, Result,
    auth::{
        crypto::{generate_keypair, sign_entry, verify_entry_signature},
        types::{
            AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds,
            SigKey, TreeReference,
        },
        validation::delegation::{MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS},
    },
    backend::{BackendError, BackendImpl, VerificationStatus, database::InMemory},
    constants::SETTINGS,
    crdt::{Codec, Doc},
    database::{DatabaseKey, store_tips::StoreTipObservation},
    instance::InstanceError,
    service::read_v1::{ReadClient, ReadError, ReadServer},
    state::StateError,
    store::DocStore,
};
use tokio::{sync::watch, time::timeout};

fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(30)
}

fn limits(evidence_bytes: usize, entry_bytes: usize) -> super::PointLimits {
    super::PointLimits {
        deadline: deadline(),
        evidence_bytes,
        entry_bytes,
    }
}

async fn append(db: &Database, value: i64) -> Result<ID> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("content")
        .await?
        .set("value", value)
        .await?;
    tx.commit().await
}

async fn instance() -> Result<Instance> {
    let backend: Box<dyn BackendImpl> = match std::env::var("TEST_BACKEND").as_deref() {
        #[cfg(feature = "sqlite")]
        Ok("sqlite") => Box::new(crate::backend::database::Sqlite::in_memory().await?),
        #[cfg(feature = "postgres")]
        Ok("postgres") => Box::new(
            crate::backend::database::Postgres::connect_isolated(
                &std::env::var("TEST_POSTGRES_URL").unwrap(),
            )
            .await?,
        ),
        _ => Box::new(InMemory::new()),
    };
    Ok(
        Instance::create_backend(backend, NewAccount::passwordless("admin"))
            .await?
            .0,
    )
}

async fn with_point_socket(instance: &Instance, test: impl AsyncFnOnce(&ReadClient)) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance.clone(), &path)
        .await
        .unwrap()
        .with_point_reads();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(path).await.unwrap();
    test(&client).await;
    drop((client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

async fn delegate_write(db: &Database, dependency: &Database) -> Result<DelegationStep> {
    let step = DelegationStep {
        tree: dependency.root_id().clone(),
        tips: dependency.snapshot().await?.into_tips(),
    };
    let tx = db.new_transaction().await?;
    tx.get_settings()?
        .add_delegated_tree(DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                min: None,
                max: Permission::Write(10),
            },
            tree: TreeReference {
                root: step.tree.clone(),
                tips: step.tips.clone(),
            },
        })
        .await?;
    tx.commit().await?;
    Ok(step)
}

#[tokio::test]
async fn expired_point_work_never_returns_a_ready_result() {
    use crate::service::read_v1::{server::point_result, wire::*};
    let reads = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    for ready in [
        entry_result::Outcome::SignatureValid(false),
        entry_result::Outcome::Data(vec![1]),
        entry_result::Outcome::Miss(EntryMiss {}),
    ] {
        let permit = reads.clone().try_acquire_owned().unwrap();
        let frame = point_result(permit, tokio::time::Instant::now(), async { Ok(ready) })
            .await
            .unwrap();
        assert!(
            matches!(frame.frame, Some(entry_frame::Frame::Result(EntryResult {
            outcome: Some(entry_result::Outcome::Failure(code)),
        })) if code == Outcome::Limit as i32)
        );
    }
}

#[tokio::test]
async fn cancelling_point_work_releases_authority_and_admission() -> Result<()> {
    use crate::service::read_v1::server::point_result;
    let instance = instance().await?;
    let (admin, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    let db = Database::create(&instance, admin, Doc::new()).await?;
    let tree = db.root_id();
    let reads = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    {
        let permit = reads.clone().try_acquire_owned().unwrap();
        let (started, waiting) = tokio::sync::oneshot::channel();
        let deadline = deadline();
        let work = with_member(
            IndexedAuthority::for_point(&instance, 65536, deadline)?,
            &member,
            &identity,
            tree,
            tree,
            65536,
            async move |_, _| {
                started.send(()).unwrap();
                std::future::pending().await
            },
        );
        let mut response = std::pin::pin!(point_result(permit, deadline, work));
        tokio::select! {
            result = &mut response => panic!("unexpected completion: {result:?}"),
            started = waiting => started.unwrap(),
        }
        assert!(instance.tree_lock(tree).try_lock_owned().is_err());
        assert_eq!(reads.available_permits(), 0);
    }
    let _permit = reads.try_acquire_owned().unwrap();
    // Even without the server's timeout wrapper, stop before evaluation.
    assert!(matches!(
        with_member(
            IndexedAuthority::for_point(&instance, 65536, tokio::time::Instant::now())?,
            &member,
            &identity,
            tree,
            tree,
            65536,
            never_evaluate,
        )
        .await,
        Err(Error::State(StateError::Limit))
    ));
    lookup(
        &instance,
        &member,
        &identity,
        tree,
        tree,
        limits(65536, 65536),
    )
    .await?;
    Ok(())
}

async fn never_evaluate(_: &mut IndexedAuthority<'_>, _: Entry) -> Result<bool> {
    panic!("evaluated without settled Read and membership");
}

#[tokio::test]
async fn direct_lookup_checks_both_trees_before_revealing_size_or_membership() -> Result<()> {
    let instance = instance().await?;
    let (reader, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    let db = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let tree = db.root_id();
    let tip = append(&db, 1).await?;
    let missing = ID::from_bytes("missing");
    let read = async |id: &ID, cap| {
        lookup(&instance, &member, &identity, tree, id, limits(65536, cap)).await
    };
    let evaluate = async |id: &ID| {
        with_member(
            IndexedAuthority::for_point(&instance, 65536, deadline())?,
            &member,
            &identity,
            tree,
            id,
            65536,
            never_evaluate,
        )
        .await
    };
    assert!(matches!(
        read(&missing, 0).await,
        Err(Error::State(StateError::Denied))
    ));
    let grant = db.new_transaction().await?;
    grant
        .get_settings()?
        .set_auth_key(&member, AuthKey::active(None, Permission::Read))
        .await?;
    grant.commit().await?;
    assert!(read(&missing, 0).await.unwrap_err().is_not_found());
    assert!(evaluate(&missing).await.unwrap_err().is_not_found());
    for id in [tree, &tip] {
        let expected = db.get_entry(id).await?.canonical_bytes()?;
        assert_eq!(read(id, expected.len()).await?.canonical_bytes()?, expected);
        assert!(
            matches!(read(id, expected.len() - 1).await, Err(Error::Backend(err)) if matches!(*err, BackendError::EntryTooLarge { .. }))
        );
    }
    assert!(matches!(
        read(instance.users_db_id(), 0).await,
        Err(Error::State(StateError::Denied))
    ));
    let foreign = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let other = append(&foreign, 2).await?;
    for cap in [0, 65536] {
        assert!(matches!(
            read(&other, cap).await,
            Err(Error::State(StateError::Denied))
        ));
    }
    assert!(matches!(
        evaluate(&other).await,
        Err(Error::State(StateError::Denied))
    ));
    let accessible = Database::create(&instance, reader, Doc::new()).await?;
    assert!(
        matches!(read(accessible.root_id(), 65536).await, Err(Error::Instance(err)) if matches!(*err, InstanceError::EntryNotInDatabase { .. }))
    );
    assert!(
        matches!(evaluate(accessible.root_id()).await, Err(Error::Instance(err)) if matches!(*err, InstanceError::EntryNotInDatabase { .. }))
    );
    let revoke = db.new_transaction().await?;
    revoke.get_settings()?.revoke_auth_key(&member).await?;
    revoke.commit().await?;
    assert!(matches!(
        read(&tip, 65536).await,
        Err(Error::State(StateError::Denied))
    ));
    assert!(matches!(
        evaluate(&tip).await,
        Err(Error::State(StateError::Denied))
    ));
    Ok(())
}

#[tokio::test]
async fn unsettled_point_read_is_not_a_signature_verdict() -> Result<()> {
    let instance = instance().await?;
    let (admin, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    let caller = DatabaseKey::new(admin.clone());
    let db = Database::create(&instance, admin, Doc::new()).await?;
    let tree = db.root_id();
    let tip = append(&db, 1).await?;
    let entry = db.get_entry(&tip).await?;
    let signature = crate::auth::crypto::sign_entry(&entry, &PrivateKey::generate())?;
    let invalid = entry.with_auth(|auth| auth.signature = Some(signature));
    let other = invalid.id();
    let mut authority = IndexedAuthority::for_point(&instance, 65536, deadline())?;
    require_read(&mut authority, &member, &identity, tree).await?;
    instance.require_local_engine()?.put(invalid).await?;
    assert!(matches!(
        authority.recheck().await,
        Err(Error::State(StateError::UnavailableHistory))
    ));
    drop(authority);

    // A raw sibling leaves the Verified frontier intact. Native historical
    // validation can distinguish the two, but neither has a settled Read cut.
    for (id, valid) in [(&tip, true), (&other, false)] {
        assert_eq!(db.verify_entry_signature(id).await?, valid);
        assert!(matches!(
            lookup(
                &instance,
                &member,
                &identity,
                tree,
                id,
                limits(65536, 65536)
            )
            .await,
            Err(Error::State(StateError::UnavailableHistory))
        ));
        assert!(matches!(
            with_member(
                IndexedAuthority::for_point(&instance, 65536, deadline())?,
                &member,
                &identity,
                tree,
                id,
                65536,
                never_evaluate,
            )
            .await,
            Err(Error::State(StateError::UnavailableHistory))
        ));
    }

    with_point_socket(&instance, async |client| {
        for id in [&tip, &other] {
            assert!(matches!(
                client.verify_entry_signature(&caller, tree, id).await,
                Err(ReadError::UnavailableHistory)
            ));
        }
        // Simulate a stale/incorrect local index without changing production
        // validation. A settled cut permits the read, but does not make a
        // bad signature valid, even if the backend labels it Verified.
        instance
            .require_local_engine()
            .unwrap()
            .update_verification_status(&other, VerificationStatus::Verified)
            .await
            .unwrap();
        for (id, valid) in [(&tip, true), (&other, false)] {
            assert_eq!(
                client
                    .verify_entry_signature(&caller, tree, id)
                    .await
                    .unwrap(),
                valid
            );
        }
    })
    .await;
    Ok(())
}

#[tokio::test]
async fn incomplete_raw_sibling_blocks_point_evaluation() -> Result<()> {
    let instance = instance().await?;
    let (admin, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    let db = Database::create(&instance, admin, Doc::new()).await?;
    let tree = db.root_id();
    let tip = append(&db, 1).await?;
    let incomplete = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .add_parent(ID::from_bytes("missing sibling parent"))
        .set_subtree_data("content", "incomplete")
        .build()?;
    instance.require_local_engine()?.put(incomplete).await?;
    assert!(matches!(
        with_member(
            IndexedAuthority::for_point(&instance, 65536, deadline())?,
            &member,
            &identity,
            tree,
            &tip,
            65536,
            never_evaluate,
        )
        .await,
        Err(Error::State(StateError::UnavailableHistory))
    ));
    Ok(())
}

#[tokio::test]
async fn point_evaluation_rechecks_cuts_before_returning_any_result() -> Result<()> {
    let instance = instance().await?;
    let (admin, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    let db = Database::create(&instance, admin.clone(), Doc::new()).await?;
    let tree = db.root_id();
    let tip = append(&db, 1).await?;
    let backend = instance.require_local_engine()?;
    for verdict in [Some(true), Some(false), None] {
        let dependency = Database::create(&instance, admin.clone(), Doc::new()).await?;
        let dep = dependency.root_id();
        let raw = Entry::builder(dep.clone())
            .add_parent(dep.clone())
            .set_subtree_data("content", "raw")
            .build()?;
        let mut evaluated = false;
        let result = with_member(
            IndexedAuthority::for_point(&instance, 65536, deadline())?,
            &member,
            &identity,
            tree,
            &tip,
            65536,
            async |authority, entry| {
                assert_eq!(entry.id_ref(), &tip);
                require_read(authority, &member, &identity, dep).await?;
                for guarded in [tree, dep] {
                    assert!(instance.tree_lock(guarded).try_lock_owned().is_err());
                }
                // Lower-level ingestion bypasses the held Instance guard.
                backend.put(raw).await?;
                evaluated = true;
                verdict.ok_or_else(|| StateError::Denied.into())
            },
        )
        .await;
        assert!(evaluated);
        assert!(matches!(
            result,
            Err(Error::State(StateError::UnavailableHistory))
        ));
    }
    // A settled member can still return either sentinel, not a native verdict.
    for verdict in [true, false] {
        assert_eq!(
            with_member(
                IndexedAuthority::for_point(&instance, 65536, deadline())?,
                &member,
                &identity,
                tree,
                &tip,
                65536,
                async |_, _| Ok(verdict),
            )
            .await?,
            verdict
        );
    }
    Ok(())
}

#[tokio::test]
async fn point_bounds_initial_and_rechecked_frontiers() -> Result<()> {
    let instance = instance().await?;
    let db = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let dependency = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let tree = dependency.root_id();
    let floor = crate::Snapshot::from([tree.clone()]);
    let mut authority = IndexedAuthority::for_point(&instance, 65536, deadline())?;
    authority.current_auth(db.root_id(), None).await?;
    authority.current_auth(tree, Some(&floor)).await?;
    // Lower-level maintenance can change the raw cut despite an Instance guard.
    let backend = instance.require_local_engine()?;
    for i in 0..=MAX_DELEGATION_TIPS {
        let entry = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .set_subtree_data("content", i.to_string())
            .build()?;
        backend.put(entry).await?;
    }
    for result in [
        authority.recheck().await,
        IndexedAuthority::for_point(&instance, 65536, deadline())?
            .current_auth(tree, Some(&floor))
            .await
            .map(|_| ()),
    ] {
        assert!(
            matches!(result, Err(Error::Backend(err)) if matches!(*err, BackendError::StoreBoundaryTooLarge { .. }))
        );
    }
    Ok(())
}

#[tokio::test]
async fn delegated_lookup_matches_native_current_authority() -> Result<()> {
    let instance = instance().await?;
    let db = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let authority = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let (_, member) = generate_keypair();
    let grant = authority.new_transaction().await?;
    grant
        .get_settings()?
        .set_auth_key(&member, AuthKey::active(Some("member"), Permission::Read))
        .await?;
    let grant = grant.commit().await?;
    let floor = append(&authority, 0).await?;
    let delegate = db.new_transaction().await?;
    delegate
        .get_settings()?
        .add_delegated_tree(DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                min: None,
                max: Permission::Read,
            },
            tree: TreeReference {
                root: authority.root_id().clone(),
                tips: vec![floor.clone()],
            },
        })
        .await?;
    let delegate = delegate.commit().await?;
    let tip = append(&db, 1).await?;
    let step = DelegationStep {
        tree: authority.root_id().clone(),
        // The caller's newer hint is not the committed floor.
        tips: vec![append(&authority, 2).await?],
    };
    let hint = KeyHint::from_pubkey(&member);
    let identity = SigKey::Delegation {
        path: vec![step.clone()],
        hint: hint.clone(),
    };
    let tree = db.root_id();
    let backend = instance.require_local_engine()?;
    let mut evidence_bytes = 0;
    for id in [tree, &delegate, authority.root_id(), &grant, &floor] {
        evidence_bytes += backend.get(id).await?.canonical_bytes()?.len();
    }
    let expected = backend.get(&tip).await?.canonical_bytes()?;
    let entry_bytes = expected.len();
    let native = || StoreTipObservation::read(&instance, &member, &identity, tree, "content");
    let point = |bytes| {
        lookup(
            &instance,
            &member,
            &identity,
            tree,
            &tip,
            limits(bytes, entry_bytes),
        )
    };

    assert_eq!(native().await?.unwrap()[0].id, tip);
    assert_eq!(point(evidence_bytes).await?.canonical_bytes()?, expected);
    assert!(matches!(
        point(evidence_bytes - 1).await,
        Err(Error::Backend(err)) if matches!(*err, BackendError::EntryTooLarge { .. })
    ));

    let overlong = SigKey::Delegation {
        path: vec![step; MAX_DELEGATION_STEPS + 1],
        hint,
    };
    assert!(matches!(
        lookup(
            &instance,
            &member,
            &overlong,
            tree,
            &tip,
            limits(usize::MAX, entry_bytes)
        )
        .await,
        Err(Error::State(StateError::Denied))
    ));

    let revoke = authority.new_transaction().await?;
    revoke.get_settings()?.revoke_auth_key(&member).await?;
    revoke.commit().await?;
    assert!(matches!(
        native().await,
        Err(Error::State(StateError::Denied))
    ));
    assert!(matches!(
        point(usize::MAX).await,
        Err(Error::State(StateError::Denied))
    ));
    Ok(())
}

async fn check_live_settings_height(
    db: &Database,
    caller: &DatabaseKey,
    expected_permission: Permission,
    settings_db: &Database,
    settings_owner: &DatabaseKey,
) -> Result<()> {
    let instance = db.instance()?;
    let backend = instance.require_local_engine()?;
    let tree = db.root_id();
    let settings_tree = settings_db.root_id();
    let before = settings_db.snapshot().await?;
    assert_eq!(before.len(), 1);
    let parent = &before.tips()[0];
    let tip = append(db, 1).await?;
    let native = db.clone().with_key(caller.clone());
    let max = i64::MAX as u64;

    for height in [max, max + 1] {
        // Verified Settings inherit their main height. Keep these siblings off
        // the probe's historical ancestry so only live Read sees the heights.
        let metadata = serde_json::to_vec(&serde_json::json!({
            "settings_tips": [parent],
            "entropy": null,
        }))?;
        let entry = Entry::builder(settings_tree.clone())
            .set_parents(vec![parent.clone()])
            .set_metadata(metadata)
            .set_height(height)
            .set_subtree_parents(SETTINGS, vec![parent.clone()])
            .set_subtree_data(SETTINGS, Doc::new().encode()?)
            .build()?
            .with_auth(|auth| auth.key = settings_owner.identity().clone())
            .sign(settings_owner.signing_key())?;
        let id = entry.id();
        instance
            .put_remote_entries(settings_tree, vec![entry])
            .await?;
        assert!(
            backend
                .verified_snapshot(settings_tree)
                .await?
                .tips()
                .contains(&id),
            "Settings sibling at height {height} must be a Verified tip"
        );

        let expected = if height == max {
            assert_eq!(native.current_permission().await?, expected_permission);
            let bytes = native.get_entry(&tip).await?.canonical_bytes()?;
            let verdict = native.verify_entry_signature(&tip).await?;
            assert!(verdict);
            Some((bytes, verdict))
        } else {
            None
        };
        with_point_socket(&instance, async |client| {
            let entry = client.get_entry(caller, tree, &tip).await;
            let signature = client.verify_entry_signature(caller, tree, &tip).await;
            if let Some((bytes, verdict)) = expected {
                assert_eq!(entry.unwrap().unwrap().canonical_bytes().unwrap(), bytes);
                assert_eq!(signature.unwrap(), verdict);
            } else {
                assert!(matches!(entry, Err(ReadError::Refused)), "{entry:?}");
                assert!(
                    matches!(signature, Err(ReadError::Refused)),
                    "{signature:?}"
                );
            }
        })
        .await;
    }
    Ok(())
}

#[tokio::test]
async fn point_reads_enforce_owner_live_settings_height() -> Result<()> {
    let instance = instance().await?;
    let owner = PrivateKey::generate();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let owner = DatabaseKey::new(owner);
    check_live_settings_height(&db, &owner, Permission::Admin(0), &db, &owner).await
}

#[tokio::test]
async fn point_reads_enforce_dependency_live_settings_height() -> Result<()> {
    let instance = instance().await?;
    let db = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let owner = PrivateKey::generate();
    let dependency = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let (reader, member) = generate_keypair();
    let grant = dependency.new_transaction().await?;
    grant
        .get_settings()?
        .set_auth_key(&member, AuthKey::active(None, Permission::Read))
        .await?;
    grant.commit().await?;
    let step = delegate_write(&db, &dependency).await?;
    let caller = DatabaseKey::with_identity(
        reader,
        SigKey::Delegation {
            path: vec![step],
            hint: KeyHint::from_pubkey(&member),
        },
    );
    check_live_settings_height(
        &db,
        &caller,
        Permission::Read,
        &dependency,
        &DatabaseKey::new(owner),
    )
    .await
}

#[tokio::test]
async fn historical_signature_checks_pins_and_charges_parent_evidence() -> Result<()> {
    let instance = instance().await?;
    let (admin, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    let db = Database::create(&instance, admin.clone(), Doc::new()).await?;
    let tree = db.root_id();
    let tip = append(&db, 1).await?;
    let root = db.get_entry(tree).await?;
    let bytes = root.canonical_bytes()?.len();
    for id in [tree, &tip] {
        assert!(db.verify_entry_signature(id).await?);
        assert!(
            super::verify(
                &instance,
                &member,
                &identity,
                tree,
                id,
                limits(2 * bytes, 65536)
            )
            .await?
        );
    }
    // The live gate and historical parent fetch the same root twice.
    assert!(
        matches!(super::verify(&instance, &member, &identity, tree, &tip, limits(2 * bytes - 1, 65536)).await,
        Err(Error::Backend(err)) if matches!(*err, BackendError::EntryTooLarge { .. }))
    );
    let mut authority = IndexedAuthority::for_verdict(&instance, 65536, deadline())?;
    require_read(&mut authority, &member, &identity, tree).await?;
    let valid = db.get_entry(&tip).await?;
    let bad_signature = sign_entry(&valid, &PrivateKey::generate())?;
    let invalid = valid.with_auth(|auth| auth.signature = Some(bad_signature));
    assert!(!super::historical(&mut authority, &member, &identity, invalid).await?);
    for metadata in [b"not json".to_vec(), br#"{"settings_tips":[]}"#.to_vec()] {
        let unpinned = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .set_height(root.height() + 1)
            .set_subtree_data("content", "unpinned")
            .set_metadata(metadata)
            .build()?
            .with_auth(|auth| auth.key = identity.clone());
        let signature = sign_entry(&unpinned, &admin)?;
        let unpinned = unpinned.with_auth(|auth| auth.signature = Some(signature));
        verify_entry_signature(&unpinned, &member)?;
        assert!(!super::historical(&mut authority, &member, &identity, unpinned).await?);
    }
    let missing = Entry::builder(tree.clone())
        .add_parent(ID::from_bytes("absent"))
        .set_subtree_data("content", "missing")
        .build()?;
    assert!(matches!(
        super::historical(&mut authority, &member, &identity, missing).await,
        Err(Error::State(StateError::UnavailableHistory))
    ));
    Ok(())
}

#[tokio::test]
async fn excessive_signature_candidates_are_not_a_negative_verdict() -> Result<()> {
    let instance = instance().await?;
    let (admin, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    let db = Database::create(&instance, admin, Doc::new()).await?;
    let (reader, public) = generate_keypair();
    let name = SigKey::from_name("device");
    let native = db
        .clone()
        .with_key(DatabaseKey::with_identity(reader, name.clone()));
    for count in [64, 1] {
        let tx = db.new_transaction().await?;
        let settings = tx.get_settings()?;
        if count == 64 {
            settings
                .set_global_auth_key(AuthKey::active(None, Permission::Read))
                .await?;
        }
        for _ in 0..count {
            settings
                .set_auth_key(
                    &generate_keypair().1,
                    AuthKey::active(Some("device"), Permission::Read),
                )
                .await?;
        }
        tx.commit().await?;
        let id = append(&db, count).await?;
        // Native lookup can still use the wildcard. An exhausted point lookup
        // must not silently fall through to that grant.
        assert_eq!(native.current_permission().await?, Permission::Read);
        let live = lookup(
            &instance,
            &public,
            &name,
            db.root_id(),
            &id,
            limits(65536, 65536),
        )
        .await;
        let invalid = db
            .get_entry(&id)
            .await?
            .with_auth(|auth| auth.key = name.clone());
        let mut authority = IndexedAuthority::for_verdict(&instance, 65536, deadline())?;
        require_read(&mut authority, &member, &identity, db.root_id()).await?;
        let verdict = super::historical(&mut authority, &member, &identity, invalid).await;
        if count == 64 {
            assert_eq!(live?.id(), id);
            assert!(!verdict?);
        } else {
            assert!(matches!(live, Err(Error::State(StateError::Limit))));
            assert!(matches!(verdict, Err(Error::State(StateError::Limit))));
        }
    }
    Ok(())
}

#[tokio::test]
async fn historical_work_limit_is_not_a_negative_signature() -> Result<()> {
    let instance = instance().await?;
    let (admin, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    let db = Database::create(&instance, admin, Doc::new()).await?;
    let tree = db.root_id();
    let mut tip = tree.clone();
    for i in 0..MAX_DELEGATION_TIPS {
        tip = append(&db, i as i64).await?;
    }
    let check = async |id: &ID| {
        super::verify(
            &instance,
            &member,
            &identity,
            tree,
            id,
            limits(usize::MAX, 65536),
        )
        .await
    };
    assert!(check(&tip).await?);
    let next = append(&db, -1).await?;
    assert!(db.verify_entry_signature(&next).await?);
    assert!(matches!(
        check(&next).await,
        Err(Error::State(StateError::Limit))
    ));
    Ok(())
}

#[tokio::test]
async fn historical_signature_bounds_mixed_proof_links() -> Result<()> {
    let instance = instance().await?;
    let caller = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, caller.signing_key().clone(), Doc::new()).await?;
    let tree = db.root_id();
    let data = Doc::new().encode()?;
    let mut settings_tip = tree.clone();
    let mut parents = vec![tree.clone()];
    let mut entries = Vec::new();
    let build = |parents: &[ID], height, settings_tip: &ID, store, links| {
        Entry::builder(tree.clone())
            .set_parents(parents.to_vec())
            .set_height(height)
            .set_metadata(serde_json::to_vec(&serde_json::json!({
                "settings_tips": [settings_tip],
                "entropy": null,
            }))?)
            .set_subtree_data(store, data.clone())
            .set_subtree_parents(store, links)
            .build()?
            .with_auth(|auth| auth.key = caller.identity().clone())
            .sign(caller.signing_key())
    };
    for height in 1..=44 {
        let (store, links) = if height <= 2 {
            (SETTINGS, vec![settings_tip.clone()])
        } else {
            ("content", vec![])
        };
        let entry = build(&parents, height, &settings_tip, store, links)?;
        if store == SETTINGS {
            settings_tip = entry.id();
        }
        parents.push(entry.id());
        entries.push(entry);
    }
    // 990 ancestor main links + 2 ancestor Settings links + 31 target main
    // links + 1 target Store link = 1024. Both Store parents are valid.
    let mut targets = Vec::new();
    for count in 1..=2 {
        let target = build(
            &parents[14..],
            45,
            &settings_tip,
            "content",
            parents[43..43 + count].to_vec(),
        )?;
        targets.push(target.id());
        entries.push(target);
    }
    let count = entries.len();
    let report = instance.put_remote_entries(tree, entries).await?;
    assert_eq!(report.verified, count, "{report:?}");
    for id in &targets {
        assert!(db.verify_entry_signature(id).await?);
    }
    with_point_socket(&instance, async |client| {
        assert!(
            client
                .verify_entry_signature(&caller, tree, &targets[0])
                .await
                .unwrap()
        );
        let over = client
            .verify_entry_signature(&caller, tree, &targets[1])
            .await;
        assert!(matches!(over, Err(ReadError::Limit)), "{over:?}");
    })
    .await;
    Ok(())
}

#[tokio::test]
async fn direct_settings_signature_requires_live_pointer_read() -> Result<()> {
    let instance = instance().await?;
    let (admin, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    let caller = DatabaseKey::new(admin.clone());
    let db = Database::create(&instance, admin, Doc::new()).await?;
    let other = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    delegate_write(&db, &other).await?;
    let tip = db.snapshot().await?.into_tips().pop().unwrap();
    let check = || {
        super::verify(
            &instance,
            &member,
            &identity,
            db.root_id(),
            &tip,
            limits(65536, 65536),
        )
    };
    assert!(db.verify_entry_signature(&tip).await?);
    assert!(matches!(
        check().await,
        Err(Error::State(StateError::Denied))
    ));
    with_point_socket(&instance, async |client| {
        let socket = || client.verify_entry_signature(&caller, db.root_id(), &tip);
        assert!(matches!(socket().await, Err(ReadError::Denied)));
        let tx = other.new_transaction().await.unwrap();
        tx.get_settings()
            .unwrap()
            .set_auth_key(&member, AuthKey::active(None, Permission::Read))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(socket().await.unwrap());
    })
    .await;
    assert!(check().await?);
    Ok(())
}

#[tokio::test]
async fn nested_delegated_signature_matches_native_history_and_requires_live_read() -> Result<()> {
    let instance = instance().await?;
    let db = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let middle = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let nested = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let (signer, signer_public) = generate_keypair();
    let (_, member) = generate_keypair();
    let identity = SigKey::from_pubkey(&member);
    for read_db in [&db, &middle, &nested] {
        let tx = read_db.new_transaction().await?;
        let settings = tx.get_settings()?;
        settings
            .set_auth_key(&member, AuthKey::active(None, Permission::Read))
            .await?;
        if read_db.root_id() == nested.root_id() {
            settings
                .set_auth_key(&signer_public, AuthKey::active(None, Permission::Write(10)))
                .await?;
        }
        tx.commit().await?;
    }
    let inner = delegate_write(&middle, &nested).await?;
    let outer = delegate_write(&db, &middle).await?;
    let signing_identity = |inner| SigKey::Delegation {
        path: vec![outer.clone(), inner],
        hint: KeyHint::from_pubkey(&signer_public),
    };
    let old_identity = signing_identity(inner.clone());
    let old_writer = db.clone().with_key(DatabaseKey::with_identity(
        signer.clone(),
        old_identity.clone(),
    ));
    let original = append(&old_writer, 1).await?;
    let tree = db.root_id();
    let verify = async |id: &ID| {
        super::verify(
            &instance,
            &member,
            &identity,
            tree,
            id,
            limits(65536, 65536),
        )
        .await
    };
    assert!(db.verify_entry_signature(&original).await?);
    assert!(verify(&original).await?);
    {
        let valid = db.get_entry(&original).await?;
        let mut authority = IndexedAuthority::for_verdict(&instance, 65536, deadline())?;
        require_read(&mut authority, &member, &identity, tree).await?;
        let mut missing = inner.clone();
        missing.tips = vec![ID::from_bytes("missing historical tip")];
        let incomplete = valid
            .clone()
            .with_auth(|auth| auth.key = signing_identity(missing))
            .sign(&signer)?;
        assert!(matches!(
            super::historical(&mut authority, &member, &identity, incomplete).await,
            Err(Error::State(StateError::UnavailableHistory))
        ));
        let mut foreign = inner.clone();
        foreign.tips = vec![tree.clone()];
        let foreign = valid
            .clone()
            .with_auth(|auth| auth.key = signing_identity(foreign))
            .sign(&signer)?;
        assert!(!super::historical(&mut authority, &member, &identity, foreign).await?);
        // Reject excessive paths before attempting Read of the credential DB.
        let forbidden = DelegationStep {
            tree: instance.users_db_id().clone(),
            tips: vec![tree.clone()],
        };
        for path in [
            vec![forbidden.clone(); MAX_DELEGATION_STEPS + 1],
            vec![DelegationStep {
                tips: vec![tree.clone(); MAX_DELEGATION_TIPS + 1],
                ..forbidden
            }],
        ] {
            let excessive = valid
                .clone()
                .with_auth(|auth| {
                    auth.key = SigKey::Delegation {
                        path,
                        hint: KeyHint::from_pubkey(&signer_public),
                    }
                })
                .sign(&signer)?;
            assert!(!super::historical(&mut authority, &member, &identity, excessive).await?);
        }
    }

    // Advancing only the signed inner cut leaves the committed pointer unchanged.
    let advanced_writer = db.clone().with_key(DatabaseKey::with_identity(
        signer.clone(),
        signing_identity(DelegationStep {
            tips: vec![append(&nested, 2).await?],
            ..inner
        }),
    ));
    append(&advanced_writer, 3).await?;
    let child = append(&advanced_writer, 4).await?;
    assert!(db.verify_entry_signature(&child).await?);
    assert!(verify(&child).await?);
    let regressed = db
        .get_entry(&child)
        .await?
        .with_auth(|auth| auth.key = old_identity);
    let signature = sign_entry(&regressed, &signer)?;
    let regressed = regressed.with_auth(|auth| auth.signature = Some(signature));
    assert!(verify_entry_signature(&regressed, &signer_public).is_ok());
    {
        // Keep the synthetic entry off the backend so the Read cuts stay settled.
        let mut authority = IndexedAuthority::for_verdict(&instance, 65536, deadline())?;
        require_read(&mut authority, &member, &identity, tree).await?;
        assert!(
            !super::historical(&mut authority, &member, &identity, regressed).await?,
            "the child cannot regress below its parent's signed inner cut"
        );
    }

    let revoke = nested.new_transaction().await?;
    revoke
        .get_settings()?
        .revoke_auth_key(&signer_public)
        .await?;
    revoke.commit().await?;
    for id in [&original, &child] {
        assert!(db.verify_entry_signature(id).await?);
        assert!(verify(id).await?, "writer revocation is not retroactive");
    }

    let revoke = nested.new_transaction().await?;
    revoke.get_settings()?.revoke_auth_key(&member).await?;
    revoke.commit().await?;
    assert!(db.verify_entry_signature(&original).await?);
    assert_eq!(
        lookup(
            &instance,
            &member,
            &identity,
            tree,
            &original,
            limits(65536, 65536)
        )
        .await?
        .id_ref(),
        &original
    );
    assert!(matches!(
        verify(&original).await,
        Err(Error::State(StateError::Denied))
    ));
    Ok(())
}
