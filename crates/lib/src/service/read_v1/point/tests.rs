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
    crdt::Doc,
    database::{DatabaseKey, store_tips::StoreTipObservation},
    instance::InstanceError,
    service::read_v1::{ReadClient, ReadError, ReadServer},
    state::StateError,
    store::DocStore,
};
use tokio::{sync::watch, time::timeout};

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
    let server = ReadServer::bind(instance.clone(), &path).await.unwrap();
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
    let read =
        async |id: &ID, cap| lookup(&instance, &member, &identity, tree, id, 65536, cap).await;
    let evaluate = async |id: &ID| {
        with_member(
            IndexedAuthority::for_point(&instance, 65536)?,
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
    let mut authority = IndexedAuthority::for_point(&instance, 65536)?;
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
            lookup(&instance, &member, &identity, tree, id, 65536, 65536).await,
            Err(Error::State(StateError::UnavailableHistory))
        ));
        assert!(matches!(
            with_member(
                IndexedAuthority::for_point(&instance, 65536)?,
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
            IndexedAuthority::for_point(&instance, 65536)?,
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
            IndexedAuthority::for_point(&instance, 65536)?,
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
                IndexedAuthority::for_point(&instance, 65536)?,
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
    let mut authority = IndexedAuthority::for_point(&instance, 65536)?;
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
        IndexedAuthority::for_point(&instance, 65536)?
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
            bytes,
            entry_bytes,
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
            usize::MAX,
            entry_bytes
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
        assert!(super::verify(&instance, &member, &identity, tree, id, 2 * bytes, 65536).await?);
    }
    // The live gate and historical parent fetch the same root twice.
    assert!(
        matches!(super::verify(&instance, &member, &identity, tree, &tip, 2 * bytes - 1, 65536).await,
        Err(Error::Backend(err)) if matches!(*err, BackendError::EntryTooLarge { .. }))
    );
    let mut authority = IndexedAuthority::for_verdict(&instance, 65536)?;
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
        super::verify(&instance, &member, &identity, tree, id, usize::MAX, 65536).await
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
            65536,
            65536,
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
    let verify =
        async |id: &ID| super::verify(&instance, &member, &identity, tree, id, 65536, 65536).await;
    assert!(db.verify_entry_signature(&original).await?);
    assert!(verify(&original).await?);
    {
        let valid = db.get_entry(&original).await?;
        let mut authority = IndexedAuthority::for_verdict(&instance, 65536)?;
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
        let mut authority = IndexedAuthority::for_verdict(&instance, 65536)?;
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
        lookup(&instance, &member, &identity, tree, &original, 65536, 65536)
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
