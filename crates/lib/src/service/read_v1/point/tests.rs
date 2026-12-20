use super::{IndexedAuthority, lookup, require_read, with_member};
use crate::{
    Database, Entry, Error, ID, Instance, NewAccount, PrivateKey, Result,
    auth::{
        crypto::generate_keypair,
        types::{
            AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds,
            SigKey, TreeReference,
        },
        validation::delegation::{MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS},
    },
    backend::{BackendError, BackendImpl, database::InMemory},
    crdt::Doc,
    database::store_tips::StoreTipObservation,
    instance::InstanceError,
    state::StateError,
    store::DocStore,
};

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
