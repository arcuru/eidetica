//! Causal floor advances are normal data writes, not Settings changes.

use eidetica::{
    AccountSession, Cluster, Database, Error, ID, Result, Snapshot,
    account::{DelegationAdvance, Identity, SyncSettings},
    auth::{
        AuthError, AuthKey, Permission, PermissionBounds, PublicKey, SigKey,
        crypto::generate_keypair,
    },
    backend::VerificationStatus,
    database::DatabaseKey,
    state::{ReadScope, StateError, StateReader},
    store::DocStore,
    transaction::TransactionError,
};

use crate::helpers::test_instance_with_user;

async fn target(
    account: &mut AccountSession,
    identity: &Identity,
    writer: &PublicKey,
    max: Permission,
    name: &str,
) -> Result<Database> {
    let db = account.new_database().name(name).build().await?.0;
    let tx = db.new_transaction().await?;
    let settings = tx.get_settings()?;
    settings
        .add_delegated_tree(
            identity
                .as_delegation(PermissionBounds { max, min: None })
                .await?,
        )
        .await?;
    settings
        .set_global_auth_key(AuthKey::active(None, Permission::Read))
        .await?;
    // If a refresh fell back to the writer's direct grant it could write even
    // when the selected delegation is Read-only.
    settings
        .set_auth_key(writer, AuthKey::active(None, Permission::Write(1)))
        .await?;
    tx.commit().await?;
    Ok(db)
}

async fn assert_replicated_advance(
    net: &Cluster,
    target: &Database,
    entry_id: &ID,
    claim: &SigKey,
    stale: &DatabaseKey,
) -> Result<()> {
    let replica = net.peer(1).instance();
    let received = Database::open(replica, target.root_id()).await?;
    let parents = received.snapshot().await?;
    let old_auth = received.get_settings().await?.auth_snapshot().await?;
    let entry = target.get_entry(entry_id).await?;
    assert!(entry.subtrees().is_empty());
    assert_eq!(&entry.auth().key, claim);
    assert_eq!(Snapshot::from(entry.parents()?), parents);

    // Sync the target only: the exchange must fetch the pinned Identity proof
    // and retry verification, not merely deliver the entry as Unverified.
    net.exchange(1, 0, target.root_id()).await?;
    let engine = replica.backend().local_engine().unwrap();
    assert_eq!(
        engine.get_verification_status(entry_id).await?,
        VerificationStatus::Verified,
        "second replica did not verify advance for {}",
        target.root_id()
    );
    let advanced = Snapshot::from([entry_id.clone()]);
    assert_eq!(received.snapshot().await?, advanced);
    for db in [target, &received] {
        let auth = db.get_settings().await?.auth_snapshot().await?;
        assert_eq!(auth.as_doc(), old_auth.as_doc());
    }

    // Commit reports a generic validation verdict for a floor regression.
    // Keep the signer, pinned Identity snapshot and unchanged grants fixed:
    // only inheriting the new floor should make the write fail.
    let old_handle = received.with_key(stale.clone());
    let error = old_handle
        .new_transaction_at(&advanced)
        .await?
        .commit()
        .await
        .expect_err("the advanced parent supersedes the old Identity snapshot");
    assert!(
        matches!(&error, Error::Transaction(error) if matches!(**error, TransactionError::EntryValidationFailed)),
        "expected a validation verdict, got {error:?}"
    );
    let sibling = old_handle
        .new_transaction_at(&parents)
        .await?
        .commit()
        .await?;
    assert_eq!(
        old_handle.snapshot().await?,
        Snapshot::from([entry_id.clone(), sibling])
    );
    Ok(())
}

#[tokio::test]
async fn test_identity_advance_sweep_on_two_replicas() -> Result<()> {
    let mut net = Cluster::builder().peers(2).build().await?;
    let owner = net.peer(0).key_id().clone();
    let session = net.peer_mut(0).account_session_mut();
    let admin = session.create_identity("team", &owner).await?;
    let writer = session.add_private_key(Some("writer")).await?;
    let (old_signer, removed_member) = generate_keypair();
    for member in [&writer, &removed_member] {
        admin
            .add_key(member, AuthKey::active(None, Permission::Write(5)))
            .await?;
    }
    let selected = session.select_identity_key("team", &writer).await?;
    let mut old_path = admin.delegation_key().await?;
    old_path.hint_mut().pubkey = Some(removed_member.clone());
    let stale = DatabaseKey::with_identity(old_signer, old_path);
    let a = target(session, &selected, &writer, Permission::Write(5), "a").await?;
    let b = target(session, &selected, &writer, Permission::Write(10), "b").await?;
    let read_only = target(session, &selected, &writer, Permission::Read, "read-only").await?;
    let unrelated = session.new_database().name("unrelated").build().await?.0;
    let tx = unrelated.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&writer, AuthKey::active(None, Permission::Read))
        .await?;
    tx.commit().await?;
    session
        .track_database(unrelated.root_id(), &writer, SyncSettings::disabled())
        .await?;
    let tx = unrelated.new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&writer).await?;
    tx.commit().await?;
    let unrelated_key = DatabaseKey::new(session.get_signing_key(&writer)?);
    let old_unrelated = unrelated.snapshot().await?;
    let unavailable = session.new_database().name("unavailable").build().await?.0;
    let instance = net.peer(0).instance();
    assert!(matches!(
        StateReader::new(instance, &unrelated_key)
            .capture(unrelated.root_id(), ReadScope::Verified)
            .await,
        Err(Error::State(StateError::Denied))
    ));
    // Retain the tracking record but leave no Verified settings to inspect.
    instance
        .backend()
        .local_engine()
        .unwrap()
        .update_verification_status(unavailable.root_id(), VerificationStatus::Failed)
        .await?;
    assert!(unavailable.snapshot().await?.is_empty());
    let old_read_only = read_only.snapshot().await?;
    let targets = [&a, &b];
    let roots = [admin.root_id(), a.root_id(), b.root_id()];
    for root in roots {
        net.peer_mut(0).serve(root).await?;
        net.bootstrap(0, 1, root, Permission::Read).await?;
    }
    let replica = net.peer(1).instance();
    let identity_replica = Database::open(replica, admin.root_id()).await?;
    let before = admin.database().snapshot().await?;
    for (target, expected) in [(&a, Permission::Write(5)), (&b, Permission::Write(10))] {
        assert_eq!(
            selected
                .open_database(target.root_id())
                .await?
                .current_permission()
                .await?,
            expected
        );
    }

    admin.revoke_key(&removed_member).await?;
    let cut = admin.database().snapshot().await?;
    assert_ne!(cut, before);
    let claim = selected.delegation_key().await?;
    let results = net
        .peer(0)
        .account_session()
        .advance_delegations("team")
        .await?;
    let lookup = |id| &results.iter().find(|(root, _)| root == id).unwrap().1;
    assert!(matches!(
        lookup(unrelated.root_id()),
        DelegationAdvance::Skipped
    ));
    assert!(matches!(
        lookup(unavailable.root_id()),
        DelegationAdvance::Failed(_)
    ));
    assert!(unavailable.snapshot().await?.is_empty());
    assert!(
        matches!(lookup(read_only.root_id()), DelegationAdvance::Failed(error) if error.is_permission_denied())
    );
    assert_eq!(unrelated.snapshot().await?, old_unrelated);
    assert_eq!(read_only.snapshot().await?, old_read_only);
    assert_eq!(identity_replica.snapshot().await?, before);

    for target in targets {
        let DelegationAdvance::Updated(entry_id) = lookup(target.root_id()) else {
            panic!(
                "target {} was not updated: {:?}",
                target.root_id(),
                lookup(target.root_id())
            );
        };
        assert_replicated_advance(&net, target, entry_id, &claim, &stale).await?;
    }
    assert_eq!(identity_replica.snapshot().await?, cut);

    let repeat = net
        .peer(0)
        .account_session()
        .advance_delegations("team")
        .await?;
    for target in targets {
        let id = target.root_id();
        assert!(repeat.iter().any(
            |(root, result)| root == id && matches!(result, DelegationAdvance::AlreadyCovered)
        ));
        let DelegationAdvance::Updated(entry_id) = lookup(id) else {
            unreachable!()
        };
        assert_eq!(target.snapshot().await?, Snapshot::from([entry_id.clone()]));
    }
    Ok(())
}

#[tokio::test]
async fn test_identity_advance_one_joins_concurrent_frontiers() -> Result<()> {
    // Also exercises an actual daemon connection with TEST_BACKEND=service.
    let (_instance, mut account) = test_instance_with_user("refresh").await;
    let owner = account.get_default_key()?;
    let admin = account.create_identity("team", &owner).await?;
    let writer = account.add_private_key(Some("writer")).await?;
    admin
        .add_key(&writer, AuthKey::active(None, Permission::Write(5)))
        .await?;
    let selected = account.select_identity_key("team", &writer).await?;
    let db = target(
        &mut account,
        &selected,
        &writer,
        Permission::Write(5),
        "target",
    )
    .await?;
    assert_eq!(
        selected.advance_delegation(db.root_id()).await?,
        None,
        "the configured floor counts"
    );
    let read_only = target(
        &mut account,
        &selected,
        &writer,
        Permission::Read,
        "read-only",
    )
    .await?;
    let unrelated = account.new_database().name("unrelated").build().await?.0;
    let old_target = db.snapshot().await?;
    let old_identity = admin.database().snapshot().await?;

    let mut target_tips = Vec::new();
    let mut identity_tips = Vec::new();
    for name in ["left", "right"] {
        let tx = db.new_transaction_at(&old_target).await?;
        tx.get_store::<DocStore>("data")
            .await?
            .set(name, "value")
            .await?;
        target_tips.push(tx.commit().await?);
        let tx = admin.database().new_transaction_at(&old_identity).await?;
        tx.get_settings()?.set_name(name).await?;
        identity_tips.push(tx.commit().await?);
    }
    let target_frontier = Snapshot::from(target_tips);
    assert_eq!(db.snapshot().await?, target_frontier);
    assert_eq!(
        admin.database().snapshot().await?,
        Snapshot::from(identity_tips)
    );
    // Overlapping calls may observe coverage or commit from the same parents.
    let (first, second) = tokio::join!(
        Box::pin(selected.advance_delegation(db.root_id())),
        Box::pin(selected.advance_delegation(db.root_id())),
    );
    let entries: Vec<_> = [first?, second?].into_iter().flatten().collect();
    assert!(!entries.is_empty());
    for entry in &entries {
        let authored = db.get_entry(entry).await?;
        assert!(authored.subtrees().is_empty());
        assert_eq!(Snapshot::from(authored.parents()?), target_frontier);
        assert_eq!(authored.auth().key, selected.delegation_key().await?);
    }
    assert_eq!(db.snapshot().await?, Snapshot::from(entries));

    // A subsequent direct-key write carries the inherited floor without its
    // own delegation claim. An idempotence check must not only read tip auth.
    let later = db.new_transaction().await?.commit().await?;
    let before = read_only.snapshot().await?;
    let outcomes = account.advance_delegations("team").await?;
    let lookup = |id| &outcomes.iter().find(|(root, _)| root == id).unwrap().1;
    assert!(matches!(
        lookup(db.root_id()),
        DelegationAdvance::AlreadyCovered
    ));
    assert!(matches!(
        lookup(unrelated.root_id()),
        DelegationAdvance::Skipped
    ));
    assert!(
        matches!(lookup(read_only.root_id()), DelegationAdvance::Failed(error) if error.is_permission_denied())
    );
    assert_eq!(db.snapshot().await?, Snapshot::from([later]));
    assert_eq!(read_only.snapshot().await?, before);
    Ok(())
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn test_identity_advance_retry_payloads_do_not_grow_with_history() -> Result<()> {
    if std::env::var("TEST_BACKEND").as_deref() != Ok("service") {
        return Ok(());
    }
    let (instance, mut account) = test_instance_with_user("refresh-history").await;
    let conn = instance
        .remote_connection()
        .expect("service test connection");
    let owner = account.get_default_key()?;
    let identity = account.create_identity("team", &owner).await?;
    let writer = account.add_private_key(Some("writer")).await?;
    let db = target(
        &mut account,
        &identity,
        &writer,
        Permission::Write(5),
        "target",
    )
    .await?;
    identity
        .add_key(&writer, AuthKey::active(None, Permission::Write(5)))
        .await?;
    let bump = identity
        .advance_delegation(db.root_id())
        .await?
        .expect("new cut");
    let before = conn.entry_payload_count();
    assert_eq!(db.get_entry(&bump).await?.id(), bump);
    assert!(
        conn.entry_payload_count() > before,
        "entry read must be counted"
    );

    let retry = || async {
        let before = conn.entry_payload_count();
        assert_eq!(identity.advance_delegation(db.root_id()).await?, None);
        Ok::<_, Error>(conn.entry_payload_count() - before)
    };
    let short = retry().await?;
    for _ in 0..96 {
        db.new_transaction().await?.commit().await?;
    }
    let long = retry().await?;
    assert!(long <= short + 2 && long < 32, "short={short}, long={long}");
    Ok(())
}

#[tokio::test]
async fn test_identity_advance_rejects_self_target() -> Result<()> {
    let (_instance, mut account) = test_instance_with_user("refresh-self").await;
    let owner = account.get_default_key()?;
    let identity = account.create_identity("team", &owner).await?;
    let root = identity.root_id();
    let before = identity.database().snapshot().await?;
    let is_self_error = |error: &Error| matches!(error, Error::Auth(error) if matches!(error.as_ref(), AuthError::InvalidDelegationStep { .. }));
    assert!(is_self_error(
        &identity.open_database(root).await.unwrap_err()
    ));
    assert!(is_self_error(
        &identity.advance_delegation(root).await.unwrap_err()
    ));
    let outcomes = account.advance_delegations("team").await?;
    assert!(outcomes.iter().any(|(id, outcome)| {
        id == root && matches!(outcome, DelegationAdvance::Failed(error) if is_self_error(error))
    }));
    assert_eq!(identity.database().snapshot().await?, before);
    Ok(())
}

#[tokio::test]
async fn test_identity_advance_rejects_oversized_cut_before_target_open() -> Result<()> {
    let (_instance, mut account) = test_instance_with_user("refresh-wide").await;
    let owner = account.get_default_key()?;
    let identity = account.create_identity("team", &owner).await?;
    let writer = account.add_private_key(Some("writer")).await?;
    let db = target(
        &mut account,
        &identity,
        &writer,
        Permission::Write(5),
        "target",
    )
    .await?;
    let before = db.snapshot().await?;
    let base = identity.database().snapshot().await?;
    // The current protocol allows 64 tips per delegation step.
    for branch in 0..65 {
        let tx = identity.database().new_transaction_at(&base).await?;
        tx.get_settings()?
            .set_name(&format!("branch-{branch}"))
            .await?;
        tx.commit().await?;
    }
    assert_eq!(identity.database().snapshot().await?.len(), 65);
    let assert_tip_limit = |error: Error| {
        assert!(
            matches!(&error, Error::Auth(error) if matches!(error.as_ref(),
                AuthError::DelegationTipsTooMany { tree_id, len: 65, max: 64 }
                if tree_id == identity.root_id())),
            "expected the Identity cut limit, got {error:?}"
        );
    };
    // Opening a missing target would yield a different error on either backend.
    let missing = ID::from_bytes(b"missing advance target");
    assert_tip_limit(identity.open_database(&missing).await.unwrap_err());
    assert_tip_limit(identity.advance_delegation(&missing).await.unwrap_err());
    assert_tip_limit(account.advance_delegations("team").await.unwrap_err());
    assert_eq!(db.snapshot().await?, before);
    Ok(())
}
