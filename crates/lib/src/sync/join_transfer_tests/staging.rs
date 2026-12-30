//! Private acquisition and verification: no network, public admission or activation.

use std::{collections::HashMap, io::ErrorKind, time::Duration};

use tokio::sync::mpsc;

use super::{Sync, delegated_target, next_frontier, source, watch_frontier};
use crate::{
    AccountSession, Database, Entry, Error, Instance, NewAccount, Result, Snapshot,
    auth::crypto::generate_keypair,
    backend::{
        VerificationStatus,
        database::{
            Sqlite, SqlxBackend,
            sql::{
                SqlxResultExt,
                join_staging::{Attempt, Spool},
            },
        },
    },
    crdt::Doc,
    entry::ID,
    store::DocStore,
};

// Read the native indices before installing Watch: Database::snapshot may verify entries.
async fn assert_absent(
    local: &Instance,
    user: &AccountSession,
    sync: &Sync,
    tree: &ID,
    ids: &[ID],
) -> Result<()> {
    let engine = local.require_local_engine()?;
    for id in ids {
        assert!(engine.get(id).await.unwrap_err().is_not_found());
        assert!(
            engine
                .get_verification_status(id)
                .await
                .unwrap_err()
                .is_not_found()
        );
    }
    for status in [
        VerificationStatus::Unverified,
        VerificationStatus::Verified,
        VerificationStatus::Failed,
    ] {
        let found = engine.get_entries_by_verification_status(status).await?;
        assert!(ids.iter().all(|id| !found.contains(id)));
    }
    assert!(!engine.all_roots().await?.contains(tree));
    assert!(engine.get_tree(tree).await?.is_empty());
    let raw = engine.snapshot(tree).await?;
    let non_failed = engine.non_failed_snapshot(tree).await?;
    let verified = engine.verified_snapshot(tree).await?;
    for cut in [raw, non_failed, verified] {
        assert_eq!(cut, Snapshot::EMPTY);
        assert_eq!(
            engine.store_snapshot_at(tree, "content", &cut).await?,
            Snapshot::EMPTY
        );
    }
    assert_eq!(
        engine.store_snapshot(tree, "content").await?,
        Snapshot::EMPTY
    );
    // An empty main cut short-circuits Store reads. Inspect retained rows too,
    // including settings and any other Store, and both cache lifecycles.
    let sql = engine.as_any().downcast_ref::<SqlxBackend>().unwrap();
    let tip = sqlx::query(
        "SELECT entry_id FROM tips WHERE tree_id = $1
         UNION ALL SELECT entry_id FROM verified_store_tips WHERE tree_id = $1 LIMIT 1",
    )
    .bind(tree.to_string())
    .fetch_optional(sql.pool())
    .await
    .sql_context("inspect Store tips")?;
    assert!(tip.is_none());
    for pool in [sql.pool(), sql.cache_pool()] {
        let cached = sqlx::query(
            "SELECT namespace_id FROM store_state_namespaces WHERE database_id = $1 LIMIT 1",
        )
        .bind(tree.to_string())
        .fetch_optional(pool)
        .await
        .sql_context("inspect Store state")?;
        assert!(cached.is_none());
    }
    assert!(sync.get_tree_peers(tree).await?.is_empty());
    assert!(user.tracked_database(tree).await?.is_none());
    assert!(user.key_mapping(&user.get_default_key()?, tree)?.is_none());
    Ok(())
}

async fn retain(spool: &mut Spool, attempt: &Attempt, entry: &Entry) -> Result<()> {
    let bytes = entry.to_dagcbor()?;
    spool
        .receive(
            attempt,
            entry.id_ref(),
            bytes.len().try_into().unwrap(),
            bytes.as_slice(),
        )
        .await
}

async fn replica() -> Result<(Instance, AccountSession)> {
    Instance::create_backend(
        Box::new(Sqlite::in_memory().await?),
        NewAccount::passwordless("client"),
    )
    .await
}

async fn decisions(instance: &Instance, tree: &ID) -> Result<HashMap<ID, VerificationStatus>> {
    let engine = instance.require_local_engine()?;
    let mut statuses = HashMap::new();
    for entry in engine.get_tree(tree).await? {
        statuses.insert(
            entry.id(),
            engine.get_verification_status(entry.id_ref()).await?,
        );
    }
    Ok(statuses)
}

// Each pass has its own native engine, locks, caches and event sinks. Only the
// fixture owner's explicitly supplied single-entry identity is in scope. This
// serial exercise neither authorizes arbitrary lookups nor fences publication.
async fn verify_attempt(
    spool: &mut Spool,
    attempt: &Attempt,
    evidence: Option<(&Instance, &ID)>,
) -> Result<HashMap<ID, VerificationStatus>> {
    let (private, _) = replica().await?;
    if let Some((local, root)) = evidence {
        let engine = local.require_local_engine()?;
        // Replaying demoted bytes alone could promote them in the fresh engine.
        if engine.get_verification_status(root).await? == VerificationStatus::Verified {
            private
                .put_remote_entries(root, vec![engine.get(root).await?])
                .await?;
        }
    }
    private
        .put_remote_entries(attempt.tree(), spool.entries(attempt).await?)
        .await?;
    decisions(&private, attempt.tree()).await
}

#[tokio::test]
async fn join_transfer_private_verification_rechecks_delegated_proof() -> Result<()> {
    use VerificationStatus::{Failed, Unverified, Verified};

    let (local, user) = replica().await?;
    let sync = Sync::new(local.clone()).await?;
    let delegate = generate_keypair().0;
    let identity = Database::create(&local, delegate.clone(), Doc::new()).await?;
    let proof = identity.root_id();
    let genesis = local.require_local_engine()?.get(proof).await?;
    let (sender, _) = replica().await?;
    sender
        .put_remote_entries(proof, vec![genesis.clone()])
        .await?;
    let (target, valid) = delegated_target(&sender, &identity, delegate).await?;
    let tree = target.root_id();
    let engine = sender.require_local_engine()?;
    let mut entries = engine.get_tree(tree).await?;
    let invalid = engine.get(&valid).await?.sign(&generate_keypair().0)?;
    let bad = invalid.id();
    let mut ids: Vec<_> = entries.iter().map(Entry::id).collect();
    ids.push(bad.clone());
    let (send, mut hooks) = mpsc::unbounded_channel();
    let watched = tree.clone();
    local.register_global_write_callback(move |_, db| {
        if db.root_id() == &watched {
            send.send(()).unwrap();
        }
        async { Ok(()) }
    });

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("private.sqlite");
    let quota = 64 * 1024;
    let mut spool = Spool::open(&path, quota).await?;
    let a = spool.begin(&user, tree).await?;
    let b = spool.begin(&user, tree).await?;
    for entry in &entries {
        retain(&mut spool, &a, entry).await?;
        if entry.id_ref() != &valid {
            retain(&mut spool, &b, entry).await?;
        }
    }
    retain(&mut spool, &b, &invalid).await?;

    // Ordinary admission on an independent receiver, never on the joining client.
    let (ordinary, _) = replica().await?;
    entries.push(invalid);
    ordinary.put_remote_entries(tree, entries).await?;
    let mut pending = decisions(&ordinary, tree).await?;
    assert_eq!(pending[&valid], Unverified);
    pending.remove(&bad);
    assert_eq!(verify_attempt(&mut spool, &a, None).await?, pending);
    assert_absent(&local, &user, &sync, tree, &ids).await?;

    ordinary.put_remote_entries(proof, vec![genesis]).await?;
    Database::open(&ordinary, tree).await?.verify().await?;
    let settled = decisions(&ordinary, tree).await?;
    assert_eq!(settled.len(), ids.len());
    for id in &ids {
        assert_eq!(settled[id], if id == &bad { Failed } else { Verified });
    }
    let evidence = Some((&local, proof));
    let mut good = settled.clone();
    good.remove(&bad);
    let mut rejected = settled;
    rejected.remove(&valid);
    assert_eq!(verify_attempt(&mut spool, &a, evidence).await?, good);
    assert_eq!(verify_attempt(&mut spool, &b, evidence).await?, rejected);
    assert_absent(&local, &user, &sync, tree, &ids).await?;
    assert!(hooks.try_recv().is_err());

    drop(spool);
    let mut spool = Spool::open(&path, quota).await?;
    let a = spool.resume(&user, tree, a.id).await?.unwrap();
    let b = spool.resume(&user, tree, b.id).await?.unwrap();
    assert_eq!(verify_attempt(&mut spool, &a, None).await?, pending);
    assert_eq!(
        verify_attempt(&mut spool, &b, None).await?[&bad],
        Unverified
    );
    assert_eq!(verify_attempt(&mut spool, &a, evidence).await?, good);
    local.demote_to_unverified(proof, proof).await?;
    local
        .require_local_engine()?
        .repair_verification(proof)
        .await?;
    assert_eq!(verify_attempt(&mut spool, &a, evidence).await?, pending);
    assert_eq!(
        local
            .require_local_engine()?
            .get_verification_status(proof)
            .await?,
        Unverified
    );
    assert_absent(&local, &user, &sync, tree, &ids).await?;
    assert!(hooks.try_recv().is_err());

    let handle = Database::from_parts(tree.clone(), local.downgrade(), local.backend().clone());
    let (_watch, mut updates) = watch_frontier(&handle).await?;
    let (_raw_watch, mut raw) = watch_frontier(&handle.allow_unverified()).await?;
    assert_eq!(next_frontier(&mut updates).await, Snapshot::EMPTY);
    assert_eq!(next_frontier(&mut raw).await, Snapshot::EMPTY);
    identity.verify().await?;
    assert_eq!(verify_attempt(&mut spool, &a, evidence).await?, good);
    assert_absent(&local, &user, &sync, tree, &ids).await?;
    tokio::select! {
        _ = updates.recv() => panic!("private Verified update"),
        _ = raw.recv() => panic!("private non-Failed update"),
        _ = hooks.recv() => panic!("private write hook"),
        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
    }
    Ok(())
}

#[tokio::test]
async fn join_transfer_private_restart_isolates_siblings_and_reclaims_quota() -> Result<()> {
    let (source, tree, entries) = source().await?;
    let [root, x, child] = entries.as_slice() else {
        panic!("expected R → P → G")
    };
    // A real signed sibling of P, not another copy of the same chain.
    let owner = source.login_account("owner", "").await?;
    let db = owner.open_database(&tree).await?;
    let tx = db
        .new_transaction_at(&Snapshot::new(vec![tree.clone()]))
        .await?;
    tx.get_store::<DocStore>("content")
        .await?
        .set_string("message", "sibling")
        .await?;
    let y = source
        .require_local_engine()?
        .get(&tx.commit().await?)
        .await?;
    assert_eq!(y.parents()?, x.parents()?);
    let ids = [tree.clone(), x.id(), child.id(), y.id()];
    let r = root.to_dagcbor()?;
    let p = x.to_dagcbor()?;
    let quota = (2 * r.len() + p.len() + y.to_dagcbor()?.len())
        .try_into()
        .unwrap();
    let dir = tempfile::tempdir()?;
    let history = dir.path().join("replica.sqlite");
    let scratch = dir.path().join("private.sqlite");
    let (sync_id, a_id, b_id) = {
        let (local, user) = Instance::create_backend(
            Box::new(Sqlite::open(&history).await?),
            NewAccount::passwordless("client"),
        )
        .await?;
        let sync = Sync::new(local.clone()).await?;
        let mut spool = Spool::open(&scratch, quota).await?;
        let a = spool.begin(&user, &tree).await?;
        let b = spool.begin(&user, &tree).await?;
        retain(&mut spool, &a, root).await?;
        let truncated = spool
            .receive(
                &a,
                x.id_ref(),
                p.len().try_into().unwrap(),
                &p[..p.len() - 1],
            )
            .await;
        assert!(matches!(truncated, Err(Error::Io(e)) if e.kind() == ErrorKind::UnexpectedEof));
        assert!(spool.get(&b, &tree).await?.is_none());
        retain(&mut spool, &b, root).await?;
        retain(&mut spool, &b, &y).await?;
        assert_absent(&local, &user, &sync, &tree, &ids).await?;
        (sync.sync_tree_root_id().clone(), a.id, b.id)
    };
    {
        let local = Instance::open_backend(Box::new(Sqlite::open(&history).await?)).await?;
        let user = local.login_account("client", "").await?;
        let sync = Sync::load(local.clone(), &sync_id).await?;
        assert_absent(&local, &user, &sync, &tree, &ids).await?;
        let mut spool = Spool::open(&scratch, quota).await?;
        let a = spool.resume(&user, &tree, a_id).await?.unwrap();
        let b = spool.resume(&user, &tree, b_id).await?.unwrap();
        assert_eq!(spool.get(&a, &tree).await?.unwrap(), r);
        assert!(spool.get(&a, x.id_ref()).await?.is_none());
        assert!(spool.get(&a, y.id_ref()).await?.is_none());
        assert_eq!(spool.get(&b, y.id_ref()).await?.unwrap(), y.to_dagcbor()?);

        // Construct a handle without creating even a placeholder target.
        let target = Database::from_parts(tree.clone(), local.downgrade(), local.backend().clone());
        let (verified_watch, mut verified) = watch_frontier(&target).await?;
        let (opted_watch, mut opted) = watch_frontier(&target.allow_unverified()).await?;
        assert_eq!(next_frontier(&mut verified).await, Snapshot::EMPTY);
        assert_eq!(next_frontier(&mut opted).await, Snapshot::EMPTY);
        let (send, mut hooks) = mpsc::unbounded_channel();
        let watched = tree.clone();
        local.register_global_write_callback(move |_, db| {
            if db.root_id() == &watched {
                send.send(()).unwrap();
            }
            async { Ok(()) }
        });
        retain(&mut spool, &a, x).await?;
        assert!(spool.get(&b, x.id_ref()).await?.is_none());
        // Exactly full. Duplicate delivery is free, substitution cannot overwrite R.
        retain(&mut spool, &a, root).await?;
        let substitution = spool
            .receive(&a, &tree, p.len().try_into().unwrap(), p.as_slice())
            .await;
        assert!(matches!(substitution, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidData));
        assert!(
            matches!(retain(&mut spool, &a, child).await, Err(Error::Io(e)) if e.kind() == ErrorKind::QuotaExceeded)
        );
        assert!(spool.get(&a, child.id_ref()).await?.is_none());
        assert_absent(&local, &user, &sync, &tree, &ids).await?;
        spool.cancel(b).await?;
        assert_eq!(spool.get(&a, &tree).await?.unwrap(), r);
        assert_eq!(spool.get(&a, x.id_ref()).await?.unwrap(), p);
        retain(&mut spool, &a, child).await?;
        assert_absent(&local, &user, &sync, &tree, &ids).await?;
        tokio::select! {
            _ = verified.recv() => panic!("private Verified update"),
            _ = opted.recv() => panic!("private non-Failed update"),
            _ = hooks.recv() => panic!("private write hook"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        // Watch tasks retain the backend until cancellation is polled. Wait for
        // both callbacks to be dropped before trying to reclaim SQLite ownership.
        drop((verified_watch, opted_watch));
        tokio::time::timeout(Duration::from_secs(5), async {
            assert!(verified.recv().await.is_none());
            assert!(opted.recv().await.is_none());
        })
        .await
        .expect("Watch did not shut down");
    }
    let local = Instance::open_backend(Box::new(Sqlite::open(&history).await?)).await?;
    let user = local.login_account("client", "").await?;
    let sync = Sync::load(local.clone(), &sync_id).await?;
    let mut spool = Spool::open(&scratch, quota).await?;
    assert!(spool.resume(&user, &tree, b_id).await?.is_none());
    let a = spool.resume(&user, &tree, a_id).await?.unwrap();
    assert_eq!(
        spool.get(&a, child.id_ref()).await?.unwrap(),
        child.to_dagcbor()?
    );
    assert!(spool.get(&a, y.id_ref()).await?.is_none());
    spool.cancel(a).await?;
    drop(spool);
    let mut spool = Spool::open(&scratch, quota).await?;
    assert!(spool.resume(&user, &tree, a_id).await?.is_none());
    assert!(spool.is_empty().await?);
    assert_absent(&local, &user, &sync, &tree, &ids).await
}
