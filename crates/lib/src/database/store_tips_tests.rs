use crate::{
    Database, ID, Instance, NewAccount, Result,
    account::AccountSigner,
    auth::crypto::PrivateKey,
    backend::{VerificationStatus, database::InMemory},
    crdt::Doc,
    store::DocStore,
};

async fn append(db: &Database, value: usize) -> Result<ID> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("content")
        .await?
        .set("value", value as i64)
        .await?;
    tx.commit().await
}

async fn fixture(
    backend: Box<dyn crate::backend::BackendImpl>,
) -> Result<(Instance, Database, AccountSigner)> {
    let (instance, account) =
        Instance::create_backend(backend, NewAccount::passwordless("admin")).await?;
    let key = PrivateKey::generate();
    let signer = AccountSigner::new(account.account().id().clone(), key.clone());
    let db = Database::create(&instance, key, Doc::new()).await?;
    Ok((instance, db, signer))
}

/// The old opens exercise this test's detector from the same signer. They
/// promote all pending Entries, including many outside the Store frontier.
#[tokio::test]
async fn old_open_detectably_accesses_pending_history() -> Result<()> {
    let (instance, db, signer) = fixture(Box::new(InMemory::new())).await?;
    let chain = make_pending_chain(&instance, &db).await?;
    assert!(db.try_verified_store_snapshot("content").await?.is_none());
    let engine = instance.require_local_engine()?;
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    memory.start_read_trace();
    signer.open_database(&instance, db.root_id()).await?;
    assert_old_open_reads_history(memory, &chain);
    for id in chain {
        assert_eq!(
            engine.get_verification_status(&id).await?,
            VerificationStatus::Verified
        );
    }
    Ok(())
}

async fn make_pending_chain(instance: &Instance, db: &Database) -> Result<Vec<ID>> {
    let mut chain = Vec::new();
    for value in 0..12 {
        chain.push(append(db, value).await?);
    }
    instance
        .demote_to_unverified(db.root_id(), &chain[0])
        .await?;
    Ok(chain)
}

fn assert_old_open_reads_history(memory: &InMemory, chain: &[ID]) {
    use crate::backend::database::ReadEvent;
    let trace = memory.take_read_trace();
    assert!(trace.contains(&ReadEvent::Entry(chain[0].clone())));
    assert!(trace.contains(&ReadEvent::General("update_verification_status")));
    println!(
        "old open on {} pending entries: {} traced calls",
        chain.len(),
        trace.len()
    );
}

fn assert_observation_reads(memory: &InMemory, label: &str, allowed: &[&ID], indexed: usize) {
    use crate::backend::database::ReadEvent;
    let trace = memory.take_read_trace();
    let mut entries = Vec::new();
    let mut statuses = Vec::new();
    let mut boundaries = 0;
    for event in &trace {
        match event {
            ReadEvent::Entry(id) => entries.push(id),
            ReadEvent::Status(id) => statuses.push(id),
            ReadEvent::Indexed(_) => boundaries += 1,
            ReadEvent::IndexedCopies(_) => (),
            ReadEvent::General(op) => panic!("{label} unexpectedly called {op}"),
        }
    }
    println!(
        "{label}: {boundaries} indexed reads, {} Entry reads, {} status reads, 0 general reads/writes",
        entries.len(),
        statuses.len()
    );
    entries.sort_unstable();
    statuses.sort_unstable();
    let mut wanted = allowed.to_vec();
    wanted.sort_unstable();
    assert_eq!(entries, wanted);
    assert_eq!(statuses, wanted);
    assert_eq!(boundaries, indexed);
}

#[tokio::test]
async fn verified_store_tips_embedded_bounded_reads() -> Result<()> {
    let (instance, db, signer) = fixture(Box::new(InMemory::new())).await?;
    let chain = make_pending_chain(&instance, &db).await?;
    let engine = instance.require_local_engine()?;
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    memory.start_read_trace();
    assert_eq!(
        signer
            .try_verified_store_tips(&instance, db.root_id(), "content")
            .await?,
        None
    );
    assert_observation_reads(memory, "embedded unsettled", &[], 1);
    for id in &chain {
        assert_eq!(
            engine.get_verification_status(id).await?,
            VerificationStatus::Unverified
        );
    }
    assert_eq!(db.verify().await?.verified, chain.len());
    verify_cold_and_warm_reads(
        &signer,
        &instance,
        &db,
        memory,
        chain.last().unwrap(),
        "embedded",
    )
    .await?;

    // Ordinary writes and verification take this lock. A contended read must
    // not mix authority from one cut with the Store tips of another.
    let guard = instance.tree_lock(db.root_id()).lock_owned().await;
    assert_eq!(
        signer
            .try_verified_store_tips(&instance, db.root_id(), "content")
            .await?,
        None
    );
    drop(guard);

    let head = chain.last().unwrap();
    instance.demote_to_unverified(db.root_id(), head).await?;
    engine
        .update_verification_status(head, VerificationStatus::Failed)
        .await?;
    memory.start_read_trace();
    assert_eq!(
        signer
            .try_verified_store_tips(&instance, db.root_id(), "content")
            .await?,
        None
    );
    assert_observation_reads(memory, "embedded failed", &[], 1);
    assert_eq!(
        engine.get_verification_status(head).await?,
        VerificationStatus::Failed
    );
    assert!(
        !db.clone()
            .allow_unverified()
            .snapshot()
            .await?
            .tips()
            .contains(head)
    );
    Ok(())
}

async fn verify_cold_and_warm_reads(
    signer: &AccountSigner,
    client: &Instance,
    db: &Database,
    memory: &InMemory,
    tip: &ID,
    transport: &str,
) -> Result<()> {
    for phase in ["first settled", "repeat settled"] {
        memory.start_read_trace();
        let tips = signer
            .try_verified_store_tips(client, db.root_id(), "content")
            .await?
            .unwrap();
        assert_eq!(
            tips,
            [super::VerifiedStoreTip {
                id: tip.clone(),
                committed_at_ms: None,
                has_delta: true
            }]
        );
        assert_observation_reads(
            memory,
            &format!("{transport} {phase}"),
            &[db.root_id(), tip],
            4,
        );
    }
    Ok(())
}

#[cfg(all(unix, feature = "service"))]
async fn serve(
    instance: &Instance,
) -> Result<(
    tempfile::TempDir,
    String,
    tokio::sync::watch::Sender<()>,
    tokio::task::JoinHandle<Result<()>>,
)> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let socket = dir.path().join("store-tips.sock");
    let daemon = crate::service::ServiceServer::bind(instance.clone(), &socket).await?;
    let (shutdown, wait) = tokio::sync::watch::channel(());
    let task = tokio::spawn(daemon.run(wait));
    Ok((dir, format!("unix://{}", socket.display()), shutdown, task))
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
#[cfg_attr(miri, ignore)] // Unix sockets
async fn verified_store_tips_service_bounded_reads() -> Result<()> {
    use crate::service::protocol::{AuthenticatedDbRequest, DatabaseOp, ServiceRequest};
    let (instance, db, signer) = fixture(Box::new(InMemory::new())).await?;
    let chain = make_pending_chain(&instance, &db).await?;
    let engine = instance.require_local_engine()?;
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    let (_dir, url, shutdown, task) = serve(&instance).await?;
    memory.start_read_trace();
    let client = signer.connect(&url).await?;
    assert_eq!(
        signer
            .try_verified_store_tips(&client, db.root_id(), "content")
            .await?,
        None
    );
    assert_observation_reads(memory, "service fresh proof and unsettled read", &[], 1);
    for id in &chain {
        assert_eq!(
            engine.get_verification_status(id).await?,
            VerificationStatus::Unverified
        );
    }
    // Positive control: even opening a target via the existing API reaches
    // the old gate through Get(root) and accesses non-frontier history.
    memory.start_read_trace();
    signer.open_database(&client, db.root_id()).await?;
    assert_old_open_reads_history(memory, &chain);
    for id in &chain {
        assert_eq!(
            engine.get_verification_status(id).await?,
            VerificationStatus::Verified
        );
    }

    // A new connection also exercises possession proof on a settled tree.
    // Taking the trace after the proof alone confirms it didn't open any tree.
    memory.start_read_trace();
    let fresh = signer.connect(&url).await?;
    assert_observation_reads(memory, "service settled signer proof", &[], 0);
    verify_cold_and_warm_reads(
        &signer,
        &fresh,
        &db,
        memory,
        chain.last().unwrap(),
        "service",
    )
    .await?;

    // The new RPC still goes through the connection proof check. Claiming a
    // different unregistered public key must not even reach the observation.
    let conn = fresh.remote_connection().unwrap();
    memory.start_read_trace();
    let result = conn
        .request_ok(ServiceRequest::AuthenticatedDb(Box::new(
            AuthenticatedDbRequest {
                root_id: db.root_id().clone(),
                identity: crate::auth::SigKey::from_pubkey(&PrivateKey::generate().public_key()),
                op: DatabaseOp::TryVerifiedStoreTips {
                    store: "content".into(),
                },
            },
        )))
        .await;
    assert!(result.unwrap_err().is_permission_denied());
    assert_observation_reads(memory, "service unproven identity", &[], 0);
    drop(conn);
    drop(fresh);
    drop(client);
    shutdown.send(()).unwrap();
    task.await.unwrap()?;
    Ok(())
}

#[cfg(all(unix, feature = "service", feature = "sqlite"))]
#[tokio::test]
#[cfg_attr(miri, ignore)] // SQLite and Unix sockets
async fn verified_store_tips_service_selection_with_pending_consumer() -> Result<()> {
    use crate::{Entry, Snapshot, constants::SETTINGS};
    use std::collections::HashSet;

    let (instance, db, owner) = fixture(Box::new(
        crate::backend::database::Sqlite::in_memory().await?,
    ))
    .await?;
    let old = append(&db, 0).await?;
    let tip = append(&db, 1).await?;
    let engine = instance.require_local_engine()?;
    let pending = Entry::builder(db.root_id().clone())
        .set_height(engine.get(&tip).await?.height() + 1)
        .add_parent(tip.clone())
        .add_parent(ID::from_bytes("missing"))
        .add_subtree_parent("content", tip.clone())
        .build()?;
    let child = pending.id();
    engine.put(pending).await?;
    let (_dir, url, shutdown, task) = serve(&instance).await?;
    let client = owner.connect(&url).await?;
    let remote = owner.open_database(&client, db.root_id()).await?;
    for cut in [Snapshot::from([tip]), Snapshot::from([old])] {
        let entries = engine.get_tree_from_tips(db.root_id(), cut.tips()).await?;
        for name in ["content", SETTINGS, "absent"] {
            let mut consumed = HashSet::new();
            for entry in &entries {
                consumed.extend(entry.subtree_parents(name).unwrap_or_default());
            }
            let expected = Snapshot::new(
                entries
                    .iter()
                    .filter(|entry| entry.in_subtree(name) && !consumed.contains(&entry.id()))
                    .map(Entry::id)
                    .collect(),
            );
            assert_eq!(
                remote
                    .ops()
                    .store_snapshot_at(db.root_id(), name, &cut)
                    .await?,
                expected
            );
        }
    }
    assert_eq!(
        engine.get_verification_status(&child).await?,
        VerificationStatus::Unverified
    );
    assert!(
        owner
            .try_verified_store_tips(&client, db.root_id(), "content")
            .await?
            .is_none()
    );
    drop(remote);
    drop(client);
    shutdown.send(()).unwrap();
    task.await.unwrap()?;
    Ok(())
}

async fn observe_branches_and_revoke(
    instance: &Instance,
    observer: &Instance,
    db: &Database,
    owner: &AccountSigner,
) -> Result<()> {
    use super::VerifiedStoreTip;
    use crate::{
        Entry, Snapshot,
        auth::types::{AuthInfo, AuthKey, Permission, SigKey},
        constants::SETTINGS,
    };
    let member = AccountSigner::new(owner.account_id().clone(), PrivateKey::generate());
    let tx = db.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(
            &member.key_id(),
            AuthKey::active(Some("reader"), Permission::Read),
        )
        .await?;
    tx.commit().await?;
    let seed = append(db, 0).await?;
    let seed = Snapshot::from([seed]);
    let mut tips = Vec::new();
    for (name, enable) in [("left", true), ("right", false)] {
        let branch = db.new_transaction_at(&seed).await?;
        if enable {
            branch.get_settings()?.set_entry_timestamps(true).await?;
        }
        branch
            .get_store::<DocStore>("content")
            .await?
            .set(name, true)
            .await?;
        let id = branch.commit().await?;
        let time = db.get_entry(&id).await?.committed_at_ms();
        assert_eq!(time.is_some(), enable);
        tips.push(VerifiedStoreTip {
            id,
            committed_at_ms: time,
            has_delta: true,
        });
    }
    tips.sort_by(|a, b| a.id.cmp(&b.id));
    assert_eq!(
        member
            .try_verified_store_tips(observer, db.root_id(), "content")
            .await?,
        Some(tips.clone())
    );
    assert_eq!(
        member
            .try_verified_store_tips(observer, db.root_id(), "unrelated")
            .await?,
        None
    );

    // A signed data-less Store join explicitly consumes both Store tips. Build
    // it at the Entry layer because Transactions prune unchanged Stores.
    let parents: Vec<_> = tips.into_iter().map(|tip| tip.id).collect();
    let height = db
        .get_entry(&parents[0])
        .await?
        .height()
        .max(db.get_entry(&parents[1]).await?.height())
        + 1;
    let settings_tips = db.try_verified_store_snapshot(SETTINGS).await?.unwrap();
    let join = Entry::builder(db.root_id().clone())
        .set_parents(parents.clone())
        .set_subtree_parents("content", parents)
        .set_height(height)
        .set_auth(AuthInfo::builder().key(owner.identity().clone()).build())
        .set_metadata(serde_json::to_vec(
            &serde_json::json!({ "settings_tips": settings_tips, "ts": 1234 }),
        )?)
        .build()?
        .sign(owner.signing_key())?;
    let join_id = join.id();
    instance
        .put_remote_entries(db.root_id(), vec![join])
        .await?;
    assert_eq!(
        member
            .try_verified_store_tips(observer, db.root_id(), "content")
            .await?,
        Some(vec![VerifiedStoreTip {
            id: join_id,
            committed_at_ms: Some(1234),
            has_delta: false
        }])
    );

    // Both Settings branches must contribute to live authorization. The
    // content tip and its past grant are unchanged by either branch.
    let cut = db.snapshot().await?;
    let revoke = db.new_transaction_at(&cut).await?;
    let rename = db.new_transaction_at(&cut).await?;
    revoke
        .get_settings()?
        .revoke_auth_key(&member.key_id())
        .await?;
    rename.get_settings()?.set_name("renamed").await?;
    let revoked = revoke.commit().await?;
    let renamed = rename.commit().await?;
    assert_eq!(
        db.try_verified_store_snapshot(SETTINGS).await?,
        Some(Snapshot::from([revoked, renamed])),
    );
    assert!(
        member
            .try_verified_store_tips(observer, db.root_id(), "content")
            .await
            .unwrap_err()
            .is_permission_denied()
    );
    assert!(
        owner
            .try_verified_store_tips(observer, db.root_id(), "content")
            .await?
            .is_some()
    );
    assert!(
        member
            .with_identity(SigKey::from_pubkey(&owner.key_id()))
            .try_verified_store_tips(observer, db.root_id(), "content")
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn verified_store_tips_embedded_branches_and_revocation() -> Result<()> {
    let (instance, db, owner) = fixture(Box::new(InMemory::new())).await?;
    observe_branches_and_revoke(&instance, &instance, &db, &owner).await
}

#[cfg(all(unix, feature = "service", feature = "sqlite"))]
#[tokio::test]
#[cfg_attr(miri, ignore)] // SQLite and Unix sockets
async fn verified_store_tips_sqlite_service_branches_and_revocation() -> Result<()> {
    let (instance, db, owner) = fixture(Box::new(
        crate::backend::database::Sqlite::in_memory().await?,
    ))
    .await?;
    let (_dir, url, shutdown, task) = serve(&instance).await?;
    // The reader is not the connection's login key. The observation must
    // prove that key and use the reader's own per-tree grant, not the admin's.
    let client = owner.connect(&url).await?;
    observe_branches_and_revoke(&instance, &client, &db, &owner).await?;
    drop(client);
    shutdown.send(()).unwrap();
    task.await.unwrap()?;
    Ok(())
}

#[tokio::test]
async fn verified_store_tips_ignore_incomplete_or_mismatched_index_evidence() -> Result<()> {
    use std::collections::HashSet;
    let (instance, db, signer) = fixture(Box::new(InMemory::new())).await?;
    let tip = append(&db, 1).await?;
    let foreign = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let foreign_tip = append(&foreign, 1).await?;
    assert!(
        signer
            .try_verified_store_tips(&instance, foreign.root_id(), "content")
            .await
            .unwrap_err()
            .is_permission_denied()
    );
    let engine = instance.require_local_engine()?;
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    for wrong in [
        foreign_tip,
        db.root_id().clone(),
        ID::from_bytes(b"missing tip"),
    ] {
        // Simulate stale/inconsistent index evidence, not an alternate client
        // API for asking for arbitrary Entry IDs. Never return a partial set.
        memory
            .inner
            .write()
            .unwrap()
            .tips
            .get_mut(db.root_id())
            .unwrap()
            .subtree_tips
            .insert("content".into(), HashSet::from([tip.clone(), wrong]));
        assert_eq!(
            signer
                .try_verified_store_tips(&instance, db.root_id(), "content")
                .await?,
            None
        );
    }
    Ok(())
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
#[cfg_attr(miri, ignore)] // Unix sockets
async fn verified_store_tips_delegation_uses_current_indexed_authority() -> Result<()> {
    use crate::account::{AccountError, SyncSettings};
    use crate::auth::types::{
        AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey,
        TreeReference,
    };
    let (instance, db, _) = fixture(Box::new(InMemory::new())).await?;
    let mut session = instance.login_account("admin", "").await?;
    let member = session.add_private_key(Some("delegated reader")).await?;
    let authority = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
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
    let mut history = Vec::new();
    for value in 0..12 {
        history.push(append(&authority, value).await?);
    }
    let sigkey = SigKey::Delegation {
        path: vec![DelegationStep {
            tree: authority.root_id().clone(),
            tips: vec![floor.clone()],
        }],
        hint: KeyHint::from_pubkey(&member),
    };
    let signer = session.acting_as(&member, Some(sigkey.clone()))?;
    session
        .map_key(&member, db.root_id(), sigkey.clone())
        .await?;
    assert!(matches!(
        session.try_verified_store_tips(db.root_id(), "content").await,
        Err(crate::Error::Account(error))
            if matches!(*error, AccountError::DatabaseNotTracked { .. })
    ));
    session
        .track_database(db.root_id(), &member, SyncSettings::disabled())
        .await?;
    // Keep the original committed floor, not the more recent discovery hint.
    session.map_key(&member, db.root_id(), sigkey).await?;
    let engine = instance.require_local_engine()?;
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    let (_dir, url, shutdown, task) = serve(&instance).await?;
    let remote = Instance::connect(&url).await?;
    let remote_session = remote.login_account("admin", "").await?;
    let selected = [
        db.root_id(),
        &delegate,
        &tip,
        authority.root_id(),
        &grant,
        &floor,
    ];
    for (label, observer, bound) in [
        ("embedded live delegation", &instance, &session),
        ("service live delegation", &remote, &remote_session),
    ] {
        for phase in ["first", "repeat"] {
            memory.start_read_trace();
            let tips = bound
                .try_verified_store_tips(db.root_id(), "content")
                .await?;
            assert_eq!(tips.unwrap()[0].id, tip);
            assert_observation_reads(
                memory,
                &format!("{label} AccountSession {phase}"),
                &selected,
                6,
            );
        }
        memory.start_read_trace();
        assert_eq!(
            signer
                .try_verified_store_tips(observer, db.root_id(), "content")
                .await?
                .unwrap()[0]
                .id,
            tip
        );
        assert_observation_reads(memory, label, &selected, 6);
    }

    // Rebuilding only legacy labels must not clear a delegated trust debt.
    let cut = authority.snapshot().await?;
    authority
        .verify_scoped(&cut, super::scoped::Selection::All)
        .await?;
    instance
        .demote_to_unverified(authority.root_id(), &history[0])
        .await?;
    authority.verify().await?;
    memory.start_read_trace();
    assert_eq!(
        session
            .try_verified_store_tips(db.root_id(), "content")
            .await?,
        None
    );
    assert_observation_reads(
        memory,
        "delegated rebuild pending",
        &[db.root_id(), &delegate],
        2,
    );
    authority
        .verify_scoped(&cut, super::scoped::Selection::All)
        .await?;
    assert!(
        session
            .try_verified_store_tips(db.root_id(), "content")
            .await?
            .is_some()
    );

    // While the delegated tree has an unsettled update, stale authority is
    // insufficient. In particular this must not promote the pending update.
    let revoke = authority.new_transaction().await?;
    revoke.get_settings()?.revoke_auth_key(&member).await?;
    let revoke = revoke.commit().await?;
    instance
        .demote_to_unverified(authority.root_id(), &history[0])
        .await?;
    memory.start_read_trace();
    assert_eq!(
        remote_session
            .try_verified_store_tips(db.root_id(), "content")
            .await?,
        None
    );
    assert_observation_reads(
        memory,
        "service AccountSession unsettled delegated authority",
        &[db.root_id(), &delegate],
        2,
    );
    assert_eq!(
        engine.get_verification_status(&revoke).await?,
        VerificationStatus::Unverified
    );
    authority.verify().await?;
    authority
        .verify_scoped(&cut, super::scoped::Selection::All)
        .await?;
    for observer in [&instance, &remote] {
        assert!(
            signer
                .try_verified_store_tips(observer, db.root_id(), "content")
                .await
                .unwrap_err()
                .is_permission_denied()
        );
    }
    for bound in [&session, &remote_session] {
        assert!(
            bound
                .try_verified_store_tips(db.root_id(), "content")
                .await
                .unwrap_err()
                .is_permission_denied()
        );
    }
    drop(remote_session);
    drop(remote);
    shutdown.send(()).unwrap();
    task.await.unwrap()?;
    Ok(())
}

type SelectionPause = (
    ID,
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);
static AFTER_TIP_SELECTION: std::sync::Mutex<Option<SelectionPause>> = std::sync::Mutex::new(None);

pub(super) async fn pause_after_tip_selection(tree: &ID) {
    let pause = AFTER_TIP_SELECTION
        .lock()
        .unwrap()
        .take_if(|(paused, _, _)| paused == tree);
    if let Some((_, selected, resume)) = pause {
        let _ = selected.send(());
        let _ = resume.await;
    }
}

#[tokio::test]
async fn verified_store_tips_discard_boundary_changed_during_selection() -> Result<()> {
    let (instance, db, signer) = fixture(Box::new(InMemory::new())).await?;
    let tip = append(&db, 1).await?;
    db.verify_scoped(
        &crate::Snapshot::from([tip.clone()]),
        super::scoped::Selection::All,
    )
    .await?;
    let (selected, selected_at) = tokio::sync::oneshot::channel();
    let (resume, resume_at) = tokio::sync::oneshot::channel();
    *AFTER_TIP_SELECTION.lock().unwrap() = Some((db.root_id().clone(), selected, resume_at));
    let root = db.root_id().clone();
    let observer = instance.clone();
    let read = tokio::spawn(async move {
        signer
            .try_verified_store_tips(&observer, &root, "content")
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), selected_at)
        .await
        .unwrap()
        .unwrap();
    // Exercise backend-side status maintenance, which does not participate in
    // Instance locking. The selected Entry was already loaded and checked.
    instance.demote_to_unverified(db.root_id(), &tip).await?;
    // The legacy frontier is identical again; only scoped debt changed.
    instance
        .require_local_engine()?
        .update_verification_status(&tip, VerificationStatus::Verified)
        .await?;
    resume.send(()).unwrap();
    assert_eq!(read.await.unwrap()?, None);
    Ok(())
}

#[tokio::test]
async fn verified_store_boundaries_deny_scoped_rebuild_obligations() -> Result<()> {
    check_scoped_rebuild_boundary(Box::new(InMemory::new())).await?;
    #[cfg(feature = "sqlite")]
    check_scoped_rebuild_boundary(Box::new(
        crate::backend::database::Sqlite::in_memory().await?,
    ))
    .await?;
    #[cfg(feature = "postgres")]
    if std::env::var("TEST_BACKEND").as_deref() == Ok("postgres") {
        let url = std::env::var("TEST_POSTGRES_URL").expect("Postgres test URL is required");
        check_scoped_rebuild_boundary(Box::new(
            crate::backend::database::SqlxBackend::connect_postgres_isolated(&url).await?,
        ))
        .await?;
    }
    Ok(())
}

async fn check_scoped_rebuild_boundary(
    backend: Box<dyn crate::backend::BackendImpl>,
) -> Result<()> {
    let (instance, db, _) = fixture(backend).await?;
    let engine = instance.require_local_engine()?;
    let root = db.root_id();
    let tip = append(&db, 1).await?;
    let cut = crate::Snapshot::from([tip.clone()]);
    let expected = Some((cut.clone(), cut.clone()));
    let check = async |expected| -> Result<()> {
        assert_eq!(
            engine.try_verified_store_boundary(root, "content").await?,
            expected
        );
        assert_eq!(
            engine
                .try_verified_store_boundary_bounded(root, "content")
                .await?,
            expected
        );
        Ok(())
    };

    db.verify_scoped(&cut, super::scoped::Selection::All)
        .await?;
    check(expected.clone()).await?;

    instance.demote_to_unverified(root, &tip).await?;
    // Restore the legacy frontier without clearing the scoped obligation.
    engine
        .update_verification_status(&tip, VerificationStatus::Verified)
        .await?;
    assert_eq!(engine.verified_snapshot(root).await?, cut);
    assert!(
        !engine
            .scoped_required_snapshot(root, engine.scoped_generation().await?)
            .await?
            .is_empty()
    );
    check(None).await?;

    db.verify_scoped(&cut, super::scoped::Selection::All)
        .await?;
    check(expected).await
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Many real forks for the width boundary
async fn verified_store_tips_bound_boundary_materialization() -> Result<()> {
    check_boundary_widths(Box::new(InMemory::new())).await?;
    #[cfg(feature = "sqlite")]
    check_boundary_widths(Box::new(
        crate::backend::database::Sqlite::in_memory().await?,
    ))
    .await?;
    #[cfg(feature = "postgres")]
    if std::env::var("TEST_BACKEND").as_deref() == Ok("postgres") {
        let url = std::env::var("TEST_POSTGRES_URL").expect("Postgres test URL is required");
        check_boundary_widths(Box::new(
            crate::backend::database::SqlxBackend::connect_postgres_isolated(&url).await?,
        ))
        .await?;
    }
    Ok(())
}

async fn check_boundary_widths(backend: Box<dyn crate::backend::BackendImpl>) -> Result<()> {
    use crate::{Entry, constants::SETTINGS};

    let (instance, db, signer) = fixture(backend).await?;
    let engine = instance.require_local_engine()?;
    let root = db.root_id();
    let base = append(&db, 0).await?;
    let observer = WidthObserver {
        instance: &instance,
        signer: &signer,
        tree: root,
        engine: &*engine,
    };
    let memory = engine.as_any().downcast_ref::<InMemory>();
    let mut main = Vec::new();
    for width in 1_u32..=1024 {
        // Widen the indices with sibling entries, leaving Settings at one tip.
        let store = if (66..=257).contains(&width) {
            "other"
        } else {
            "content"
        };
        let mut fork = Entry::builder(root.clone())
            .add_parent(base.clone())
            .set_subtree_data(store, width.to_le_bytes());
        if store == "content" {
            fork = fork.add_subtree_parent(store, base.clone());
        }
        if width <= 64 {
            fork = fork.set_subtree_data("medium", b"second Store");
        }
        // Entry admission normally runs above this backend interface. Here
        // only the indexed boundaries and the observer's reads matter.
        let entry = fork.build()?;
        let id = entry.id();
        if width > 257
            && let Some(memory) = memory
        {
            // Seed the extra siblings directly: sequential InMemory puts
            // would rebuild both raw frontiers after every insert. These
            // siblings all consume the same already-interior parent.
            let mut inner = memory.inner.write().unwrap();
            inner.entries.insert(id.clone(), entry);
            inner
                .verification_status
                .insert(id.clone(), VerificationStatus::Verified);
            let raw = inner.tips.get_mut(root).unwrap();
            raw.tree_tips.insert(id.clone());
            raw.subtree_tips
                .get_mut("content")
                .unwrap()
                .insert(id.clone());
            main.push(id);
            continue;
        }
        engine.put(entry).await?;
        if width == 257 {
            observer
                .check(SETTINGS, None, &[([257, 256, 1], 0)])
                .await?;
        }
        engine
            .update_verification_status(&id, VerificationStatus::Verified)
            .await?;
        main.push(id);

        match width {
            64 => {
                let settings = ([64, 64, 1], 65);
                let content = ([64, 64, 64], 128);
                observer
                    .check(
                        "content",
                        Some(&main),
                        &[settings, content, content, settings],
                    )
                    .await?;
            }
            65 => {
                observer
                    .check("content", None, &[([65, 65, 1], 66), ([65, 65, 65], 0)])
                    .await?;
                observer
                    .check(
                        SETTINGS,
                        Some(std::slice::from_ref(root)),
                        &[([65, 65, 1], 66); 4],
                    )
                    .await?;
            }
            256 => {
                let settings = ([256, 256, 1], 257);
                let medium = ([256, 256, 64], 320);
                observer
                    .check("content", None, &[settings, ([256, 256, 65], 0)])
                    .await?;
                observer
                    .check(
                        "medium",
                        Some(&main[..64]),
                        &[settings, medium, medium, settings],
                    )
                    .await?;

                // A pending child replaces one tip in raw main but not in verified main.
                // Equal lengths and 255 shared IDs still do not make a complete cut.
                let child = Entry::builder(root.clone())
                    .add_parent(main.pop().unwrap())
                    .build()?;
                let id = child.id();
                engine.put(child).await?;
                observer
                    .check(SETTINGS, None, &[([256, 256, 1], 0)])
                    .await?;
                engine
                    .update_verification_status(&id, VerificationStatus::Verified)
                    .await?;
                main.push(id);
            }
            257 => {
                observer
                    .check(SETTINGS, None, &[([257, 257, 1], 0)])
                    .await?
            }
            _ => (),
        }
    }

    if memory.is_some() {
        assert_eq!(engine.repair_verification(root).await?.demoted, 0);
    }
    observer
        .check(SETTINGS, None, &[([257, 257, 1], 0)])
        .await?;
    observer
        .measure(&[([257, 257, 65], 0)], async {
            assert!(
                engine
                    .try_verified_store_boundary_bounded(root, "content")
                    .await?
                    .is_none()
            );
            Ok(())
        })
        .await?;
    // General snapshots still succeed with both frontiers above budget.
    assert_eq!(
        db.try_verified_store_snapshot("content")
            .await?
            .unwrap()
            .len(),
        832
    );
    assert_eq!(
        engine.verified_snapshot(root).await?,
        crate::Snapshot::new(main.clone())
    );

    // A pending merge shrinks raw main back to 256, while verified stays wide.
    let mut join = Entry::builder(root.clone());
    for id in main.into_iter().skip(255) {
        join.add_parent_mut(id);
    }
    engine.put(join.build()?).await?;
    observer
        .check(SETTINGS, None, &[([256, 257, 1], 0)])
        .await?;
    Ok(())
}

struct WidthObserver<'a> {
    instance: &'a Instance,
    signer: &'a AccountSigner,
    tree: &'a ID,
    engine: &'a dyn crate::backend::BackendImpl,
}

impl WidthObserver<'_> {
    async fn check(
        &self,
        store: &str,
        expected: Option<&[ID]>,
        reads: &[([usize; 3], usize)],
    ) -> Result<()> {
        self.measure(reads, async {
            let actual = self
                .signer
                .try_verified_store_tips(self.instance, self.tree, store)
                .await?;
            assert_eq!(
                actual
                    .map(|tips| crate::Snapshot::new(tips.into_iter().map(|tip| tip.id).collect())),
                expected.map(|ids| crate::Snapshot::new(ids.to_vec())),
            );
            Ok(())
        })
        .await
    }

    async fn measure(
        &self,
        reads: &[([usize; 3], usize)],
        read: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        use crate::backend::database::ReadEvent;

        if let Some(memory) = self.engine.as_any().downcast_ref::<InMemory>() {
            memory.start_read_trace();
            read.await?;
            let mut counts = Vec::new();
            for event in memory.take_read_trace() {
                match event {
                    ReadEvent::Indexed(_) => counts.push(0),
                    ReadEvent::IndexedCopies(n) => *counts.last_mut().unwrap() += n,
                    ReadEvent::General(op) => panic!("unexpected {op}"),
                    _ => (),
                }
            }
            println!("InMemory ID copies: {counts:?}");
            assert_eq!(
                counts,
                reads.iter().map(|(_, copies)| *copies).collect::<Vec<_>>()
            );
            return Ok(());
        }
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        if let Some(sql) = self
            .engine
            .as_any()
            .downcast_ref::<crate::backend::database::SqlxBackend>()
        {
            sql.boundary_rows.lock().unwrap().clear();
            read.await?;
            let counts = std::mem::take(&mut *sql.boundary_rows.lock().unwrap());
            println!(
                "SQL (SQLite={}) rows by frontier: {counts:?}",
                sql.is_sqlite()
            );
            assert_eq!(
                counts,
                reads.iter().map(|(rows, _)| *rows).collect::<Vec<_>>()
            );
            return Ok(());
        }
        panic!("untested backend");
    }
}
