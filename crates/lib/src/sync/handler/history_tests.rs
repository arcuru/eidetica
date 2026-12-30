use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use super::*;
use crate::{
    NewAccount,
    account::SyncSettings,
    auth::crypto::PrivateKey,
    backend::database::{InMemory, ReadEvent},
    crdt::Doc,
    store::DocStore,
    sync::{
        Sync,
        account_sync_manager::{DATABASE_USERS_SUBTREE, combined_settings_path},
        history::{WalkLimits, direct_policy_settings},
        peer_manager::PEERS_SUBTREE,
    },
};

fn request(instance: &Instance, tree: &ID, signer: &PrivateKey) -> HistoryRequest {
    HistoryRequest::sign(signer, &instance.id(), tree, instance.clock().now_millis()).unwrap()
}

async fn append(db: &Database, cut: &Snapshot, value: &str) -> Result<ID> {
    let tx = db.new_transaction_at(cut).await?;
    tx.get_store::<DocStore>("data")
        .await?
        .set("value", value)
        .await?;
    tx.commit().await
}

async fn set_policy(
    db: &Database,
    cut: &Snapshot,
    tree: &ID,
    settings: &SyncSettings,
) -> Result<ID> {
    let tx = db.new_transaction_at(cut).await?;
    AccountSyncManager::new(&tx)
        .set_combined_settings(tree, settings)
        .await?;
    tx.commit().await
}

async fn local_instance() -> Result<Instance> {
    let backend: Box<dyn crate::backend::BackendImpl> =
        match std::env::var("TEST_BACKEND").as_deref() {
            #[cfg(feature = "sqlite")]
            Ok("sqlite") => Box::new(crate::backend::database::Sqlite::in_memory().await?),
            _ => Box::new(InMemory::new()),
        };
    Ok(
        Instance::create_backend(backend, NewAccount::passwordless("owner"))
            .await?
            .0,
    )
}

#[tokio::test]
async fn peer_history_over_iroh() -> Result<()> {
    use crate::sync::transports::{SyncTransport, iroh::IrohTransport};
    let instance = local_instance().await?;
    let sync = Sync::new(instance.clone()).await?;
    let handler = SyncHandlerImpl::new(instance.clone(), sync.sync_tree_root_id().clone());
    let local = || IrohTransport::builder().loopback_for_tests(0).build();
    let server = local()?;
    let reader = local()?;
    server.start_server(std::sync::Arc::new(handler)).await?;
    let address = Address {
        transport_type: "iroh".into(),
        address: server.get_server_address()?,
    };
    let key = PrivateKey::generate();
    for (count, size) in [(48, 24 * 1024), (1, 160 * 1024)] {
        // The reader has only a genesis Read grant, not the writer or device key.
        let db =
            Database::create_with_init(&instance, PrivateKey::generate(), Doc::new(), async |tx| {
                tx.get_settings()?
                    .set_auth_key(
                        &key.public_key(),
                        crate::auth::AuthKey::active(None, Permission::Read),
                    )
                    .await
            })
            .await?;
        let tree = db.root_id();
        let policy = sync.sync_tree();
        set_policy(
            policy,
            &policy.snapshot().await?,
            tree,
            &SyncSettings::enabled(),
        )
        .await?;
        let value = "a".repeat(size);
        for n in 0..count {
            append(&db, &db.snapshot().await?, &format!("{n}{value}")).await?;
        }
        let cut = db.snapshot().await?;
        let native = crate::sync::history::verified_entries(&instance, tree, &cut).await?;
        assert_eq!(native.len(), count + 1);
        let expected = native
            .iter()
            .map(|e| Ok((e.id(), e.canonical_bytes()?)))
            .collect::<Result<Vec<_>>>()?;
        if count > 1 {
            assert!(expected.iter().all(|(_, b)| b.len() < 32 * 1024));
            assert!(expected.iter().map(|(_, b)| b.len()).sum::<usize>() > 1024 * 1024);
        } else {
            assert!(expected[1].1.len() > 32 * 1024);
        }
        let denied = async |proof: &HistoryRequest| {
            let err = reader
                .read_main_history(&address, proof, async |_, _, _| panic!("denied output"))
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Sync(e) if matches!(*e, SyncError::PermissionDenied(_))));
        };
        denied(&request(&instance, tree, &PrivateKey::generate())).await;
        denied(&HistoryRequest::sign(
            &key,
            &PublicKey::random(),
            tree,
            instance.clock().now_millis(),
        )?)
        .await;
        let proof = request(&instance, tree, &key);
        let mut received = 0;
        let completed = reader
            .read_main_history(&address, &proof, async |pinned, id, bytes| {
                assert_eq!(pinned, &cut);
                assert_eq!(&(id.clone(), bytes), &expected[received]);
                if received == 0 {
                    append(&db, pinned, "after pin").await?;
                }
                received += 1;
                Ok(())
            })
            .await?;
        assert_eq!(completed, cut);
        assert_eq!(received, expected.len());
        assert_ne!(db.snapshot().await?, cut);
        denied(&proof).await;
    }
    server.stop_server().await
}

#[tokio::test]
async fn peer_history_matches_fork_and_merge_during_append() -> Result<()> {
    let instance = local_instance().await?;
    let sync = Sync::new(instance.clone()).await?;
    let handler = SyncHandlerImpl::new(instance.clone(), sync.sync_tree_root_id().clone());
    let key = PrivateKey::generate();
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let tree = db.root_id();
    let policy = sync.sync_tree();
    set_policy(
        policy,
        &policy.snapshot().await?,
        tree,
        &SyncSettings::enabled(),
    )
    .await?;
    // Main history can grow independently of the direct policy Store.
    let mut unrelated = HashSet::new();
    for n in 0..260 {
        let tx = policy.new_transaction().await?;
        tx.get_store::<DocStore>(PEERS_SUBTREE)
            .await?
            .set("update", n)
            .await?;
        let id = tx.commit().await?;
        if n > 0 {
            // The first write also registers `peers` in _index.
            unrelated.insert(id);
        }
    }
    assert!(unrelated.len() > 256);
    let backend = instance.require_local_engine()?;
    let memory = backend.as_any().downcast_ref::<InMemory>();
    let base = db.snapshot().await?;
    append(&db, &base, "left").await?;
    append(&db, &base, "right").await?;
    for count in [3, 4] {
        let cut = db.snapshot().await?;
        let native = crate::sync::history::verified_entries(&instance, tree, &cut).await?;
        assert_eq!(native.len(), count);
        let expected = native
            .iter()
            .map(|e| Ok((e.id(), e.canonical_bytes()?)))
            .collect::<Result<Vec<_>>>()?;
        let edges = native.iter().map(|e| e.parents().unwrap().len()).sum();
        let limits = WalkLimits {
            reads: 2 * count - 1,
            edges,
            index_ids: count + 1,
            bytes: 2 * expected.iter().map(|(_, b)| b.len()).sum::<usize>() - expected[0].1.len(),
            block_bytes: expected.iter().map(|(_, b)| b.len()).max().unwrap(),
        };
        // A stop after the first valid block must never look like end of history.
        for short in [
            WalkLimits {
                index_ids: count,
                ..limits
            },
            WalkLimits {
                edges: edges - 1,
                ..limits
            },
            WalkLimits {
                reads: limits.reads - 1,
                ..limits
            },
            WalkLimits {
                bytes: limits.bytes - 1,
                ..limits
            },
        ] {
            let mut sent = 0;
            let result = handler
                .serve_main_history(&request(&instance, tree, &key), short, async |_, _, _| {
                    sent += 1;
                    Ok(())
                })
                .await;
            assert!(result.is_err() && (1..count).contains(&sent));
        }
        let mut actual = Vec::new();
        if let Some(memory) = memory {
            memory.start_read_trace();
        }
        let completed = handler
            .serve_main_history(
                &request(&instance, tree, &key),
                limits,
                async |pinned, id, bytes| {
                    assert_eq!(pinned, &cut);
                    if actual.is_empty() {
                        if let Some(memory) = memory {
                            for event in memory.take_read_trace() {
                                match event {
                                    ReadEvent::Entry(id) | ReadEvent::Status(id) => {
                                        assert!(!unrelated.contains(&id))
                                    }
                                    ReadEvent::Indexed(_) | ReadEvent::IndexedCopies(_) => (),
                                    ReadEvent::General(op) => {
                                        panic!("unbounded pre-output read: {op}")
                                    }
                                }
                            }
                        }
                        append(&db, pinned, "after pin").await?;
                    }
                    actual.push((id.clone(), bytes));
                    Ok(())
                },
            )
            .await?;
        assert_eq!(completed, cut);
        assert_ne!(db.snapshot().await?, cut);
        assert_eq!(actual, expected);
    }
    Ok(())
}

const ROOT_ONLY: WalkLimits = WalkLimits {
    reads: 1,
    bytes: 65536,
    block_bytes: 65536,
    edges: 0,
    index_ids: 2,
};

#[tokio::test]
async fn peer_history_direct_policy_matches_native() -> Result<()> {
    let instance = local_instance().await?;
    let sync = Sync::new(instance.clone()).await?;
    let policy = sync.sync_tree();
    let handler = SyncHandlerImpl::new(instance.clone(), policy.root_id().clone());
    let key = PrivateKey::generate();
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let tree = db.root_id();
    let backend = instance.require_local_engine()?;
    let check = async |expected: Option<bool>| -> Result<()> {
        let tx = policy.new_transaction().await?;
        let native = AccountSyncManager::new(&tx)
            .get_combined_settings(tree)
            .await;
        let bounded = direct_policy_settings(backend.as_ref(), policy.root_id(), tree).await;
        if let Some(enabled) = expected {
            let native = native?;
            assert_eq!(
                native.as_ref().map(|value| value.sync_enabled),
                Some(enabled)
            );
            assert_eq!(bounded?, native);
        } else {
            assert!(native.is_err() && bounded.is_err());
        }
        let mut sent = 0;
        let result = handler
            .serve_main_history(
                &request(&instance, tree, &key),
                ROOT_ONLY,
                async |_, id, _| {
                    assert_eq!(id, tree);
                    sent += 1;
                    Ok(())
                },
            )
            .await;
        assert_eq!(
            (result.is_ok(), sent),
            (expected == Some(true), usize::from(expected == Some(true)))
        );
        Ok(())
    };

    let enabled = SyncSettings::enabled();
    let disabled = SyncSettings::disabled();
    let base = set_policy(policy, &policy.snapshot().await?, tree, &enabled).await?;
    check(Some(true)).await?;
    let cut = Snapshot::from([base]);
    let left = set_policy(policy, &cut, tree, &disabled).await?;
    check(Some(false)).await?;
    let right = set_policy(policy, &cut, tree, &SyncSettings::on_commit()).await?;
    assert_eq!(
        policy.snapshot().await?,
        Snapshot::from([left.clone(), right.clone()])
    );
    // Same Store height: CID order, not arrival order, determines the leaf.
    check(Some(left < right)).await?;
    set_policy(policy, &policy.snapshot().await?, tree, &enabled).await?;
    check(Some(true)).await?;

    let tx = policy.new_transaction().await?;
    tx.get_store::<DocStore>(DATABASE_USERS_SUBTREE)
        .await?
        .set_path(combined_settings_path(tree), "not JSON")
        .await?;
    tx.commit().await?;
    check(None).await?;
    set_policy(policy, &policy.snapshot().await?, tree, &enabled).await?;
    let tx = policy.new_transaction().await?;
    tx.get_index()
        .await?
        .set_entry(DATABASE_USERS_SUBTREE, "unknown:v0", Doc::new())
        .await?;
    tx.commit().await?;
    check(None).await?;
    Ok(())
}

#[tokio::test]
async fn peer_history_policy_budget_refuses_before_output() -> Result<()> {
    let instance = local_instance().await?;
    let sync = Sync::new(instance.clone()).await?;
    let policy = sync.sync_tree();
    let handler = SyncHandlerImpl::new(instance.clone(), policy.root_id().clone());
    let key = PrivateKey::generate();
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let tree = db.root_id();
    let mut cut = policy.snapshot().await?;
    for n in 0..257 {
        let settings = SyncSettings::enabled().with_interval(n);
        cut = Snapshot::from([set_policy(policy, &cut, tree, &settings).await?]);
    }
    let tx = policy.new_transaction().await?;
    assert_eq!(
        AccountSyncManager::new(&tx)
            .get_combined_settings(tree)
            .await?,
        Some(SyncSettings::enabled().with_interval(256))
    );
    let err = handler
        .serve_main_history(
            &request(&instance, tree, &key),
            ROOT_ONLY,
            async |_, _, _| panic!("over-budget policy authorized output"),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Sync(e) if matches!(*e, SyncError::SyncProtocolError(_))));
    Ok(())
}

#[tokio::test]
async fn peer_history_stalled_root_does_not_read_ahead() -> Result<()> {
    let (instance, _) =
        Instance::connect_or_create("memory://", NewAccount::passwordless("owner")).await?;
    let sync = Sync::new(instance.clone()).await?;
    let handler = SyncHandlerImpl::new(instance.clone(), sync.sync_tree_root_id().clone());
    let key = PrivateKey::generate();
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let tree = db.root_id();
    let limits = ROOT_ONLY;
    let denied = async |req: HistoryRequest| {
        assert!(
            handler
                .serve_main_history(&req, limits, async |_, _, _| panic!("unauthorized output"))
                .await
                .is_err()
        );
    };
    denied(request(&instance, tree, &key)).await;
    let policy = sync.sync_tree();
    set_policy(
        policy,
        &policy.snapshot().await?,
        tree,
        &SyncSettings::disabled(),
    )
    .await?;
    denied(request(&instance, tree, &key)).await;
    set_policy(
        policy,
        &policy.snapshot().await?,
        tree,
        &SyncSettings::enabled(),
    )
    .await?;
    denied(request(&instance, tree, &PrivateKey::generate())).await;
    let mut wrong_domain = request(&instance, tree, &key);
    wrong_domain.auth = SyncRequestAuth::sign(
        &key,
        &instance.id(),
        tree,
        &Snapshot::EMPTY,
        &[],
        instance.clock().now_millis(),
    );
    denied(wrong_domain).await;
    // Exceed the old whole-response ceiling while admitting only the root.
    let payload = "x".repeat(48 * 1024);
    for i in 0..24 {
        append(&db, &db.snapshot().await?, &format!("{i}{payload}")).await?;
    }
    let backend = instance.require_local_engine()?;
    let memory = backend.as_any().downcast_ref::<InMemory>().unwrap();
    let req = request(&instance, tree, &key);
    let reached = tokio::sync::Notify::new();
    let mut first = None;
    memory.start_read_trace();
    let start = Instant::now();
    tokio::select! {
        result = handler.serve_main_history(&req, limits, async |_, id, bytes| {
            assert_eq!(id, tree);
            first = Some((start.elapsed(), bytes.len()));
            reached.notify_one();
            std::future::pending().await
        }) => panic!("stalled sink returned {result:?}"),
        ready = tokio::time::timeout(Duration::from_secs(10), reached.notified()) => ready.unwrap(),
    }
    let (elapsed, bytes) = first.expect("reached the stalled sink");
    println!("first block {elapsed:?}, {bytes} bytes, 0 main edges");
    let trace = memory.take_read_trace();
    let target_start = trace
        .iter()
        .position(|event| *event == ReadEvent::Indexed(crate::constants::SETTINGS.into()))
        .unwrap();
    println!(
        "{} local policy events; {} target events",
        target_start,
        trace.len() - target_start,
    );
    assert_eq!(
        &trace[target_start..],
        &[
            ReadEvent::Indexed(crate::constants::SETTINGS.into()),
            ReadEvent::IndexedCopies(2),
            ReadEvent::Entry(tree.clone()),
            ReadEvent::Status(tree.clone()),
        ]
    );
    denied(req).await; // cancellation must not restore the spent nonce

    // The indexed proof must not use genesis authority after Settings changed.
    let tx = db.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(
            &PublicKey::random(),
            crate::auth::AuthKey::active(None, Permission::Read),
        )
        .await?;
    tx.commit().await?;
    denied(request(&instance, tree, &key)).await;
    Ok(())
}
