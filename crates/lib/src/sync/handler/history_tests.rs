use std::time::{Duration, Instant};

use super::*;
use crate::{
    NewAccount,
    account::SyncSettings,
    auth::crypto::PrivateKey,
    backend::database::{InMemory, ReadEvent},
    crdt::Doc,
    store::DocStore,
    sync::{Sync, history::WalkLimits},
};

fn request(instance: &Instance, tree: &ID, signer: &PrivateKey) -> SyncTreeRequest {
    SyncTreeRequest {
        auth: Some(SyncRequestAuth::sign(
            signer,
            &instance.id(),
            tree,
            &Snapshot::EMPTY,
            &[],
            instance.clock().now_millis(),
        )),
        tree_id: tree.clone(),
        our_tips: Snapshot::EMPTY,
        peer_pubkey: None,
        requesting_key: None,
        requesting_key_name: None,
        requested_permission: None,
        metadata: None,
        dependency_path: Vec::new(),
        bounds: None,
    }
}

async fn append(db: &Database, cut: &Snapshot, value: &str) -> Result<ID> {
    let tx = db.new_transaction_at(cut).await?;
    tx.get_store::<DocStore>("data")
        .await?
        .set("value", value)
        .await?;
    tx.commit().await
}

async fn enable(sync: &Sync, tree: &ID) -> Result<()> {
    let tx = sync.sync_tree.new_transaction().await?;
    AccountSyncManager::new(&tx)
        .set_combined_settings(tree, &SyncSettings::enabled())
        .await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn peer_history_matches_fork_and_merge_during_append() -> Result<()> {
    let backend: Box<dyn crate::backend::BackendImpl> =
        match std::env::var("TEST_BACKEND").as_deref() {
            #[cfg(feature = "sqlite")]
            Ok("sqlite") => Box::new(crate::backend::database::Sqlite::in_memory().await?),
            _ => Box::new(InMemory::new()),
        };
    let (instance, _) =
        Instance::create_backend(backend, NewAccount::passwordless("owner")).await?;
    let sync = Sync::new(instance.clone()).await?;
    let handler = SyncHandlerImpl::new(instance.clone(), sync.sync_tree_root_id().clone());
    let key = PrivateKey::generate();
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let tree = db.root_id();
    enable(&sync, tree).await?;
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
        let completed = handler
            .serve_main_history(
                &request(&instance, tree, &key),
                limits,
                async |pinned, id, bytes| {
                    assert_eq!(pinned, &cut);
                    if actual.is_empty() {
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

#[tokio::test]
async fn peer_history_stalled_root_does_not_read_ahead() -> Result<()> {
    let (instance, _) =
        Instance::connect_or_create("memory://", NewAccount::passwordless("owner")).await?;
    let sync = Sync::new(instance.clone()).await?;
    let handler = SyncHandlerImpl::new(instance.clone(), sync.sync_tree_root_id().clone());
    let key = PrivateKey::generate();
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let tree = db.root_id();
    let limits = WalkLimits {
        reads: 1,
        bytes: 65536,
        block_bytes: 65536,
        edges: 0,
        index_ids: 0,
    };
    let denied = async |req: SyncTreeRequest| {
        assert!(
            handler
                .serve_main_history(&req, limits, async |_, _, _| panic!("unauthorized output"))
                .await
                .is_err()
        );
    };
    denied(request(&instance, tree, &key)).await;
    let tx = sync.sync_tree.new_transaction().await?;
    AccountSyncManager::new(&tx)
        .set_combined_settings(tree, &SyncSettings::disabled())
        .await?;
    tx.commit().await?;
    denied(request(&instance, tree, &key)).await;
    enable(&sync, tree).await?;
    denied(request(&instance, tree, &PrivateKey::generate())).await;
    let mut dependency = request(&instance, tree, &key);
    dependency.dependency_path.push(tree.clone());
    denied(dependency).await;
    // Exceed the old whole-response ceiling while admitting only the root.
    let payload = "x".repeat(48 * 1024);
    for i in 0..24 {
        append(&db, &db.snapshot().await?, &format!("{i}{payload}")).await?;
    }
    let backend = instance.require_local_engine()?;
    let memory = backend.as_any().downcast_ref::<InMemory>().unwrap();
    // Separate the existing local _sync policy reads from target history.
    memory.start_read_trace();
    handler.check_history_policy(tree).await?;
    let policy = memory.take_read_trace();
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
    assert!(trace.starts_with(&policy));
    println!(
        "{} local policy events; {} target events",
        policy.len(),
        trace.len() - policy.len()
    );
    assert_eq!(
        &trace[policy.len()..],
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
