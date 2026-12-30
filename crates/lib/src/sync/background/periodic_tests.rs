//! Exercise explicit periodic rounds and queue ticks against local engines.
//! No event loops or write callbacks drive the tests.

use super::*;
use crate::{
    NewAccount, Snapshot,
    account::types::SyncSettings,
    auth::{AuthKey, Permission},
    backend::database::InMemory,
    crdt::Doc,
    sync::{Sync, handler::SyncHandler, protocol::RequestContext, transports::http::HttpTransport},
};

pub(super) struct LocalPeer {
    instance: Instance,
    sync: Sync,
    pub(super) engine: BackgroundSync,
}

impl LocalPeer {
    pub(super) async fn new() -> Result<Self> {
        // Always local, including when the wider suite selects the service backend.
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let sync = Sync::new(instance.clone()).await?;
        let (_, command_rx) = mpsc::channel(1);
        let mut engine = BackgroundSync {
            settings_cache: Arc::default(),
            dial_budget: Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS)),
            transport_manager: TransportManager::new(),
            instance: instance.downgrade(),
            sync_tree_id: sync.sync_tree_root_id().clone(),
            queue: Arc::clone(&sync.queue),
            peer_state: Arc::clone(&sync.peer_state),
            retry_queue: SyncQueue::new(),
            command_rx,
        };
        engine.transport_manager.add(
            "http",
            Arc::new(HttpTransport::builder().bind("127.0.0.1:0").build_sync()?),
        );
        Ok(Self {
            instance,
            sync,
            engine,
        })
    }

    async fn shared_tree(&self) -> Result<Database> {
        let mut owner = self.instance.login_account("owner", "").await?;
        let key = owner.get_default_key()?;
        let database = owner.create_database(Doc::new(), &key).await?;
        let tx = database.new_transaction().await?;
        tx.get_settings()?
            .set_global_auth_key(AuthKey::active(None, Permission::Read))
            .await?;
        tx.commit().await?;
        owner
            .track_database(database.root_id().clone(), &key, SyncSettings::enabled())
            .await?;
        self.sync
            .sync_account(owner.login_id(), owner.account().id())
            .await?;
        Ok(database)
    }

    async fn follow(&self, source: &Self, trees: &[&Database]) -> Result<()> {
        let peer = source.instance.id();
        self.sync.register_peer(&peer, None).await?;
        self.sync
            .add_peer_address(
                &peer,
                Address::http(source.engine.transport_manager.get_server_address("http")?),
            )
            .await?;
        for tree in trees {
            self.sync.add_tree_sync(&peer, tree.root_id()).await?;
        }
        Ok(())
    }
}

async fn write(database: &Database, message: &str) -> Result<ID> {
    let tx = database.new_transaction().await?;
    tx.get_store::<DocStore>("messages")
        .await?
        .set_string("message", message)
        .await?;
    tx.commit().await
}

#[tokio::test]
async fn outbound_reuses_linear_settings_but_checks_the_submission_cut() -> Result<()> {
    use crate::backend::VerificationStatus;
    let sender = LocalPeer::new().await?;
    let tree = sender.shared_tree().await?;
    let engine = sender.instance.require_local_engine()?;
    let public = engine.verified_snapshot(tree.root_id()).await?;
    let cache = &sender.engine.settings_cache;
    for i in 0..16 {
        let next = write(&tree, &i.to_string()).await?;
        let entries = [engine.get(&next).await?];
        assert!(
            !outbound::requires_recipient_proof(&sender.instance, cache, &entries, None).await?
        );
    }
    assert_eq!(cache.scans.load(std::sync::atomic::Ordering::Relaxed), 1);
    // The root remains Verified but its public grant no longer does.
    engine
        .update_verification_status(&public.tips()[0], VerificationStatus::Failed)
        .await?;
    let root = engine.get(tree.root_id()).await?;
    let result = outbound::send_entries(
        &sender.instance,
        cache,
        &HttpTransport::builder().build_sync()?,
        &Address::http("127.0.0.1:1"),
        vec![root],
        None,
    )
    .await;
    assert!(matches!(result, Err(Error::Sync(e)) if matches!(*e, SyncError::PermissionDenied(_))));
    Ok(())
}

#[tokio::test]
async fn periodic_walk_pulls_next_tree_after_oversized_iroh_response() -> Result<()> {
    use crate::sync::transports::iroh::IrohTransport;

    let mut source = LocalPeer::new().await?;
    let mut recipient = LocalPeer::new().await?;
    let oversized = source.shared_tree().await?;
    let small = source.shared_tree().await?;
    // Each entry fits a local backend request; the cold response does not fit Iroh.
    write(&oversized, &"a".repeat(600 * 1024)).await?;
    write(&oversized, &"b".repeat(600 * 1024)).await?;
    let small_tip = write(&small, "small history").await?;

    for engine in [&mut source.engine, &mut recipient.engine] {
        let transport = IrohTransport::builder().loopback_for_tests(0).build()?;
        engine.transport_manager.add("iroh", Arc::new(transport));
    }
    source.engine.start_server(Some("iroh")).await?;
    let address = Address::iroh(source.engine.transport_manager.get_server_address("iroh")?);
    let peer = PeerId::new(source.instance.id());
    let trees = [oversized.root_id().clone(), small.root_id().clone()];
    let mut operation = SyncOperation::new("sync_peer");
    assert!(
        recipient
            .engine
            .sync_peer_trees(&peer, &address, &trees, &mut operation)
            .await,
        "the oversized first response must not stop the walk"
    );
    assert!(!recipient.instance.has_database(oversized.root_id()).await);
    let replica = Database::open(&recipient.instance, small.root_id()).await?;
    assert_eq!(replica.snapshot().await?, Snapshot::from([small_tip]));
    source.engine.stop_server(Some("iroh")).await?;
    Ok(())
}

#[tokio::test]
async fn periodic_round_walks_registered_trees_and_stamps_liveness() -> Result<()> {
    let mut source = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    let trees = [source.shared_tree().await?, source.shared_tree().await?];
    source.engine.start_server(None).await?;
    recipient.follow(&source, &[&trees[0], &trees[1]]).await?;
    let peer = source.instance.id();

    for tree in &trees {
        assert!(!recipient.instance.has_entry(tree.root_id()).await);
        assert_eq!(
            recipient
                .sync
                .get_sync_status(tree.root_id(), &peer)
                .await?
                .last_sync,
            None
        );
    }

    recipient.engine.periodic_sync_all_peers().await;
    for tree in &trees {
        assert!(
            recipient.instance.has_entry(tree.root_id()).await,
            "every registered tree must bootstrap"
        );
        assert!(
            recipient
                .sync
                .get_sync_status(tree.root_id(), &peer)
                .await?
                .last_sync
                .is_some()
        );
    }

    // With existing tips this round must discover and pull remote changes, not
    // merely repeat the initial bootstrap or deliver queued local writes.
    let entries = [
        write(&trees[0], "first tree").await?,
        write(&trees[1], "second tree").await?,
    ];
    for entry in &entries {
        assert!(!recipient.instance.has_entry(entry).await);
    }
    recipient.engine.periodic_sync_all_peers().await;
    for entry in &entries {
        assert!(
            recipient.instance.has_entry(entry).await,
            "the next round must pull each tree's new entry"
        );
    }
    source.engine.stop_server(None).await?;
    Ok(())
}

#[tokio::test]
async fn periodic_round_does_not_stamp_a_dead_peer_or_skip_a_healthy_peer() -> Result<()> {
    let mut dead = LocalPeer::new().await?;
    let mut healthy = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    let dead_tree = dead.shared_tree().await?;
    let healthy_tree = healthy.shared_tree().await?;
    let dead_entry = write(&dead_tree, "unreachable").await?;
    let healthy_entry = write(&healthy_tree, "reachable").await?;
    dead.engine.start_server(None).await?;
    healthy.engine.start_server(None).await?;
    recipient.follow(&dead, &[&dead_tree]).await?;
    recipient.follow(&healthy, &[&healthy_tree]).await?;
    dead.engine.stop_server(None).await?;

    assert!(!recipient.instance.has_entry(&dead_entry).await);
    assert!(!recipient.instance.has_entry(&healthy_entry).await);
    recipient.engine.periodic_sync_all_peers().await;

    assert!(!recipient.instance.has_entry(&dead_entry).await);
    assert_eq!(
        recipient
            .sync
            .get_sync_status(dead_tree.root_id(), &dead.instance.id())
            .await?
            .last_sync,
        None
    );
    assert!(
        recipient.instance.has_entry(&healthy_entry).await,
        "a failed peer must not prevent another peer syncing"
    );
    assert!(
        recipient
            .sync
            .get_sync_status(healthy_tree.root_id(), &healthy.instance.id())
            .await?
            .last_sync
            .is_some()
    );
    healthy.engine.stop_server(None).await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn background_round_correlates_routes_and_reports_partial_tree_outcome() -> Result<()> {
    use crate::sync::operation_tests::{Trace, assert_fields, operation_id, summary};

    let trace = Trace::default();
    let _guard = trace.capture();
    let mut source = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    let tree = source.shared_tree().await?;
    source.engine.start_server(None).await?;
    recipient.follow(&source, &[&tree]).await?;
    let peer = source.instance.id();
    recipient
        .sync
        .add_peer_address(&peer, Address::new("unsupported", "route"))
        .await?;
    recipient
        .sync
        .add_tree_sync(&peer, &ID::from_bytes("missing tree"))
        .await?;
    trace.clear();

    recipient
        .engine
        .sync_with_peer(&PeerId::from(peer.clone()))
        .await?;
    let output = trace.output();
    let aggregate = summary(&output);
    assert_fields(
        aggregate,
        &[
            "outcome=\"partial\"",
            "routes=2",
            "attempted=1",
            "unsupported=1",
            "unobserved=0",
            "trees_ok=1",
            "trees_failed=1",
            "last_tree_error=Some(",
        ],
    );
    let id = operation_id(aggregate);
    for message in [
        "Selected sync route",
        "Sending sync tree request",
        "Failed to sync tree",
        "Bootstrap completed successfully",
    ] {
        let event = output
            .lines()
            .find(|line| line.contains(message))
            .expect(message);
        assert_eq!(operation_id(event), id, "{event}");
    }
    // A round still returns Ok when none of its trees sync. Its diagnostic
    // outcome must describe those failures rather than the scheduling policy.
    recipient
        .sync
        .remove_tree_sync(&peer, tree.root_id())
        .await?;
    trace.clear();
    recipient.engine.sync_with_peer(&PeerId::from(peer)).await?;
    let output = trace.output();
    assert_fields(
        summary(&output),
        &["outcome=\"failed\"", "trees_ok=0", "trees_failed=1"],
    );
    source.engine.stop_server(None).await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn background_send_emits_one_route_outcome() -> Result<()> {
    use crate::sync::operation_tests::{Trace, assert_fields, summary};

    let trace = Trace::default();
    let _guard = trace.capture();
    let mut source = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    source.engine.start_server(None).await?;
    recipient.follow(&source, &[]).await?;
    trace.clear();
    recipient
        .engine
        .send_to_peer(&PeerId::from(source.instance.id()), vec![])
        .await?;
    let output = trace.output();
    assert_fields(
        summary(&output),
        &[
            "kind=\"send_entries\"",
            "outcome=\"success\"",
            "routes=1",
            "attempted=1",
            "unobserved=0",
        ],
    );
    source.engine.stop_server(None).await?;
    Ok(())
}

#[tokio::test]
async fn route_preference_background_periodic_and_push() -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::sync::route_preference_tests::{Fixture, RouteLog};

    let source = LocalPeer::new().await?;
    let mut recipient = LocalPeer::new().await?;
    let tree = source.shared_tree().await?;
    let peer = PeerId::from(source.instance.id());
    let handler = Arc::new(SyncHandlerImpl::new(
        source.instance.clone(),
        source.sync.sync_tree_root_id().clone(),
    ));
    let log = RouteLog::default();
    let down = Arc::new(AtomicBool::new(false));
    for kind in ["http", "iroh"] {
        // Use in-process transports for deterministic dial and exchange counts.
        recipient.engine.transport_manager.add(
            kind,
            Arc::new(Fixture {
                kind,
                log: log.clone(),
                source: Arc::clone(&handler),
                down: if kind == "iroh" {
                    Arc::clone(&down)
                } else {
                    Arc::default()
                },
            }),
        );
    }
    let http = Address::new("http", "source");
    let iroh = Address::new("iroh", "source");
    recipient
        .sync
        .register_peer(peer.public_key(), None)
        .await?;
    recipient
        .sync
        .add_peer_address(peer.public_key(), http.clone())
        .await?;
    recipient
        .sync
        .add_peer_address(peer.public_key(), iroh.clone())
        .await?;
    recipient
        .sync
        .add_tree_sync(peer.public_key(), tree.root_id())
        .await?;

    recipient.engine.periodic_sync_all_peers().await;
    assert!(recipient.instance.has_entry(tree.root_id()).await);
    assert_eq!(log.take(), [("iroh", "handshake"), ("iroh", "tree")]);
    recipient.engine.send_to_peer(&peer, vec![]).await?;
    assert_eq!(log.take(), [("iroh", "handshake"), ("iroh", "push")]);

    down.store(true, Ordering::Relaxed);
    assert!(
        recipient
            .sync
            .remove_peer_address(peer.public_key(), &http)
            .await?
    );
    let txn = recipient.sync.sync_tree.new_transaction().await?;
    PeerManager::new(&txn)
        .add_address(peer.public_key(), http.clone())
        .await?;
    txn.commit().await?;
    let next = write(&tree, "next").await?;
    recipient.engine.periodic_sync_all_peers().await;
    assert!(!recipient.instance.has_entry(&next).await);
    assert_eq!(log.take(), [("iroh", "handshake")]);
    assert!(recipient.engine.send_to_peer(&peer, vec![]).await.is_err());
    assert_eq!(log.take(), [("iroh", "handshake")]);

    recipient
        .sync
        .add_peer_address(peer.public_key(), http)
        .await?;
    recipient.engine.periodic_sync_all_peers().await;
    assert!(recipient.instance.has_entry(&next).await);
    assert_eq!(
        log.take(),
        [
            ("iroh", "handshake"),
            ("http", "handshake"),
            ("http", "tree")
        ]
    );
    recipient.engine.send_to_peer(&peer, vec![]).await?;
    assert_eq!(
        log.take(),
        [
            ("iroh", "handshake"),
            ("http", "handshake"),
            ("http", "push")
        ]
    );

    // Reachable Iroh endpoint serving a different device must not downgrade.
    let stranger = LocalPeer::new().await?;
    recipient.engine.transport_manager.add(
        "iroh",
        Arc::new(Fixture {
            kind: "iroh",
            log: log.clone(),
            source: Arc::new(SyncHandlerImpl::new(
                stranger.instance.clone(),
                stranger.sync.sync_tree_root_id().clone(),
            )),
            down: Arc::default(),
        }),
    );
    let err = recipient
        .engine
        .send_to_peer(&peer, vec![])
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Sync(e) if matches!(*e, SyncError::HandshakeFailed(_))));
    assert_eq!(log.take(), [("iroh", "handshake")]);
    Ok(())
}

struct RecordVerifiedPull {
    inner: SyncHandlerImpl,
    tips: Arc<std::sync::Mutex<Vec<crate::Snapshot>>>,
}

#[async_trait::async_trait]
impl crate::sync::handler::SyncHandler for RecordVerifiedPull {
    async fn handle_request(
        &self,
        request: &SyncRequest,
        context: &crate::sync::protocol::RequestContext,
    ) -> SyncResponse {
        if let SyncRequest::SyncTree(request) = request {
            self.tips.lock().unwrap().push(request.our_tips.clone());
        }
        self.inner.handle_request(request, context).await
    }
}

fn withheld(tree: &ID, tag: &[u8]) -> Entry {
    Entry::builder(tree.clone())
        .add_parent(ID::from_bytes("withheld"))
        .set_height(50)
        .set_subtree_data("test", tag)
        .build()
        .unwrap()
}

#[tokio::test]
async fn verified_sync_periodic_round_advertises_and_transfers_only_verified_state() -> Result<()> {
    use crate::backend::VerificationStatus;
    let mut source = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    let tree = source.shared_tree().await?;
    let source_engine = source.instance.require_local_engine()?;
    let unverified = withheld(tree.root_id(), b"source pending");
    let failed = withheld(tree.root_id(), b"source rejected");
    source_engine.put(unverified.clone()).await?;
    source_engine.put(failed.clone()).await?;
    source_engine
        .update_verification_status(&failed.id(), VerificationStatus::Failed)
        .await?;
    let tips = Arc::new(std::sync::Mutex::new(Vec::new()));
    source
        .engine
        .transport_manager
        .start_server(
            "http",
            Arc::new(RecordVerifiedPull {
                inner: SyncHandlerImpl::new(
                    source.instance.clone(),
                    source.sync.sync_tree_root_id().clone(),
                ),
                tips: Arc::clone(&tips),
            }),
        )
        .await?;
    recipient.follow(&source, &[&tree]).await?;
    // Orphan raw tips must not turn a bootstrap request into an incremental one.
    let recipient_engine = recipient.instance.require_local_engine()?;
    let local_pending = withheld(tree.root_id(), b"recipient pending");
    recipient_engine.put(local_pending.clone()).await?;
    recipient.engine.periodic_sync_all_peers().await;
    assert_eq!(*tips.lock().unwrap(), vec![crate::Snapshot::EMPTY]);
    assert!(recipient.instance.has_entry(tree.root_id()).await);
    assert!(!recipient.instance.has_entry(&unverified.id()).await);
    assert!(!recipient.instance.has_entry(&failed.id()).await);
    let before = recipient_engine.verified_snapshot(tree.root_id()).await?;
    let next = write(&tree, "next Verified update").await?;
    recipient.engine.periodic_sync_all_peers().await;
    assert_eq!(*tips.lock().unwrap(), vec![crate::Snapshot::EMPTY, before]);
    assert!(recipient.instance.has_entry(&next).await);
    assert!(!source.instance.has_entry(&local_pending.id()).await);
    source.engine.stop_server(None).await?;
    Ok(())
}

#[tokio::test]
async fn verified_sync_queue_discards_pending_payload_without_retrying() -> Result<()> {
    let mut sender = LocalPeer::new().await?;
    let mut recipient = LocalPeer::new().await?;
    let tree = sender.shared_tree().await?;
    recipient.engine.start_server(None).await?;
    sender.follow(&recipient, &[&tree]).await?;
    let peer = PeerId::new(recipient.instance.id());
    let engine = sender.instance.require_local_engine()?;
    let root = engine.get(tree.root_id()).await?;
    sender.engine.send_to_peer(&peer, vec![root]).await?;
    assert!(
        recipient.instance.has_entry(tree.root_id()).await,
        "positive control: the route sends Verified entries"
    );
    let pending = withheld(tree.root_id(), b"never serve");
    engine.put(pending.clone()).await?;
    sender
        .sync
        .queue
        .enqueue(&peer, pending.id(), tree.root_id().clone())
        .unwrap();
    sender.engine.process_queue().await;
    assert!(sender.engine.retry_queue.is_empty());
    assert!(!recipient.instance.has_entry(&pending.id()).await);
    let error = flush(&mut sender.engine).await.unwrap_err();
    assert!(error.to_string().contains("1 discarded entries"), "{error}");
    flush(&mut sender.engine).await?;
    recipient.engine.stop_server(None).await?;
    Ok(())
}

struct PushReceipt {
    inner: SyncHandlerImpl,
    response: std::sync::Mutex<SyncResponse>,
    batches: std::sync::Mutex<Vec<Vec<ID>>>,
}

#[async_trait::async_trait]
impl SyncHandler for PushReceipt {
    async fn handle_request(
        &self,
        request: &SyncRequest,
        context: &RequestContext,
    ) -> SyncResponse {
        if let SyncRequest::SendEntries(entries) = request {
            self.batches
                .lock()
                .unwrap()
                .push(entries.iter().map(|entry| entry.id_ref().clone()).collect());
            return self.response.lock().unwrap().clone();
        }
        self.inner.handle_request(request, context).await
    }
}

#[tokio::test]
async fn send_entries_receipt_controls_queue_accounting() -> Result<()> {
    let mut sender = LocalPeer::new().await?;
    let mut recipient = LocalPeer::new().await?;
    let tree = sender.shared_tree().await?;
    let second = write(&tree, "next Verified update").await?;
    let handler = Arc::new(PushReceipt {
        inner: SyncHandlerImpl::new(
            recipient.instance.clone(),
            recipient.sync.sync_tree_root_id().clone(),
        ),
        response: std::sync::Mutex::new(SyncResponse::Count(2)),
        batches: Default::default(),
    });
    recipient
        .engine
        .transport_manager
        .start_server("http", handler.clone())
        .await?;
    sender.follow(&recipient, &[&tree]).await?;
    let peer = PeerId::new(recipient.instance.id());
    let root = tree.root_id();
    for (receipt, accepted) in [
        (SyncResponse::Count(2), true),
        (SyncResponse::Count(1), false),
        (SyncResponse::Count(3), false),
        (SyncResponse::Ack, false),
        (SyncResponse::Error("ingestion failed".into()), false),
    ] {
        *handler.response.lock().unwrap() = receipt.clone();
        sender
            .sync
            .queue
            .enqueue(&peer, root.clone(), root.clone())
            .unwrap();
        sender
            .sync
            .queue
            .enqueue(&peer, second.clone(), root.clone())
            .unwrap();
        let result = flush(&mut sender.engine).await;
        assert_eq!(
            std::mem::take(&mut *handler.batches.lock().unwrap()),
            [vec![root.clone(), second.clone()]]
        );
        if accepted {
            result?;
        } else {
            let error = result.expect_err("an incomplete receipt must not settle the queue");
            assert!(
                error.to_string().contains("2 discarded entries"),
                "{receipt:?}: {error}"
            );
        }
        assert!(sender.sync.queue.is_empty());
        assert!(sender.engine.retry_queue.is_empty());
        flush(&mut sender.engine).await?;
    }
    recipient.engine.stop_server(None).await?;
    Ok(())
}

async fn flush(engine: &mut BackgroundSync) -> Result<()> {
    let (response, completion) = oneshot::channel();
    engine
        .handle_command(
            SyncCommand::Flush { response },
            &mut JoinSet::new(),
            &mut JoinSet::new(),
        )
        .await;
    completion
        .await
        .expect("engine responds to flush")
        .into_result()
}

async fn queue_public_root(sender: &LocalPeer, peer: &PeerId, address: Address) -> Result<ID> {
    let root = sender.shared_tree().await?.root_id().clone();
    sender.sync.register_peer(peer.public_key(), None).await?;
    sender
        .sync
        .add_peer_address(peer.public_key(), address)
        .await?;
    sender
        .sync
        .queue
        .enqueue(peer, root.clone(), root.clone())
        .unwrap();
    Ok(root)
}

#[tokio::test]
async fn flush_discards_a_complete_malformed_http_response_once() -> Result<()> {
    flush_http_response(200, false).await
}

#[tokio::test]
async fn flush_discards_an_http_refusal_once() -> Result<()> {
    flush_http_response(403, false).await
}

#[tokio::test]
async fn flush_discards_an_http_size_refusal_once() -> Result<()> {
    flush_http_response(413, false).await
}

#[tokio::test]
async fn flush_retries_queued_entries_when_dial_budget_is_full() -> Result<()> {
    let mut sender = LocalPeer::new().await?;
    let peer = PeerId::new(crate::auth::crypto::PrivateKey::generate().public_key());
    let root = queue_public_root(&sender, &peer, Address::http("missing-port")).await?;
    let budget = sender
        .engine
        .dial_budget
        .clone()
        .try_acquire_many_owned(u32::try_from(MAX_CONCURRENT_DIALS).unwrap())
        .unwrap();

    let error = flush(&mut sender.engine).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("0 discarded entries, 1 entries scheduled for retry"),
        "{error}"
    );
    assert!(sender.engine.retry_queue.contains(&peer, &root, &root));

    // With admission restored, this address fails permanently during parsing.
    drop(budget);
    let error = flush(&mut sender.engine).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("1 discarded entries, 0 entries scheduled for retry"),
        "{error}"
    );
    assert!(sender.engine.retry_queue.is_empty());
    Ok(())
}

#[tokio::test]
async fn flush_retries_temporary_http_responses() -> Result<()> {
    for status in [408, 429, 503] {
        flush_http_response(status, true).await?;
    }
    Ok(())
}

async fn flush_http_response(status: u16, retry: bool) -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
    use tokio::net::TcpListener;

    let mut sender = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    let peer = PeerId::new(recipient.instance.id());
    let handler = Arc::new(SyncHandlerImpl::new(
        recipient.instance.clone(),
        recipient.sync.sync_tree_root_id().clone(),
    ));
    let pushes = Arc::new(AtomicUsize::new(0));
    let count = pushes.clone();
    let router = Router::new().route(
        "/api/v0",
        post(move |Json(request): Json<SyncRequest>| {
            let handler = handler.clone();
            let count = count.clone();
            async move {
                match request {
                    SyncRequest::Handshake(_) => Json(
                        handler
                            .handle_request(&request, &RequestContext::default())
                            .await,
                    )
                    .into_response(),
                    SyncRequest::SendEntries(entries) => {
                        assert_eq!(entries.len(), 1);
                        if count.fetch_add(1, Ordering::Relaxed) == 0 {
                            (StatusCode::from_u16(status).unwrap(), "{incomplete JSON")
                                .into_response()
                        } else {
                            Json(SyncResponse::Ack).into_response()
                        }
                    }
                    other => panic!("unexpected request: {other:?}"),
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Address::http(listener.local_addr().unwrap().to_string());
    let mut server = JoinSet::new();
    server.spawn(async move { axum::serve(listener, router).await.unwrap() });
    let root = queue_public_root(&sender, &peer, address).await?;

    let error = flush(&mut sender.engine).await.unwrap_err();
    let counts = if retry {
        "0 discarded entries, 1 entries scheduled for retry"
    } else {
        "1 discarded entries, 0 entries scheduled for retry"
    };
    assert!(error.to_string().contains(counts), "HTTP {status}: {error}");
    assert_eq!(
        sender.engine.retry_queue.contains(&peer, &root, &root),
        retry
    );
    assert_eq!(pushes.load(Ordering::Relaxed), 1);
    flush(&mut sender.engine).await?;
    assert_eq!(pushes.load(Ordering::Relaxed), if retry { 2 } else { 1 });
    assert!(sender.engine.retry_queue.is_empty());
    Ok(())
}

#[tokio::test]
async fn flush_discards_a_complete_malformed_iroh_response_once() -> Result<()> {
    use crate::sync::transports::iroh::IrohTransport;

    let mut sender = LocalPeer::new().await?;
    let (endpoint, address) = IrohTransport::loopback_endpoint_for_test().await?;
    sender.engine.transport_manager.add(
        "iroh",
        Arc::new(IrohTransport::builder().loopback_for_tests(0).build()?),
    );
    let peer = PeerId::new(PublicKey::random());
    queue_public_root(&sender, &peer, address).await?;
    let exchange = async {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let bytes = recv.read_to_end(4096).await.unwrap();
        assert!(matches!(
            serde_json::from_slice(&bytes),
            Ok(SyncRequest::Handshake(_))
        ));
        send.write_all(b"{incomplete JSON").await.unwrap();
        send.finish().unwrap();
        // Keep the connection alive until the client observes the stream finish.
        conn
    };
    let (result, _conn) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(flush(&mut sender.engine), exchange)
    })
    .await
    .expect("fixture did not complete the handshake exchange");

    let error = result.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("1 discarded entries, 0 entries scheduled for retry"),
        "{error}"
    );
    assert!(sender.engine.retry_queue.is_empty());
    tokio::time::timeout(Duration::from_secs(1), flush(&mut sender.engine))
        .await
        .expect("second flush must not open another connection")?;
    endpoint.close().await;
    Ok(())
}

#[tokio::test]
async fn cancelled_flush_keeps_discard_counts_until_received() -> Result<()> {
    let mut sender = LocalPeer::new().await?;
    let tree = sender.shared_tree().await?;
    let peer = PeerId::new(PublicKey::random());
    let pending = withheld(tree.root_id(), b"not Verified");
    sender
        .instance
        .require_local_engine()?
        .put(pending.clone())
        .await?;
    for drop_before_reply in [true, false] {
        sender
            .sync
            .queue
            .enqueue(&peer, pending.id(), tree.root_id().clone())?;
        let (response, reply) = oneshot::channel();
        let mut reply = Some(reply);
        if drop_before_reply {
            drop(reply.take());
        }
        sender
            .engine
            .handle_command(
                SyncCommand::Flush { response },
                &mut JoinSet::new(),
                &mut JoinSet::new(),
            )
            .await;
        drop(reply);
        assert!(sender.sync.queue.is_empty());
        assert!(sender.engine.retry_queue.is_empty());
        let error = flush(&mut sender.engine)
            .await
            .expect_err("cancelled reply must not consume the discard");
        assert!(
            error
                .to_string()
                .contains("1 discarded entries, 0 entries scheduled for retry"),
            "{error}"
        );
        flush(&mut sender.engine).await?;
    }
    Ok(())
}

#[tokio::test]
async fn first_and_restarted_write_queue_overflow_recovers_by_pull() -> Result<()> {
    use crate::{
        backend::VerificationStatus,
        sync::{BackgroundTask, queue::MAX_IDS_PER_GROUP},
    };

    let mut source = LocalPeer::new().await?;
    let mut recipient = LocalPeer::new().await?;
    let tree = source.shared_tree().await?;
    let mut owner = source.instance.login_account("owner", "").await?;
    let key = owner.get_default_key()?;
    owner
        .track_database(tree.root_id().clone(), &key, SyncSettings::on_commit())
        .await?;
    source
        .sync
        .sync_account(owner.login_id(), owner.account().id())
        .await?;
    source.engine.start_server(None).await?;
    recipient.engine.start_server(None).await?;
    source.follow(&recipient, &[&tree]).await?;
    recipient.follow(&source, &[&tree]).await?;
    // Two existing entries (root and sharing settings) plus this linear history.
    let mut last = tree.root_id().clone();
    for i in 0..MAX_IDS_PER_GROUP {
        last = write(&tree, &i.to_string()).await?;
    }
    let replica = recipient.instance.require_local_engine()?;
    for restart in [false, true] {
        if restart {
            source.sync.shutdown().await?;
            source.sync =
                Sync::load(source.instance.clone(), source.sync.sync_tree_root_id()).await?;
            source.engine.queue = Arc::clone(&source.sync.queue);
        }
        let (commands, _receiver) = mpsc::channel(1);
        source
            .sync
            .background_tx
            .set(BackgroundTask::command_stub(commands))
            .unwrap();
        source.sync.on_local_write(&tree).await?;
        let error = flush(&mut source.engine)
            .await
            .expect_err("first frontier exceeds the queue cap");
        assert!(
            error
                .to_string()
                .contains("2 discarded entries, 0 entries scheduled for retry"),
            "{error}"
        );
        assert_eq!(
            replica.get_verification_status(tree.root_id()).await?,
            VerificationStatus::Verified
        );
        assert!(!recipient.instance.has_entry(&last).await);
        source.sync.on_local_write(&tree).await?;
        assert!(
            source.sync.queue.is_empty(),
            "unchanged frontier must not replay overflow"
        );
        flush(&mut source.engine).await?;
    }

    recipient.engine.periodic_sync_all_peers().await;
    assert_eq!(
        replica.get_verification_status(&last).await?,
        VerificationStatus::Verified
    );
    assert_eq!(
        replica.verified_snapshot(tree.root_id()).await?,
        tree.snapshot().await?
    );
    recipient.engine.stop_server(None).await?;
    source.engine.stop_server(None).await?;
    Ok(())
}

#[tokio::test]
async fn bounded_queue_rotates_from_unreachable_to_healthy_peer() -> Result<()> {
    use crate::sync::queue::MAX_IDS_PER_BATCH;

    let sender = LocalPeer::new().await?;
    let mut dead = LocalPeer::new().await?;
    let mut healthy = LocalPeer::new().await?;
    let tree = sender.shared_tree().await?;
    let root = tree.root_id();
    dead.engine.start_server(None).await?;
    healthy.engine.start_server(None).await?;
    sender.follow(&dead, &[&tree]).await?;
    sender.follow(&healthy, &[&tree]).await?;
    dead.engine.stop_server(None).await?;
    let dead_id = PeerId::new(dead.instance.id());
    let healthy_id = PeerId::new(healthy.instance.id());
    let queue = &sender.sync.queue;
    queue.enqueue(&dead_id, root.clone(), root.clone()).unwrap();
    // Keep the first group nonempty after its turn, then fill the rest of
    // this tick with wrong-tree hints. Loading the real root must reject them.
    for i in 0..MAX_IDS_PER_BATCH {
        queue
            .enqueue(&dead_id, ID::from_bytes(i.to_le_bytes()), root.clone())
            .unwrap();
    }
    for i in 1..MAX_BATCHES_PER_TICK {
        queue
            .enqueue(&dead_id, root.clone(), ID::from_bytes(i.to_le_bytes()))
            .unwrap();
    }
    let entry = sender.instance.require_local_engine()?.get(root).await?;
    let (commands, _receiver) = mpsc::channel(1);
    sender
        .sync
        .background_tx
        .set(crate::sync::BackgroundTask::command_stub(commands))
        .unwrap();
    sender
        .sync
        .send_entries_to_peer(&healthy_id, vec![entry])
        .await?;

    sender.engine.process_queue().await;
    assert!(
        !healthy.instance.has_entry(root).await,
        "tick budget exceeded"
    );
    assert_eq!(queue.group_count(), 2);
    assert_eq!(queue.front_batch(None).unwrap().peer, healthy_id);
    assert_eq!(sender.engine.retry_queue.group_count(), 1);

    sender.engine.process_queue().await;
    assert!(healthy.instance.has_entry(root).await);
    assert!(queue.is_empty());
    assert_eq!(sender.engine.retry_queue.group_count(), 1);
    healthy.engine.stop_server(None).await?;
    Ok(())
}

#[tokio::test]
async fn protected_queue_retries_with_an_explicit_http_alternative() -> Result<()> {
    protected_queue_retries_with_unusable_alternative(true).await
}

#[tokio::test]
async fn protected_queue_retries_with_a_learned_raw_iroh_address() -> Result<()> {
    protected_queue_retries_with_unusable_alternative(false).await
}

async fn protected_queue_retries_with_unusable_alternative(explicit_http: bool) -> Result<()> {
    use iroh::EndpointAddr;
    use iroh_tickets::{Ticket, endpoint::EndpointTicket};

    use crate::sync::{
        handshake,
        route_preference_tests::{Fixture, RouteLog},
        transports::iroh::IrohTransport,
    };

    let mut sender = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    let peer = PeerId::new(recipient.instance.id());
    let receiver = IrohTransport::builder().loopback_for_tests(0).build()?;
    let handler = Arc::new(SyncHandlerImpl::new(
        recipient.instance.clone(),
        recipient.sync.sync_tree_root_id().clone(),
    ));
    receiver.start_server(handler.clone()).await?;
    let live = Address::iroh(receiver.get_server_address()?);
    let endpoint_id = EndpointTicket::decode_string(&live.address)
        .unwrap()
        .endpoint_addr()
        .id;
    // A valid ticket for an offline endpoint, with no paths or address discovery.
    let offline = iroh::SecretKey::from_bytes(&[42; 32]).public();
    let unreachable =
        Address::iroh(EndpointTicket::new(EndpointAddr::new(offline)).encode_string());
    let client = Arc::new(IrohTransport::builder().loopback_for_tests(0).build()?);
    assert!(matches!(
        client.connect_authenticated(&unreachable, peer.public_key()).await,
        Err(error) if error.is_network_error()
    ));
    sender.engine.transport_manager.add("iroh", client.clone());

    let db = Database::create(
        &sender.instance,
        sender.instance.signing_key()?.clone(),
        Doc::new(),
    )
    .await?;
    let tx = db.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(peer.public_key(), AuthKey::active(None, Permission::Read))
        .await?;
    tx.commit().await?;
    let root = db.root_id();
    let enqueue = || {
        sender
            .sync
            .queue
            .enqueue(&peer, root.clone(), root.clone())
            .unwrap()
    };
    let log = RouteLog::default();
    let alternative = if explicit_http {
        sender.engine.transport_manager.add(
            "http",
            Arc::new(Fixture {
                kind: "http",
                log: log.clone(),
                source: handler,
                down: Arc::default(),
            }),
        );
        let http = Address::http("127.0.0.1:1");
        sender.sync.register_peer(peer.public_key(), None).await?;
        sender
            .sync
            .add_peer_address(peer.public_key(), http.clone())
            .await?;

        enqueue();
        let error = flush(&mut sender.engine).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("1 discarded entries, 0 entries scheduled for retry"),
            "{error}"
        );
        assert!(sender.engine.retry_queue.is_empty());
        http
    } else {
        client
            .start_server(Arc::new(SyncHandlerImpl::new(
                sender.instance.clone(),
                sender.sync.sync_tree_root_id().clone(),
            )))
            .await?;
        let request = handshake::request(recipient.instance.id(), Vec::new());
        let response = receiver
            .send_request(
                &Address::iroh(client.get_server_address()?),
                &SyncRequest::Handshake(request),
            )
            .await?;
        assert!(matches!(response, SyncResponse::Handshake(_)));
        let raw = Address::iroh(endpoint_id.to_string());
        let txn = sender.sync.sync_tree.new_transaction().await?;
        assert_eq!(
            PeerManager::new(&txn)
                .get_addresses(peer.public_key(), None)
                .await?,
            std::slice::from_ref(&raw)
        );
        raw
    };

    sender
        .sync
        .add_peer_address(peer.public_key(), unreachable.clone())
        .await?;
    enqueue();
    let error = flush(&mut sender.engine).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("0 discarded entries, 1 entries scheduled for retry"),
        "{error}"
    );
    assert!(sender.engine.retry_queue.contains(&peer, root, root));
    assert!(!recipient.instance.has_entry(root).await);
    {
        let txn = sender.sync.sync_tree.new_transaction().await?;
        let routes = PeerManager::new(&txn)
            .outbound_addresses(peer.public_key())
            .await?;
        assert!(routes.contains(&unreachable));
        assert_eq!(routes.contains(&alternative), explicit_http);
    }

    sender
        .sync
        .add_peer_address(peer.public_key(), live)
        .await?;
    flush(&mut sender.engine).await?;
    assert!(recipient.instance.has_entry(root).await);
    assert!(sender.engine.retry_queue.is_empty());
    assert!(log.take().is_empty(), "protected send used unbound HTTP");
    receiver.stop_server().await?;
    if !explicit_http {
        client.stop_server().await?;
    }
    Ok(())
}

#[tokio::test]
async fn mixed_queue_ticks_deliver_public_writes_and_reuse_settings_folds() -> Result<()> {
    use std::sync::atomic::Ordering;

    use crate::{Snapshot, backend::VerificationStatus, sync::route_preference_tests::Fixture};

    let mut sender = LocalPeer::new().await?;
    let mut healthy = LocalPeer::new().await?;
    let mut refused = LocalPeer::new().await?;
    let public = sender.shared_tree().await?;
    let protected = Database::create(
        &sender.instance,
        sender.instance.signing_key()?.clone(),
        Doc::new(),
    )
    .await?;
    let tx = protected.new_transaction().await?;
    // The peer has Read, but HTTP cannot prove its Instance key.
    tx.get_settings()?
        .set_auth_key(
            &refused.instance.id(),
            AuthKey::active(None, Permission::Read),
        )
        .await?;
    let grant = tx.commit().await?;

    healthy.engine.start_server(None).await?;
    refused.engine.start_server(None).await?;
    sender.follow(&healthy, &[&public]).await?;
    sender.follow(&refused, &[&protected]).await?;
    let dead = PeerId::new(PublicKey::random());
    sender.engine.transport_manager.add(
        "offline",
        Arc::new(Fixture {
            kind: "offline",
            log: Default::default(),
            source: Arc::new(SyncHandlerImpl::new(
                healthy.instance.clone(),
                healthy.sync.sync_tree_root_id().clone(),
            )),
            down: Arc::new(true.into()),
        }),
    );
    sender.sync.register_peer(dead.public_key(), None).await?;
    sender
        .sync
        .add_peer_address(dead.public_key(), Address::new("offline", "unreachable"))
        .await?;

    let queue = &sender.sync.queue;
    let healthy_id = PeerId::new(healthy.instance.id());
    let refused_id = PeerId::new(refused.instance.id());
    let replica = healthy.instance.require_local_engine()?;
    let scans = || sender.engine.settings_cache.scans.load(Ordering::Relaxed);
    let tick = async |public_ids: &[ID], protected_ids: &[ID]| -> Result<()> {
        let last = public_ids.last().unwrap();
        queue
            .enqueue(&dead, last.clone(), public.root_id().clone())
            .unwrap();
        for id in protected_ids {
            queue
                .enqueue(&refused_id, id.clone(), protected.root_id().clone())
                .unwrap();
        }
        for id in public_ids {
            assert!(!healthy.instance.has_entry(id).await);
            queue
                .enqueue(&healthy_id, id.clone(), public.root_id().clone())
                .unwrap();
        }
        sender.engine.process_queue().await;
        assert!(queue.is_empty(), "all three groups get a turn in one tick");
        for id in public_ids {
            assert_eq!(
                replica.get_verification_status(id).await?,
                VerificationStatus::Verified,
                "healthy peer did not receive and verify {id} in this tick"
            );
        }
        for id in protected_ids {
            assert!(!refused.instance.has_entry(id).await, "disclosed {id}");
            assert!(
                !sender
                    .engine
                    .retry_queue
                    .contains(&refused_id, protected.root_id(), id)
            );
        }
        assert_eq!(queue.take_discarded(), protected_ids.len());
        assert_eq!(sender.engine.retry_queue.group_count(), 1);
        assert!(
            sender
                .engine
                .retry_queue
                .contains(&dead, public.root_id(), last)
        );
        Ok(())
    };

    let seed = public.snapshot().await?.tips()[0].clone();
    tick(
        &[public.root_id().clone(), seed],
        &[protected.root_id().clone(), grant],
    )
    .await?;
    let warm = scans();
    assert_eq!(warm, 2, "one cold fold per tree");
    for i in 0..12 {
        tick(
            &[write(&public, &format!("linear {i}")).await?],
            &[write(&protected, &format!("private {i}")).await?],
        )
        .await?;
    }
    assert_eq!(scans(), warm, "linear writes reuse both folds");

    let fork = public.snapshot().await?;
    let mut branches = Vec::new();
    for name in ["left", "right"] {
        let tx = public.new_transaction_at(&fork).await?;
        tx.get_store::<DocStore>("messages")
            .await?
            .set_string("message", name)
            .await?;
        branches.push(tx.commit().await?);
    }
    assert_eq!(public.snapshot().await?, Snapshot::from(branches.clone()));
    tick(&branches, &[write(&protected, "fork tick").await?]).await?;
    assert_eq!(scans() - warm, 1, "multi-tip cut folds once");

    let merge = write(&public, "merge").await?;
    assert_eq!(
        Snapshot::from(public.get_entry(&merge).await?.parents()?),
        Snapshot::from(branches)
    );
    tick(&[merge], &[write(&protected, "merge tick").await?]).await?;
    assert_eq!(scans() - warm, 1, "merge reuses its cached parent cut");

    let tx = public.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(
            &healthy.instance.id(),
            AuthKey::active(None, Permission::Read),
        )
        .await?;
    let change = tx.commit().await?;
    tick(&[change], &[write(&protected, "settings tick").await?]).await?;
    assert_eq!(scans() - warm, 2, "accepted settings change folds once");
    for i in 0..12 {
        tick(
            &[write(&public, &format!("after settings {i}")).await?],
            &[write(&protected, &format!("still private {i}")).await?],
        )
        .await?;
    }
    assert_eq!(scans() - warm, 2, "linear reuse resumes after the change");
    healthy.engine.stop_server(None).await?;
    refused.engine.stop_server(None).await?;
    Ok(())
}

#[tokio::test]
async fn flush_reports_final_network_failure_even_after_retry_was_discarded() -> Result<()> {
    use crate::sync::route_preference_tests::{Fixture, RouteLog};

    let mut sender = LocalPeer::new().await?;
    let dead = LocalPeer::new().await?;
    let tree = sender.shared_tree().await?;
    let peer = PeerId::new(dead.instance.id());
    let root = tree.root_id();
    let log = RouteLog::default();
    sender.engine.transport_manager.add(
        "offline",
        Arc::new(Fixture {
            kind: "offline",
            log: log.clone(),
            source: Arc::new(SyncHandlerImpl::new(
                dead.instance.clone(),
                dead.sync.sync_tree_root_id().clone(),
            )),
            down: Arc::new(true.into()),
        }),
    );
    sender.sync.register_peer(peer.public_key(), None).await?;
    sender
        .sync
        .add_peer_address(peer.public_key(), Address::new("offline", "unreachable"))
        .await?;

    for on_tick in [false, true] {
        assert!(sender.engine.retry_queue.push(
            &peer,
            root,
            PendingId {
                id: root.clone(),
                attempts: MAX_SEND_ATTEMPTS - 1,
                ready_at_ms: if on_tick { 0 } else { u64::MAX },
            },
        ));
        if on_tick {
            sender.engine.process_retry_queue().await;
            assert!(sender.engine.retry_queue.is_empty());
        } else {
            sender
                .sync
                .queue
                .enqueue(&peer, root.clone(), root.clone())
                .unwrap();
        }
        let error = flush(&mut sender.engine).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("1 discarded entries, 0 entries scheduled for retry"),
            "{error}"
        );
        assert_eq!(log.take(), [("offline", "handshake")]);
        assert!(sender.engine.retry_queue.is_empty());
        flush(&mut sender.engine).await?;
        assert!(log.take().is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn flush_sends_cross_snapshot_duplicate_once_and_keeps_distinct_work() -> Result<()> {
    let mut sender = LocalPeer::new().await?;
    let mut recipient = LocalPeer::new().await?;
    let tree = sender.shared_tree().await?;
    let second = write(&tree, "distinct Verified update").await?;
    let handler = Arc::new(PushReceipt {
        inner: SyncHandlerImpl::new(
            recipient.instance.clone(),
            recipient.sync.sync_tree_root_id().clone(),
        ),
        response: std::sync::Mutex::new(SyncResponse::Ack),
        batches: Default::default(),
    });
    recipient
        .engine
        .transport_manager
        .start_server("http", handler.clone())
        .await?;
    sender.follow(&recipient, &[&tree]).await?;
    let peer = PeerId::new(recipient.instance.id());
    let root = tree.root_id();
    sender
        .sync
        .queue
        .enqueue(&peer, second.clone(), root.clone())
        .unwrap();
    sender
        .sync
        .queue
        .enqueue(&peer, root.clone(), root.clone())
        .unwrap();
    assert!(sender.engine.retry_queue.push(
        &peer,
        root,
        PendingId {
            id: root.clone(),
            attempts: 1,
            ready_at_ms: u64::MAX,
        },
    ));
    flush(&mut sender.engine).await?;
    flush(&mut sender.engine).await?;
    assert_eq!(
        *handler.batches.lock().unwrap(),
        [vec![root.clone()], vec![second]]
    );
    recipient.engine.stop_server(None).await?;
    Ok(())
}

#[tokio::test]
async fn periodic_round_settles_chained_and_present_unverified_dependencies() -> Result<()> {
    use crate::{
        auth::{
            DelegatedTreeRef, DelegationStep, KeyHint, PermissionBounds, SigKey, TreeReference,
            crypto::PrivateKey,
        },
        backend::VerificationStatus,
        database::DatabaseKey,
    };
    let mut source = LocalPeer::new().await?;
    let parent = source.shared_tree().await?;
    let leaf_key = PrivateKey::generate();
    let leaf = Database::create(&source.instance, leaf_key.clone(), Doc::new()).await?;
    let middle = Database::create(&source.instance, PrivateKey::generate(), Doc::new()).await?;
    let leaf_step = DelegationStep {
        tree: leaf.root_id().clone(),
        tips: leaf.snapshot().await?.into_tips(),
    };
    let tx = middle.new_transaction().await?;
    tx.get_settings()?
        .add_delegated_tree(DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                max: Permission::Write(0),
                min: None,
            },
            tree: TreeReference {
                root: leaf_step.tree.clone(),
                tips: leaf_step.tips.clone(),
            },
        })
        .await?;
    tx.commit().await?;
    let via_leaf = middle.clone().with_key(DatabaseKey::with_identity(
        leaf_key.clone(),
        SigKey::Delegation {
            path: vec![leaf_step.clone()],
            hint: KeyHint::from_pubkey(&leaf_key.public_key()),
        },
    ));
    let middle_write = write(&via_leaf, "nested").await?;
    let middle_step = DelegationStep {
        tree: middle.root_id().clone(),
        tips: middle.snapshot().await?.into_tips(),
    };
    let tx = parent.new_transaction().await?;
    tx.get_settings()?
        .add_delegated_tree(DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                max: Permission::Write(0),
                min: None,
            },
            tree: TreeReference {
                root: middle_step.tree.clone(),
                tips: middle_step.tips.clone(),
            },
        })
        .await?;
    tx.commit().await?;
    let via_middle = parent.clone().with_key(DatabaseKey::with_identity(
        leaf_key.clone(),
        SigKey::Delegation {
            path: vec![middle_step, leaf_step],
            hint: KeyHint::from_pubkey(&leaf_key.public_key()),
        },
    ));
    let parent_write = write(&via_middle, "parent").await?;
    source.engine.start_server(None).await?;
    for preload in [false, true] {
        let recipient = LocalPeer::new().await?;
        let backend = recipient.instance.require_local_engine()?;
        if preload {
            for tree in [&leaf, &middle] {
                for entry in source
                    .instance
                    .require_local_engine()?
                    .get_tree(tree.root_id())
                    .await?
                {
                    let id = entry.id();
                    backend.put(entry).await?;
                    assert_eq!(
                        backend.get_verification_status(&id).await?,
                        VerificationStatus::Unverified
                    );
                }
            }
        }
        recipient.follow(&source, &[&parent]).await?;
        recipient.engine.periodic_sync_all_peers().await;
        for id in [&middle_write, &parent_write] {
            assert_eq!(
                backend.get_verification_status(id).await?,
                VerificationStatus::Verified,
                "periodic sync must promote dependencies before parents without a viewer retry"
            );
        }
        assert_eq!(
            recipient
                .sync
                .database_dependencies(middle.root_id())
                .await?,
            vec![leaf.root_id().clone()]
        );
    }
    source.engine.stop_server(None).await?;
    Ok(())
}
