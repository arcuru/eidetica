//! Exercise the private periodic round against local engines and real HTTP
//! transports. Round tests drive rounds directly; timer tests run the event
//! loop with paused Tokio time.

use super::*;
use crate::{
    AccountSession, NewAccount,
    account::types::SyncSettings,
    auth::{AuthKey, Permission},
    backend::{BackendImpl, database::InMemory},
    crdt::Doc,
    sync::{Sync, operation_tests::Trace, transports::http::HttpTransport},
};

struct LocalPeer {
    instance: Instance,
    sync: Sync,
    engine: BackgroundSync,
}

impl LocalPeer {
    async fn new() -> Result<Self> {
        Self::with_backend(InMemory::new()).await
    }

    async fn with_backend(backend: InMemory) -> Result<Self> {
        // Always local, including when the wider suite selects the service backend.
        let (instance, _) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        let sync = Sync::new(instance.clone()).await?;
        let (_, command_rx) = mpsc::channel(1);
        let mut engine = BackgroundSync {
            transport_manager: TransportManager::new(),
            instance: instance.downgrade(),
            sync_tree_id: sync.sync_tree_root_id().clone(),
            queue: Arc::clone(&sync.queue),
            peer_state: Arc::clone(&sync.peer_state),
            retry_queue: Vec::new(),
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

async fn start_timer(
    mut engine: BackgroundSync,
    sync: &Sync,
) -> Result<tokio::task::JoinHandle<()>> {
    // A registered peer with no trees makes each round observable without
    // network I/O or an on-commit send.
    let peer = crate::auth::crypto::PrivateKey::generate().public_key();
    sync.register_peer(&peer, None).await?;
    tokio::time::pause();
    let (commands, rx) = mpsc::channel(1);
    engine.command_rx = rx;
    let task = tokio::spawn(engine.run());
    let (response, ready) = oneshot::channel();
    commands
        .send(SyncCommand::GetAllServerAddresses { response })
        .await
        .expect("engine receives commands");
    ready.await.expect("engine started its timers")?;
    Ok(task)
}

async fn expect_rounds(trace: &Trace, seconds: u64, count: usize) {
    // Sleep with paused time so the event loop processes intervening timer
    // deadlines in order, not all at once as with a single large advance.
    tokio::time::sleep(Duration::from_secs(seconds)).await;
    let output = trace.output();
    assert_eq!(
        output.matches("Starting peer synchronization").count(),
        count,
        "unexpected periodic rounds after {seconds}s: {output}"
    );
    trace.clear();
}

#[tokio::test(flavor = "current_thread")]
async fn periodic_timer_returns_to_default_after_last_interval_is_removed() -> Result<()> {
    let LocalPeer {
        instance,
        sync,
        engine,
    } = LocalPeer::new().await?;
    let mut owner = instance.login_account("owner", "").await?;
    let key = owner.get_default_key()?;
    let target = owner.create_database(Doc::new(), &key).await?;
    owner
        .track_database(
            target.root_id(),
            &key,
            SyncSettings::enabled().with_interval(90),
        )
        .await?;
    sync.sync_account(owner.login_id(), owner.account().id())
        .await?;

    let trace = Trace::default();
    let _guard = trace.capture();
    let task = start_timer(engine, &sync).await?;
    expect_rounds(&trace, 91, 1).await;

    owner.untrack_database(target.root_id()).await?;
    sync.sync_account(owner.login_id(), owner.account().id())
        .await?;
    // Settings refresh at t=120. The new timer must skip its initial tick
    // and wait the entire default period, rather than keep firing every 90s.
    expect_rounds(&trace, 328, 0).await; // t=419
    expect_rounds(&trace, 2, 1).await; // t=421
    task.abort();
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn periodic_timer_revalidates_disabled_managed_interval_and_recovers() -> Result<()> {
    let backend = InMemory::new();
    backend.activate_managed_local_account_state().await?;
    let LocalPeer {
        instance,
        sync,
        engine,
    } = LocalPeer::with_backend(backend).await?;
    let mut owner = instance.login_account("owner", "").await?;
    let key = owner.get_default_key()?;
    let target = owner.create_database(Doc::new(), &key).await?;
    let disabled = SyncSettings::disabled().with_interval(90);
    owner
        .track_database(target.root_id(), &key, disabled.clone())
        .await?;
    sync.sync_account(owner.login_id(), owner.account().id())
        .await?;
    let account = owner.account().database();
    let device = instance.id();

    let trace = Trace::default();
    let _guard = trace.capture();
    let task = start_timer(engine, &sync).await?;
    let old_projection = sync.sync_tree.snapshot().await?;
    expect_rounds(&trace, 91, 1).await;

    let tx = account.new_transaction().await?;
    let settings = tx.get_settings()?;
    let grant = settings.get_auth_key(&device).await?;
    settings.revoke_auth_key(&device).await?;
    tx.commit().await?;
    // Leave the disabled row (and its cached interval) untouched, so the
    // settings refresh must reject the stale interval on current Read alone.
    assert!(
        crate::account::local_db::device_preference(&instance, account.root_id(), target.root_id())
            .await
            .is_err()
    );
    expect_rounds(&trace, 328, 0).await; // t=419
    expect_rounds(&trace, 2, 1).await; // t=421

    let tx = account.new_transaction().await?;
    tx.get_settings()?.set_auth_key(&device, grant).await?;
    tx.commit().await?;
    assert_eq!(
        crate::account::local_db::device_preference(&instance, account.root_id(), target.root_id())
            .await?,
        disabled
    );
    // Recovery also needs no reconciliation. Refresh at t=480 should reset
    // the timer to 90s, well before the default timer would fire again.
    expect_rounds(&trace, 148, 0).await; // t=569
    expect_rounds(&trace, 2, 1).await; // t=571
    assert_eq!(sync.sync_tree.snapshot().await?, old_projection);
    task.abort();
    Ok(())
}

async fn persist_legacy_zero(
    instance: &Instance,
    owner: &AccountSession,
    target: &ID,
) -> Result<()> {
    // Write a legacy row directly, without going through preference admission.
    let signer = owner.acting_as(&owner.get_default_key()?, None)?;
    let db = local_db::open_existing(instance, &signer).await?.unwrap();
    let cut = db.local_account_snapshot().await?;
    let before = local_db::WorkingSet::read_at(&db, &cut).await?;
    let mut next = before.clone();
    let row = next.databases.get_mut(&target.to_string()).unwrap();
    assert!(!row.sync_settings.sync_enabled);
    row.sync_settings.interval_seconds = Some(0);
    next.write_changes(&db, &cut, &before).await?;
    assert_eq!(
        local_db::device_preference(instance, owner.account().id(), target).await?,
        SyncSettings::disabled().with_interval(0)
    );
    Ok(())
}

async fn managed_timer_with_zero_cadence(zero_at_startup: bool) -> Result<()> {
    let backend = InMemory::new();
    backend.activate_managed_local_account_state().await?;
    let LocalPeer {
        instance,
        sync,
        engine,
    } = LocalPeer::with_backend(backend).await?;
    let mut owner = instance.login_account("owner", "").await?;
    owner
        .admin()
        .await?
        .create_account(NewAccount::passwordless("second"))
        .await?;
    let mut second = instance.login_account("second", "").await?;
    let key = owner.get_default_key()?;
    let other_key = second.get_default_key()?;
    let target = owner.create_database(Doc::new(), &key).await?;
    let tx = target.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&other_key, AuthKey::active(None, Permission::Read))
        .await?;
    tx.commit().await?;
    let target = target.root_id();
    owner
        .track_database(target, &key, SyncSettings::disabled().with_interval(45))
        .await?;
    second
        .track_database(
            target,
            &other_key,
            SyncSettings::disabled().with_interval(90),
        )
        .await?;
    sync.sync_account(owner.login_id(), owner.account().id())
        .await?;
    sync.sync_account(second.login_id(), second.account().id())
        .await?;
    if zero_at_startup {
        persist_legacy_zero(&instance, &owner, target).await?;
    }

    let trace = Trace::default();
    let _guard = trace.capture();
    let task = start_timer(engine, &sync).await?;
    let first_positive_tick = if zero_at_startup {
        90
    } else {
        expect_rounds(&trace, 46, 1).await;
        persist_legacy_zero(&instance, &owner, target).await?;
        // At t=60 the settings check must re-arm for the other Account's 90s.
        104
    };
    expect_rounds(&trace, first_positive_tick - 1, 0).await;
    expect_rounds(&trace, 2, 1).await;

    // With both contributions now invalid, the next settings check must
    // re-arm for 300s. Neither the 45s nor 90s cached cadence may survive.
    persist_legacy_zero(&instance, &second, target).await?;
    expect_rounds(&trace, 328, 0).await;
    expect_rounds(&trace, 2, 1).await;
    task.abort();
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn periodic_timer_starts_with_persisted_zero_cadence() -> Result<()> {
    managed_timer_with_zero_cadence(true).await
}

#[tokio::test(flavor = "current_thread")]
async fn periodic_timer_reschedules_with_persisted_zero_cadence() -> Result<()> {
    managed_timer_with_zero_cadence(false).await
}

#[tokio::test(flavor = "current_thread")]
async fn periodic_timer_ignores_persisted_native_zero_projection() -> Result<()> {
    let LocalPeer {
        instance: _instance,
        sync,
        engine,
    } = LocalPeer::new().await?;
    let tx = sync.sync_tree.new_transaction().await?;
    AccountSyncManager::new(&tx)
        .set_combined_settings(
            &ID::from_bytes("legacy-target"),
            &SyncSettings::disabled().with_interval(0),
        )
        .await?;
    tx.commit().await?;

    let trace = Trace::default();
    let _guard = trace.capture();
    let task = start_timer(engine, &sync).await?;
    expect_rounds(&trace, 299, 0).await;
    expect_rounds(&trace, 2, 1).await;
    task.abort();
    Ok(())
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
async fn verified_sync_queue_and_retry_reject_nonverified_payloads_at_actual_send() -> Result<()> {
    use crate::backend::VerificationStatus;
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
        .enqueue(&peer, pending.id(), tree.root_id().clone());
    assert_eq!(sender.engine.process_queue().await, 1);
    assert_eq!(sender.engine.retry_queue.len(), 1);
    assert!(!recipient.instance.has_entry(&pending.id()).await);
    engine
        .update_verification_status(&pending.id(), VerificationStatus::Failed)
        .await?;
    assert_eq!(sender.engine.flush_retry_queue().await, 1);
    assert!(!recipient.instance.has_entry(&pending.id()).await);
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
