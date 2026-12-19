//! Exercise the background round against local engines and real transports,
//! and the automatic event loop against a controllable in-process transport.

use super::schedule::Periods;
use super::*;
use crate::{
    NewAccount,
    account::types::SyncSettings,
    auth::{AuthKey, Permission},
    backend::database::InMemory,
    crdt::Doc,
    store::DocStore,
    sync::{Sync, handler::SyncHandler, transports::http::HttpTransport},
    testing::{SimLoopback, SimNetwork, TestTransport},
};

struct LocalPeer {
    instance: Instance,
    sync: Sync,
    engine: BackgroundSync,
}

impl LocalPeer {
    async fn new() -> Result<Self> {
        // Always local, including when the wider suite selects the service backend.
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let sync = Sync::new(instance.clone()).await?;
        let (_, command_rx) = mpsc::channel(1);
        let mut engine = BackgroundSync {
            round: RoundContext {
                transport_manager: TransportManager::new(),
                instance: instance.downgrade(),
                sync_tree_id: sync.sync_tree_root_id().clone(),
                peer_state: Arc::clone(&sync.peer_state),
            },
            queue: Arc::clone(&sync.queue),
            retry_queue: Vec::new(),
            command_rx,
        };
        engine.round.transport_manager.add(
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

    async fn set_local_settings(&self, tree: &ID, settings: &SyncSettings) -> Result<()> {
        use crate::sync::account_sync_manager::AccountSyncManager;

        let txn = self
            .engine
            .round
            .get_sync_tree()
            .await?
            .new_transaction()
            .await?;
        AccountSyncManager::new(&txn)
            .set_combined_settings(tree, settings)
            .await?;
        txn.commit().await?;
        Ok(())
    }

    async fn follow(&self, source: &Self, trees: &[&Database]) -> Result<()> {
        let address = Address::http(
            source
                .engine
                .round
                .transport_manager
                .get_server_address("http")?,
        );
        self.follow_at(&source.instance.id(), address, trees).await
    }

    async fn follow_at(
        &self,
        peer: &PublicKey,
        address: Address,
        trees: &[&Database],
    ) -> Result<()> {
        self.sync.register_peer(peer, None).await?;
        self.sync.add_peer_address(peer, address).await?;
        for tree in trees {
            self.sync.add_tree_sync(peer, tree.root_id()).await?;
        }
        Ok(())
    }
}

struct StalledPulls {
    peers: HashMap<String, crate::auth::crypto::PrivateKey>,
    started: mpsc::UnboundedSender<(String, oneshot::Receiver<()>)>,
}

#[async_trait::async_trait]
impl SyncTransport for StalledPulls {
    fn transport_type(&self) -> &'static str {
        "stalled-pulls"
    }

    fn can_handle_address(&self, address: &Address) -> bool {
        address.transport_type == self.transport_type()
    }

    async fn send_request(&self, address: &Address, request: &SyncRequest) -> Result<SyncResponse> {
        use crate::{
            auth::crypto::create_challenge_response,
            sync::protocol::{HandshakeResponse, PROTOCOL_VERSION},
        };

        match request {
            SyncRequest::Handshake(request) => {
                let key = &self.peers[&address.address];
                let public_key = key.public_key();
                Ok(SyncResponse::Handshake(HandshakeResponse {
                    device_id: public_key.clone(),
                    public_key,
                    display_name: None,
                    protocol_version: PROTOCOL_VERSION,
                    challenge_response: create_challenge_response(&request.challenge, key),
                    new_challenge: vec![],
                    available_trees: vec![],
                }))
            }
            SyncRequest::SyncTree(_) | SyncRequest::SendEntries(_) => {
                let (_in_flight, dropped) = oneshot::channel();
                self.started
                    .send((address.address.clone(), dropped))
                    .unwrap();
                pending().await
            }
            _ => unreachable!("unexpected request: {request:?}"),
        }
    }

    async fn start_server(&self, _: Arc<dyn crate::sync::handler::SyncHandler>) -> Result<()> {
        unreachable!()
    }

    async fn stop_server(&self) -> Result<()> {
        unreachable!()
    }

    fn is_server_running(&self) -> bool {
        false
    }

    fn get_server_address(&self) -> Result<String> {
        Err(SyncError::ServerNotRunning.into())
    }
}

#[tokio::test(start_paused = true)]
async fn last_instance_owner_cancels_overlapping_periodic_rounds() -> Result<()> {
    use crate::{auth::crypto::PrivateKey, sync::account_sync_manager::AccountSyncManager};
    use tokio::time::timeout;

    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    instance.enable_sync().await?;
    let sync = instance.sync().unwrap();
    let (started, mut starts) = mpsc::unbounded_channel();
    let mut transport = StalledPulls {
        peers: HashMap::new(),
        started,
    };
    let tree = ID::from_bytes("enabled for both peers");
    let txn = sync.sync_tree.new_transaction().await?;
    let manager = PeerManager::new(&txn);
    AccountSyncManager::new(&txn)
        .set_combined_settings(&tree, &SyncSettings::enabled())
        .await?;
    for name in ["a", "b"] {
        let key = PrivateKey::generate();
        let peer = key.public_key();
        manager.register_peer(&peer, None).await?;
        manager
            .add_address(&peer, Address::new(transport.transport_type(), name))
            .await?;
        manager.add_tree_sync(&peer, &tree).await?;
        transport.peers.insert(name.to_owned(), key);
    }
    txn.commit().await?;
    let name = transport.transport_type();
    sync.add_transport(name, Box::new(transport)).await?;

    let (first, mut first_done) = timeout(Duration::from_secs(70), starts.recv())
        .await
        .expect("first startup round must reach its pull")
        .unwrap();
    let (second, mut second_done) = timeout(Duration::from_secs(70), starts.recv())
        .await
        .expect("a stalled pull must not block the second round")
        .unwrap();
    assert_ne!(first, second);
    assert!(matches!(
        first_done.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        second_done.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    // Keep the frontend (and its sender) alive. Shutdown must depend on the
    // last owning Instance, not the last sender or the internal round handles.
    let sender = sync.background_tx.get().unwrap();
    let weak = instance.downgrade();
    let owner = weak.upgrade().unwrap();
    drop(instance);
    let (response, reply) = oneshot::channel();
    sender
        .send(SyncCommand::SendRequest {
            span: tracing::Span::none(),
            address: Address::new(name, "command"),
            request: Box::new(SyncRequest::SendEntries(vec![])),
            response,
        })
        .await
        .unwrap();
    let (command, command_done) = timeout(Duration::from_secs(1), starts.recv())
        .await
        .expect("the remaining owner must keep the engine running")
        .unwrap();
    assert_eq!(command, "command");

    drop(owner);
    assert!(weak.upgrade().is_none());
    timeout(Duration::from_secs(1), async {
        sender.closed().await;
        assert!(first_done.await.is_err());
        assert!(second_done.await.is_err());
        assert!(command_done.await.is_err());
        assert!(reply.await.is_err());
        assert!(
            starts.recv().await.is_none(),
            "transport must be released without more admissions"
        );
    })
    .await
    .expect("shutdown must cancel and release all in-flight work");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn automatic_rounds_use_current_scope_without_waking_unrelated_peers() -> Result<()> {
    use crate::sync::operation_tests::{Trace, operation_id};

    let trace = Trace::default();
    let _capture = trace.capture();
    let transport = SimLoopback::new(SimNetwork::new());
    let (a, b, recipient) = (
        LocalPeer::new().await?,
        LocalPeer::new().await?,
        LocalPeer::new().await?,
    );
    let (a_id, b_id) = (a.instance.id(), b.instance.id());
    let fast = a.shared_tree().await?;
    let shared = a.shared_tree().await?;
    let disabled = a.shared_tree().await?;
    let absent = a.shared_tree().await?;
    let unrelated = b.shared_tree().await?;
    recipient
        .follow_at(
            &a_id,
            transport.serve(&a.sync).await?,
            &[&fast, &shared, &disabled, &absent],
        )
        .await?;
    recipient
        .follow_at(&b_id, transport.serve(&b.sync).await?, &[&unrelated])
        .await?;
    recipient
        .set_local_settings(fast.root_id(), &SyncSettings::enabled().with_interval(5))
        .await?;
    for db in [&shared, &disabled, &unrelated] {
        recipient
            .set_local_settings(db.root_id(), &SyncSettings::enabled().with_interval(3600))
            .await?;
    }
    transport.serve(&recipient.sync).await?;
    // Only the recipient initiates tree exchange; no remote pulls can restore
    // the relationship removed below. Stopping the server leaves outbound on.
    recipient.sync.stop_server().await?;

    tokio::time::sleep(Duration::from_secs(70)).await;
    for db in [&fast, &shared, &disabled, &unrelated] {
        assert!(
            recipient.instance.has_entry(db.root_id()).await,
            "startup is the positive control for every enabled route"
        );
    }
    assert!(!recipient.instance.has_entry(absent.root_id()).await);
    recipient
        .set_local_settings(
            disabled.root_id(),
            &SyncSettings::disabled().with_interval(10),
        )
        .await?;

    trace.clear();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let events = trace.output();
    let peer_rounds = |id: &PublicKey| {
        events
            .lines()
            .filter(|line| {
                line.contains("Starting peer synchronization") && line.contains(&id.to_string())
            })
            .count()
    };
    let requests = |db: &Database| pull_count(&events, db);
    let fast_rounds = peer_rounds(&a_id);
    assert!(
        (9..=16).contains(&fast_rounds),
        "observed {fast_rounds} rounds to the short-interval peer"
    );
    assert_eq!(
        peer_rounds(&b_id),
        0,
        "the fast database must not dial the unrelated peer"
    );
    assert_eq!(
        requests(&disabled),
        0,
        "a disabled database must not ride along with an enabled one"
    );
    // Ignore a round straddling either edge of the observation window.
    let mut coalesced = 0;
    for round in events.lines().filter(|line| {
        line.contains("Starting peer synchronization") && line.contains(&a_id.to_string())
    }) {
        let id = operation_id(round);
        let round: Vec<_> = events
            .lines()
            .filter(|line| line.contains("operation_id=") && operation_id(line) == id)
            .collect();
        if round.iter().any(|line| line.contains("Sync route outcome")) {
            let round = round.join("\n");
            assert_eq!(pull_count(&round, &fast), 1);
            assert_eq!(
                pull_count(&round, &shared),
                1,
                "the slow database belongs to the same round"
            );
            coalesced += 1;
        }
    }
    assert!(coalesced >= 8);
    assert_eq!(
        requests(&absent),
        0,
        "no combined settings is not an opt-in"
    );

    recipient
        .sync
        .remove_tree_sync(&a_id, shared.root_id())
        .await?;
    trace.clear();
    tokio::time::sleep(Duration::from_secs(7)).await;
    let events = trace.output();
    assert!(pull_count(&events, &fast) > 0);
    assert_eq!(
        pull_count(&events, &shared),
        0,
        "registration revoked before the next round"
    );

    // Lengthening the remaining enabled interval may leave one pending fast
    // deadline. After it completes, the disabled 10s database must not wake A.
    recipient
        .set_local_settings(fast.root_id(), &SyncSettings::enabled().with_interval(3600))
        .await?;
    tokio::time::sleep(Duration::from_secs(7)).await;
    trace.clear();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        pull_count(&trace.output(), &fast),
        0,
        "the disabled database cannot drive the peer's cadence"
    );
    Ok(())
}

async fn poll_at(
    engine: &RoundContext,
    schedule: &mut Schedule,
    peer: &PeerId,
    now: Instant,
) -> Result<()> {
    let (addresses, periods) = engine.periodic_plan(peer).await?;
    if let Some(trees) = schedule.admit(peer, periods, now) {
        let mut report = RoundReport::default();
        engine
            .reconcile(peer, Some((addresses, trees)), &mut report)
            .await?;
        assert!(!report.network_failure, "the fixture must reach the peer");
        schedule.finish(peer, now, report);
    }
    Ok(())
}

#[tokio::test]
async fn automatic_refusal_waits_for_normal_deadline_without_holding_up_sibling() -> Result<()> {
    use crate::{auth::KeyStatus, sync::operation_tests::Trace};

    let trace = Trace::default();
    let _capture = trace.capture();
    let mut source = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    let healthy = source.shared_tree().await?;
    let denied = source.shared_tree().await?;
    source.engine.start_server(None).await?;
    let peer = PeerId::from(source.instance.id());
    recipient.follow(&source, &[&healthy, &denied]).await?;
    for (db, seconds) in [(&healthy, 5), (&denied, 40)] {
        recipient
            .set_local_settings(
                db.root_id(),
                &SyncSettings::enabled().with_interval(seconds),
            )
            .await?;
    }
    // Drive the real admission and exchange at exact scheduler instants so
    // executor load cannot move the observation across a round boundary.
    let starts = |events: &str| events.matches("Starting peer synchronization").count();
    let engine = &recipient.engine.round;
    let now = Instant::now();
    let mut schedule = Schedule::new(now, StdRng::seed_from_u64(42));
    engine.refresh_schedule(&mut schedule).await;
    let initial = schedule.wake_at(now, false).unwrap();
    poll_at(engine, &mut schedule, &peer, initial).await?;
    assert!(recipient.instance.has_entry(denied.root_id()).await);
    assert!(recipient.instance.has_entry(healthy.root_id()).await);

    // Revoke the source's read grant after a successful exchange, without
    // changing the recipient's route or local enrollment.
    let tx = denied.new_transaction().await?;
    tx.get_settings()?
        .set_global_auth_key(AuthKey::new(None, Permission::Read, KeyStatus::Revoked))
        .await?;
    let revocation = tx.commit().await?;
    let withheld = write(&denied, "after revocation").await?;
    trace.clear();
    let start = schedule.wake_at(initial, false).unwrap();
    poll_at(engine, &mut schedule, &peer, start).await?;
    let first = trace.output();
    assert_eq!(starts(&first), 1);
    assert_eq!(pull_count(&first, &denied), 1);
    assert!(
        first.lines().any(|line| {
            line.contains(&format!("Failed to sync tree {}", denied.root_id()))
                && line.contains("not authorized to read this database")
        }),
        "expected the revoked database's remote refusal: {first}"
    );
    assert!(!recipient.instance.has_entry(&revocation).await);
    assert!(!recipient.instance.has_entry(&withheld).await);

    trace.clear();
    poll_at(engine, &mut schedule, &peer, start + Duration::from_secs(1)).await?;
    assert_eq!(
        starts(&trace.output()),
        0,
        "refusal must not trigger a retry dial"
    );

    let change = write(&healthy, "still syncing").await?;
    assert!(!recipient.instance.has_entry(&change).await);
    let mut healthy_polls = 0;
    let mut now = start;
    let retried = loop {
        let due = schedule
            .wake_at(now, false)
            .filter(|due| *due <= start + Duration::from_secs(50))
            .expect("refused database must become eligible at its normal deadline");
        assert!(due > now, "each completed poll must advance the schedule");
        trace.clear();
        poll_at(engine, &mut schedule, &peer, due).await?;
        let events = trace.output();
        assert_eq!(starts(&events), 1);
        if pull_count(&events, &denied) != 0 {
            // The normal 40s interval with jitter is 30–50s from completion.
            assert!(
                due >= start + Duration::from_secs(30),
                "no early ride-along"
            );
            assert!(healthy_polls >= 4);
            assert!(recipient.instance.has_entry(&change).await);
            assert!(!recipient.instance.has_entry(&withheld).await);
            break due;
        }
        assert_eq!(pull_count(&events, &healthy), 1);
        healthy_polls += 1;
        now = due;
    };

    // Once the local policy changes too, the pair stops polling altogether
    // even though the route remains registered and the sibling keeps pulling.
    recipient
        .set_local_settings(denied.root_id(), &SyncSettings::disabled())
        .await?;
    assert!(
        recipient
            .sync
            .get_peer_trees(peer.public_key())
            .await?
            .contains(denied.root_id())
    );
    let change = write(&healthy, "after local opt-out").await?;
    trace.clear();
    let after_deadline = retried + Duration::from_secs(51);
    poll_at(engine, &mut schedule, &peer, after_deadline).await?;
    let events = trace.output();
    assert_eq!(starts(&events), 1);
    assert_eq!(pull_count(&events, &healthy), 1);
    assert_eq!(pull_count(&events, &denied), 0);
    assert!(recipient.instance.has_entry(&change).await);
    source.engine.stop_server(None).await
}

#[tokio::test]
async fn interrupted_dependency_transfer_ends_the_walk_and_retries_due_pairs() -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::{
        auth::crypto::PrivateKey, backend::VerificationStatus, sync::protocol::RequestContext,
    };
    use axum::{
        Json, Router,
        body::{Body, Bytes},
        response::{IntoResponse, Response},
        routing::post,
    };

    let source = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    let fast = source.shared_tree().await?;
    let parent = source.shared_tree().await?;
    let sibling = source.shared_tree().await?;
    let key = PrivateKey::generate();
    let dependency = Database::create(&source.instance, key.clone(), Doc::new()).await?;
    let step = add_delegation(&parent, &dependency).await?;
    let pending = write(&delegated_writer(&parent, &key, vec![step]), "needs proof").await?;

    let handler = Arc::new(SyncHandlerImpl::new(
        source.instance.clone(),
        source.sync.sync_tree_root_id().clone(),
    ));
    let interrupt = Arc::new(AtomicBool::new(true));
    let interrupted = Arc::new(AtomicBool::new(false));
    let respond = {
        let interrupt = Arc::clone(&interrupt);
        let interrupted = Arc::clone(&interrupted);
        let parent = parent.root_id().clone();
        let dependency = dependency.root_id().clone();
        move |Json(request): Json<SyncRequest>| {
            let handler = Arc::clone(&handler);
            let interrupt = Arc::clone(&interrupt);
            let interrupted = Arc::clone(&interrupted);
            let parent = parent.clone();
            let dependency = dependency.clone();
            async move {
                let reply = handler
                    .handle_request(&request, &RequestContext::default())
                    .await;
                if interrupt.load(Ordering::Relaxed)
                    && matches!(&request, SyncRequest::SyncTree(pull)
                        if pull.tree_id == dependency
                            && pull.dependency_path.as_slice() == std::slice::from_ref(&parent)
                            && pull.bounds.is_some())
                    && matches!(
                        &reply,
                        SyncResponse::Bootstrap(_) | SyncResponse::Incremental(_)
                    )
                {
                    interrupted.store(true, Ordering::Relaxed);
                    // The server authorized and built the real dependency reply.
                    // Break the HTTP body instead of sending a protocol error.
                    let mut body = serde_json::to_vec(&reply).expect("serialize dependency reply");
                    body.truncate(body.len() / 2);
                    return Response::new(Body::from_stream(futures_util::stream::iter([
                        Ok(Bytes::from(body)),
                        Err(std::io::Error::other("interrupted dependency response")),
                    ])));
                }
                Json(reply).into_response()
            }
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Address::http(listener.local_addr().unwrap().to_string());
    let server = axum::serve(listener, Router::new().route("/api/v0", post(respond)));
    let exercise = async {
        let peer = PeerId::from(source.instance.id());
        recipient
            .follow_at(peer.public_key(), address, &[&fast, &parent, &sibling])
            .await?;
        for (db, seconds) in [(&fast, 5), (&parent, 40), (&sibling, 40)] {
            recipient
                .set_local_settings(
                    db.root_id(),
                    &SyncSettings::enabled().with_interval(seconds),
                )
                .await?;
        }
        let engine = &recipient.engine.round;
        let now = Instant::now();
        let mut schedule = Schedule::new(now, StdRng::seed_from_u64(42));
        engine.refresh_schedule(&mut schedule).await;
        let start = schedule.wake_at(now, false).unwrap();
        let (addresses, periods) = engine.periodic_plan(&peer).await?;
        let mut trees = schedule
            .admit(&peer, periods, start)
            .expect("first poll due");
        // The scheduler does not promise a walk order. Put the interruption
        // between a successful pull and one that must not be attempted.
        let order = [fast.root_id(), parent.root_id(), sibling.root_id()];
        trees
            .pulls
            .sort_by_key(|tree| order.iter().position(|id| *id == tree).unwrap());
        assert_eq!(trees.pulls.iter().collect::<Vec<_>>(), order);
        let mut report = RoundReport::default();
        engine
            .reconcile(&peer, Some((addresses, trees)), &mut report)
            .await?;
        assert!(
            interrupted.load(Ordering::Relaxed),
            "the bounded pull must reach the server"
        );
        assert!(
            report.network_failure,
            "a dropped dependency reply must interrupt the round"
        );
        assert!(report.reached_peer);
        assert_eq!(
            report.trees.len(),
            2,
            "no attempts after the interrupted pull"
        );
        assert_eq!(&report.trees[0].tree, fast.root_id());
        assert!(report.trees[0].success_ms.is_some());
        assert_eq!(&report.trees[1].tree, parent.root_id());
        assert!(!report.trees[1].poll_completed);
        let backend = recipient.instance.require_local_engine()?;
        assert_eq!(
            backend.get_verification_status(&pending).await?,
            VerificationStatus::Unverified
        );
        for db in [&dependency, &sibling] {
            assert!(!recipient.instance.has_entry(db.root_id()).await);
        }
        schedule.finish(&peer, start, report);

        // The 5s pair sets the first backoff to 10s with jitter. Remove it
        // and the newly enrolled dependency so only the unfinished 40s pairs
        // can drive the retry, which must fetch the proof through the parent.
        for db in [&fast, &dependency] {
            recipient
                .sync
                .remove_tree_sync(peer.public_key(), db.root_id())
                .await?;
        }
        let (_, periods) = engine.periodic_plan(&peer).await?;
        assert_eq!(periods.len(), 2);
        assert!(
            schedule
                .admit(&peer, periods, start + Duration::from_secs(1))
                .is_none()
        );
        let retry = schedule
            .wake_at(start, false)
            .expect("unfinished pairs remain scheduled");
        assert!(
            (Duration::from_millis(7500)..=Duration::from_millis(12500)).contains(&(retry - start))
        );
        interrupt.store(false, Ordering::Relaxed);
        poll_at(engine, &mut schedule, &peer, retry).await?;
        assert_eq!(
            backend.get_verification_status(&pending).await?,
            VerificationStatus::Verified
        );
        assert!(recipient.instance.has_entry(sibling.root_id()).await);
        Ok(())
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(15), exercise) => {
            result.expect("periodic rounds did not finish")
        }
        result = server => panic!("fixture server stopped: {result:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn malformed_settings_at_startup_exclude_only_the_bad_tree() -> Result<()> {
    use crate::sync::{account_sync_manager::DATABASE_USERS_SUBTREE, operation_tests::Trace};

    let trace = Trace::default();
    let _capture = trace.capture();
    let transport = SimLoopback::new(SimNetwork::new());
    let source = LocalPeer::new().await?;
    let recipient = LocalPeer::new().await?;
    let healthy = source.shared_tree().await?;
    let malformed = source.shared_tree().await?;
    let peer = source.instance.id();
    recipient
        .follow_at(
            &peer,
            transport.serve(&source.sync).await?,
            &[&healthy, &malformed],
        )
        .await?;
    recipient
        .set_local_settings(healthy.root_id(), &SyncSettings::enabled().with_interval(5))
        .await?;
    let txn = recipient
        .engine
        .round
        .get_sync_tree()
        .await?
        .new_transaction()
        .await?;
    txn.get_store::<DocStore>(DATABASE_USERS_SUBTREE)
        .await?
        .set_path(
            crate::crdt::doc::path!(malformed.root_id().to_string(), "combined_settings"),
            "{not json",
        )
        .await?;
    txn.commit().await?;

    // Both rows exist before starting the recipient's engine. They also share
    // a peer, so revalidating live settings must still let the good tree poll.
    trace.clear();
    transport.serve(&recipient.sync).await?;
    assert!(
        trace.output().lines().any(|line| line
            .contains("Ignoring malformed automatic sync policy")
            && line.contains(&malformed.root_id().to_string())),
        "the initial snapshot must report the bad row"
    );
    recipient.sync.stop_server().await?;
    tokio::time::sleep(Duration::from_secs(70)).await;
    let events = trace.output();
    assert!(recipient.instance.has_entry(healthy.root_id()).await);
    assert!(
        pull_count(&events, &healthy) >= 2,
        "healthy tree must keep polling"
    );
    assert!(!recipient.instance.has_entry(malformed.root_id()).await);
    assert_eq!(pull_count(&events, &malformed), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cold_enrollment_pulls_before_enabling_tracking() -> Result<()> {
    use crate::sync::{SyncPeerInfo, operation_tests::Trace};

    let trace = Trace::default();
    let _capture = trace.capture();
    let transport = SimLoopback::new(SimNetwork::new());
    let source = LocalPeer::new().await?;
    let public_db = source.shared_tree().await?;
    let address = transport.serve(&source.sync).await?;
    let (recipient, mut account) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("reader"),
    )
    .await?;
    recipient.enable_sync().await?;
    let sync = recipient.sync().unwrap();
    transport.serve(&sync).await?;
    sync.stop_server().await?;
    let tree_id = public_db.root_id().clone();
    let peer_pubkey = source.instance.id();

    let handle = sync
        .register_sync_peer(SyncPeerInfo {
            peer_pubkey,
            tree_id,
            addresses: vec![address],
            auth: None,
            display_name: None,
        })
        .await?;
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert!(!handle.status().await?.has_local_data);
    assert_eq!(
        pull_count(&trace.output(), &public_db),
        0,
        "registration is not enrollment"
    );

    sync.sync_tree_with_peer(handle.peer_pubkey(), handle.tree_id())
        .await?;
    assert!(
        handle.status().await?.has_local_data,
        "the foreground pull bootstrapped the tree"
    );
    account
        .track_database(
            handle.tree_id().clone(),
            &account.get_default_key()?,
            SyncSettings::enabled().with_interval(5),
        )
        .await?;

    trace.clear();
    let entry = write(&public_db, "pulled after enrollment").await?;
    assert!(!recipient.has_entry(&entry).await);
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert!(recipient.has_entry(&entry).await);
    assert!(pull_count(&trace.output(), &public_db) > 0);
    Ok(())
}

fn pull_count(events: &str, db: &Database) -> usize {
    let id = db.root_id().to_string();
    events
        .lines()
        .filter(|line| line.contains("Sending sync tree request") && line.contains(&id))
        .count()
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
async fn explicit_engine_round_walks_registered_trees_and_stamps_liveness() -> Result<()> {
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

    recipient
        .engine
        .round
        .sync_with_peer(&PeerId::from(&peer))
        .await?;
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
    recipient
        .engine
        .round
        .sync_with_peer(&PeerId::from(&peer))
        .await?;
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
async fn automatic_round_distinguishes_route_failure_from_success() -> Result<()> {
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
    for tree in [&dead_tree, &healthy_tree] {
        recipient
            .set_local_settings(tree.root_id(), &SyncSettings::enabled())
            .await?;
    }
    dead.engine.stop_server(None).await?;

    assert!(!recipient.instance.has_entry(&dead_entry).await);
    assert!(!recipient.instance.has_entry(&healthy_entry).await);
    let engine = &recipient.engine.round;
    let run = |peer: PeerId| async move {
        let mut report = RoundReport::default();
        let plan = engine.periodic_plan(&peer).await?;
        assert_eq!(plan.1.len(), 1);
        let (addresses, periods) = plan;
        let result = engine
            .reconcile(
                &peer,
                Some((
                    addresses,
                    schedule::RoundTrees {
                        pulls: periods.into_keys().collect(),
                        cooling: Default::default(),
                    },
                )),
                &mut report,
            )
            .await;
        Ok::<_, Error>((result, report))
    };
    let (dead_round, healthy_round) = tokio::join!(
        run(PeerId::from(dead.instance.id())),
        run(PeerId::from(healthy.instance.id()))
    );
    let (result, dead_report) = dead_round?;
    assert!(result.is_err());
    assert!(dead_report.network_failure);
    let (result, healthy_report) = healthy_round?;
    result?;
    assert!(healthy_report.reached_peer);
    assert!(!healthy_report.network_failure);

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
        .round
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
    recipient
        .engine
        .round
        .sync_with_peer(&PeerId::from(peer))
        .await?;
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
        recipient.engine.round.transport_manager.add(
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

    recipient
        .set_local_settings(tree.root_id(), &SyncSettings::enabled())
        .await?;
    let engine = &recipient.engine.round;
    let now = Instant::now();
    let mut schedule = Schedule::new(now, StdRng::seed_from_u64(42));
    engine.refresh_schedule(&mut schedule).await;
    let poll = async |schedule: &mut Schedule| -> Result<bool> {
        let due = schedule
            .wake_at(now, false)
            .expect("tree poll is scheduled");
        let (addresses, periods) = engine.periodic_plan(&peer).await?;
        let trees = schedule.admit(&peer, periods, due).expect("tree is due");
        let mut report = RoundReport::default();
        let result = engine
            .reconcile(&peer, Some((addresses, trees)), &mut report)
            .await;
        assert_eq!(report.network_failure, result.is_err());
        schedule.finish(&peer, due, report);
        Ok(result.is_ok())
    };

    assert!(poll(&mut schedule).await?);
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
    assert!(!poll(&mut schedule).await?);
    assert!(!recipient.instance.has_entry(&next).await);
    assert_eq!(log.take(), [("iroh", "handshake")]);
    assert!(recipient.engine.send_to_peer(&peer, vec![]).await.is_err());
    assert_eq!(log.take(), [("iroh", "handshake")]);

    recipient
        .sync
        .add_peer_address(peer.public_key(), http)
        .await?;
    assert!(poll(&mut schedule).await?);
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
    recipient.engine.round.transport_manager.add(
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
    let due = schedule.wake_at(now, false).expect("next scheduled pull");
    let err = poll_at(&recipient.engine.round, &mut schedule, &peer, due)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Sync(e) if matches!(*e, SyncError::HandshakeFailed(_))));
    assert_eq!(log.take(), [("iroh", "handshake")]);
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
    requests: Arc<std::sync::Mutex<Vec<SyncTreeRequest>>>,
}

#[async_trait::async_trait]
impl crate::sync::handler::SyncHandler for RecordVerifiedPull {
    async fn handle_request(
        &self,
        request: &SyncRequest,
        context: &crate::sync::protocol::RequestContext,
    ) -> SyncResponse {
        if let SyncRequest::SyncTree(request) = request {
            self.requests.lock().unwrap().push(request.clone());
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
async fn verified_sync_round_advertises_and_transfers_only_verified_state() -> Result<()> {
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
    let requests = Arc::new(std::sync::Mutex::new(Vec::<SyncTreeRequest>::new()));
    let tips = || {
        requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.our_tips.clone())
            .collect::<Vec<_>>()
    };
    source
        .engine
        .round
        .transport_manager
        .start_server(
            "http",
            Arc::new(RecordVerifiedPull {
                inner: SyncHandlerImpl::new(
                    source.instance.clone(),
                    source.sync.sync_tree_root_id().clone(),
                ),
                requests: Arc::clone(&requests),
            }),
        )
        .await?;
    recipient.follow(&source, &[&tree]).await?;
    // Orphan raw tips must not turn a bootstrap request into an incremental one.
    let recipient_engine = recipient.instance.require_local_engine()?;
    let local_pending = withheld(tree.root_id(), b"recipient pending");
    recipient_engine.put(local_pending.clone()).await?;
    recipient
        .engine
        .round
        .sync_with_peer(&PeerId::from(source.instance.id()))
        .await?;
    assert_eq!(tips(), vec![crate::Snapshot::EMPTY]);
    assert!(recipient.instance.has_entry(tree.root_id()).await);
    assert!(!recipient.instance.has_entry(&unverified.id()).await);
    assert!(!recipient.instance.has_entry(&failed.id()).await);
    let before = recipient_engine.verified_snapshot(tree.root_id()).await?;
    let next = write(&tree, "next Verified update").await?;
    recipient
        .engine
        .round
        .sync_with_peer(&PeerId::from(source.instance.id()))
        .await?;
    assert_eq!(tips(), vec![crate::Snapshot::EMPTY, before]);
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
async fn periodic_dependency_policy_merges_parents_and_revalidates_direct_override() -> Result<()> {
    let recipient = LocalPeer::new().await?;
    let engine = &recipient.engine.round;
    let peer = PeerId::from(crate::auth::crypto::PrivateKey::generate().public_key());
    let parent_a = ID::from_bytes("parent-a");
    let parent_b = ID::from_bytes("parent-b");
    let dependency = ID::from_bytes("dependency");

    // Only the dependency is registered. A cycle must not hide the second
    // parent's policy or require the two parents to share this peer.
    let txn = engine.get_sync_tree().await?.new_transaction().await?;
    let peers = PeerManager::new(&txn);
    peers.add_dependency(&parent_a, &dependency).await?;
    peers.add_dependency(&parent_b, &dependency).await?;
    peers.add_dependency(&dependency, &parent_a).await?;
    peers.register_peer(peer.public_key(), None).await?;
    peers.add_tree_sync(peer.public_key(), &dependency).await?;
    txn.commit().await?;
    recipient
        .set_local_settings(&parent_a, &SyncSettings::enabled().with_interval(300))
        .await?;
    recipient
        .set_local_settings(&parent_b, &SyncSettings::enabled().with_interval(17))
        .await?;

    let now = Instant::now();
    let mut schedule = Schedule::new(now, StdRng::seed_from_u64(42));
    engine.refresh_schedule(&mut schedule).await;
    let due = schedule
        .wake_at(now, false)
        .expect("inherited poll scheduled");
    assert_eq!(schedule.due_peer(due), Some(&peer));
    assert_eq!(
        engine.periodic_plan(&peer).await?.1,
        Periods::from([(dependency.clone(), 17)])
    );

    // Corrupt the direct row after the refresh, before admission. It is not
    // absence, and an inherited enabled policy must not resurrect the dial.
    recipient
        .set_local_settings(&dependency, &SyncSettings::enabled().with_interval(120))
        .await?;
    assert_eq!(
        engine.periodic_plan(&peer).await?.1,
        Periods::from([(dependency.clone(), 120)])
    );
    let txn = engine.get_sync_tree().await?.new_transaction().await?;
    txn.get_store::<DocStore>(crate::sync::account_sync_manager::DATABASE_USERS_SUBTREE)
        .await?
        .set_path(
            crate::crdt::doc::path!(dependency.to_string(), "combined_settings"),
            false,
        )
        .await?;
    txn.commit().await?;
    let (_, malformed) = engine.periodic_plan(&peer).await?;
    assert!(malformed.is_empty());
    assert!(schedule.admit(&peer, malformed, due).is_none());
    Ok(())
}

async fn add_delegation(
    parent: &Database,
    child: &Database,
) -> Result<crate::auth::DelegationStep> {
    use crate::auth::{DelegatedTreeRef, DelegationStep, PermissionBounds, TreeReference};

    let step = DelegationStep {
        tree: child.root_id().clone(),
        tips: child.snapshot().await?.into_tips(),
    };
    let tx = parent.new_transaction().await?;
    tx.get_settings()?
        .add_delegated_tree(DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                max: Permission::Write(0),
                min: None,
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

fn delegated_writer(
    db: &Database,
    key: &crate::auth::crypto::PrivateKey,
    path: Vec<crate::auth::DelegationStep>,
) -> Database {
    use crate::{
        auth::{KeyHint, SigKey},
        database::DatabaseKey,
    };

    db.clone().with_key(DatabaseKey::with_identity(
        key.clone(),
        SigKey::Delegation {
            path,
            hint: KeyHint::from_pubkey(&key.public_key()),
        },
    ))
}

#[tokio::test]
async fn periodic_round_settles_chained_and_present_unverified_dependencies() -> Result<()> {
    use crate::{auth::crypto::PrivateKey, backend::VerificationStatus};

    let mut source = LocalPeer::new().await?;
    let parent = source.shared_tree().await?;
    let leaf_key = PrivateKey::generate();
    let leaf = Database::create(&source.instance, leaf_key.clone(), Doc::new()).await?;
    let middle = Database::create(&source.instance, PrivateKey::generate(), Doc::new()).await?;
    let tx = leaf.new_transaction().await?;
    tx.get_settings()?
        .set_global_auth_key(AuthKey::active(None, Permission::Read))
        .await?;
    tx.commit().await?;
    let leaf_step = add_delegation(&middle, &leaf).await?;
    let via_leaf = delegated_writer(&middle, &leaf_key, vec![leaf_step.clone()]);
    let middle_write = write(&via_leaf, "nested").await?;
    let middle_step = add_delegation(&parent, &middle).await?;
    let via_middle = delegated_writer(&parent, &leaf_key, vec![middle_step, leaf_step]);
    let parent_write = write(&via_middle, "parent").await?;
    let parent_tips = parent.snapshot().await?;
    // Serving a standalone leaf poll requires local policy in addition to
    // read authorization. Only the recipient relies on inherited policy.
    source
        .set_local_settings(leaf.root_id(), &SyncSettings::enabled())
        .await?;
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    source
        .engine
        .round
        .transport_manager
        .start_server(
            "http",
            Arc::new(RecordVerifiedPull {
                inner: SyncHandlerImpl::new(
                    source.instance.clone(),
                    source.sync.sync_tree_root_id().clone(),
                ),
                requests: requests.clone(),
            }),
        )
        .await?;
    let peer = PeerId::from(source.instance.id());
    let historical = leaf.snapshot().await?;
    let later = write(&leaf, "outside parent proof").await?;
    for refused in [false, true] {
        let recipient = LocalPeer::new().await?;
        recipient.follow(&source, &[&parent, &leaf]).await?;
        let engine = &recipient.engine.round;
        let mut now = Instant::now();
        let mut schedule = Schedule::new(now, StdRng::seed_from_u64(42));
        recipient
            .set_local_settings(middle.root_id(), &SyncSettings::disabled())
            .await?;
        if refused {
            // Refuse an unbounded poll before enabling the parent. The remote
            // would still authorize bounded proof through that parent.
            source
                .set_local_settings(leaf.root_id(), &SyncSettings::disabled())
                .await?;
            recipient
                .set_local_settings(leaf.root_id(), &SyncSettings::enabled())
                .await?;
            engine.refresh_schedule(&mut schedule).await;
            now = schedule.wake_at(now, false).unwrap();
            requests.lock().unwrap().clear();
            poll_at(engine, &mut schedule, &peer, now).await?;
            assert_eq!(requests.lock().unwrap().len(), 1);
            assert!(!recipient.instance.has_entry(leaf.root_id()).await);
            source
                .set_local_settings(leaf.root_id(), &SyncSettings::enabled())
                .await?;
        } else {
            recipient
                .set_local_settings(leaf.root_id(), &SyncSettings::disabled())
                .await?;
        }
        recipient
            .set_local_settings(parent.root_id(), &SyncSettings::enabled())
            .await?;
        engine.refresh_schedule(&mut schedule).await;
        now = schedule.wake_at(now, false).unwrap();
        requests.lock().unwrap().clear();
        poll_at(engine, &mut schedule, &peer, now).await?;
        let seen = requests.lock().unwrap().clone();
        assert!(seen.iter().any(|r| &r.tree_id == parent.root_id()));
        let proofs: Vec<_> = seen
            .iter()
            .filter(|r| &r.tree_id == leaf.root_id())
            .collect();
        if refused {
            assert!(proofs.is_empty(), "cooldown also blocks indirect requests");
        } else {
            assert!(!proofs.is_empty());
            for proof in proofs {
                let bounds = proof.bounds.as_ref().expect("historical proof only");
                assert_eq!(proof.dependency_path.first(), Some(parent.root_id()));
                assert_eq!(bounds.path_snapshots.len(), proof.dependency_path.len());
                assert_eq!(bounds.snapshot, historical);
            }
            assert_eq!(
                recipient
                    .instance
                    .require_local_engine()?
                    .get_verification_status(&parent_write)
                    .await?,
                VerificationStatus::Verified
            );
            let (_, periods) = engine.periodic_plan(&peer).await?;
            assert_eq!(
                periods.into_keys().collect::<Vec<_>>(),
                vec![parent.root_id().clone()]
            );
        }
        assert!(!recipient.instance.has_entry(&later).await);
        assert!(
            !recipient
                .sync
                .get_peer_trees(peer.public_key())
                .await?
                .contains(middle.root_id()),
            "bounded proof must not enroll the disabled intermediate database"
        );
    }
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
        recipient
            .set_local_settings(parent.root_id(), &SyncSettings::enabled())
            .await?;
        let engine = &recipient.engine.round;
        let now = Instant::now();
        let mut schedule = Schedule::new(now, StdRng::seed_from_u64(42));
        engine.refresh_schedule(&mut schedule).await;
        let due = schedule
            .wake_at(now, false)
            .expect("parent poll is scheduled");
        poll_at(
            engine,
            &mut schedule,
            &PeerId::from(source.instance.id()),
            due,
        )
        .await?;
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

        // Historical acquisition alone does not pull new leaf tips. No parent
        // change points to this update, and the recipient tracks only the parent.
        let leaf_update =
            write(&leaf, &format!("dependency-only update, preload={preload}")).await?;
        assert_eq!(parent.snapshot().await?, parent_tips);
        assert!(!recipient.instance.has_entry(&leaf_update).await);
        engine.refresh_schedule(&mut schedule).await;
        let next = schedule.wake_at(due, false).expect("next poll");
        assert!(
            next <= due + Duration::from_secs(1),
            "newly enrolled dependency must be due before its parent"
        );
        poll_at(
            engine,
            &mut schedule,
            &PeerId::from(source.instance.id()),
            next,
        )
        .await?;
        assert!(
            recipient.instance.has_entry(&leaf_update).await,
            "the scheduled pull must recover the new dependency entry (preload={preload})"
        );
        assert_eq!(
            backend.get_verification_status(&leaf_update).await?,
            VerificationStatus::Verified
        );
    }
    source.engine.stop_server(None).await?;
    Ok(())
}
