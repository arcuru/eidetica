use std::{
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context as TaskContext, Poll},
};

use futures_util::{FutureExt, StreamExt};
use http_body::{Body, Frame};
use prost::Message;
use tokio::sync::mpsc;
use tonic::{Code, codec::Codec, codegen::Bytes};
use tonic_prost::ProstCodec;

use super::{
    super::tests::{key, query, store_query},
    reads_server::Reads,
    *,
};
use crate::{
    Database, DatabaseKey, ID, NewAccount, PrivateKey, Snapshot,
    auth::{
        AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey,
        TreeReference, crypto::generate_keypair,
    },
    backend::database::InMemory,
    constants::SETTINGS,
    crdt::{Doc, traits::Codec as _},
    service::read_v1::table_body::Budget as TableBudget,
    store::Table,
};

// Closing the sender supplies request EOF independently of response polling.
type InputFrame = Result<Frame<Bytes>, Status>;
struct Input(mpsc::Receiver<InputFrame>);

impl Body for Input {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        self.0.poll_recv(cx)
    }
}

fn message(frame: read_input::Frame) -> Bytes {
    let input = ReadInput { frame: Some(frame) };
    let mut data = vec![0];
    data.extend(u32::try_from(input.encoded_len()).unwrap().to_be_bytes());
    input.encode(&mut data).unwrap();
    data.into()
}

fn request_stream(recv: mpsc::Receiver<InputFrame>) -> Request<Streaming<ReadInput>> {
    Request::new(Streaming::new_request(
        ProstCodec::<ReadFrame, ReadInput>::default().decoder(),
        checked_request_body(tonic::body::Body::new(Input(recv))),
        None,
        Some(MESSAGE_BYTES),
    ))
}

struct Call {
    send: mpsc::Sender<InputFrame>,
    response: ReadFrames,
    proof: Bytes,
    reads: Arc<Semaphore>,
    admitted: Arc<AtomicUsize>,
}

async fn challenged() -> Call {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    challenge(instance, false, Duration::ZERO).await
}

async fn challenge(instance: Instance, accept: bool, query_delay: Duration) -> Call {
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    let query = query(&key, db.root_id());
    let plan = Plan::parse(query.clone()).unwrap();
    let admitted = Arc::new(AtomicUsize::new(0));
    let count = admitted.clone();
    let service = ReadService {
        instance,
        mode: ReadMode::CaptureOnly,
        producer: [1; 16],
        work_timeout: WORK_TIMEOUT,
        delivery: Delivery::default(),
        reads: Arc::new(Semaphore::new(ACTIVE_READS)),
        admission: Some(Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            accept
        })),
    };
    let (send, recv) = mpsc::channel(3);
    let mut response = service
        .read(request_stream(recv))
        .await
        .unwrap()
        .into_inner();
    if !query_delay.is_zero() {
        assert!(response.next().now_or_never().is_none());
        tokio::time::advance(query_delay).await;
    }
    send.try_send(Ok(Frame::data(message(read_input::Frame::Query(query)))))
        .unwrap();
    let Some(read_frame::Frame::Challenge(challenge)) =
        response.next().await.unwrap().unwrap().frame
    else {
        panic!("expected challenge");
    };
    assert_eq!(service.reads.available_permits(), ACTIVE_READS - 1);
    let signature = key.signing_key().sign(&plan.transcript(&challenge));
    Call {
        send,
        response,
        proof: message(read_input::Frame::Signature(signature)),
        reads: service.reads,
        admitted,
    }
}

async fn check_request_end(extra: usize, ordinary_trailers: bool) {
    let Call {
        send,
        mut response,
        proof,
        admitted,
        ..
    } = challenged().await;
    send.try_send(Ok(Frame::data(proof.clone()))).unwrap();
    assert!(response.next().now_or_never().is_none());
    assert_eq!(admitted.load(Ordering::Relaxed), 0);
    if extra != 0 {
        send.try_send(Ok(Frame::data(proof.slice(..extra.min(proof.len())))))
            .unwrap();
    }
    if ordinary_trailers {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-fixture", http::HeaderValue::from_static("done"));
        send.try_send(Ok(Frame::trailers(trailers))).unwrap();
    }
    drop(send);
    let result = response.next().await.unwrap();
    if extra == 0 {
        assert_eq!(admitted.load(Ordering::Relaxed), 1);
        assert!(
            matches!(result.unwrap().frame, Some(read_frame::Frame::End(end)) if end.outcome == i32::from(Outcome::Refused))
        );
    } else {
        assert_eq!(
            admitted.load(Ordering::Relaxed),
            0,
            "extra bytes: {extra}, result: {result:?}"
        );
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn cancellation_is_not_half_close() {
    for extra in [0, 4, 6] {
        let mut call = challenged().await;
        call.send
            .try_send(Ok(Frame::data(call.proof.clone())))
            .unwrap();
        if extra != 0 {
            call.send
                .try_send(Ok(Frame::data(call.proof.slice(..extra))))
                .unwrap();
        }
        call.send
            .try_send(Err(Status::cancelled("request cancelled")))
            .unwrap();
        let result = call.response.next().await.unwrap();
        assert_eq!(call.admitted.load(Ordering::Relaxed), 0, "{result:?}");
        assert!(result.is_err());
        // try_stream! yields the error before dropping its local lease.
        assert!(call.response.next().await.is_none());
        assert_eq!(call.reads.available_permits(), ACTIVE_READS);
    }
}

#[tokio::test]
async fn admission_requires_half_close() {
    check_request_end(0, false).await;
    check_request_end(4, false).await; // partial header
    check_request_end(6, false).await; // partial payload
    check_request_end(usize::MAX, false).await; // complete extra message
}

#[tokio::test]
async fn ordinary_request_trailers_require_complete_framing_but_no_status() {
    check_request_end(0, true).await;
    check_request_end(4, true).await; // partial header
    check_request_end(6, true).await; // partial payload
}

#[tokio::test]
async fn missing_payload_prevents_admission() {
    check_request_end(5, false).await; // complete header, no payload
}

#[tokio::test]
async fn dropping_response_cancels_pending_proof() {
    let mut call = challenged().await;
    assert!(call.response.next().now_or_never().is_none());
    drop(call.response);
    assert!(call.send.is_closed());
    assert_eq!(call.reads.available_permits(), ACTIVE_READS);
    assert_eq!(call.admitted.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn proof_deadline_reclaims_permit_without_response_polling() {
    let mut call = challenged().await;
    // Queue proof and EOF, but do not poll past the challenge until expiry.
    call.send.try_send(Ok(Frame::data(call.proof))).unwrap();
    drop(call.send);
    tokio::time::sleep(PROOF_TIMEOUT + Duration::from_millis(1)).await;
    assert_eq!(call.reads.available_permits(), ACTIVE_READS);
    // Buffered input does not let an expired proof proceed to Capture.
    let resumed = Instant::now();
    let error = call.response.next().await.unwrap().unwrap_err();
    assert_eq!(error.code(), Code::DeadlineExceeded);
    assert_eq!(resumed.elapsed(), Duration::ZERO);
    assert_eq!(call.reads.available_permits(), ACTIVE_READS);
    assert_eq!(call.admitted.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn capture_query_and_proof_have_separate_deadlines() {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let delay = PROOF_TIMEOUT * 3 / 4;
    let mut call = challenge(instance, true, delay).await;
    tokio::time::advance(delay).await;
    call.send.try_send(Ok(Frame::data(call.proof))).unwrap();
    drop(call.send);
    assert!(matches!(
        call.response.next().await.unwrap().unwrap().frame,
        Some(read_frame::Frame::Start(_))
    ));
    assert!(matches!(
        call.response.next().await.unwrap().unwrap().frame,
        Some(read_frame::Frame::End(end)) if end.outcome == i32::from(Outcome::Complete)
    ));
    assert!(call.response.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn proof_and_half_close_share_deadline() {
    let mut call = challenged().await;
    tokio::time::sleep(PROOF_TIMEOUT / 2).await;
    call.send.try_send(Ok(Frame::data(call.proof))).unwrap();
    assert!(call.response.next().now_or_never().is_none());

    tokio::time::sleep(PROOF_TIMEOUT / 2 + Duration::from_millis(1)).await;
    assert_eq!(call.reads.available_permits(), ACTIVE_READS);
    drop(call.send);
    let resumed = Instant::now();
    let error = call.response.next().await.unwrap().unwrap_err();
    assert_eq!(error.code(), Code::DeadlineExceeded);
    assert_eq!(resumed.elapsed(), Duration::ZERO);
    assert_eq!(call.admitted.load(Ordering::Relaxed), 0);
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn dropping_response_cancels_pending_capture() {
    use crate::backend::database::Sqlite;

    let backend = Sqlite::in_memory().await.unwrap();
    let pool = backend.pool().clone();
    let (instance, _) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("v1-admin"))
            .await
            .unwrap();
    let engine = instance.require_local_engine().unwrap();
    let mut call = challenge(instance.clone(), true, Duration::ZERO).await;
    // Hold in-memory SQLite's only connection to suspend Capture's frontier read.
    let _connection = pool.acquire().await.unwrap();
    tokio::time::pause();
    let idle = Arc::strong_count(&engine);
    call.send.try_send(Ok(Frame::data(call.proof))).unwrap();
    drop(call.send);
    assert!(call.response.next().now_or_never().is_none());
    assert_eq!(call.admitted.load(Ordering::Relaxed), 1);
    assert_eq!(Arc::strong_count(&engine), idle + 1);

    tokio::time::sleep(PROOF_TIMEOUT + Duration::from_millis(1)).await;
    assert_eq!(call.reads.available_permits(), ACTIVE_READS - 1);
    drop(call.response);
    assert_eq!(Arc::strong_count(&engine), idle);
    assert_eq!(call.reads.available_permits(), ACTIVE_READS);
}

async fn adopt(target: &Database, child: &Database, cut: Snapshot) -> crate::Result<()> {
    let pointer = DelegatedTreeRef {
        permission_bounds: PermissionBounds {
            min: None,
            max: Permission::Read,
        },
        tree: TreeReference {
            root: child.root_id().clone(),
            tips: cut.into_tips(),
        },
    };
    target
        .with_transaction(|tx| async move { tx.get_settings()?.add_delegated_tree(pointer).await })
        .await
}

#[tokio::test(flavor = "current_thread")]
async fn watchdog_never_blocks_runtime_on_active_poll() {
    let (budget, timer) = watch::channel(Budget::proof());
    let (entered, started) = tokio::sync::oneshot::channel();
    let (resume, wait) = std::sync::mpsc::channel();
    let response = async_stream::stream! {
        entered.send(()).unwrap();
        wait.recv_timeout(Duration::from_secs(2)).expect("watchdog blocked runtime");
        yield Ok(frame(read_frame::Frame::End(End {
            outcome: Outcome::Complete.into(),
            context: None,
            table: None,
        })));
    };
    let mut guarded = guard_delivery(Box::pin(response), timer);
    // Poll on a separate thread so the only runtime worker can run the timer.
    let poll = std::thread::spawn(move || guarded.next().now_or_never());
    started.await.unwrap();
    budget.send_replace(Budget {
        deadline: Instant::now(),
        phase: Phase::MaskedCut,
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    resume.send(()).unwrap();
    let end = poll.join().unwrap().unwrap().unwrap().unwrap();
    assert!(
        matches!(end.frame, Some(read_frame::Frame::End(end)) if end.outcome == i32::from(Outcome::Denied))
    );
}

#[tokio::test]
async fn watchdog_masks_only_pending_historical_authorization() -> crate::Result<()> {
    check_watchdog(None).await
}

#[tokio::test]
async fn table_watchdog_masks_pending_historical_authorization() -> crate::Result<()> {
    tokio::try_join!(check_watchdog(Some(false)), check_watchdog(Some(true)))?;
    Ok(())
}

async fn check_watchdog(table_delta: Option<bool>) -> crate::Result<()> {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await?;
    let (owner, _) = generate_keypair();
    let target = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let child = Database::create(&instance, owner, Doc::new()).await?;
    let (_, member) = generate_keypair();
    let grant_key = member.clone();
    child
        .with_transaction(|tx| async move {
            tx.get_settings()?
                .set_auth_key(&grant_key, AuthKey::active(None, Permission::Read))
                .await
        })
        .await?;
    let grant = child.snapshot().await?;
    if table_delta.is_some() {
        target
            .with_transaction(|tx| async move {
                tx.get_store::<Table<String>>("rows")
                    .await?
                    .set("a", "value".into())
                    .await
            })
            .await?;
    }
    adopt(&target, &child, grant.clone()).await?;
    let cut = target.snapshot().await?;
    let signer = SigKey::Delegation {
        path: vec![DelegationStep {
            tree: child.root_id().clone(),
            tips: grant.tips().to_vec(),
        }],
        hint: KeyHint::from_pubkey(&member),
    };
    let backend = instance.require_local_engine()?;
    let memory = backend.as_any().downcast_ref::<InMemory>().unwrap();

    for (current_grant, resume, expected) in [
        (true, false, Outcome::Limit),
        (false, true, Outcome::Limit),
        (false, false, Outcome::Denied),
    ] {
        let plan = Plan {
            database: target.root_id().clone(),
            key: member.clone(),
            identity: signer.clone(),
            operation: match table_delta {
                Some(delta) => Operation::Table(TablePlan {
                    selection: TableCut {
                        store: "rows".into(),
                        target: cut.clone(),
                        base: delta.then(|| cut.clone()),
                    },
                    budget: TableBudget {
                        rows: 1,
                        bytes: 128,
                    },
                    after: None,
                }),
                None => Operation::State {
                    at: cut.clone(),
                    store: SETTINGS.into(),
                },
            },
        };
        let response_instance = instance.clone();
        let (entered, mut release) = memory.pause_bounded_read(grant.tips()[0].clone());
        let deadline = Instant::now() + Duration::from_secs(1);
        let (budget, timer) = watch::channel(Budget {
            deadline,
            phase: Phase::Work,
        });
        let response = async_stream::try_stream! {
            let delivery = Delivery { table: table_delta.is_some(), ..Delivery::default() };
            let mut frames = std::pin::pin!(produce(&response_instance, None, [0; 16], plan, &budget, delivery));
            while let Some(frame) = frames.next().await {
                yield match frame { Ok(frame) => frame, Err(error) => failure(error)? };
            }
        };
        let mut guarded = guard_delivery(Box::pin(response), timer);
        tokio::select! {
            result = entered => result.expect("did not reach delegated authority load"),
            frame = guarded.next() => panic!("unexpected frame before delegated load: {frame:?}"),
        }
        if resume {
            release.send(()).unwrap();
            assert!(matches!(
                guarded.next().await.unwrap().unwrap().frame,
                Some(read_frame::Frame::Start(_))
            ));
            // Historical authorization succeeded, so a stalled delivery is Limit.
            tokio::time::sleep_until(deadline).await;
        } else {
            // Do not poll the response while the engine is suspended: only the
            // watchdog can cancel the load and classify this expiry.
            tokio::time::timeout(Duration::from_secs(5), release.closed())
                .await
                .expect("watchdog did not drop the suspended engine future");
        }
        let end = guarded.next().await.unwrap().unwrap();
        assert!(
            matches!(end.frame, Some(read_frame::Frame::End(End { outcome, context: None, .. })) if outcome == i32::from(expected)),
            "expected {expected:?}, got {end:?}"
        );
        assert!(guarded.next().await.is_none());

        if current_grant {
            // Remove the pointer itself so current authorization never walks
            // the child's grant entry before the historical check reaches it.
            let pointer = format!("auth.delegations.{}", child.root_id());
            target
                .with_transaction(|tx| async move {
                    assert!(tx.get_settings()?.as_doc_store().delete(pointer).await?);
                    Ok(())
                })
                .await?;
        }
    }
    Ok(())
}

// Use the real request decoder, challenge/half-close boundary and guarded
// response stream, without requiring an SDK operation for these new arms.
async fn signed_store_call(
    service: &ReadService,
    signer: &DatabaseKey,
    request: Query,
    proof_for: Option<Query>,
) -> ReadFrames {
    let plan = Plan::parse(proof_for.unwrap_or_else(|| request.clone())).unwrap();
    let (send, recv) = mpsc::channel(1);
    send.try_send(Ok(Frame::data(message(read_input::Frame::Query(request)))))
        .unwrap();
    let mut frames = service
        .read(request_stream(recv))
        .await
        .unwrap()
        .into_inner();
    let Some(read_frame::Frame::Challenge(challenge)) = frames.next().await.unwrap().unwrap().frame
    else {
        panic!("expected Challenge");
    };
    let proof = signer.signing_key().sign(&plan.transcript(&challenge));
    send.try_send(Ok(Frame::data(message(read_input::Frame::Signature(
        proof,
    )))))
    .unwrap();
    drop(send);
    frames
}

async fn assert_store_outcome(mut frames: ReadFrames, expected: Outcome) {
    let end = frames.next().await.unwrap().unwrap();
    assert!(
        matches!(
            end.frame,
            Some(read_frame::Frame::End(End { outcome, context: None, table: None }))
                if outcome == i32::from(expected)
        ),
        "expected {expected:?} without Start or Data, got {end:?}"
    );
    assert!(frames.next().await.is_none());
}

async fn collect_store(mut frames: ReadFrames) -> (Context, Vec<u8>) {
    let Some(read_frame::Frame::Start(start)) = frames.next().await.unwrap().unwrap().frame else {
        panic!("expected Start");
    };
    let mut body = Vec::new();
    loop {
        match frames.next().await.unwrap().unwrap().frame {
            Some(read_frame::Frame::Data(chunk)) => {
                assert!(!chunk.is_empty() && chunk.len() <= CHUNK_BYTES);
                body.extend(chunk);
            }
            Some(read_frame::Frame::End(end)) => {
                assert_eq!(end.outcome, i32::from(Outcome::Complete));
                assert_eq!(end.context.as_ref(), Some(&start));
                assert!(end.table.is_none());
                assert!(frames.next().await.is_none());
                return (start, body);
            }
            other => panic!("expected Data or End, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn store_reads_are_opt_in_and_dispatch_at_the_proven_cut() -> crate::Result<()> {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await?;
    let owner = key();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id();
    let base = db.snapshot().await?;
    let mut original = Doc::new();
    original.set("reference", "x".repeat(CHUNK_BYTES));
    let tx = db.new_transaction_at(&base).await?;
    tx.update_subtree("raw", original.encode()?).await?;
    tx.update_subtree("malformed", b"not a Doc").await?;
    let wrote = tx.commit().await?;
    let tx = db.new_transaction().await?;
    tx.update_subtree("other", Doc::new().encode()?).await?;
    let pinned = Snapshot::from([tx.commit().await?]);
    let tx = db.new_transaction_at(&base).await?;
    let mut later = Doc::new();
    later.set("later", true);
    tx.update_subtree("raw", later.encode()?).await?;
    tx.commit().await?;
    let latest = db.snapshot().await?;
    assert_eq!(latest.len(), 2);
    let foreign = Database::create(&instance, PrivateKey::generate(), Doc::new())
        .await?
        .snapshot()
        .await?;

    let dir = tempfile::tempdir().unwrap();
    let admitted = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let allowed = admitted.clone();
    let mut server = ReadServer::bind(instance, dir.path().join("read.sock"))
        .await?
        .with_state_admission(Arc::new(move |_, _| allowed.load(Ordering::Relaxed)));
    let at = |kind, cut: &Snapshot, store: &str| store_query(query(&owner, root), kind, cut, store);
    let parents = at(StoreKind::Parents, &pinned, "raw");
    let doc = at(StoreKind::Doc, &pinned, "raw");
    for (parents_on, doc_on) in [(false, false), (true, false), (true, true)] {
        if doc_on {
            server = server.with_store_doc_delivery();
        } else if parents_on {
            server = server.with_store_parents_delivery();
        }
        let service = &server.service;
        let caps = service
            .get_capabilities(Request::new(CapabilityRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(caps.state_v1);
        assert!(!caps.table_v1);
        assert_eq!(
            (caps.store_parents_v1, caps.store_doc_v1),
            (parents_on, doc_on)
        );

        if !parents_on {
            assert_store_outcome(
                signed_store_call(service, &owner, parents.clone(), None).await,
                Outcome::Unsupported,
            )
            .await;
        }
        if !doc_on {
            assert_store_outcome(
                signed_store_call(service, &owner, doc.clone(), None).await,
                Outcome::Unsupported,
            )
            .await;
        }
    }
    let service = &server.service;
    let cases = [
        (StoreKind::Parents, parents.clone(), doc.clone()),
        (StoreKind::Doc, doc.clone(), parents.clone()),
    ];
    for (kind, request, other_proof) in cases {
        for proof in [
            other_proof,
            at(kind, &latest, "raw"),
            at(kind, &pinned, "other"),
        ] {
            assert_store_outcome(
                signed_store_call(service, &owner, request.clone(), Some(proof)).await,
                Outcome::Denied,
            )
            .await;
        }
        for (cut, outcome) in [
            (foreign.clone(), Outcome::InvalidBoundary),
            (
                Snapshot::from([ID::from_dagcbor_bytes(b"missing fixture tip")]),
                Outcome::UnavailableHistory,
            ),
        ] {
            assert_store_outcome(
                signed_store_call(service, &owner, at(kind, &cut, "raw"), None).await,
                outcome,
            )
            .await;
        }
    }

    let (start, body) =
        collect_store(signed_store_call(service, &owner, parents, None).await).await;
    assert_eq!(
        (start.format, start.at, start.store.as_str()),
        (38, Some(snapshot(&pinned)), "raw")
    );
    let native = db.ops().store_snapshot_at(root, "raw", &pinned).await?;
    assert_eq!(native, Snapshot::from([wrote]));
    assert_eq!(
        serde_json::from_slice::<Vec<String>>(&body).unwrap(),
        snapshot(&native).tips
    );

    for (cut, expected) in [(&pinned, original), (&base, Doc::new())] {
        let (start, body) = collect_store(
            signed_store_call(service, &owner, at(StoreKind::Doc, cut, "raw"), None).await,
        )
        .await;
        assert_eq!(
            (start.format, start.at, start.store.as_str()),
            (39, Some(snapshot(cut)), "raw")
        );
        let native = db
            .new_transaction_at(cut)
            .await?
            .get_full_state::<Doc>("raw")
            .await?;
        assert_eq!(native, expected);
        assert_eq!(serde_json::from_slice::<Doc>(&body).unwrap(), native);
    }
    let mut bad = signed_store_call(
        service,
        &owner,
        at(StoreKind::Doc, &pinned, "malformed"),
        None,
    )
    .await;
    assert_eq!(
        bad.next().await.unwrap().unwrap_err().code(),
        Code::Internal
    );
    assert!(bad.next().await.is_none());

    let mut interrupted = signed_store_call(service, &owner, doc, None).await;
    assert!(matches!(
        interrupted.next().await.unwrap().unwrap().frame,
        Some(read_frame::Frame::Start(_))
    ));
    let Some(read_frame::Frame::Data(first_chunk)) =
        interrupted.next().await.unwrap().unwrap().frame
    else {
        panic!("expected the first provisional chunk");
    };
    assert_eq!(first_chunk.len(), CHUNK_BYTES);
    admitted.store(false, Ordering::Relaxed);
    assert_store_outcome(interrupted, Outcome::Refused).await;
    assert_eq!(service.reads.available_permits(), ACTIVE_READS);
    Ok(())
}

#[tokio::test]
async fn store_reads_charge_anchor_and_requested_cut_before_start() -> crate::Result<()> {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await?;
    let owner = key();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let base = db.snapshot().await?;
    // Two anchor observations leave room for the single base tip but not
    // for a third copy of the entire frontier as the requested cut.
    let width = MAX_TIPS / 3 + 1;
    for n in 0..width {
        let tx = db.new_transaction_at(&base).await?;
        let mut doc = Doc::new();
        doc.set("id", n.to_string());
        tx.update_subtree("raw", doc.encode()?).await?;
        tx.commit().await?;
    }
    let cut = db.snapshot().await?;
    assert_eq!(cut.len(), width);
    let dir = tempfile::tempdir().unwrap();
    let server = ReadServer::bind(instance, dir.path().join("read.sock"))
        .await?
        .with_store_parents_delivery()
        .with_store_doc_delivery();
    for kind in [StoreKind::Parents, StoreKind::Doc] {
        let request = store_query(query(&owner, db.root_id()), kind, &base, "raw");
        let (start, _) =
            collect_store(signed_store_call(&server.service, &owner, request, None).await).await;
        assert_eq!(start.at, Some(snapshot(&base)));
        let request = store_query(query(&owner, db.root_id()), kind, &cut, "raw");
        let frames = signed_store_call(&server.service, &owner, request, None).await;
        assert_store_outcome(frames, Outcome::Limit).await;
    }
    Ok(())
}
