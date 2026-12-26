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
    super::tests::{key, query},
    reads_server::Reads,
    *,
};
use crate::{
    Database, DatabaseKey, NewAccount, Snapshot,
    auth::{
        AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey,
        TreeReference, crypto::generate_keypair,
    },
    backend::database::InMemory,
    constants::SETTINGS,
    crdt::Doc,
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
        reads: Arc::new(Semaphore::new(ACTIVE_READS)),
        admission: Some(Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            accept
        })),
    };
    let (send, recv) = mpsc::channel(3);
    let input = Streaming::new_request(
        ProstCodec::<ReadFrame, ReadInput>::default().decoder(),
        checked_request_body(tonic::body::Body::new(Input(recv))),
        None,
        Some(MESSAGE_BYTES),
    );
    let mut response = service
        .read(Request::new(input))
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
        yield Ok(terminal(Outcome::Complete, None));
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
    check_watchdog(false).await
}

#[tokio::test]
async fn history_watchdog_masks_only_pending_historical_authorization() -> crate::Result<()> {
    check_watchdog(true).await
}

#[tokio::test]
async fn history_watchdog_expires_an_active_settings_fold() -> crate::Result<()> {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await?;
    let owner = DatabaseKey::new(generate_keypair().0);
    let reader = DatabaseKey::new(generate_keypair().0);
    let target = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = reader.public_key();
    target
        .with_transaction(|tx| async move {
            tx.get_settings()?
                .set_auth_key(&key, AuthKey::active(None, Permission::Read))
                .await
        })
        .await?;
    let cut = target.snapshot().await?;
    let key = reader.public_key();
    target
        .with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&key).await })
        .await?;

    let reads = Arc::new(Semaphore::new(1));
    for (signer, historical, expiry) in [
        (&owner, false, Some(Outcome::Limit)),
        (&reader, true, Some(Outcome::Denied)),
        (&reader, true, None),
    ] {
        let plan = Plan {
            database: target.root_id().clone(),
            key: signer.public_key(),
            identity: signer.identity().clone(),
            operation: Operation::History { at: cut.clone() },
        };
        let instance = instance.clone();
        let permit = reads.clone().try_acquire_owned().unwrap();
        let (budget, timer) = watch::channel(Budget {
            deadline: Instant::now() + WORK_TIMEOUT,
            phase: Phase::Work,
        });
        let expire = budget.clone();
        let phase = timer.clone();
        let response = async_stream::try_stream! {
            let _permit = permit;
            let mut frames = std::pin::pin!(produce(&instance, None, [0; 16], plan, &budget));
            while let Some(frame) = frames.next().await {
                yield match frame { Ok(frame) => frame, Err(error) => failure(error)? };
            }
        };
        let mut guarded = guard_delivery(Box::pin(response), timer);

        // Loads also yield. Stop after one merge in the selected fold, not
        // merely at the first Pending. Current has root, grant and revocation.
        use crate::state::bounded::HISTORY_MERGES;
        HISTORY_MERGES.set(0);
        let target = if historical { 4 } else { 1 };
        for _ in 0..16 {
            assert!(futures_util::poll!(guarded.next()).is_pending());
            if HISTORY_MERGES.get() >= target {
                break;
            }
        }
        assert_eq!(HISTORY_MERGES.get(), target);
        assert_eq!(matches!(phase.borrow().phase, Phase::MaskedCut), historical);

        assert_eq!(reads.available_permits(), 0);
        if let Some(expected) = expiry {
            // Expire the watchdog's deadline directly, not by waiting for a
            // large fixture or sleeping between polls. Do not resume the producer.
            expire.send_modify(|budget| budget.deadline = Instant::now());
            drop(
                tokio::time::timeout(Duration::from_secs(5), reads.acquire())
                    .await
                    .expect("watchdog did not release the active fold's permit")
                    .unwrap(),
            );
            let end = guarded.next().await.unwrap().unwrap();
            assert!(
                matches!(end.frame, Some(read_frame::Frame::End(End { outcome, context: None })) if outcome == i32::from(expected)),
                "expected {expected:?}, got {end:?}"
            );
        } else {
            assert!(matches!(
                guarded.next().await.unwrap().unwrap().frame,
                Some(read_frame::Frame::Start(context)) if context.format == i32::from(Format::CarV1)
            ));
            loop {
                match guarded.next().await.unwrap().unwrap().frame {
                    Some(read_frame::Frame::Data(_)) => continue,
                    Some(read_frame::Frame::End(end)) => {
                        assert_eq!(end.outcome, i32::from(Outcome::Complete));
                        assert!(end.context.is_some());
                        break;
                    }
                    frame => panic!("unexpected History frame: {frame:?}"),
                }
            }
        }
        assert!(guarded.next().await.is_none());
        assert_eq!(reads.available_permits(), 1);
    }
    Ok(())
}

async fn check_watchdog(history: bool) -> crate::Result<()> {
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
            operation: if history {
                Operation::History { at: cut.clone() }
            } else {
                Operation::State {
                    at: cut.clone(),
                    store: SETTINGS.into(),
                }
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
            let mut frames = std::pin::pin!(produce(&response_instance, None, [0; 16], plan, &budget));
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
            if history {
                assert!(matches!(
                    guarded.next().await.unwrap().unwrap().frame,
                    Some(read_frame::Frame::Data(_))
                ));
            }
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
            matches!(end.frame, Some(read_frame::Frame::End(End { outcome, context: None })) if outcome == i32::from(expected)),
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
            if history {
                // The root, adoption and removal exhaust the entry budget.
                // Loading the historical grant must not reveal this limit.
                let reader = StateReader::from_proven_signer(&instance, member.clone(), &signer);
                let limits = ReadLimits {
                    max_tips: MAX_TIPS,
                    max_entries: 3,
                    max_bytes: HISTORY_BYTES,
                    max_discovered: READ_DISCOVERED,
                    max_edges: READ_EDGES,
                    deadline: Instant::now() + Duration::from_secs(5),
                };
                let mut masked = false;
                let result = reader
                    .history_bounded(target.root_id(), &cut, limits, OBJECT_BYTES, |hide| {
                        masked = hide
                    })
                    .await;
                assert!(masked);
                assert!(matches!(
                    result,
                    Err(crate::Error::State(StateError::Denied))
                ));
            }
        }
    }
    Ok(())
}
