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
    Database, ID, NewAccount, PrivateKey, account::AccountStatus, backend::database::InMemory,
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
    grpc_message(ReadInput { frame: Some(frame) })
}

fn grpc_message(input: impl Message) -> Bytes {
    let mut data = vec![0];
    data.extend(u32::try_from(input.encoded_len()).unwrap().to_be_bytes());
    input.encode(&mut data).unwrap();
    data.into()
}

fn wanted_message(frame: wanted_input::Frame) -> InputFrame {
    Ok(Frame::data(grpc_message(WantedInput {
        frame: Some(frame),
    })))
}

fn wanted_input(recv: mpsc::Receiver<InputFrame>) -> Streaming<WantedInput> {
    Streaming::new_request(
        ProstCodec::<WantedFrame, WantedInput>::default().decoder(),
        checked_request_body(tonic::body::Body::new(Input(recv))),
        None,
        Some(MESSAGE_BYTES),
    )
}

#[tokio::test(start_paused = true)]
async fn blob_status_reclaims_shared_read_slot_without_response_polling() {
    use blob_status_input::Frame as BlobInput;

    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let service = ReadService {
        instance,
        producer: [1; 16],
        reads: Arc::new(Semaphore::new(1)),
        admission: None,
        blob_status: true,
        wanted_blobs: false,
    };
    let key = key();
    let query = BlobStatusQuery {
        revision: REVISION,
        public_key: key.public_key().to_prefixed_string(),
        cids: vec![],
    };
    for stalled_after_challenge in [false, true] {
        let (send, recv) = mpsc::channel(2);
        send.try_send(Ok(Frame::data(grpc_message(BlobStatusInput {
            frame: Some(BlobInput::Query(query.clone())),
        }))))
        .unwrap();
        let input = Streaming::new_request(
            ProstCodec::<BlobStatusFrame, BlobStatusInput>::default().decoder(),
            checked_request_body(tonic::body::Body::new(Input(recv))),
            None,
            Some(MESSAGE_BYTES),
        );
        let mut response = service
            .blob_status(Request::new(input))
            .await
            .unwrap()
            .into_inner();
        if stalled_after_challenge {
            let Some(blob_status_frame::Frame::Challenge(challenge)) =
                response.next().await.unwrap().unwrap().frame
            else {
                panic!("expected status challenge");
            };
            let proof = key.signing_key().sign(&query.transcript(&challenge));
            send.try_send(Ok(Frame::data(grpc_message(BlobStatusInput {
                frame: Some(BlobInput::Signature(proof)),
            }))))
            .unwrap();
        }
        assert_eq!(service.reads.available_permits(), 0);
        // Do not poll status again. Capture shares this same admission pool.
        tokio::time::sleep(PROOF_TIMEOUT + Duration::from_millis(1)).await;
        let _reclaimed = service.reads.try_acquire().expect("read slot was pinned");
        drop(send);
        let resumed = Instant::now();
        assert_eq!(
            response.next().await.unwrap().unwrap_err().code(),
            Code::DeadlineExceeded
        );
        assert_eq!(resumed.elapsed(), Duration::ZERO);
    }
}

#[tokio::test(start_paused = true)]
async fn wanted_calls_reclaim_stalled_slots_and_require_clean_half_close() {
    use wanted_frame::Frame as Output;
    use wanted_input::Frame as WantedInputFrame;

    let (instance, mut login) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let root = login
        .account_info()
        .unwrap()
        .credentials
        .root_key_id
        .clone();
    let signing = login.get_signing_key(&root).unwrap();
    let db = login.create_database(Doc::new(), &root).await.unwrap();
    let wanted = [crate::ID::from_bytes(b"keep this pin")];
    db.set_wanted_blobs(wanted.clone()).await.unwrap();
    let service = ReadService {
        instance,
        producer: [1; 16],
        reads: Arc::new(Semaphore::new(1)),
        admission: None,
        blob_status: true,
        wanted_blobs: true,
    };
    let query = WantedQuery {
        revision: REVISION,
        username: login.username().into(),
        login_id: login.login_id().into(),
        database: db.root_id().to_string(),
        // A successful replacement would clear the sentinel pin.
        cids: vec![],
    };
    for method in [Method::Read, Method::Replace] {
        for case in [
            "query-stall",
            "proof-stall",
            "unknown",
            "truncated",
            "cancelled",
        ] {
            let (send, recv) = mpsc::channel(3);
            send.try_send(wanted_message(WantedInputFrame::Query(query.clone())))
                .unwrap();
            let input = wanted_input(recv);
            let mut response = match method {
                Method::Read => service.wanted_blobs(Request::new(input)).await,
                Method::Replace => service.set_wanted_blobs(Request::new(input)).await,
            }
            .unwrap()
            .into_inner();

            if case != "query-stall" {
                let Some(Output::Challenge(challenge)) =
                    response.next().await.unwrap().unwrap().frame
                else {
                    panic!("expected wanted challenge");
                };
                let proof = signing.sign(&query.transcript(
                    method,
                    &challenge,
                    login.account().id(),
                    &root,
                ));
                let proof = grpc_message(WantedInput {
                    frame: Some(WantedInputFrame::Signature(proof)),
                });
                send.try_send(Ok(Frame::data(proof.clone()))).unwrap();
                match case {
                    "unknown" => send
                        .try_send(Ok(Frame::data(grpc_message(WantedInput { frame: None }))))
                        .unwrap(),
                    "truncated" => send.try_send(Ok(Frame::data(proof.slice(..6)))).unwrap(),
                    "cancelled" => send
                        .try_send(Err(Status::cancelled("request cancelled")))
                        .unwrap(),
                    _ => (),
                }
            }
            assert_eq!(service.reads.available_permits(), 0);
            let expired = matches!(case, "query-stall" | "proof-stall");
            if expired {
                tokio::time::sleep(PROOF_TIMEOUT + Duration::from_millis(1)).await;
                assert_eq!(service.reads.available_permits(), 1);
            }
            drop(send);
            let expected = match case {
                "unknown" => Code::InvalidArgument,
                _ if expired => Code::DeadlineExceeded,
                _ => Code::Internal,
            };
            assert_eq!(
                response.next().await.unwrap().unwrap_err().code(),
                expected,
                "{case}"
            );
            drop(response);
            assert_eq!(service.reads.available_permits(), 1);
            assert_eq!(db.wanted_blobs().await.unwrap(), wanted, "{case}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn wanted_denies_login_that_changes_while_queued_for_registration() {
    use wanted_frame::Frame as Output;
    use wanted_input::Frame as WantedInputFrame;

    let (instance, mut login) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let info = login.account_info().unwrap().clone();
    let root = &info.credentials.root_key_id;
    let signing = login.get_signing_key(root).unwrap();
    let db = login.create_database(Doc::new(), root).await.unwrap();
    let pin = ID::from_bytes(b"existing pin");
    let replacement = ID::from_bytes(b"replacement pin");
    let service = ReadService {
        instance: instance.clone(),
        producer: [1; 16],
        reads: Arc::new(Semaphore::new(1)),
        admission: None,
        blob_status: true,
        wanted_blobs: true,
    };
    let engine = instance.require_local_engine().unwrap();
    let record = "login:owner";
    let original = engine.local_account_record(record).await.unwrap().unwrap();
    let mut outcomes = Vec::new();
    for (method, cids) in [
        (Method::Read, vec![]),
        (Method::Replace, vec![]),
        (Method::Replace, vec![replacement.to_string()]),
    ] {
        db.set_wanted_blobs([pin.clone()]).await.unwrap();
        let mut changed = info.clone();
        if cids.is_empty() {
            changed.status = AccountStatus::Disabled;
        } else {
            // Keep the registration and its signer intact but change the
            // login root; the old signer still has database Read.
            changed.credentials.root_key_id = PrivateKey::generate().public_key();
        }
        let changed = serde_json::to_vec(&serde_json::json!({
            "info": changed, "login_id": login.login_id(),
        }))
        .unwrap();
        let query = WantedQuery {
            revision: REVISION,
            username: login.username().into(),
            login_id: login.login_id().into(),
            database: db.root_id().to_string(),
            cids,
        };
        let (send, recv) = mpsc::channel(1);
        send.try_send(wanted_message(WantedInputFrame::Query(query.clone())))
            .unwrap();
        let request = Request::new(wanted_input(recv));
        let mut response = match method {
            Method::Read => service.wanted_blobs(request).await,
            Method::Replace => service.set_wanted_blobs(request).await,
        }
        .unwrap()
        .into_inner();
        let Some(Output::Challenge(challenge)) = response.next().await.unwrap().unwrap().frame
        else {
            panic!("expected wanted challenge");
        };
        let proof = signing.sign(&query.transcript(method, &challenge, login.account().id(), root));
        send.try_send(wanted_message(WantedInputFrame::Signature(proof)))
            .unwrap();
        drop(send);
        let guard = instance.blob_lock().lock().await;
        let mut reply = std::pin::pin!(response.next());
        // Proof and InMemory directory lookups finish in this poll. Only
        // admission to the held registration lock can suspend the call.
        assert!(futures_util::poll!(&mut reply).is_pending());
        assert!(
            engine
                .compare_exchange_local_account_record(record, Some(&original), &changed)
                .await
                .unwrap()
        );
        drop(guard);
        let frame = reply.await.unwrap().unwrap().frame.unwrap();
        assert!(
            engine
                .compare_exchange_local_account_record(record, Some(&changed), &original)
                .await
                .unwrap()
        );
        outcomes.push((frame, db.wanted_blobs().await.unwrap()));
    }
    assert_eq!(
        outcomes,
        vec![
            (
                Output::Failure(WantedFailure::WantedDenied.into()),
                vec![pin]
            );
            3
        ],
        "read, empty replace, nonempty replace"
    );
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
    challenge(instance, false).await
}

async fn challenge(instance: Instance, accept: bool) -> Call {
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
        producer: [1; 16],
        reads: Arc::new(Semaphore::new(ACTIVE_READS)),
        admission: Some(Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            accept
        })),
        blob_status: false,
        wanted_blobs: false,
    };
    let (send, recv) = mpsc::channel(3);
    send.try_send(Ok(Frame::data(message(read_input::Frame::Query(query)))))
        .unwrap();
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
    // Do not poll past the challenge until after measuring permit ownership.
    tokio::time::sleep(PROOF_TIMEOUT + Duration::from_millis(1)).await;
    assert_eq!(call.reads.available_permits(), ACTIVE_READS);
    // Buffered input does not let an expired proof proceed to Capture.
    call.send.try_send(Ok(Frame::data(call.proof))).unwrap();
    drop(call.send);
    let resumed = Instant::now();
    let error = call.response.next().await.unwrap().unwrap_err();
    assert_eq!(error.code(), Code::DeadlineExceeded);
    assert_eq!(resumed.elapsed(), Duration::ZERO);
    assert_eq!(call.reads.available_permits(), ACTIVE_READS);
    assert_eq!(call.admitted.load(Ordering::Relaxed), 0);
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
    let mut call = challenge(instance.clone(), true).await;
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
