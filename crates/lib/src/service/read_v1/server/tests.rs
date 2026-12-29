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
use crate::{Database, NewAccount, backend::database::InMemory, crdt::Doc};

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
        point_reads: false,
        admission: Some(Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            accept
        })),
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

#[tokio::test(start_paused = true)]
async fn point_input_leases_expire_and_recover_without_admission() {
    use entry_input::Frame as RequestFrame;

    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    let query = EntryQuery {
        revision: REVISION,
        database: db.root_id().to_string(),
        public_key: key.public_key().to_prefixed_string(),
        identity: Some(identity(key.identity(), &key.public_key()).unwrap()),
        id: db.root_id().to_string(),
    };
    let (plan, id) = Plan::entry(query.clone()).unwrap();
    let admitted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&admitted);
    let service = ReadService {
        instance,
        producer: [1; 16],
        reads: Arc::new(Semaphore::new(1)),
        point_reads: true,
        admission: Some(Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            false
        })),
    };
    let open = async |op| {
        let (send, recv) = mpsc::channel(2);
        let request = Request::new(Streaming::new_request(
            ProstCodec::<EntryFrame, EntryInput>::default().decoder(),
            checked_request_body(tonic::body::Body::new(Input(recv))),
            None,
            Some(MESSAGE_BYTES),
        ));
        let response = match op {
            EntryOp::GetEntry => service.get_entry(request).await,
            EntryOp::VerifyEntrySignature => service.verify_entry_signature(request).await,
        };
        (send, response.unwrap().into_inner())
    };
    let send = |tx: &mpsc::Sender<InputFrame>, frame| {
        tx.try_send(Ok(Frame::data(grpc_message(EntryInput { frame }))))
            .unwrap();
    };
    let challenge =
        async |response: &mut EntryFrames| match response.next().await.unwrap().unwrap().frame {
            Some(entry_frame::Frame::Challenge(challenge)) => challenge,
            other => panic!("expected point challenge, got {other:?}"),
        };
    let proof = |challenge: &Challenge, op| {
        Some(RequestFrame::Signature(
            key.signing_key()
                .sign(&plan.entry_transcript(challenge, op, &id)),
        ))
    };
    let expect_failure = |frame: EntryFrame, outcome: Outcome| {
        assert!(
            matches!(
                frame.frame,
                Some(entry_frame::Frame::Result(EntryResult {
                    outcome: Some(entry_result::Outcome::Failure(code)),
                })) if code == i32::from(outcome)
            ),
            "{frame:?}"
        );
    };
    let expired = async |response: &mut EntryFrames| {
        assert_eq!(
            response.next().await.unwrap().unwrap_err().code(),
            Code::DeadlineExceeded
        );
    };
    let tick = Duration::from_millis(1);
    let ops = [EntryOp::GetEntry, EntryOp::VerifyEntrySignature];
    // Query expiry does not depend on polling the response. The other point
    // operation observes the same pool and reports a typed saturation outcome.
    for (op, other) in [(ops[0], ops[1]), (ops[1], ops[0])] {
        let (tx, mut response) = open(op).await;
        let (_blocked, mut saturated) = open(other).await;
        expect_failure(saturated.next().await.unwrap().unwrap(), Outcome::Limit);
        tokio::time::sleep(PROOF_TIMEOUT + tick).await;
        assert_eq!(service.reads.available_permits(), 1);
        send(&tx, Some(RequestFrame::Query(query.clone())));
        expired(&mut response).await;

        let (tx, mut response) = open(other).await;
        send(&tx, Some(RequestFrame::Query(query.clone())));
        let challenge_frame = challenge(&mut response).await;
        tokio::time::sleep(PROOF_TIMEOUT / 2).await;
        send(&tx, proof(&challenge_frame, other));
        assert!(response.next().now_or_never().is_none());
        tokio::time::sleep(PROOF_TIMEOUT / 2 + tick).await;
        assert_eq!(service.reads.available_permits(), 1);
        drop(tx);
        expired(&mut response).await;

        let (tx, mut response) = open(other).await;
        send(&tx, Some(RequestFrame::Query(query.clone())));
        let challenge_frame = challenge(&mut response).await;
        send(&tx, proof(&challenge_frame, other));
        send(&tx, None); // An unrecognized message is not clean EOF.
        drop(tx);
        assert_eq!(
            response.next().await.unwrap().unwrap_err().code(),
            Code::InvalidArgument
        );
        drop(response);
        assert_eq!(service.reads.available_permits(), 1);
    }
    assert_eq!(admitted.load(Ordering::Relaxed), 0);

    let (tx, mut response) = open(EntryOp::GetEntry).await;
    send(&tx, Some(RequestFrame::Query(query)));
    let challenge_frame = challenge(&mut response).await;
    send(&tx, proof(&challenge_frame, EntryOp::GetEntry));
    drop(tx);
    expect_failure(response.next().await.unwrap().unwrap(), Outcome::Refused);
    assert_eq!(admitted.load(Ordering::Relaxed), 1);
    assert_eq!(service.reads.available_permits(), 1);
    assert!(response.next().await.is_none());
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
