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
struct Input(mpsc::Receiver<Bytes>);

impl Body for Input {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        self.0
            .poll_recv(cx)
            .map(|chunk| chunk.map(|data| Ok(Frame::data(data))))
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
    send: mpsc::Sender<Bytes>,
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
        // Stop at admission; no snapshot work is needed to observe the boundary.
        admission: Some(Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            false
        })),
    };
    let (send, recv) = mpsc::channel(2);
    send.try_send(message(read_input::Frame::Query(query)))
        .unwrap();
    let input = Streaming::new_request(
        ProstCodec::<ReadFrame, ReadInput>::default().decoder(),
        Input(recv),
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

async fn check_eof(extra: usize) {
    let Call {
        send,
        mut response,
        proof,
        admitted,
        ..
    } = challenged().await;
    send.try_send(proof.clone()).unwrap();
    assert!(response.next().now_or_never().is_none());
    assert_eq!(admitted.load(Ordering::Relaxed), 0);
    if extra != 0 {
        send.try_send(proof.slice(..extra.min(proof.len())))
            .unwrap();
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
async fn admission_requires_half_close() {
    check_eof(0).await;
    check_eof(4).await; // partial header
    check_eof(6).await; // partial payload
    check_eof(usize::MAX).await; // complete extra message
}

#[tokio::test]
async fn missing_payload_prevents_admission() {
    check_eof(5).await; // complete header, no payload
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
    let available = call.reads.available_permits();
    let resumed = Instant::now();
    let error = call.response.next().await.unwrap().unwrap_err();
    assert_eq!(error.code(), Code::DeadlineExceeded);
    assert_eq!(call.reads.available_permits(), ACTIVE_READS);
    assert_eq!(call.admitted.load(Ordering::Relaxed), 0);
    assert_eq!(
        available,
        ACTIVE_READS,
        "additional wait after resume: {:?}",
        resumed.elapsed()
    );
}
