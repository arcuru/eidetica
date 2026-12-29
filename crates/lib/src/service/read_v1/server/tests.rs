use std::{
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context as TaskContext, Poll},
};

use futures_util::{FutureExt, StreamExt};
use http_body::{Body, Frame};
use prost::Message;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Code,
    codec::Codec,
    codegen::Bytes,
    transport::{Channel, Endpoint},
};
use tonic_prost::ProstCodec;

use super::{
    super::tests::{key, query},
    reads_server::Reads,
    *,
};
use crate::{Database, NewAccount, backend::database::InMemory, crdt::Doc};

// Bypass the SDK's deadline and unary encoder to control request EOF on the wire.
async fn metadata_call(
    channel: Channel,
    input: impl Stream<Item = InstanceMetadataRequest> + Send + 'static,
) -> Result<Response<InstanceMetadataReply>, Status> {
    let mut rpc = tonic::client::Grpc::new(channel);
    rpc.ready().await.unwrap();
    rpc.client_streaming(
        Request::new(input),
        http::uri::PathAndQuery::from_static("/eidetica.service.v1.Reads/GetInstanceMetadata"),
        ProstCodec::default(),
    )
    .await
}

async fn metadata_server() -> (
    tempfile::TempDir,
    ReadServer,
    Channel,
    InstanceMetadataRequest,
) {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance, &path)
        .await
        .unwrap()
        .with_instance_metadata();
    let request = InstanceMetadataRequest {
        revision: REVISION,
        producer: server.service.producer.to_vec(),
    };
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect_lazy();
    (dir, server, channel, request)
}

#[tokio::test]
async fn metadata_rejects_duplicate_requests() {
    let (_dir, server, channel, request) = metadata_server().await;
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let result = metadata_call(channel, tokio_stream::iter([request.clone(), request])).await;
    assert_eq!(result.unwrap_err().code(), Code::InvalidArgument);
    drop(stop);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn metadata_does_not_start_lookup_after_decode_deadline() {
    let (_dir, server, _, request) = metadata_server().await;
    let lookups = server.service.metadata_lookups.clone();
    let calls = server.service.metadata_calls.clone().unwrap();
    let unadmitted = server
        .service
        .get_instance_metadata(Request::new(request.clone()))
        .await;
    assert_eq!(unadmitted.unwrap_err().code(), Code::Internal);
    assert_eq!(lookups.load(Ordering::Relaxed), 0);

    let mut rpc = ReadRequests {
        metadata_calls: Some(calls.clone()),
        inner: reads_server::ReadsServer::new(server.service),
    };

    for expired in [false, true] {
        let (send, recv) = mpsc::channel(1);
        let mut data = vec![0];
        data.extend(u32::try_from(request.encoded_len()).unwrap().to_be_bytes());
        request.encode(&mut data).unwrap();
        send.try_send(Ok(Frame::data(data.into()))).unwrap();
        let http_request = http::Request::post(METADATA_PATH)
            .header("content-type", "application/grpc")
            .body(tonic::body::Body::new(Input(recv)))
            .unwrap();
        let mut response = Box::pin(rpc.call(http_request));
        assert!(response.as_mut().now_or_never().is_none());
        assert_eq!(calls.available_permits(), ACTIVE_METADATA_CALLS - 1);
        if expired {
            // Resume the service only once a clean EOF and the original
            // deadline are both ready. The outer timeout polls the service first.
            tokio::time::advance(METADATA_TIMEOUT).await;
        }
        drop(send);
        let response = response.await.unwrap();
        let status = response.headers().get(Status::GRPC_STATUS);
        if expired {
            assert_eq!(status.unwrap(), "4");
        } else {
            assert!(status.is_none(), "live call failed: {status:?}");
        }
        assert_eq!(lookups.load(Ordering::Relaxed), 1);
        assert_eq!(calls.available_permits(), ACTIVE_METADATA_CALLS);
    }
}

#[tokio::test]
async fn metadata_bounds_decode_and_releases_cancelled_calls() {
    let (_dir, server, channel, request) = metadata_server().await;
    let calls = server.service.metadata_calls.clone().unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let mut held = Vec::new();
    timeout(METADATA_TIMEOUT / 2, async {
        for _ in 0..ACTIVE_METADATA_CALLS {
            let (send, recv) = mpsc::channel(1);
            send.try_send(request.clone()).unwrap();
            let call = tokio::spawn(metadata_call(channel.clone(), ReceiverStream::new(recv)));
            held.push((send, call));
        }
        while calls.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
        let overload = metadata_call(channel.clone(), tokio_stream::pending()).await;
        assert_eq!(overload.unwrap_err().code(), Code::ResourceExhausted);
        let (_send, victim) = held.pop().unwrap();
        victim.abort();
        assert!(victim.await.unwrap_err().is_cancelled());
        while calls.available_permits() == 0 {
            tokio::task::yield_now().await;
        }
        metadata_call(channel.clone(), tokio_stream::once(request))
            .await
            .unwrap();
    })
    .await
    .expect("admission and cancellation must precede natural timeout");

    // Still waiting for half-close: shutdown must drain even with live senders.
    drop(stop);
    timeout(METADATA_TIMEOUT + Duration::from_secs(2), async {
        for (_send, call) in held {
            assert_eq!(
                call.await.unwrap().unwrap_err().code(),
                Code::DeadlineExceeded
            );
        }
        task.await.unwrap().unwrap();
        assert_eq!(calls.available_permits(), ACTIVE_METADATA_CALLS);
    })
    .await
    .unwrap();
}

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
        metadata_calls: None,
        list_local_accounts: false,
        list_pending_access_requests: false,
        metadata_lookups: Default::default(),
        reads: Arc::new(Semaphore::new(ACTIVE_READS)),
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
