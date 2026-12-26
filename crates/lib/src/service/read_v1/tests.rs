use std::{
    path::Path,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::Stream;
use http_body::{Body as HttpBody, Frame};
use tokio::{
    net::UnixListener,
    sync::{mpsc, oneshot, watch},
    time::timeout,
};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::{
    Request, Response, Status, Streaming,
    body::Body,
    codegen::{Bytes, http},
    transport::{Endpoint, Server},
};
use tower::util::MapResponseLayer;

use crate::{
    Database, DatabaseKey, ID, Instance, NewAccount, PrivateKey, Snapshot as Cut,
    auth::{DelegationStep, KeyHint, SigKey, validation::delegation::MAX_DELEGATION_STEPS},
    backend::database::InMemory,
    crdt::Doc,
    state::{ComputedDoc, ReadContext, ReadScope, StateReader},
    store::DocStore,
};

use super::{ReadClient, ReadError, ReadServer, wire::*};

const FIXTURE_DB: &str = "bafyr4iac6a3ogzhcoaxeyretr36jxbzuulsmniwbgqh34livdmfphskawq";
const FIXTURE_TIP: &str = "bafyr4ibjn2smxkt2elzmt77eyz7ghe2xularxakepduwve3rml5kgjc4nu";
const PRODUCER: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
// OpenSSL signature over the canonical Capture transcript, not protobuf encoding.
const CAPTURE_PROOF: &str = concat!(
    "5c8d4aaf883ee67b327b40e16364fc3af8e5374b636ac564fb1f7a32f6b2f04d34",
    "5563bef807de2cd5e78c85a9390ff5254dccaa6cc88518765bde143c164e01",
);

pub(super) fn key() -> DatabaseKey {
    DatabaseKey::new(PrivateKey::from_bytes("ed25519", &[0x53; 32]).unwrap())
}

pub(super) fn query(key: &DatabaseKey, database: &ID) -> Query {
    let public = key.public_key();
    Query {
        revision: REVISION,
        database: database.to_string(),
        public_key: public.to_prefixed_string(),
        identity: Some(identity(key.identity(), &public).unwrap()),
        require: Vec::new(),
        operation: Some(query::Operation::Capture(Capture {})),
    }
}

// Do not allow the raw Channel to silently reconnect after a failed RPC.
async fn connect_raw_once(path: &Path) -> reads_client::ReadsClient<tonic::transport::Channel> {
    let mut socket = Some(tokio::net::UnixStream::connect(path).await.unwrap());
    let channel = Endpoint::from_static("http://[::]")
        .connect_with_connector(tower::service_fn(move |_| {
            std::future::ready(
                socket
                    .take()
                    .map(hyper_util::rt::TokioIo::new)
                    .ok_or_else(|| std::io::Error::other("test connection closed")),
            )
        }))
        .await
        .unwrap();
    reads_client::ReadsClient::new(channel)
}

fn history_query(key: &DatabaseKey, database: &ID, at: &Cut) -> Query {
    let mut query = query(key, database);
    query.operation = Some(query::Operation::History(History {
        at: Some(snapshot(at)),
    }));
    query
}

async fn prove(
    client: &mut reads_client::ReadsClient<tonic::transport::Channel>,
    key: &DatabaseKey,
    query: Query,
) -> Streaming<ReadFrame> {
    let expected = match query.operation.as_ref().unwrap() {
        query::Operation::Capture(_) => Format::Snapshot,
        query::Operation::State(_) => Format::Doc,
        query::Operation::History(_) => Format::CarV1,
    };
    let plan = Plan::parse(query.clone()).unwrap();
    let (send, recv) = mpsc::channel(1);
    send.try_send(ReadInput {
        frame: Some(read_input::Frame::Query(query)),
    })
    .unwrap();
    let mut response = client
        .read(ReceiverStream::new(recv))
        .await
        .unwrap()
        .into_inner();
    let Some(read_frame::Frame::Challenge(challenge)) =
        response.message().await.unwrap().unwrap().frame
    else {
        panic!("expected proof challenge");
    };
    send.send(ReadInput {
        frame: Some(read_input::Frame::Signature(
            key.signing_key().sign(&plan.transcript(&challenge)),
        )),
    })
    .await
    .unwrap();
    drop(send);
    assert!(matches!(
        response.message().await.unwrap().unwrap().frame,
        Some(read_frame::Frame::Start(context)) if context.format == i32::from(expected)
    ));
    response
}

#[tokio::test]
async fn capture_only_rejects_raw_state_and_history_and_drains_capture() {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("fixture")
            .await?
            .set("value", "not available over Capture")
            .await
    })
    .await
    .unwrap();
    let cut = db.snapshot().await.unwrap();
    let at = snapshot(&cut);
    let capture = query(&key, db.root_id());
    let history = history_query(&key, db.root_id(), &cut);
    let mut state = capture.clone();
    state.require.push(STATE.into());
    state.operation = Some(query::Operation::State(State {
        at: Some(at.clone()),
        store: "fixture".into(),
        projection: ComputedDoc::PROJECTION.into(),
    }));
    assert!(Plan::parse(state.clone()).is_ok());
    assert!(Plan::parse(history.clone()).is_ok());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind_capture_only(instance, &path)
        .await
        .unwrap();
    let (stop, shutdown) = watch::channel(());
    let mut task = tokio::spawn(server.run(shutdown));
    timeout(Duration::from_secs(5), async {
        // Keep the probe on the original connection: after GOAWAY a new
        // channel must not silently reconnect and admit another stream.
        let mut rpc = connect_raw_once(&path).await;
        let caps = rpc
            .get_capabilities(CapabilityRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(caps.revision, REVISION);
        assert!(!caps.state_v1);
        assert_eq!((caps.chunk_bytes, caps.object_bytes), (0, 0));
        assert!(!caps.history_v1);
        assert_eq!((caps.history_entries, caps.history_bytes), (0, 0));

        // Bypass capability negotiation: both valid queries must end before proof.
        for (operation, query) in [("State", state), ("History", history)] {
            let mut denied = rpc
                .read(tokio_stream::iter([ReadInput {
                    frame: Some(read_input::Frame::Query(query)),
                }]))
                .await
                .unwrap()
                .into_inner();
            let first = denied.message().await.unwrap().unwrap().frame;
            assert!(
                matches!(&first, Some(read_frame::Frame::End(end))
                    if end.outcome == i32::from(Outcome::Unsupported) && end.context.is_none()),
                "Capture-only {operation}: expected Unsupported before proof, got {first:?}"
            );
            assert!(denied.message().await.unwrap().is_none());
        }

        let plan = Plan::parse(capture.clone()).unwrap();
        let (send, recv) = mpsc::channel(1);
        send.try_send(ReadInput {
            frame: Some(read_input::Frame::Query(capture)),
        })
        .unwrap();
        let mut response = rpc
            .read(ReceiverStream::new(recv))
            .await
            .unwrap()
            .into_inner();
        let Some(read_frame::Frame::Challenge(challenge)) =
            response.message().await.unwrap().unwrap().frame
        else {
            panic!("Capture was not admitted to proof");
        };
        drop(stop);
        // Do not release the proof until shutdown has actually stopped new
        // streams. Withholding proof holds this admitted Capture across it.
        timeout(Duration::from_secs(2), async {
            while rpc.get_capabilities(CapabilityRequest {}).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("shutdown still admitted new RPCs");
        assert!(
            !task.is_finished(),
            "shutdown did not drain admitted Capture"
        );
        send.send(ReadInput {
            frame: Some(read_input::Frame::Signature(
                key.signing_key().sign(&plan.transcript(&challenge)),
            )),
        })
        .await
        .unwrap();
        drop(send);
        let Some(read_frame::Frame::Start(start)) =
            response.message().await.unwrap().unwrap().frame
        else {
            panic!("missing Capture Start during drain");
        };
        assert_eq!(start.at, Some(at));
        assert_eq!(start.producer, caps.producer);
        assert!(matches!(
            response.message().await.unwrap().unwrap().frame,
            Some(read_frame::Frame::End(end))
                if end.outcome == i32::from(Outcome::Complete) && end.context == Some(start)
        ));
        assert!(response.message().await.unwrap().is_none());
        (&mut task).await.unwrap().unwrap();
    })
    .await
    .expect("Capture-only protocol or shutdown stalled");
    assert!(!path.exists());
}

#[tokio::test]
async fn state_selector_utf8_byte_boundary() {
    use prost::Message;

    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    let boundary = "é".repeat(128);
    let overlong = "é".repeat(129);
    for (name, value) in [(&boundary, "boundary"), (&overlong, "overlong")] {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>(name)
                .await?
                .set("value", value)
                .await
        })
        .await
        .unwrap();
    }
    let reader = StateReader::new(&instance, &key);
    let at = reader
        .capture(db.root_id(), ReadScope::Verified)
        .await
        .unwrap();
    let native = reader.read_doc(&at, &overlong).await.unwrap();
    assert_eq!(native.value.get_as::<&str>("value"), Some("overlong"));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance, &path).await.unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    timeout(Duration::from_secs(10), async {
        let mut rpc = connect_raw_once(&path).await;
        let sdk = ReadClient::connect(&path).await.unwrap();
        let capture = query(&key, db.root_id());
        let cut = snapshot(at.snapshot());
        for name in ["", overlong.as_str()] {
            let mut state = capture.clone();
            state.require.push(STATE.into());
            state.operation = Some(query::Operation::State(State {
                at: Some(cut.clone()),
                store: name.into(),
                projection: ComputedDoc::PROJECTION.into(),
            }));
            let input = ReadInput {
                frame: Some(read_input::Frame::Query(state)),
            };
            assert!(input.encoded_len() <= MESSAGE_BYTES);
            let result = sdk.read_state(&key, &at, name, 1024).await;
            let mut denied = rpc
                .read(tokio_stream::iter([input]))
                .await
                .unwrap()
                .into_inner();
            let first = denied.message().await.unwrap().unwrap().frame;
            assert!(
                matches!(&first, Some(read_frame::Frame::End(end))
                    if end.outcome == i32::from(Outcome::Unsupported) && end.context.is_none())
                    && matches!(result, Err(ReadError::Unsupported)),
                "{}-byte selector: expected Unsupported, got raw {first:?}, SDK {result:?}",
                name.len()
            );
            assert!(denied.message().await.unwrap().is_none());
        }

        let mut response = prove(&mut rpc, &key, capture).await;
        assert!(matches!(
            response.message().await.unwrap().unwrap().frame,
            Some(read_frame::Frame::End(end))
                if end.outcome == i32::from(Outcome::Complete)
                    && end.context.as_ref().and_then(|ctx| ctx.at.as_ref()) == Some(&cut)
        ));
        assert!(response.message().await.unwrap().is_none());

        let delivered = sdk.read_state(&key, &at, &boundary, 1024).await.unwrap();
        assert_eq!(delivered.source.at, at);
        assert_eq!(delivered.store, boundary);
        assert_eq!(delivered.value.get_as::<&str>("value"), Some("boundary"));
    })
    .await
    .expect("State selector boundary or channel progress stalled");
    drop(stop);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn same_channel_progress_during_state_fold() {
    use crate::state::bounded::BULK_MERGES;

    const COUNT: usize = 128;
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    for i in 0..COUNT {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>("bulk")
                .await?
                .set(&i.to_string(), "value")
                .await
        })
        .await
        .unwrap();
    }
    let mut state = query(&key, db.root_id());
    state.require.push(STATE.into());
    state.operation = Some(query::Operation::State(State {
        at: Some(snapshot(&db.snapshot().await.unwrap())),
        store: "bulk".into(),
        projection: ComputedDoc::PROJECTION.into(),
    }));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance, &path).await.unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = reads_client::ReadsClient::new(channel);
    let mut probe = client.clone();
    BULK_MERGES.set(0);
    timeout(Duration::from_secs(10), async {
        let (_, mut response) = tokio::join!(
            async {
                while BULK_MERGES.get() == 0 {
                    tokio::task::yield_now().await;
                }
                probe.get_capabilities(CapabilityRequest {}).await.unwrap();
                assert!(
                    BULK_MERGES.get() < COUNT,
                    "probe starved until fold finished"
                );
            },
            prove(&mut client, &key, state)
        );
        assert_eq!(BULK_MERGES.get(), COUNT);
        while let Some(frame) = response.message().await.unwrap() {
            if let Some(read_frame::Frame::End(end)) = frame.frame {
                assert_eq!(end.outcome, i32::from(Outcome::Complete));
                return;
            }
        }
        panic!("missing Complete");
    })
    .await
    .unwrap();
    drop(stop);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn stalled_state_releases_read_budget_and_does_not_block_shutdown() {
    stalled_read_releases_budget_and_does_not_block_shutdown(Format::Doc).await;
}

#[tokio::test]
async fn stalled_history_car_releases_read_budget_and_does_not_block_shutdown() {
    stalled_read_releases_budget_and_does_not_block_shutdown(Format::CarV1).await;
}

async fn stalled_read_releases_budget_and_does_not_block_shutdown(format: Format) {
    const WORK: Duration = Duration::from_secs(3);
    const TEST_WAIT: Duration = Duration::from_secs(10);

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
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("large")
            .await?
            .set("value", "x".repeat(16 * CHUNK_BYTES))
            .await
    })
    .await
    .unwrap();
    let at = db.snapshot().await.unwrap();
    let read = if format == Format::CarV1 {
        history_query(&key, db.root_id(), &at)
    } else {
        let mut state = query(&key, db.root_id());
        state.require.push(STATE.into());
        state.operation = Some(query::Operation::State(State {
            at: Some(snapshot(&at)),
            store: "large".into(),
            projection: ComputedDoc::PROJECTION.into(),
        }));
        state
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let mut server = ReadServer::bind(instance, &path).await.unwrap();
    let reads = server.test_read_budget(WORK);
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .initial_stream_window_size(Some(MESSAGE_BYTES as u32))
        .initial_connection_window_size(Some(4 * MESSAGE_BYTES as u32))
        .connect()
        .await
        .unwrap();
    let mut client = reads_client::ReadsClient::new(channel);

    let mut stalled = timeout(TEST_WAIT, prove(&mut client, &key, read.clone()))
        .await
        .unwrap();
    timeout(TEST_WAIT, read_full_chunk(&mut stalled, format))
        .await
        .unwrap();
    // Do not poll this response again until after expiry and another signed read.
    // Leave a second read awaiting proof. Both phases must return their
    // permits without the client closing either side of the pending proof.
    let (unsigned, pending) = mpsc::channel(1);
    unsigned
        .try_send(ReadInput {
            frame: Some(read_input::Frame::Query(query(&key, db.root_id()))),
        })
        .unwrap();
    let mut proof = timeout(TEST_WAIT, client.read(ReceiverStream::new(pending)))
        .await
        .unwrap()
        .unwrap()
        .into_inner();
    assert!(matches!(
        timeout(TEST_WAIT, proof.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .frame,
        Some(read_frame::Frame::Challenge(_))
    ));
    assert_eq!(reads.available_permits(), ACTIVE_READS - 2);
    let all_slots = timeout(
        WORK + Duration::from_secs(1),
        reads.acquire_many(ACTIVE_READS as u32),
    )
    .await
    .expect("stalled response retained the read permit past its deadline")
    .unwrap();
    drop(all_slots);
    assert_eq!(
        timeout(TEST_WAIT, proof.message())
            .await
            .unwrap()
            .unwrap_err()
            .code(),
        tonic::Code::DeadlineExceeded
    );
    drop(unsigned);

    // The original HTTP/2 stream stays open, but the same channel can now
    // complete another signed read without draining or resetting that stream.
    let mut capture = timeout(
        TEST_WAIT,
        prove(&mut client, &key, query(&key, db.root_id())),
    )
    .await
    .unwrap();
    timeout(TEST_WAIT, async {
        assert!(matches!(
            capture.message().await.unwrap().unwrap().frame,
            Some(read_frame::Frame::End(end)) if end.outcome == i32::from(Outcome::Complete)
        ));
        assert!(capture.message().await.unwrap().is_none());
    })
    .await
    .unwrap();

    timeout(TEST_WAIT, async {
        loop {
            match stalled.message().await.unwrap().unwrap().frame.unwrap() {
                read_frame::Frame::Data(_) => continue,
                read_frame::Frame::End(end) => {
                    assert_eq!(end.outcome, i32::from(Outcome::Limit));
                    assert!(end.context.is_none());
                    break;
                }
                frame => panic!("unexpected frame after Start: {frame:?}"),
            }
        }
        assert!(stalled.message().await.unwrap().is_none());
    })
    .await
    .unwrap();

    let dropped = timeout(TEST_WAIT, prove(&mut client, &key, read.clone()))
        .await
        .unwrap();
    assert_eq!(reads.available_permits(), ACTIVE_READS - 1);
    drop(dropped);
    drop(
        timeout(
            Duration::from_secs(1),
            reads.acquire_many(ACTIVE_READS as u32),
        )
        .await
        .expect("peer reset did not promptly release the read permit")
        .unwrap(),
    );

    let mut stalled = timeout(TEST_WAIT, prove(&mut client, &key, read))
        .await
        .unwrap();
    timeout(TEST_WAIT, read_full_chunk(&mut stalled, format))
        .await
        .unwrap();
    assert_eq!(reads.available_permits(), ACTIVE_READS - 1);
    drop(stop);
    timeout(Duration::from_secs(1), task)
        .await
        .expect("shutdown waited on a backpressured connection")
        .unwrap()
        .unwrap();
    assert!(!path.exists());
    timeout(Duration::from_secs(1), async {
        let _all = reads.acquire_many(ACTIVE_READS as u32).await.unwrap();
        loop {
            match stalled.message().await {
                Err(_) => break,
                Ok(Some(ReadFrame {
                    frame: Some(read_frame::Frame::Data(_)),
                })) => continue,
                other => panic!("expected connection termination, got {other:?}"),
            }
        }
    })
    .await
    .expect("shutdown left connection or read permit live");
}

async fn read_full_chunk(stream: &mut Streaming<ReadFrame>, format: Format) {
    loop {
        match stream.message().await.unwrap().unwrap().frame {
            Some(read_frame::Frame::Data(data)) if data.len() == CHUNK_BYTES => return,
            // History sends the CAR header and block framing separately.
            Some(read_frame::Frame::Data(data))
                if format == Format::CarV1 && !data.is_empty() && data.len() < CHUNK_BYTES => {}
            frame => panic!("expected a body chunk, got {frame:?}"),
        }
    }
}

#[test]
fn state_proof_binds_store_and_normalized_cut() {
    let challenge = Challenge {
        producer: PRODUCER.to_vec(),
        nonce: (16..48).collect(),
    };
    let proof = hex::decode(concat!(
        "53323e0f09428c84f06767d1b825837f8a1928a85a834c80aefccac4ccf79bec0f",
        "d475deb5867ddf5722431bb780b84edb26dea9224ef9b2fa28a39194193006",
    ))
    .unwrap();
    let verify = |store: &str, tip: &str| {
        let mut q = query(&key(), &ID::parse(FIXTURE_DB).unwrap());
        q.require.push(STATE.into());
        q.operation = Some(query::Operation::State(State {
            at: Some(Snapshot {
                tips: vec![tip.into(), tip.into()],
            }),
            store: store.into(),
            projection: "eidetica/doc:v0".into(),
        }));
        let plan = Plan::parse(q).unwrap();
        plan.key.verify(&plan.transcript(&challenge), &proof)
    };
    verify("data", FIXTURE_TIP).unwrap();
    assert!(verify("other", FIXTURE_TIP).is_err());
    assert!(verify("data", FIXTURE_DB).is_err());
}

#[derive(Clone, Copy, Debug)]
enum Script {
    Complete,
    ChangedProducer,
    OversizedStart,
    EmptyStart,
    MissingStartCut,
    EarlyLimit,
    EarlyRefusal,
    EarlyLimitLostTrailers,
    DeniedAfterProof,
    LimitAfterStart,
    MissingTerminal,
    LostTrailers,
    CaptureOnly,
    WrongStore,
    OversizedObject,
    LateLimit,
    LateRefusal,
    LateAbsence,
    NoHistory,
    OmittedRoot,
    WrongCut,
    ByteLimit,
    CountLimit,
    EmptyChunk,
    OversizedChunk,
    LateLimitLostTrailers,
    Stall,
}

#[derive(Clone, Copy)]
struct ScriptedRead;

#[derive(Clone, Copy, Debug)]
enum ResponseFraming {
    Original,
    Chunked,
    PartialHeader,
    PartialPayload,
}

#[derive(Clone, Copy, Debug)]
enum ResponseStatus {
    Original,
    HttpError,
    MissingTrailers,
    MissingCode,
    SingleOk,
    DuplicateOk,
    Conflicting,
    NonOk,
    MalformedCode,
    Details,
    MalformedDetails,
    DuplicateDetails,
}

impl ResponseStatus {
    fn apply(self, headers: &mut http::HeaderMap) {
        let value = http::HeaderValue::from_static;
        match self {
            Self::Original | Self::HttpError | Self::MissingTrailers => {}
            Self::MissingCode => {
                headers.remove(Status::GRPC_STATUS);
                headers.insert("x-fixture", value("done"));
            }
            Self::SingleOk => {
                headers.insert(Status::GRPC_STATUS, value("0"));
            }
            Self::DuplicateOk => {
                headers.insert(Status::GRPC_STATUS, value("0"));
                headers.append(Status::GRPC_STATUS, value("0"));
            }
            Self::Conflicting => {
                headers.insert(Status::GRPC_STATUS, value("0"));
                headers.append(Status::GRPC_STATUS, value("13"));
            }
            Self::NonOk => {
                headers.insert(Status::GRPC_STATUS, value("13"));
            }
            Self::MalformedCode => {
                headers.insert(Status::GRPC_STATUS, value("invalid"));
            }
            Self::Details | Self::DuplicateDetails => {
                // Base64-encoded gRPC Status { code: 13, message: "test" }.
                let details = value("CA0SBHRlc3Q");
                headers.insert(Status::GRPC_STATUS_DETAILS, details.clone());
                if matches!(self, Self::DuplicateDetails) {
                    headers.append(Status::GRPC_STATUS_DETAILS, details);
                }
            }
            Self::MalformedDetails => {
                headers.insert(Status::GRPC_STATUS_DETAILS, value("!"));
            }
        }
    }
}

struct FramedBody {
    inner: Body,
    queued: Option<Frame<Bytes>>,
    framing: ResponseFraming,
    completion: ResponseStatus,
}

impl HttpBody for FramedBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        if let Some(frame) = self.queued.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        let mut frame = match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => frame,
            other => return other,
        };
        if let Some(data) = frame
            .data_mut()
            .filter(|data| data.len() > 2 && !matches!(self.framing, ResponseFraming::Original))
        {
            // Split within the gRPC header to exercise reassembly across DATA frames.
            let head = Frame::data(data.split_to(2));
            self.queued = Some(frame);
            frame = head;
        } else if let Some(trailers) = frame.trailers_mut() {
            if matches!(self.completion, ResponseStatus::MissingTrailers) {
                return Poll::Ready(None);
            }
            self.completion.apply(trailers);
            let suffix: &'static [u8] = match self.framing {
                ResponseFraming::Original | ResponseFraming::Chunked => &[],
                ResponseFraming::PartialHeader => &[0, 0],
                ResponseFraming::PartialPayload => &[0, 0, 0, 0, 2, 0x0a],
            };
            if !suffix.is_empty() {
                self.queued = Some(frame);
                frame = Frame::data(Bytes::from_static(suffix));
            }
        }
        Poll::Ready(Some(Ok(frame)))
    }
}

#[tonic::async_trait]
impl reads_server::Reads for Script {
    type ReadStream = Pin<Box<dyn Stream<Item = Result<ReadFrame, Status>> + Send>>;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: PRODUCER.to_vec(),
            state_v1: !matches!(self, Script::CaptureOnly),
            history_v1: !matches!(self, Script::NoHistory | Script::CaptureOnly),
            history_entries: if matches!(self, Script::CountLimit) {
                1
            } else {
                2
            },
            history_bytes: if matches!(self, Script::ByteLimit) {
                800
            } else {
                2048
            },
            chunk_bytes: CHUNK_BYTES as u32,
            object_bytes: if matches!(self, Script::OversizedObject) {
                1
            } else {
                OBJECT_BYTES as u32
            },
        }))
    }

    async fn read(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<Self::ReadStream>, Status> {
        use read_frame::Frame;
        let script = *self;
        let mut input = request.into_inner();
        let stream: Self::ReadStream = Box::pin(async_stream::try_stream! {
            let Some(read_input::Frame::Query(query)) = input.message().await?.and_then(|m| m.frame) else {
                Err(Status::invalid_argument("expected query"))?;
                return;
            };
            let history = matches!(query.operation, Some(query::Operation::History(_)));
            let plan = Plan::parse(query).unwrap();
            let frame = |frame| ReadFrame { frame: Some(frame) };
            if matches!(script, Script::EarlyLimit | Script::EarlyLimitLostTrailers | Script::EarlyRefusal) {
                let outcome = if matches!(script, Script::EarlyRefusal) { Outcome::Refused } else { Outcome::Limit };
                yield frame(Frame::End(End { outcome: outcome.into(), context: None }));
                let tail = input.message().await?;
                assert!(tail.is_none());
                if matches!(script, Script::EarlyLimitLostTrailers) {
                    Err(Status::unavailable("injected loss after Limit"))?;
                }
                return;
            }
            let mut challenge = Challenge { producer: PRODUCER.to_vec(), nonce: (16..48).collect() };
            if matches!(script, Script::ChangedProducer) {
                challenge.producer[0] ^= 1;
            }
            yield frame(Frame::Challenge(challenge.clone()));
            let Some(read_input::Frame::Signature(proof)) = input.message().await?.and_then(|m| m.frame) else {
                Err(Status::invalid_argument("expected proof"))?;
                return;
            };
            if matches!(plan.operation, Operation::Capture) {
                assert_eq!(hex::encode(proof), CAPTURE_PROOF);
            } else {
                plan.key.verify(&plan.transcript(&challenge), &proof).unwrap();
                if history {
                    assert!(!matches!(script, Script::NoHistory));
                    assert_ne!(hex::encode(proof), CAPTURE_PROOF);
                }
            }
            let tail = input.message().await?;
            assert!(tail.is_none());
            if matches!(script, Script::DeniedAfterProof) {
                yield frame(Frame::End(End { outcome: Outcome::Denied.into(), context: None }));
                return;
            }
            let root = Cut::from([plan.database.clone()]);
            let mut context = plan.wire_context(PRODUCER, &root);
            match script {
                Script::OversizedStart => {
                    context.at.as_mut().unwrap().tips = vec![plan.database.to_string(); MAX_TIPS + 1];
                }
                Script::EmptyStart => context.at.as_mut().unwrap().tips.clear(),
                Script::MissingStartCut => context.at = None,
                Script::WrongStore => context.store.push('x'),
                Script::WrongCut => context.at = Some(snapshot(&root)),
                _ => {}
            }
            yield frame(Frame::Start(context.clone()));
            if matches!(plan.operation, Operation::State { .. }) {
                // Even a complete, decodable body must remain provisional.
                yield frame(Frame::Data(serde_json::to_vec(&Doc::new()).unwrap().into()));
                let failure = match script {
                    Script::LateLimit => Some(Outcome::Limit),
                    Script::LateRefusal => Some(Outcome::Refused),
                    Script::LateAbsence => Some(Outcome::StoreNotFound),
                    _ => None,
                };
                if let Some(outcome) = failure {
                    yield frame(Frame::End(End { outcome: outcome.into(), context: None }));
                    return;
                }
            }
            if history {
                let mut car = hex::decode(super::car_fixture::CAR).unwrap();
                if matches!(script, Script::OmittedRoot) {
                    let (header, body) = unsigned_varint::decode::usize(&car).unwrap();
                    let (first, body) = unsigned_varint::decode::usize(&body[header..]).unwrap();
                    car.truncate(car.len() - body.len() + first);
                }
                if matches!(script, Script::Stall) {
                    yield frame(Frame::Data(car[..1].to_vec().into()));
                    std::future::pending::<()>().await;
                }
                match script {
                    Script::EmptyChunk => yield frame(Frame::Data(Default::default())),
                    Script::OversizedChunk => {
                        yield frame(Frame::Data(vec![0; CHUNK_BYTES + 1].into()));
                    }
                    _ => {}
                }
                for byte in car {
                    yield frame(Frame::Data(vec![byte].into()));
                }
                if matches!(script, Script::LateRefusal) {
                    yield frame(Frame::End(End { outcome: Outcome::Refused.into(), context: None }));
                    return;
                }
                if matches!(script, Script::LateLimit | Script::LateLimitLostTrailers) {
                    yield frame(Frame::End(End { outcome: Outcome::Limit.into(), context: None }));
                    if matches!(script, Script::LateLimitLostTrailers) {
                        tokio::task::yield_now().await;
                        Err(Status::unavailable("injected loss after Limit"))?;
                    }
                    return;
                }
            }
            if matches!(script, Script::MissingTerminal) {
                return;
            }
            if matches!(script, Script::LimitAfterStart) {
                yield frame(Frame::End(End { outcome: Outcome::Limit.into(), context: None }));
                return;
            }
            yield frame(Frame::End(End { outcome: Outcome::Complete.into(), context: Some(context) }));
            if matches!(script, Script::LostTrailers) {
                // Make the terminal available before injecting non-OK trailers.
                tokio::task::yield_now().await;
                Err(Status::unavailable("injected loss after Complete"))?;
            }
        });
        let mut response = Response::new(stream);
        response.extensions_mut().insert(ScriptedRead);
        Ok(response)
    }
}

async fn scripted_capture(script: Script) -> Result<super::Source, ReadError> {
    scripted_capture_with(script, key()).await
}

async fn scripted_capture_with(
    script: Script,
    key: DatabaseKey,
) -> Result<super::Source, ReadError> {
    scripted_read_with(
        script,
        key,
        None,
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
    )
    .await
}

async fn scripted_read(script: Script, state: bool) -> Result<super::Source, ReadError> {
    scripted_read_with(
        script,
        key(),
        state.then_some(1024),
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
    )
    .await
}

async fn scripted_read_with(
    script: Script,
    key: DatabaseKey,
    state_max_bytes: Option<usize>,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
) -> Result<super::Source, ReadError> {
    scripted_with_status(script, initial, completion, framing, async |client| {
        let db = ID::parse(FIXTURE_DB).unwrap();
        if let Some(max_bytes) = state_max_bytes {
            let at = ReadContext::at(db.clone(), Cut::from([db]), ReadScope::Verified);
            client
                .read_state(&key, &at, "table", max_bytes)
                .await
                .map(|doc| doc.source)
        } else {
            client.capture(&key, &db).await
        }
    })
    .await
}

async fn scripted<T>(script: Script, call: impl AsyncFnOnce(ReadClient) -> T) -> T {
    scripted_with_status(
        script,
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
        call,
    )
    .await
}

async fn scripted_with_status<T>(
    script: Script,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
    call: impl AsyncFnOnce(ReadClient) -> T,
) -> T {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let incoming = UnixListenerStream::new(UnixListener::bind(&path).unwrap());
    let (stop, shutdown) = oneshot::channel::<()>();
    let task = tokio::spawn(
        Server::builder()
            // Inject at the HTTP layer: Tonic strips reserved status metadata
            // from the service's gRPC response before encoding it.
            .layer(MapResponseLayer::new(
                move |mut response: http::Response<Body>| {
                    if response.extensions().get::<ScriptedRead>().is_some() {
                        if matches!(initial, ResponseStatus::HttpError) {
                            *response.status_mut() = http::StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        initial.apply(response.headers_mut());
                        if !matches!(framing, ResponseFraming::Original)
                            || !matches!(completion, ResponseStatus::Original)
                        {
                            response = response.map(|inner| {
                                Body::new(FramedBody {
                                    inner,
                                    queued: None,
                                    framing,
                                    completion,
                                })
                            });
                        }
                    }
                    response
                },
            ))
            .add_service(reads_server::ReadsServer::new(script))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown.await;
            }),
    );
    let client = ReadClient::connect(path).await.unwrap();
    let result = timeout(Duration::from_secs(5), call(client)).await.unwrap();
    drop(stop);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result
}

#[tokio::test]
async fn local_query_limit_is_not_a_server_limit() {
    let signing_key = key().signing_key().clone();
    let identity = SigKey::Delegation {
        hint: KeyHint::from_pubkey(&key().public_key()),
        path: vec![
            DelegationStep {
                tree: ID::parse(FIXTURE_DB).unwrap(),
                tips: Vec::new(),
            };
            MAX_DELEGATION_STEPS + 1
        ],
    };
    let key = DatabaseKey::with_identity(signing_key, identity);
    let result = scripted_capture_with(Script::Complete, key).await;
    assert!(matches!(result, Err(ReadError::LocalLimit)), "{result:?}");
}

#[tokio::test]
async fn oversized_start_is_not_a_server_limit() {
    let result = scripted_capture(Script::OversizedStart).await;
    assert!(
        matches!(result, Err(ReadError::InvalidData(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn empty_start_cut_is_invalid_data() {
    let result = scripted_capture(Script::EmptyStart).await;
    assert!(
        matches!(result, Err(ReadError::InvalidData(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn missing_start_cut_is_invalid_data() {
    let result = scripted_capture(Script::MissingStartCut).await;
    assert!(
        matches!(result, Err(ReadError::InvalidData(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn advertised_object_cap_is_distinct_from_local_byte_cap() {
    let result = scripted_read_with(
        Script::Complete,
        key(),
        Some(1),
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
    )
    .await;
    assert!(matches!(result, Err(ReadError::LocalLimit)), "{result:?}");
    for max_bytes in [1, 1024] {
        let result = scripted_read_with(
            Script::OversizedObject,
            key(),
            Some(max_bytes),
            ResponseStatus::Original,
            ResponseStatus::Original,
            ResponseFraming::Original,
        )
        .await;
        assert!(
            matches!(result, Err(ReadError::InvalidData(_))),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn capture_requires_terminal_and_clean_trailers() {
    let source = scripted_capture(Script::Complete).await.unwrap();
    assert_eq!(source.database().to_string(), FIXTURE_DB);
    assert_eq!(source.producer, PRODUCER);
    assert!(matches!(
        scripted_capture(Script::ChangedProducer).await,
        Err(ReadError::InvalidData(_))
    ));
    assert!(matches!(
        scripted_capture(Script::EarlyLimit).await,
        Err(ReadError::Limit)
    ));
    for script in [
        Script::EarlyLimitLostTrailers,
        Script::MissingTerminal,
        Script::LostTrailers,
    ] {
        let result = scripted_capture(script).await;
        assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}");
    }
}

// (script, State rather than Capture). Late failures follow a decodable Data frame.
const TERMINAL_SCRIPTS: [(Script, bool); 9] = [
    (Script::Complete, false),
    (Script::EarlyLimit, false),
    (Script::DeniedAfterProof, false),
    (Script::LimitAfterStart, false),
    (Script::Complete, true),
    (Script::EarlyLimit, true),
    (Script::DeniedAfterProof, true),
    (Script::LateLimit, true),
    (Script::LateRefusal, true),
];

async fn read_framing_mismatches(framing: ResponseFraming) -> Vec<String> {
    let database = ID::parse(FIXTURE_DB).unwrap();
    let at = ReadContext::at(database.clone(), Cut::from([database]), ReadScope::Verified);
    let mut mismatches = Vec::new();
    for (script, state) in TERMINAL_SCRIPTS {
        let result = scripted_read_with(
            script,
            key(),
            state.then_some(1024),
            ResponseStatus::Original,
            ResponseStatus::Original,
            framing,
        )
        .await;
        let (expected, matches) = if matches!(framing, ResponseFraming::Chunked) {
            match script {
                Script::Complete => (
                    "the exact source",
                    matches!(&result, Ok(source) if source.at == at && source.producer == PRODUCER),
                ),
                Script::EarlyLimit | Script::LimitAfterStart | Script::LateLimit => {
                    ("Limit", matches!(result, Err(ReadError::Limit)))
                }
                Script::DeniedAfterProof => ("Denied", matches!(result, Err(ReadError::Denied))),
                Script::LateRefusal => ("Refused", matches!(result, Err(ReadError::Refused))),
                _ => unreachable!(),
            }
        } else {
            ("Incomplete", matches!(result, Err(ReadError::Incomplete)))
        };
        if !matches {
            mismatches.push(format!(
                "{framing:?}, {script:?}, state={state}: expected {expected}, got {result:?}"
            ));
        }
    }
    mismatches
}

#[tokio::test]
async fn read_accepts_complete_chunked_responses() {
    let mismatches = read_framing_mismatches(ResponseFraming::Chunked).await;
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn read_rejects_incomplete_framing_with_ok_trailers() {
    let mut mismatches = read_framing_mismatches(ResponseFraming::PartialHeader).await;
    mismatches.extend(read_framing_mismatches(ResponseFraming::PartialPayload).await);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn read_rejects_status_before_messages() {
    use ResponseStatus::*;

    for (script, initial, completion) in [
        (Script::Complete, HttpError, Original),
        (Script::EarlyLimit, HttpError, Original),
        (Script::DeniedAfterProof, HttpError, Original),
        (Script::EarlyLimit, SingleOk, MissingTrailers),
        (Script::LostTrailers, SingleOk, Original),
        (Script::EarlyLimit, DuplicateOk, Original),
        (Script::Complete, Conflicting, Original),
        (Script::DeniedAfterProof, NonOk, Original),
        (Script::LimitAfterStart, Details, Original),
        (Script::Complete, MalformedCode, Original),
        (Script::Complete, MalformedDetails, Original),
        (Script::Complete, DuplicateDetails, Original),
    ] {
        for state in [false, true] {
            let result = scripted_read_with(
                script,
                key(),
                state.then_some(1024),
                initial,
                completion,
                ResponseFraming::Original,
            )
            .await;
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "{script:?}, {initial:?}, {completion:?}, state={state}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn read_requires_one_clean_ok_trailer_for_terminal_outcomes() {
    use ResponseStatus::*;

    for (script, state) in TERMINAL_SCRIPTS {
        for completion in [
            MissingTrailers,
            MissingCode,
            DuplicateOk,
            Conflicting,
            NonOk,
            MalformedCode,
            Details,
            MalformedDetails,
            DuplicateDetails,
        ] {
            let result = scripted_read_with(
                script,
                key(),
                state.then_some(1024),
                Original,
                completion,
                ResponseFraming::Original,
            )
            .await;
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "{script:?}, {completion:?}, state={state}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn state_requires_negotiation_matching_context_and_clean_completion() {
    use Script::*;
    scripted_capture(CaptureOnly).await.unwrap();
    scripted_read(Complete, true).await.unwrap();
    assert!(matches!(
        scripted_read(CaptureOnly, true).await,
        Err(ReadError::Unsupported)
    ));
    assert!(matches!(
        scripted_read(LateLimit, true).await,
        Err(ReadError::Limit)
    ));
    assert!(matches!(
        scripted_read(LateRefusal, true).await,
        Err(ReadError::Refused)
    ));
    for script in [LateAbsence, WrongStore] {
        assert!(matches!(
            scripted_read(script, true).await,
            Err(ReadError::InvalidData(_))
        ));
    }
    for script in [MissingTerminal, LostTrailers] {
        assert!(matches!(
            scripted_read(script, true).await,
            Err(ReadError::Incomplete)
        ));
    }
}

#[tokio::test]
async fn capture_denies_replayed_proof_before_admission() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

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
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let admitted = Arc::new(AtomicUsize::new(0));
    let count = admitted.clone();
    let server = ReadServer::bind(instance, &path)
        .await
        .unwrap()
        .with_state_admission(Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            true
        }));
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    // Send State without negotiation, and actual unshipped operation tags.
    #[derive(Clone, prost::Message)]
    struct RawInput {
        #[prost(bytes, tag = "1")]
        query: Vec<u8>,
    }
    for tag in [7, 9] {
        let mut unsupported = query.clone();
        unsupported.operation = None;
        let mut bytes = prost::Message::encode_to_vec(&unsupported);
        bytes.extend([(tag << 3) | 2, 0]);
        let mut rpc = tonic::client::Grpc::new(channel.clone());
        rpc.ready().await.unwrap();
        let mut request = Request::new(tokio_stream::iter([RawInput { query: bytes }]));
        request.set_timeout(Duration::from_secs(5));
        let mut response: Streaming<ReadFrame> = rpc
            .streaming(
                request,
                tonic::codegen::http::uri::PathAndQuery::from_static(
                    "/eidetica.service.v1.Reads/Read",
                ),
                tonic_prost::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        let Some(read_frame::Frame::End(end)) = response.message().await.unwrap().unwrap().frame
        else {
            panic!("unsupported operation made progress");
        };
        assert_eq!(end.outcome, i32::from(Outcome::Unsupported));
        assert!(end.context.is_none());
        assert!(response.message().await.unwrap().is_none());
    }
    let mut client = reads_client::ReadsClient::new(channel);
    let mut proof = None;
    for replay in [false, true] {
        let (send, recv) = mpsc::channel(1);
        send.try_send(ReadInput {
            frame: Some(read_input::Frame::Query(query.clone())),
        })
        .unwrap();
        let mut request = Request::new(ReceiverStream::new(recv));
        request.set_timeout(Duration::from_secs(5));
        let mut response = client.read(request).await.unwrap().into_inner();
        let Some(read_frame::Frame::Challenge(challenge)) =
            response.message().await.unwrap().unwrap().frame
        else {
            panic!("expected proof challenge");
        };
        let signature =
            proof.get_or_insert_with(|| key.signing_key().sign(&plan.transcript(&challenge)));
        send.send(ReadInput {
            frame: Some(read_input::Frame::Signature(signature.clone())),
        })
        .await
        .unwrap();
        drop(send);
        let reply = response.message().await.unwrap().unwrap().frame.unwrap();
        let expected = if replay {
            Outcome::Denied
        } else {
            assert!(matches!(reply, read_frame::Frame::Start(_)));
            Outcome::Complete
        };
        let terminal = if replay {
            reply
        } else {
            response.message().await.unwrap().unwrap().frame.unwrap()
        };
        let read_frame::Frame::End(end) = terminal else {
            panic!("expected {expected:?} terminal");
        };
        assert_eq!(end.outcome, i32::from(expected));
        assert_eq!(end.context.is_some(), !replay);
        assert!(response.message().await.unwrap().is_none());
    }
    assert_eq!(admitted.load(Ordering::Relaxed), 1);
    drop((client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn history_requires_support_exact_coverage_and_clean_completion() {
    let cut = ReadContext::at(
        ID::parse(FIXTURE_DB).unwrap(),
        Cut::from([ID::parse(FIXTURE_TIP).unwrap()]),
        ReadScope::Verified,
    );
    for script in [
        Script::Complete,
        Script::NoHistory,
        Script::WrongCut,
        Script::OmittedRoot,
        Script::MissingTerminal,
        Script::LostTrailers,
    ] {
        let result = scripted(script, async |client| {
            client.history(&key(), &cut).await?.collect_complete().await
        })
        .await;
        match script {
            Script::Complete => {
                let delivered = result.unwrap();
                assert_eq!(delivered.context.at, cut);
                assert_eq!(delivered.value.len(), 2);
                for entry in delivered.value {
                    crate::auth::verify_entry_signature(&entry, &key().public_key()).unwrap();
                }
            }
            Script::NoHistory => assert!(matches!(result, Err(ReadError::Unsupported))),
            Script::WrongCut => assert!(matches!(result, Err(ReadError::InvalidData(_)))),
            _ => assert!(matches!(result, Err(ReadError::Incomplete))),
        }
    }
    scripted(Script::Stall, async |client| {
        let mut stream = client.history(&key(), &cut).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), stream.next_entry())
                .await
                .is_err()
        );
        assert!(matches!(
            stream.next_entry().await,
            Err(ReadError::Incomplete)
        ));
        assert!(matches!(stream.finish(), Err(ReadError::Incomplete)));
    })
    .await;
}

#[tokio::test]
async fn history_preflight_limit_is_local() {
    let db = ID::parse(FIXTURE_DB).unwrap();
    let cut = ReadContext::at(
        db.clone(),
        Cut::from([db, ID::parse(FIXTURE_TIP).unwrap()]),
        ReadScope::Verified,
    );
    let result = scripted(Script::CountLimit, async |client| {
        client.history(&key(), &cut).await.map(|_| ())
    })
    .await;
    assert!(matches!(result, Err(ReadError::LocalLimit)), "{result:?}");
}

#[tokio::test]
async fn history_peer_bound_violations_are_invalid_data() {
    let cut = ReadContext::at(
        ID::parse(FIXTURE_DB).unwrap(),
        Cut::from([ID::parse(FIXTURE_TIP).unwrap()]),
        ReadScope::Verified,
    );
    for script in [
        Script::ByteLimit,
        Script::CountLimit,
        Script::OversizedObject,
        Script::EmptyChunk,
        Script::OversizedChunk,
    ] {
        let result = scripted(script, async |client| {
            client.history(&key(), &cut).await?.collect_complete().await
        })
        .await;
        assert!(
            matches!(result, Err(ReadError::InvalidData(_))),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn history_remote_limit_requires_clean_trailers() {
    let cut = ReadContext::at(
        ID::parse(FIXTURE_DB).unwrap(),
        Cut::from([ID::parse(FIXTURE_TIP).unwrap()]),
        ReadScope::Verified,
    );
    for (script, clean) in [
        (Script::EarlyLimit, true),
        (Script::EarlyLimitLostTrailers, false),
        (Script::LateLimit, true),
        (Script::LateLimitLostTrailers, false),
    ] {
        let result = scripted(script, async |client| {
            client.history(&key(), &cut).await?.collect_complete().await
        })
        .await;
        assert!(matches!(
            (result, clean),
            (Err(ReadError::Limit), true) | (Err(ReadError::Incomplete), false)
        ));
    }
}

#[tokio::test]
async fn history_rejects_initial_grpc_status() {
    use ResponseStatus::*;
    let cut = ReadContext::at(
        ID::parse(FIXTURE_DB).unwrap(),
        Cut::from([ID::parse(FIXTURE_TIP).unwrap()]),
        ReadScope::Verified,
    );
    for (initial, completion) in [
        (SingleOk, MissingTrailers),
        (DuplicateOk, Original),
        (MalformedDetails, Original),
        (Details, Original),
        (HttpError, Original),
    ] {
        for script in [Script::Complete, Script::EarlyRefusal] {
            let result = scripted_with_status(
                script,
                initial,
                completion,
                ResponseFraming::Original,
                async |client| client.history(&key(), &cut).await.map(|_| ()),
            )
            .await;
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "{initial:?}, {script:?}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn history_requires_unambiguous_terminal_framing() {
    use ResponseFraming::{Chunked, PartialHeader, PartialPayload};
    use ResponseStatus::*;
    let cut = ReadContext::at(
        ID::parse(FIXTURE_DB).unwrap(),
        Cut::from([ID::parse(FIXTURE_TIP).unwrap()]),
        ReadScope::Verified,
    );
    for (framing, status) in [
        (Chunked, Original),
        (PartialHeader, Original),
        (PartialPayload, Original),
        (Chunked, DuplicateOk),
        (Chunked, Conflicting),
        (Chunked, Details),
        (Chunked, MalformedCode),
        (Chunked, MalformedDetails),
        (Chunked, MissingTrailers),
    ] {
        let clean = matches!((framing, status), (Chunked, Original));
        let check = |case: &str, refusal: bool, result: Result<(), ReadError>| {
            assert!(
                matches!(
                    (clean, refusal, &result),
                    (true, false, Ok(()))
                        | (true, true, Err(ReadError::Refused))
                        | (false, _, Err(ReadError::Incomplete))
                ),
                "{framing:?}, {status:?}, {case}: {result:?}"
            );
        };
        let (end, finish) = scripted_with_status(
            Script::Complete,
            Original,
            status,
            framing,
            async |client| {
                let mut stream = client.history(&key(), &cut).await.unwrap();
                for id in [FIXTURE_TIP, FIXTURE_DB] {
                    let entry = stream.next_entry().await.unwrap().unwrap();
                    assert_eq!(entry.id().to_string(), id);
                }
                let end = stream
                    .next_entry()
                    .await
                    .map(|entry| assert!(entry.is_none()));
                let finish = stream.finish().map(|source| assert_eq!(source.at, cut));
                (end, finish)
            },
        )
        .await;
        check("stream exhaustion", false, end);
        check("finish", false, finish);
        for (case, script) in [
            ("collect", Script::Complete),
            ("early refusal", Script::EarlyRefusal),
            ("terminal refusal", Script::LateRefusal),
        ] {
            let result = scripted_with_status(script, Original, status, framing, async |client| {
                let stream = client.history(&key(), &cut).await?;
                assert!(!matches!(script, Script::EarlyRefusal));
                let delivered = stream.collect_complete().await?;
                assert_eq!(delivered.context.at, cut);
                assert_eq!(delivered.value.len(), 2);
                Ok(())
            })
            .await;
            check(case, !matches!(script, Script::Complete), result);
        }
    }
}
