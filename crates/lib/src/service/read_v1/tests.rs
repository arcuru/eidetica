use std::{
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
};

use super::{ReadClient, ReadError, ReadServer, blob, wire::*};

const FIXTURE_DB: &str = "bafyr4iac6a3ogzhcoaxeyretr36jxbzuulsmniwbgqh34livdmfphskawq";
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

#[derive(Clone, Copy, Debug)]
enum Script {
    Complete,
    ChangedProducer,
    OversizedStart,
    EmptyStart,
    MissingStartCut,
    EarlyLimit,
    EarlyLimitLostTrailers,
    DeniedAfterProof,
    LimitAfterStart,
    MissingTerminal,
    LostTrailers,
    NoBlobCapability,
    BlobNoResult,
    BlobEmpty,
    BlobAbsent,
    BlobUnknownResult,
    BlobInvalidAttempt,
    BlobTooLong,
    BlobLostTrailers,
    BlobExtraResult,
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
    Details,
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
            Self::Details => {
                // Base64-encoded gRPC Status { code: 13, message: "test" }.
                headers.insert(Status::GRPC_STATUS_DETAILS, value("CA0SBHRlc3Q"));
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
    type FetchBlobRangeStream = blob::BlobFrames;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: PRODUCER.to_vec(),
            fetch_blob_range: !matches!(self, Script::NoBlobCapability),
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
            let plan = Plan::parse(query).unwrap();
            let frame = |frame| ReadFrame { frame: Some(frame) };
            if matches!(script, Script::EarlyLimit | Script::EarlyLimitLostTrailers) {
                yield frame(Frame::End(End { outcome: Outcome::Limit.into(), context: None }));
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
            assert_eq!(hex::encode(proof), CAPTURE_PROOF);
            let tail = input.message().await?;
            assert!(tail.is_none());
            if matches!(script, Script::DeniedAfterProof) {
                yield frame(Frame::End(End { outcome: Outcome::Denied.into(), context: None }));
                return;
            }
            let mut context = plan.wire_context(PRODUCER, &Cut::from([plan.database.clone()]));
            match script {
                Script::OversizedStart => {
                    context.at.as_mut().unwrap().tips = vec![plan.database.to_string(); MAX_TIPS + 1];
                }
                Script::EmptyStart => context.at.as_mut().unwrap().tips.clear(),
                Script::MissingStartCut => context.at = None,
                _ => {}
            }
            yield frame(Frame::Start(context.clone()));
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

    async fn fetch_blob_range(
        &self,
        request: Request<Streaming<FetchBlobRangeInput>>,
    ) -> Result<Response<Self::FetchBlobRangeStream>, Status> {
        use fetch_blob_range_frame::Frame as Output;
        use fetch_blob_range_input::Frame as Input;
        use fetch_blob_range_result::Value;

        let script = *self;
        let mut input = request.into_inner();
        let stream: Self::FetchBlobRangeStream = Box::pin(async_stream::try_stream! {
            let Some(Input::Request(request)) = input.message().await?.and_then(|m| m.frame) else {
                Err(Status::invalid_argument("expected request"))?;
                return;
            };
            let plan = blob::FetchPlan::parse(request).unwrap();
            let challenge = Challenge { producer: PRODUCER.to_vec(), nonce: (16..48).collect() };
            yield FetchBlobRangeFrame { frame: Some(Output::Challenge(challenge.clone())) };
            let Some(Input::Signature(proof)) = input.message().await?.and_then(|m| m.frame) else {
                Err(Status::invalid_argument("expected proof"))?;
                return;
            };
            key().public_key().verify(&plan.transcript(&challenge), &proof).unwrap();
            let tail = input.message().await?;
            assert!(tail.is_none());
            let value = match script {
                Script::BlobNoResult => return,
                Script::BlobUnknownResult => None,
                Script::BlobEmpty => Some(Value::Data(Vec::new())),
                Script::BlobAbsent | Script::BlobLostTrailers | Script::BlobExtraResult => Some(Value::Absent(BlobAbsent {})),
                Script::BlobInvalidAttempt => Some(Value::Unavailable(BlobFetchAttempt { providers: 2, absent: 1, ..Default::default() })),
                Script::BlobTooLong => Some(Value::Data(vec![0; 2])),
                _ => panic!("unexpected blob RPC"),
            };
            let result = FetchBlobRangeFrame { frame: Some(Output::Result(FetchBlobRangeResult { value })) };
            yield result.clone();
            if matches!(script, Script::BlobLostTrailers) {
                tokio::task::yield_now().await;
                Err(Status::unavailable("injected loss after absence"))?;
            } else if matches!(script, Script::BlobExtraResult) {
                yield result;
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
    scripted_capture_response(
        script,
        key,
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
    )
    .await
}

async fn scripted_capture_response(
    script: Script,
    key: DatabaseKey,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
) -> Result<super::Source, ReadError> {
    let (client, stop, task, _dir) = scripted_socket(script, initial, completion, framing).await;
    let db = ID::parse(FIXTURE_DB).unwrap();
    let result = timeout(Duration::from_secs(5), client.capture(&key, &db))
        .await
        .unwrap();
    drop((client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result
}

async fn scripted_socket(
    script: Script,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
) -> (
    ReadClient,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    tempfile::TempDir,
) {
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
    (client, stop, task, dir)
}

async fn scripted_blob_response(
    script: Script,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
) -> Result<Option<Vec<u8>>, ReadError> {
    let (client, stop, task, _dir) = scripted_socket(script, initial, completion, framing).await;
    let db = ID::parse(FIXTURE_DB).unwrap();
    let cid = ID::from_bytes(b"blob");
    let result = timeout(
        Duration::from_secs(5),
        client.fetch_blob_range(&key(), &db, &cid, 0..1),
    )
    .await
    .unwrap();
    drop((client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result
}

#[tokio::test]
async fn v1_blob_client_only_accepts_one_complete_typed_result() {
    for script in [
        Script::NoBlobCapability,
        Script::BlobEmpty,
        Script::BlobAbsent,
        Script::BlobNoResult,
        Script::BlobUnknownResult,
        Script::BlobInvalidAttempt,
        Script::BlobTooLong,
        Script::BlobLostTrailers,
        Script::BlobExtraResult,
    ] {
        let result = scripted_blob_response(
            script,
            ResponseStatus::Original,
            ResponseStatus::Original,
            ResponseFraming::Original,
        )
        .await;
        match script {
            Script::NoBlobCapability => assert!(matches!(result, Err(ReadError::Unsupported))),
            Script::BlobEmpty => assert_eq!(result.unwrap(), Some(Vec::new())),
            Script::BlobAbsent => assert_eq!(result.unwrap(), None),
            Script::BlobNoResult | Script::BlobLostTrailers => {
                assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}")
            }
            _ => assert!(
                matches!(result, Err(ReadError::InvalidData(_))),
                "{result:?}"
            ),
        }
    }
}

#[tokio::test]
async fn v1_blob_valid_result_requires_clean_response_framing() {
    use ResponseFraming::{Chunked, Original as Unchanged, PartialHeader, PartialPayload};
    use ResponseStatus::{Conflicting, MissingTrailers, Original, SingleOk};

    assert_eq!(
        scripted_blob_response(Script::BlobEmpty, Original, SingleOk, Chunked)
            .await
            .unwrap(),
        Some(Vec::new())
    );
    for (completion, framing) in [
        (SingleOk, PartialHeader),
        (SingleOk, PartialPayload),
        (MissingTrailers, Unchanged),
        (Conflicting, Unchanged),
    ] {
        let result = scripted_blob_response(Script::BlobEmpty, Original, completion, framing).await;
        assert!(
            matches!(result, Err(ReadError::Incomplete)),
            "{completion:?} / {framing:?}: {result:?}"
        );
    }
}

#[test]
fn v1_blob_capability_cross_decodes_with_capture_only_layout() {
    use prost::Message;

    #[derive(Clone, PartialEq, Message)]
    struct CaptureCapabilities {
        #[prost(uint32, tag = "1")]
        revision: u32,
        #[prost(bytes, tag = "2")]
        producer: Vec<u8>,
    }
    let old = CaptureCapabilities {
        revision: REVISION,
        producer: PRODUCER.to_vec(),
    };
    let new = Capabilities {
        revision: old.revision,
        producer: old.producer.clone(),
        fetch_blob_range: true,
    };
    let raw = new.encode_to_vec();
    assert_eq!(
        raw.as_slice(),
        [old.encode_to_vec(), vec![0xf0, 0x01, 1]].concat()
    );
    assert_eq!(CaptureCapabilities::decode(raw.as_slice()).unwrap(), old);
    assert!(
        !Capabilities::decode(old.encode_to_vec().as_slice())
            .unwrap()
            .fetch_blob_range
    );
}

#[tokio::test]
async fn v1_blob_proof_binds_cid_range_root_and_rpc() {
    use fetch_blob_range_frame::Frame as Output;
    use fetch_blob_range_input::Frame as Input;
    use fetch_blob_range_result::Value;

    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let key = key();
    let database = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    let mut other_settings = Doc::new();
    other_settings.set("name", "other");
    let other = Database::create(&instance, key.clone(), other_settings)
        .await
        .unwrap();
    assert_ne!(database.root_id(), other.root_id());
    let cid = instance.put_blob(b"test blob".to_vec()).await.unwrap();
    let other_cid = instance.put_blob(b"other blob".to_vec()).await.unwrap();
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
    let mut rpc = reads_client::ReadsClient::new(channel);
    let capture = query(&key, database.root_id());
    let original = FetchBlobRangeRequest {
        revision: REVISION,
        database: capture.database.clone(),
        public_key: capture.public_key.clone(),
        identity: capture.identity.clone(),
        cid: cid.to_string(),
        start: 1,
        end: 4,
    };
    let original_plan = blob::FetchPlan::parse(original.clone()).unwrap();
    let capture_plan = Plan::parse(capture).unwrap();
    for (sent, capture_proof, succeeds) in [
        (original.clone(), false, true),
        (
            FetchBlobRangeRequest {
                database: other.root_id().to_string(),
                ..original.clone()
            },
            false,
            false,
        ),
        (
            FetchBlobRangeRequest {
                cid: other_cid.to_string(),
                ..original.clone()
            },
            false,
            false,
        ),
        (
            FetchBlobRangeRequest {
                start: 0,
                ..original.clone()
            },
            false,
            false,
        ),
        (
            FetchBlobRangeRequest {
                end: 5,
                ..original.clone()
            },
            false,
            false,
        ),
        (original, true, false),
    ] {
        let (send, recv) = mpsc::channel(1);
        send.try_send(FetchBlobRangeInput {
            frame: Some(Input::Request(sent)),
        })
        .unwrap();
        let mut request = Request::new(ReceiverStream::new(recv));
        request.set_timeout(Duration::from_secs(5));
        let mut body = rpc.fetch_blob_range(request).await.unwrap().into_inner();
        let Some(Output::Challenge(challenge)) = body.message().await.unwrap().unwrap().frame
        else {
            panic!("expected blob challenge");
        };
        let transcript = if capture_proof {
            capture_plan.transcript(&challenge)
        } else {
            original_plan.transcript(&challenge)
        };
        let proof = key.signing_key().sign(&transcript);
        send.send(FetchBlobRangeInput {
            frame: Some(Input::Signature(proof)),
        })
        .await
        .unwrap();
        drop(send);
        if succeeds {
            let frame = body.message().await.unwrap().unwrap().frame;
            assert!(
                matches!(frame, Some(Output::Result(FetchBlobRangeResult { value: Some(Value::Data(bytes)) })) if bytes == b"est")
            );
            assert!(body.message().await.unwrap().is_none());
        } else {
            assert_eq!(
                body.message().await.unwrap_err().code(),
                tonic::Code::PermissionDenied
            );
        }
    }
    drop((rpc, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn v1_blob_backpressure_holds_admission_only_until_delivery_deadline() {
    use fetch_blob_range_frame::Frame as Output;
    use fetch_blob_range_input::Frame as Input;

    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let key = key();
    let database = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    let root = database.root_id();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance.clone(), &path).await.unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let client = ReadClient::connect(&path).await.unwrap();
    // A challenge fits, but each result exceeds the peer's stream window.
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .initial_stream_window_size(Some(1024))
        .connect()
        .await
        .unwrap();
    let mut rpc = reads_client::ReadsClient::new(channel);
    let signer = query(&key, root);
    let engine = instance.backend().local_engine().unwrap();
    let mut pending = Vec::new();
    let bytes = MESSAGE_BYTES - 32;
    for i in 0..ACTIVE_READS {
        let cid = instance.put_blob(vec![i as u8; bytes]).await.unwrap();
        engine.touch_blob_accessed(&cid, 1).await.unwrap();
        let request = FetchBlobRangeRequest {
            revision: REVISION,
            database: signer.database.clone(),
            public_key: signer.public_key.clone(),
            identity: signer.identity.clone(),
            cid: cid.to_string(),
            start: 0,
            end: bytes as u64,
        };
        let plan = blob::FetchPlan::parse(request.clone()).unwrap();
        let (send, recv) = mpsc::channel(1);
        send.try_send(FetchBlobRangeInput {
            frame: Some(Input::Request(request)),
        })
        .unwrap();
        let mut body = rpc
            .fetch_blob_range(ReceiverStream::new(recv))
            .await
            .unwrap()
            .into_inner();
        let Some(Output::Challenge(challenge)) = body.message().await.unwrap().unwrap().frame
        else {
            panic!("expected blob challenge");
        };
        send.send(FetchBlobRangeInput {
            frame: Some(Input::Signature(
                key.signing_key().sign(&plan.transcript(&challenge)),
            )),
        })
        .await
        .unwrap();
        drop(send);
        pending.push(body);
    }

    let wait = Duration::from_secs(5);
    timeout(wait, async {
        // Wait for all local results to be prepared without polling any result body.
        loop {
            let meta = engine.all_blob_meta().await.unwrap();
            if meta.iter().filter(|m| m.last_accessed > 1).count() == ACTIVE_READS {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("all four reads must pass proof and reach the local blob engine");
    assert!(matches!(
        client.capture(&key, root).await,
        Err(ReadError::Limit)
    ));

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::time::resume();
    timeout(wait, async {
        loop {
            match client.capture(&key, root).await {
                Ok(_) => break,
                Err(ReadError::Limit) => tokio::task::yield_now().await,
                other => panic!("unexpected Capture result: {other:?}"),
            }
        }
    })
    .await
    .expect("Capture must be admitted without the stalled reader draining its payloads");
    for mut body in pending {
        assert!(timeout(wait, body.message()).await.unwrap().is_err());
    }
    drop((client, rpc, stop));
    timeout(wait, task).await.unwrap().unwrap().unwrap();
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

async fn capture_framing_mismatches(framing: ResponseFraming) -> Vec<String> {
    use crate::state::{ReadContext, ReadScope};

    let database = ID::parse(FIXTURE_DB).unwrap();
    let at = ReadContext::at(database.clone(), Cut::from([database]), ReadScope::Verified);
    let mut mismatches = Vec::new();
    for script in [
        Script::Complete,
        Script::EarlyLimit,
        Script::DeniedAfterProof,
        Script::LimitAfterStart,
    ] {
        let result = scripted_capture_response(
            script,
            key(),
            ResponseStatus::Original,
            ResponseStatus::Original,
            framing,
        )
        .await;
        let (expected, matches) = if matches!(framing, ResponseFraming::Chunked) {
            match script {
                Script::Complete => (
                    "the exact captured source",
                    matches!(&result, Ok(source) if source.at == at && source.producer == PRODUCER),
                ),
                Script::EarlyLimit | Script::LimitAfterStart => {
                    ("Limit", matches!(result, Err(ReadError::Limit)))
                }
                Script::DeniedAfterProof => ("Denied", matches!(result, Err(ReadError::Denied))),
                _ => unreachable!(),
            }
        } else {
            ("Incomplete", matches!(result, Err(ReadError::Incomplete)))
        };
        if !matches {
            mismatches.push(format!(
                "{framing:?}, {script:?}: expected {expected}, got {result:?}"
            ));
        }
    }
    mismatches
}

#[tokio::test]
async fn capture_accepts_complete_chunked_responses() {
    let mismatches = capture_framing_mismatches(ResponseFraming::Chunked).await;
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn capture_rejects_incomplete_framing_with_ok_trailers() {
    let mut mismatches = capture_framing_mismatches(ResponseFraming::PartialHeader).await;
    mismatches.extend(capture_framing_mismatches(ResponseFraming::PartialPayload).await);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn capture_rejects_status_before_messages() {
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
    ] {
        let result = scripted_capture_response(
            script,
            key(),
            initial,
            completion,
            ResponseFraming::Original,
        )
        .await;
        assert!(
            matches!(result, Err(ReadError::Incomplete)),
            "{script:?}, {initial:?}, {completion:?}: {result:?}"
        );
    }
}

#[tokio::test]
async fn capture_requires_one_clean_ok_trailer_for_terminal_outcomes() {
    use ResponseStatus::*;

    for script in [
        Script::Complete,
        Script::EarlyLimit,
        Script::DeniedAfterProof,
        Script::LimitAfterStart,
    ] {
        for completion in [
            MissingTrailers,
            MissingCode,
            DuplicateOk,
            Conflicting,
            NonOk,
            Details,
        ] {
            let result = scripted_capture_response(
                script,
                key(),
                Original,
                completion,
                ResponseFraming::Original,
            )
            .await;
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "{script:?}, {completion:?}: {result:?}"
            );
        }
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
    // Send actual unshipped operation tags, not a missing operation synthesized
    // by a client built from the Capture-only schema.
    #[derive(Clone, prost::Message)]
    struct RawInput {
        #[prost(bytes, tag = "1")]
        query: Vec<u8>,
    }
    for tag in [7, 8, 9] {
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
