use std::{
    future::{Future, poll_fn},
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use futures_util::Stream;
use http_body::{Body as HttpBody, Frame};
use prost::Message;
use tokio::{
    net::{UnixListener, UnixStream},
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
    Database, DatabaseKey, ID, Instance, NewAccount, PrivateKey, Snapshot as Cut, WriteSource,
    auth::{DelegationStep, KeyHint, SigKey, validation::delegation::MAX_DELEGATION_STEPS},
    backend::{
        VerificationStatus,
        database::{InMemory, ReadEvent},
    },
    crdt::Doc,
    entry::Entry,
    state::ReadScope,
};

use super::{ReadClient, ReadError, ReadServer, wire::*};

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
    WatchContextChanged,
    WatchUpdateCut(Option<usize>),
    WatchEof,
    WatchLimit,
    WatchLimitLostTrailers,
    WatchComplete,
}

impl Script {
    fn watch(self) -> bool {
        matches!(
            self,
            Self::WatchContextChanged
                | Self::WatchUpdateCut(_)
                | Self::WatchEof
                | Self::WatchLimit
                | Self::WatchLimitLostTrailers
                | Self::WatchComplete
        )
    }
}

struct ScriptedReads {
    script: Script,
    trailers: Mutex<Option<oneshot::Receiver<()>>>,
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
impl reads_server::Reads for ScriptedReads {
    type ReadStream = Pin<Box<dyn Stream<Item = Result<ReadFrame, Status>> + Send>>;
    type WatchSnapshotStream = Self::ReadStream;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: PRODUCER.to_vec(),
            snapshot_watches: self.script.watch(),
        }))
    }

    async fn watch_snapshot(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<Self::WatchSnapshotStream>, Status> {
        assert!(self.script.watch());
        self.read(request).await
    }

    async fn read(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<Self::ReadStream>, Status> {
        use read_frame::Frame;
        let script = self.script;
        let trailers = self.trailers.lock().unwrap().take();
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
            if script.watch() {
                plan.key.verify(&plan.transcript(&challenge), &proof).unwrap();
            } else {
                assert_eq!(hex::encode(proof), CAPTURE_PROOF);
            }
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
            match script {
                Script::WatchContextChanged => {
                    let mut update = context;
                    update.producer[0] ^= 1;
                    yield frame(Frame::Update(update));
                    return;
                }
                Script::WatchUpdateCut(size) => {
                    context.at = size.map(|n| Snapshot { tips: vec![plan.database.to_string(); n] });
                    yield frame(Frame::Update(context));
                    return;
                }
                Script::WatchEof => return,
                Script::WatchLimit | Script::WatchLimitLostTrailers => {
                    yield frame(Frame::End(End { outcome: Outcome::Limit.into(), context: None }));
                    trailers.unwrap().await.unwrap();
                    if matches!(script, Script::WatchLimitLostTrailers) {
                        Err(Status::unavailable("injected watch loss"))?;
                    }
                    return;
                }
                _ => {}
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

async fn exercise<T>(
    script: Script,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
    trailers: Option<oneshot::Receiver<()>>,
    check: impl AsyncFnOnce(ReadClient, DatabaseKey, ID) -> T,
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
            .add_service(reads_server::ReadsServer::new(ScriptedReads {
                script,
                trailers: Mutex::new(trailers),
            }))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown.await;
            }),
    );
    let client = ReadClient::connect(path).await.unwrap();
    let db = ID::parse(FIXTURE_DB).unwrap();
    let result = timeout(Duration::from_secs(5), check(client, key(), db))
        .await
        .unwrap();
    drop(stop);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result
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
    exercise(
        script,
        initial,
        completion,
        framing,
        None,
        async move |client, _, db| client.capture(&key, &db).await,
    )
    .await
}

#[test]
fn watch_capability_uses_its_own_wire_tag() {
    // Retired join capability: bool field 12 set to true.
    let retired = Capabilities::decode(&[0x60, 0x01][..]).unwrap();
    assert!(!retired.snapshot_watches);

    let watch = Capabilities {
        snapshot_watches: true,
        ..Default::default()
    };
    // bool field 18 set to true.
    assert_eq!(watch.encode_to_vec(), [0x90, 0x01, 0x01]);
}

#[tokio::test]
async fn watch_validates_source_and_never_completes_at_eof() {
    use crate::state::ReadScope;

    for script in [
        Script::Complete,
        Script::WatchContextChanged,
        Script::WatchUpdateCut(Some(MAX_TIPS + 1)),
        Script::WatchUpdateCut(Some(0)),
        Script::WatchUpdateCut(None),
        Script::WatchEof,
        Script::WatchComplete,
    ] {
        exercise(
            script,
            ResponseStatus::Original,
            ResponseStatus::Original,
            ResponseFraming::Original,
            None,
            async |client, key, db| {
                let opened = client.watch_snapshot(&key, &db, ReadScope::Verified).await;
                if !script.watch() {
                    assert!(matches!(opened, Err(ReadError::Unsupported)));
                    return;
                }
                let mut stream = opened.unwrap();
                assert_eq!(stream.initial().database(), &db);
                assert_eq!(stream.initial().producer, PRODUCER);
                let result = stream.next_snapshot().await;
                match script {
                    Script::WatchContextChanged => assert!(matches!(
                        result,
                        Err(ReadError::InvalidData("watch context changed"))
                    )),
                    Script::WatchUpdateCut(_) | Script::WatchComplete => {
                        assert!(
                            matches!(result, Err(ReadError::InvalidData(_))),
                            "{result:?}"
                        );
                    }
                    _ => assert!(matches!(result, Err(ReadError::Incomplete))),
                }
                assert!(matches!(
                    stream.next_snapshot().await,
                    Err(ReadError::Incomplete)
                ));
            },
        )
        .await;
    }
}

#[tokio::test]
async fn watch_retains_end_when_next_snapshot_is_cancelled_before_trailers() {
    for script in [Script::WatchLimit, Script::WatchLimitLostTrailers] {
        let (release, trailers) = oneshot::channel();
        exercise(
            script,
            ResponseStatus::Original,
            ResponseStatus::Original,
            ResponseFraming::Original,
            Some(trailers),
            async |client, key, db| {
                let mut stream = client
                    .watch_snapshot(&key, &db, ReadScope::Verified)
                    .await
                    .unwrap();
                poll_fn(|cx| {
                    // Drop the pending call before inspecting whether it consumed End.
                    assert!(pin!(stream.next_snapshot()).poll(cx).is_pending());
                    if stream.has_received_end() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                release.send(()).unwrap();
                let result = stream.next_snapshot().await;
                if matches!(script, Script::WatchLimit) {
                    assert!(matches!(result, Err(ReadError::Limit)), "{result:?}");
                } else {
                    assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}");
                }
                assert!(matches!(
                    stream.next_snapshot().await,
                    Err(ReadError::Incomplete)
                ));
            },
        )
        .await;
    }
}

#[test]
fn watch_proof_binds_method_and_scope() {
    let key = key();
    let capture = query(&key, &ID::parse(FIXTURE_DB).unwrap());
    let challenge = Challenge {
        producer: PRODUCER.to_vec(),
        nonce: (16..48).collect(),
    };
    let watch = |scope| {
        let mut query = capture.clone();
        query.operation = Some(query::Operation::Watch(Watch { scope }));
        Plan::parse(query)
    };
    let verified = watch(WatchScope::Verified.into())
        .unwrap()
        .transcript(&challenge);
    let diagnostic = watch(WatchScope::AllowUnverified.into())
        .unwrap()
        .transcript(&challenge);
    let capture = Plan::parse(capture.clone()).unwrap().transcript(&challenge);
    let proof = key.signing_key().sign(&verified);
    assert!(key.public_key().verify(&verified, &proof).is_ok());
    for other in [diagnostic, capture] {
        assert!(key.public_key().verify(&other, &proof).is_err());
    }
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
        .with_snapshot_watches()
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
    for tag in [7, 8, 10] {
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
    let mut watch_query = query.clone();
    watch_query.operation = Some(query::Operation::Watch(Watch {
        scope: WatchScope::Verified.into(),
    }));
    for (watch_method, wrong_query) in [(true, query.clone()), (false, watch_query)] {
        let request = Request::new(tokio_stream::iter([ReadInput {
            frame: Some(read_input::Frame::Query(wrong_query)),
        }]));
        let mut response = if watch_method {
            client.watch_snapshot(request).await
        } else {
            client.read(request).await
        }
        .unwrap()
        .into_inner();
        let Some(read_frame::Frame::End(end)) = response.message().await.unwrap().unwrap().frame
        else {
            panic!("method mismatch made progress");
        };
        assert_eq!(end.outcome, i32::from(Outcome::Unsupported));
        assert!(response.message().await.unwrap().is_none());
    }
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
async fn default_bind_rejects_raw_watch_without_reading_input() {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance, &path).await.unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));

    timeout(Duration::from_secs(5), async {
        let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = reads_client::ReadsClient::new(channel);
        let capabilities = client
            .get_capabilities(CapabilityRequest {})
            .await
            .unwrap()
            .into_inner();
        // Bypass SDK capability negotiation and keep input open without a query.
        let (send, recv) = mpsc::channel(1);
        let error = client
            .watch_snapshot(ReceiverStream::new(recv))
            .await
            .expect_err("disabled RPC must return status before opening a response stream");
        drop(send);
        assert_eq!(error.code(), tonic::Code::Unimplemented);
        assert!(!capabilities.snapshot_watches);
    })
    .await
    .unwrap();

    drop(stop);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

struct GatedCapture {
    instance: Instance,
    owner: DatabaseKey,
    watched: Database,
    slow: Database,
    server: ReadServer,
    entered: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
}

async fn gated_capture(path: &std::path::Path) -> GatedCapture {
    gated_capture_after(path, 0).await
}

async fn gated_capture_after(path: &std::path::Path, skip: usize) -> GatedCapture {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-watch"),
    )
    .await
    .unwrap();
    let owner = key();
    let watched = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    let slow = Database::create(&instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    assert_ne!(watched.root_id(), slow.root_id());
    let target = slow.root_id().clone();
    let (signal, entered) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    let gate = Mutex::new((skip, Some((signal, wait))));
    let server = ReadServer::bind(instance.clone(), path)
        .await
        .unwrap()
        .with_snapshot_watches()
        .with_capture_gate(Arc::new(move |root| {
            let pause = if root == &target {
                let (remaining, gate) = &mut *gate.lock().unwrap();
                if *remaining == 0 {
                    gate.take()
                } else {
                    *remaining -= 1;
                    None
                }
            } else {
                None
            };
            Box::pin(async move {
                if let Some((signal, wait)) = pause {
                    let _ = signal.send(());
                    let _ = wait.await;
                }
            })
        }));
    GatedCapture {
        instance,
        owner,
        watched,
        slow,
        server,
        entered,
        release,
    }
}

#[tokio::test]
async fn drop_watch_releases_registration_and_slot_while_same_channel_capture_is_parked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let GatedCapture {
        instance,
        owner,
        watched,
        slow,
        server,
        entered,
        release,
    } = gated_capture(&path).await;
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await.unwrap();
    let root = watched.root_id();
    let budget = Duration::from_secs(5);
    let mut pending = Box::pin(client.capture(&owner, slow.root_id()));
    tokio::select! {
        result = &mut pending => panic!("Capture finished before gate: {result:?}"),
        signal = timeout(budget, entered) => signal.unwrap().unwrap(),
    }
    let check = async {
        let mut watches = Vec::new();
        for _ in 0..ACTIVE_WATCHES {
            watches.push(
                client
                    .watch_snapshot(&owner, root, ReadScope::Verified)
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(instance.write_callback_count(root), ACTIVE_WATCHES);
        // A separate SDK connection can still hit the server-wide limit.
        let other = ReadClient::connect(&path).await.unwrap();
        assert!(matches!(
            other
                .watch_snapshot(&owner, root, ReadScope::Verified)
                .await,
            Err(ReadError::Limit)
        ));
        drop(watches.pop());
        while instance.write_callback_count(root) != ACTIVE_WATCHES - 1 {
            tokio::task::yield_now().await;
        }
        let current = client.capture(&owner, root).await.unwrap();
        assert_eq!(&current, watches[0].initial());
        let replacement = client
            .watch_snapshot(&owner, root, ReadScope::Verified)
            .await
            .unwrap();
        assert_eq!(replacement.initial(), &current);
    };
    tokio::select! {
        result = &mut pending => panic!("Watch drop interrupted Capture: {result:?}"),
        checked = timeout(budget, check) => checked.unwrap(),
    }
    release.send(()).unwrap();
    let result = timeout(budget, pending).await.unwrap().unwrap();
    assert_eq!(result.database(), slow.root_id());
    assert_eq!(
        result,
        client.capture(&owner, slow.root_id()).await.unwrap()
    );
    drop((client, stop));
    timeout(budget, task).await.unwrap().unwrap().unwrap();
    assert_eq!(instance.write_callback_count(root), 0);
}

#[tokio::test]
async fn drop_on_write_v1_releases_registration_during_gated_capture() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    // Skip the watch authorization's root capture; park the separate fresh Capture.
    let GatedCapture {
        instance,
        owner,
        watched,
        slow,
        server,
        entered,
        release,
    } = gated_capture_after(&path, 1).await;
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await.unwrap();
    let budget = Duration::from_secs(5);
    let mut adapter = Box::pin(slow.on_write_v1(
        &client,
        |_| -> std::future::Ready<Result<(), ReadError>> {
            panic!("callback ran before the fresh Capture completed")
        },
    ));
    tokio::select! {
        result = &mut adapter => panic!("adapter finished before gate: {result:?}"),
        signal = timeout(budget, entered) => signal.unwrap().unwrap(),
    }
    assert_eq!(instance.write_callback_count(slow.root_id()), 1);

    let root = watched.root_id();
    let healthy = async {
        let watch = client
            .watch_snapshot(&owner, root, ReadScope::Verified)
            .await
            .unwrap();
        assert_eq!(
            &client.capture(&owner, root).await.unwrap(),
            watch.initial()
        );
        watch
    };
    let healthy = tokio::select! {
        result = &mut adapter => panic!("adapter finished while Capture was gated: {result:?}"),
        result = timeout(budget, healthy) => result.unwrap(),
    };
    drop(adapter);
    // The gate must not be opened to tear down the slow watch.
    timeout(budget, async {
        while instance.write_callback_count(slow.root_id()) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropping the adapter did not release the slow watch");
    assert_eq!(instance.write_callback_count(root), 1);

    drop((release, healthy, client, stop));
    timeout(budget, task).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn revoked_reader_keeps_frontier_notifications_but_cannot_capture_or_resubscribe() {
    use crate::auth::{AuthKey, Permission};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let GatedCapture {
        watched, server, ..
    } = gated_capture(&path).await;
    let reader = DatabaseKey::new(PrivateKey::generate());
    let key = reader.public_key();
    watched
        .with_transaction(|tx| async move {
            tx.get_settings()?
                .set_auth_key(&key, AuthKey::active(None, Permission::Read))
                .await
        })
        .await
        .unwrap();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await.unwrap();
    let root = watched.root_id();
    let mut stream = client
        .watch_snapshot(&reader, root, ReadScope::Verified)
        .await
        .unwrap();
    let key = reader.public_key();
    watched
        .with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&key).await })
        .await
        .unwrap();
    assert!(matches!(
        client.capture(&reader, root).await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client
            .watch_snapshot(&reader, root, ReadScope::Verified)
            .await,
        Err(ReadError::Denied)
    ));
    let update = timeout(Duration::from_secs(5), stream.next_snapshot())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(update.at.snapshot(), &watched.snapshot().await.unwrap());
    drop((stream, client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn watch_refuses_cut_drift_after_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let GatedCapture {
        instance,
        owner,
        slow,
        server,
        entered,
        release,
        ..
    } = gated_capture(&path).await;
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await.unwrap();
    let root = slow.root_id();
    timeout(Duration::from_secs(5), async {
        let pending = client.watch_snapshot(&owner, root, ReadScope::Verified);
        tokio::pin!(pending);
        tokio::select! {
            signal = entered => signal.unwrap(),
            _ = &mut pending => panic!("registration bypassed gate"),
        }
        instance
            .put_entry(
                root,
                VerificationStatus::Verified,
                watch_child(root, 1),
                WriteSource::Remote,
            )
            .await
            .unwrap();
        release.send(()).unwrap();
        assert!(matches!(pending.await, Err(ReadError::Limit)));
        assert_eq!(instance.write_callback_count(root), 0);
    })
    .await
    .unwrap();
    drop((client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

fn watch_child(root: &ID, i: usize) -> Entry {
    Entry::builder(root.clone())
        .add_parent(root.clone())
        .set_height(1)
        .set_subtree_data("data", i.to_le_bytes())
        .build()
        .unwrap()
}

fn assert_no_unbounded_frontier_reads(memory: &InMemory) {
    let trace = memory.take_read_trace();
    for selection in ["snapshot", "non_failed_snapshot", "verified_snapshot"] {
        assert!(
            !trace.contains(&ReadEvent::General(selection)),
            "unbounded frontier selection: {selection}"
        );
    }
}

#[tokio::test]
async fn sdk_watch_bodies_stay_bounded_after_repeated_overflow() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let GatedCapture {
        instance,
        owner,
        watched,
        server,
        ..
    } = gated_capture(&path).await;
    let root = watched.root_id();
    let backend = instance.require_local_engine().unwrap();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await.unwrap();
    let clone = client.clone();
    let scope = ReadScope::AllowUnverified;
    let budget = Duration::from_secs(5);
    let mut tips = Vec::new();
    for i in 0..MAX_TIPS {
        let entry = watch_child(root, i);
        tips.push(entry.id());
        backend.put(entry).await.unwrap();
    }
    let initial = Cut::new(tips);

    let mut unread = Vec::new();
    for i in 0..ACTIVE_WATCHES {
        let stream = client.watch_snapshot(&owner, root, scope).await.unwrap();
        assert_eq!(stream.initial().at.snapshot(), &initial);
        assert_eq!(instance.write_callback_count(root), 1);
        let extra = watch_child(root, MAX_TIPS + i);
        instance
            .put_entry(
                root,
                VerificationStatus::Unverified,
                extra.clone(),
                WriteSource::Remote,
            )
            .await
            .unwrap();
        // Eviction must release the server registration before the SDK reads End.
        assert_eq!(instance.write_callback_count(root), 0);
        unread.push(stream);
        instance
            .put_entry(root, VerificationStatus::Failed, extra, WriteSource::Remote)
            .await
            .unwrap();
    }

    let error = timeout(budget, clone.watch_snapshot(&owner, root, scope))
        .await
        .expect("SDK must reject at capacity without waiting")
        .err();
    assert!(matches!(error, Some(ReadError::LocalLimit)), "{error:?}");
    let captured = timeout(budget, clone.capture(&owner, root))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(captured.at.snapshot(), &Cut::from([root.clone()]));

    drop(unread.pop().unwrap());
    let after_drop = clone.watch_snapshot(&owner, root, scope).await.unwrap();
    assert_eq!(after_drop.initial().at.snapshot(), &initial);

    // Consuming End and trailers releases the body even if the watch handle stays alive.
    let error = timeout(budget, unread[0].next_snapshot()).await.unwrap();
    assert!(matches!(error, Err(ReadError::Limit)), "{error:?}");
    let after_error = clone.watch_snapshot(&owner, root, scope).await.unwrap();
    assert_eq!(after_error.initial().at.snapshot(), &initial);
    assert_eq!(instance.write_callback_count(root), 2);
    let error = timeout(budget, client.watch_snapshot(&owner, root, scope))
        .await
        .unwrap()
        .err();
    assert!(matches!(error, Some(ReadError::LocalLimit)), "{error:?}");

    drop((unread, after_drop, after_error, clone, client, stop));
    timeout(budget, task).await.unwrap().unwrap().unwrap();
    assert_eq!(instance.write_callback_count(root), 0);
}

#[tokio::test]
async fn diagnostic_watch_bounds_initial_and_live_frontiers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let GatedCapture {
        instance,
        owner,
        watched,
        server,
        ..
    } = gated_capture(&path).await;
    let root = watched.root_id();
    let backend = instance.require_local_engine().unwrap();
    let memory = backend.as_any().downcast_ref::<InMemory>().unwrap();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await.unwrap();
    let budget = Duration::from_secs(5);
    let mut tips = Vec::new();
    for i in 0..MAX_TIPS {
        let entry = watch_child(root, i);
        tips.push(entry.id());
        backend.put(entry).await.unwrap();
    }

    memory.start_read_trace();
    let mut exact = client
        .watch_snapshot(&owner, root, ReadScope::AllowUnverified)
        .await
        .unwrap();
    assert_eq!(exact.initial().at.snapshot(), &Cut::new(tips));
    let mut verified = client
        .watch_snapshot(&owner, root, ReadScope::Verified)
        .await
        .unwrap();
    assert_eq!(verified.initial().at.snapshot(), &Cut::from([root.clone()]));
    assert_eq!(instance.write_callback_count(root), 2);

    instance
        .put_entry(
            root,
            VerificationStatus::Unverified,
            watch_child(root, MAX_TIPS),
            WriteSource::Remote,
        )
        .await
        .expect("diagnostic overflow must not fail the write");
    timeout(budget, async {
        while instance.write_callback_count(root) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("overflow must release the callback before the SDK consumes Limit");
    assert!(matches!(
        timeout(budget, exact.next_snapshot()).await.unwrap(),
        Err(ReadError::Limit)
    ));
    assert!(matches!(
        client
            .watch_snapshot(&owner, root, ReadScope::AllowUnverified)
            .await,
        Err(ReadError::Limit)
    ));
    assert_eq!(instance.write_callback_count(root), 1);

    let next = watch_child(root, MAX_TIPS + 1);
    let next_cut = Cut::from([next.id()]);
    instance
        .put_entry(
            root,
            VerificationStatus::Verified,
            next,
            WriteSource::Remote,
        )
        .await
        .unwrap();
    let update = timeout(budget, verified.next_snapshot())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(update.at.snapshot(), &next_cut);
    assert_no_unbounded_frontier_reads(memory);

    drop((exact, verified, client, stop));
    timeout(budget, task).await.unwrap().unwrap().unwrap();
    assert_eq!(instance.write_callback_count(root), 0);
}

#[tokio::test]
async fn verified_watch_bounds_live_frontier_without_failing_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let GatedCapture {
        instance,
        owner,
        watched,
        server,
        ..
    } = gated_capture(&path).await;
    let root = watched.root_id();
    let backend = instance.require_local_engine().unwrap();
    let memory = backend.as_any().downcast_ref::<InMemory>().unwrap();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await.unwrap();
    let budget = Duration::from_secs(5);
    let mut tips = Vec::new();
    for i in 0..MAX_TIPS {
        let entry = watch_child(root, i);
        tips.push(entry.id());
        instance
            .put_entry(
                root,
                VerificationStatus::Verified,
                entry,
                WriteSource::Remote,
            )
            .await
            .unwrap();
    }

    memory.start_read_trace();
    let mut verified = client
        .watch_snapshot(&owner, root, ReadScope::Verified)
        .await
        .unwrap();
    assert_eq!(verified.initial().at.snapshot(), &Cut::new(tips));
    assert_eq!(instance.write_callback_count(root), 1);
    instance
        .put_entry(
            root,
            VerificationStatus::Verified,
            watch_child(root, MAX_TIPS),
            WriteSource::Remote,
        )
        .await
        .expect("verified overflow must not fail the write");
    timeout(budget, async {
        while instance.write_callback_count(root) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("overflow must release the callback before the SDK consumes Limit");
    assert!(matches!(
        timeout(budget, verified.next_snapshot()).await.unwrap(),
        Err(ReadError::Limit)
    ));
    assert_no_unbounded_frontier_reads(memory);

    drop((verified, client, stop));
    timeout(budget, task).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn diagnostic_watch_updates_on_unverified_child_and_restores_failed_children_parent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let GatedCapture {
        instance,
        owner,
        watched,
        server,
        ..
    } = gated_capture(&path).await;
    let root = watched.root_id();
    let backend = instance.require_local_engine().unwrap();
    let memory = backend.as_any().downcast_ref::<InMemory>().unwrap();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await.unwrap();
    let budget = Duration::from_secs(5);
    memory.start_read_trace();
    let mut diagnostic = client
        .watch_snapshot(&owner, root, ReadScope::AllowUnverified)
        .await
        .unwrap();
    let parent = diagnostic.initial().clone();
    assert_eq!(parent.at.snapshot(), &Cut::from([root.clone()]));
    let child = watch_child(root, 0);
    let child_cut = Cut::from([child.id()]);
    instance
        .put_entry(
            root,
            VerificationStatus::Unverified,
            child.clone(),
            WriteSource::Remote,
        )
        .await
        .unwrap();
    let update = timeout(budget, diagnostic.next_snapshot())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(update.at.snapshot(), &child_cut);
    assert_eq!(update.at.scope(), ReadScope::AllowUnverified);

    // Settle the same stored child to isolate frontier publication from auth validation.
    instance
        .put_entry(root, VerificationStatus::Failed, child, WriteSource::Remote)
        .await
        .unwrap();
    assert_eq!(
        timeout(budget, diagnostic.next_snapshot())
            .await
            .unwrap()
            .unwrap(),
        parent
    );
    assert_no_unbounded_frontier_reads(memory);

    drop((diagnostic, client, stop));
    timeout(budget, task).await.unwrap().unwrap().unwrap();
    assert_eq!(instance.write_callback_count(root), 0);
}

#[tokio::test]
async fn shutdown_releases_quiet_watch_and_cancels_pending_registration() {
    for signal in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("read.sock");
        let GatedCapture {
            instance,
            owner,
            watched,
            slow,
            server,
            entered,
            release,
        } = gated_capture(&path).await;
        let root = watched.root_id();
        let admitted = Arc::new(tokio::sync::Notify::new());
        let observed = admitted.clone();
        let server = server.with_state_admission(Arc::new(move |_, _| {
            observed.notify_one();
            true
        }));
        let (stop, rx) = watch::channel(());
        let task = tokio::spawn(server.run(rx));
        let client = ReadClient::connect(&path).await.unwrap();
        let budget = Duration::from_secs(5);
        let mut quiet = client
            .watch_snapshot(&owner, root, ReadScope::Verified)
            .await
            .unwrap();
        timeout(budget, admitted.notified()).await.unwrap();
        assert_eq!(instance.write_callback_count(root), 1);

        // Keep registration unable to take the tree lock throughout shutdown.
        let lock = instance.tree_lock(root);
        let guard = lock.lock().await;
        let mut pending = Box::pin(client.watch_snapshot(&owner, root, ReadScope::Verified));
        tokio::select! {
            _ = &mut pending => panic!("registration finished before shutdown"),
            result = timeout(budget, admitted.notified()) => result.unwrap(),
        }
        let mut capture = Box::pin(client.capture(&owner, slow.root_id()));
        tokio::select! {
            result = &mut capture => panic!("Capture finished before gate: {result:?}"),
            signal = timeout(budget, entered) => signal.unwrap().unwrap(),
        }
        if signal {
            stop.send(()).unwrap();
        } else {
            drop(stop);
        }
        // Release the watch before the same-channel Capture is allowed to drain.
        timeout(budget, async {
            while instance.write_callback_count(root) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        release.send(()).unwrap();
        let captured = timeout(budget, capture).await.unwrap().unwrap();
        assert_eq!(captured.database(), slow.root_id());
        // Don't drive or drop either watch to make server exit possible.
        timeout(budget, task)
            .await
            .expect("server did not shut down")
            .unwrap()
            .unwrap();
        assert_eq!(instance.write_callback_count(root), 0);
        assert!(matches!(
            timeout(budget, pending).await.unwrap(),
            Err(ReadError::Incomplete)
        ));
        assert!(matches!(
            timeout(budget, quiet.next_snapshot()).await.unwrap(),
            Err(ReadError::Incomplete)
        ));
        drop(guard);
    }
}

#[tokio::test]
async fn silent_uds_fails_pending_calls_and_requires_explicit_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let proxy_path = dir.path().join("proxy.sock");
    let GatedCapture {
        instance,
        owner,
        watched,
        slow,
        server,
        entered,
        release,
    } = gated_capture(&path).await;
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let listener = UnixListener::bind(&proxy_path).unwrap();
    let (blackhole, pause) = oneshot::channel::<oneshot::Sender<()>>();
    let destination = path.clone();
    let proxy = tokio::spawn(async move {
        let (mut downstream, _) = listener.accept().await.unwrap();
        drop(listener);
        let mut upstream = UnixStream::connect(destination).await.unwrap();
        tokio::select! {
            result = tokio::io::copy_bidirectional(&mut downstream, &mut upstream) => panic!("transport closed before silence: {result:?}"),
            ack = pause => ack.unwrap().send(()).unwrap(),
        }
        // Stop all traffic without dropping either socket. No EOF or
        // synthetic status signals the loss of this connection.
        std::future::pending::<()>().await;
        drop((downstream, upstream));
    });
    let client = ReadClient::connect(&proxy_path).await.unwrap();
    let root = watched.root_id();
    let mut stream = client
        .watch_snapshot(&owner, root, ReadScope::Verified)
        .await
        .unwrap();
    let checkpoint = client.capture(&owner, root).await.unwrap();
    assert_eq!(stream.initial(), &checkpoint);
    let budget = Duration::from_secs(5);
    let diagnostic = watched.clone().allow_unverified();
    let (started, callback_started) = oneshot::channel();
    let (finish, processing) = oneshot::channel::<()>();
    let mut callback = Some((started, processing));
    let app_checkpoint = Mutex::new(None);
    let checkpoint_for_callback = &app_checkpoint;
    let mut adapter = Box::pin(diagnostic.on_write_v1(&client, move |wake| {
        let (started, processing) = callback.take().expect("unexpected second callback");
        async move {
            started
                .send((wake.source().clone(), wake.current().clone()))
                .unwrap();
            processing.await.unwrap();
            *checkpoint_for_callback.lock().unwrap() = Some(wake.current().clone());
            Ok(())
        }
    }));
    let (selected, current) = tokio::select! {
        result = &mut adapter => panic!("adapter finished before callback parked: {result:?}"),
        result = timeout(budget, callback_started) => result.unwrap().unwrap(),
    };
    assert_eq!(selected.at.scope(), ReadScope::AllowUnverified);
    assert_eq!(selected.at.snapshot(), checkpoint.at.snapshot());
    assert_eq!(current, checkpoint);
    assert!(!finish.is_closed());

    let mut pending = Box::pin(client.capture(&owner, slow.root_id()));
    tokio::select! {
        result = &mut pending => panic!("Capture finished before gate: {result:?}"),
        signal = timeout(budget, entered) => signal.unwrap().unwrap(),
    }

    // Replace the listener at the client's original path before freezing the
    // existing connection. Route to the same producer so a reconnect could
    // really work rather than fail a producer identity check.
    std::fs::remove_file(&proxy_path).unwrap();
    let listener = UnixListener::bind(&proxy_path).unwrap();
    let (accepted, mut replacement_connection) = oneshot::channel();
    let replacement = tokio::spawn(async move {
        let (mut downstream, _) = listener.accept().await.unwrap();
        accepted.send(()).unwrap();
        let mut upstream = UnixStream::connect(path).await.unwrap();
        tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
    });
    let (ack, paused) = oneshot::channel();
    blackhole.send(ack).unwrap();
    timeout(budget, paused).await.unwrap().unwrap();
    let tx = watched.new_transaction().await.unwrap();
    tx.get_store::<crate::store::DocStore>("data")
        .await
        .unwrap()
        .set("key", "during silence")
        .await
        .unwrap();
    let missed = tx.commit().await.unwrap();
    let (update, capture, adapted) = timeout(Duration::from_secs(25), async {
        tokio::join!(stream.next_snapshot(), pending, &mut adapter)
    })
    .await
    .expect("silent transport outlasted the keepalive budget");
    assert!(matches!(update, Err(ReadError::Incomplete)));
    assert!(matches!(capture, Err(ReadError::Incomplete)));
    assert!(matches!(adapted, Err(ReadError::Incomplete)));
    assert!(finish.is_closed(), "the parked callback was not dropped");
    assert!(app_checkpoint.lock().unwrap().is_none());
    drop(adapter);
    assert!(matches!(
        timeout(budget, client.capture(&owner, root)).await.unwrap(),
        Err(ReadError::Incomplete)
    ));
    assert!(matches!(
        replacement_connection.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    let processed = timeout(budget, async {
        let fresh = ReadClient::connect(&proxy_path).await.unwrap();
        (&mut replacement_connection).await.unwrap();
        let restarted = fresh
            .watch_snapshot(&owner, root, ReadScope::Verified)
            .await
            .unwrap();
        let processed = fresh.capture(&owner, root).await.unwrap();
        assert_eq!(restarted.initial(), &processed);
        assert_eq!(processed.producer, checkpoint.producer);
        processed
    })
    .await
    .unwrap();
    assert_eq!(
        watched
            .ids_added(checkpoint.at.snapshot(), processed.at.snapshot())
            .await
            .unwrap(),
        vec![missed]
    );
    proxy.abort();
    assert!(
        timeout(budget, proxy)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );
    // Keep the original gated response parked until its relay is gone.
    drop(release);
    replacement.abort();
    match timeout(budget, replacement).await.unwrap() {
        Ok(result) => {
            result.unwrap();
        }
        Err(err) => assert!(err.is_cancelled()),
    }
    drop((stream, client, stop));
    timeout(budget, task).await.unwrap().unwrap().unwrap();
    assert_eq!(instance.write_callback_count(root), 0);
}
