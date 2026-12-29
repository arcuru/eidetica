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
    Metadata(MetadataScript),
    PendingAccess(bool),
}

#[derive(Clone, Copy, Debug)]
enum MetadataScript {
    Absent,
    AbsentWithHttpError,
    MissingResult,
    ChangedProducer,
    NoncanonicalId,
    Failure,
}

#[derive(Clone, Copy)]
struct ScriptedRead;

#[derive(Clone, Copy)]
struct ScriptedCapabilities;

#[derive(Clone, Copy, Debug)]
enum ResponseFraming {
    Original,
    Chunked,
    ExtraCapabilities,
    ExtraMetadata,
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
            if matches!(self.framing, ResponseFraming::ExtraCapabilities) {
                append_reply(
                    data,
                    Capabilities {
                        revision: REVISION,
                        producer: PRODUCER.to_vec(),
                        instance_metadata: false,
                        list_local_accounts: false,
                        list_pending_access_requests: false,
                    },
                );
            }
            if matches!(self.framing, ResponseFraming::ExtraMetadata) {
                // Contradict a clean absence with a second, valid reply.
                let reply = InstanceMetadataReply {
                    revision: REVISION,
                    producer: PRODUCER.to_vec(),
                    result: Some(instance_metadata_reply::Result::Metadata(
                        PublicInstanceMetadata {
                            public_key: key().public_key().to_prefixed_string(),
                            users_db: FIXTURE_DB.into(),
                            databases_db: FIXTURE_DB.into(),
                            sync_db: None,
                        },
                    )),
                };
                append_reply(data, reply);
            }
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
                ResponseFraming::Original
                | ResponseFraming::Chunked
                | ResponseFraming::ExtraCapabilities
                | ResponseFraming::ExtraMetadata => &[],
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

pub(super) fn duplicate_ok_trailers(response: http::Response<Body>) -> http::Response<Body> {
    response.map(|inner| {
        Body::new(FramedBody {
            inner,
            queued: None,
            framing: ResponseFraming::Original,
            completion: ResponseStatus::DuplicateOk,
        })
    })
}

pub(super) fn pending_capabilities(
    enabled: bool,
) -> reads_server::ReadsServer<impl reads_server::Reads> {
    reads_server::ReadsServer::new(Script::PendingAccess(enabled))
}

fn append_reply(data: &mut Bytes, reply: impl prost::Message) {
    let mut joined = data.to_vec();
    joined.push(0);
    joined.extend(u32::try_from(reply.encoded_len()).unwrap().to_be_bytes());
    reply.encode(&mut joined).unwrap();
    *data = joined.into();
}

#[tonic::async_trait]
impl reads_server::Reads for Script {
    type ReadStream = Pin<Box<dyn Stream<Item = Result<ReadFrame, Status>> + Send>>;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        let mut response = Response::new(Capabilities {
            revision: REVISION,
            producer: PRODUCER.to_vec(),
            instance_metadata: matches!(self, Self::Metadata(_)),
            list_local_accounts: false,
            list_pending_access_requests: matches!(self, Self::PendingAccess(true)),
        });
        response.extensions_mut().insert(ScriptedCapabilities);
        Ok(response)
    }

    async fn get_instance_metadata(
        &self,
        request: Request<InstanceMetadataRequest>,
    ) -> Result<Response<InstanceMetadataReply>, Status> {
        use instance_metadata_reply::Result as MetadataResult;

        let Self::Metadata(script) = self else {
            return Err(Status::unimplemented("metadata is disabled"));
        };
        let request = request.into_inner();
        assert_eq!(request.revision, REVISION);
        assert_eq!(request.producer, PRODUCER);
        let mut reply = InstanceMetadataReply {
            revision: REVISION,
            producer: PRODUCER.to_vec(),
            result: Some(MetadataResult::Absent(MetadataAbsent {})),
        };
        match script {
            MetadataScript::Absent | MetadataScript::AbsentWithHttpError => {}
            MetadataScript::MissingResult => reply.result = None,
            MetadataScript::ChangedProducer => reply.producer[0] ^= 1,
            MetadataScript::NoncanonicalId => {
                reply.result = Some(MetadataResult::Metadata(PublicInstanceMetadata {
                    public_key: key().public_key().to_prefixed_string(),
                    users_db: FIXTURE_DB.into(),
                    databases_db: FIXTURE_DB.into(),
                    sync_db: Some(FIXTURE_DB.to_ascii_uppercase()),
                }));
            }
            MetadataScript::Failure => return Err(Status::internal("injected backend failure")),
        }
        let mut response = Response::new(reply);
        response.extensions_mut().insert(ScriptedRead);
        Ok(response)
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
    let (_dir, client, stop, task) = scripted_server(script, initial, completion, framing).await;
    let client = client.unwrap();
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

async fn scripted_server(
    script: Script,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
) -> (
    tempfile::TempDir,
    Result<ReadClient, ReadError>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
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
                    let extensions = response.extensions();
                    let scripted = if matches!(framing, ResponseFraming::ExtraCapabilities) {
                        extensions.get::<ScriptedCapabilities>().is_some()
                    } else {
                        extensions.get::<ScriptedRead>().is_some()
                    };
                    if scripted {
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
    let client = timeout(Duration::from_secs(5), ReadClient::connect(path))
        .await
        .unwrap();
    (dir, client, stop, task)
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
async fn capabilities_require_one_ok_reply() {
    for framing in [
        ResponseFraming::Original,
        ResponseFraming::ExtraCapabilities,
    ] {
        let (_dir, result, stop, task) = scripted_server(
            Script::Metadata(MetadataScript::Absent),
            ResponseStatus::Original,
            ResponseStatus::SingleOk,
            framing,
        )
        .await;
        if matches!(framing, ResponseFraming::ExtraCapabilities) {
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "accepted conflicting capability replies"
            );
        } else {
            assert!(result.is_ok(), "rejected a single capability reply");
        }
        drop((result, stop));
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn metadata_rejects_contradictory_ok_replies() {
    for framing in [ResponseFraming::Chunked, ResponseFraming::ExtraMetadata] {
        let (_dir, client, stop, task) = scripted_server(
            Script::Metadata(MetadataScript::Absent),
            ResponseStatus::Original,
            ResponseStatus::SingleOk,
            framing,
        )
        .await;
        let client = client.unwrap();
        let result = client.get_instance_metadata().await;
        if matches!(framing, ResponseFraming::ExtraMetadata) {
            assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}");
        } else {
            assert!(result.unwrap().is_none());
        }
        drop((client, stop));
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn metadata_distinguishes_absence_from_failure() {
    for script in [
        MetadataScript::Absent,
        MetadataScript::AbsentWithHttpError,
        MetadataScript::MissingResult,
        MetadataScript::ChangedProducer,
        MetadataScript::NoncanonicalId,
        MetadataScript::Failure,
    ] {
        let (_dir, client, stop, task) = scripted_server(
            Script::Metadata(script),
            match script {
                MetadataScript::AbsentWithHttpError => ResponseStatus::HttpError,
                _ => ResponseStatus::Original,
            },
            ResponseStatus::Original,
            ResponseFraming::Original,
        )
        .await;
        let client = client.unwrap();
        let result = client.get_instance_metadata().await;
        match script {
            MetadataScript::Absent => assert!(result.unwrap().is_none()),
            MetadataScript::AbsentWithHttpError | MetadataScript::Failure => {
                assert!(matches!(result, Err(ReadError::Incomplete)))
            }
            _ => assert!(
                matches!(result, Err(ReadError::InvalidData(_))),
                "{result:?}"
            ),
        }
        drop((client, stop));
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn metadata_is_opt_in_and_bound_to_the_serving_incarnation() {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let db = Database::create(&instance, key(), Doc::new())
        .await
        .unwrap();
    let outsider = DatabaseKey::new(PrivateKey::generate());
    let native = instance
        .backend()
        .get_instance_metadata()
        .await
        .unwrap()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let mut old_producer = Vec::new();
    for enabled in [false, true] {
        let server = ReadServer::bind(instance.clone(), &path).await.unwrap();
        let server = if enabled {
            server.with_instance_metadata()
        } else {
            server
        };
        let (stop, shutdown) = watch::channel(());
        let task = tokio::spawn(server.run(shutdown));
        let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut raw = reads_client::ReadsClient::new(channel);
        let caps = raw
            .get_capabilities(CapabilityRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(caps.instance_metadata, enabled);
        let client = ReadClient::connect(&path).await.unwrap();
        let result = client.get_instance_metadata().await;
        if enabled {
            let metadata = result.unwrap().unwrap();
            assert_eq!(metadata.id, native.id);
            assert_eq!(metadata.users_db, native.users_db);
            assert_eq!(metadata.databases_db, native.databases_db);
            assert_eq!(metadata.sync_db, native.sync_db);
            for (revision, producer, code) in [
                (
                    REVISION + 1,
                    caps.producer.clone(),
                    tonic::Code::Unimplemented,
                ),
                (
                    REVISION,
                    old_producer.clone(),
                    tonic::Code::FailedPrecondition,
                ),
            ] {
                let error = raw
                    .get_instance_metadata(InstanceMetadataRequest { revision, producer })
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), code);
            }
            // Socket access and a successful metadata call grant no database Read.
            assert!(matches!(
                client.capture(&outsider, db.root_id()).await,
                Err(ReadError::Denied)
            ));
        } else {
            assert!(matches!(result, Err(ReadError::Unsupported)));
            let error = raw
                .get_instance_metadata(InstanceMetadataRequest {
                    revision: REVISION,
                    producer: caps.producer.clone(),
                })
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::Unimplemented);
            old_producer = caps.producer;
        }
        drop((raw, client, stop));
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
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
