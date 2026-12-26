use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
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
    Database, DatabaseKey, Entry, ID, Instance, NewAccount, PrivateKey, Snapshot as Cut,
    auth::{
        AuthError, DelegationStep, KeyHint, SigKey,
        validation::delegation::{MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS},
    },
    backend::database::InMemory,
    crdt::Doc,
};

use super::{ReadClient, ReadError, ReadServer, wire::*};

#[path = "legacy_compat.rs"]
mod legacy_compat;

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

#[derive(Clone, Debug)]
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
    EntryDisabled(Arc<AtomicUsize>),
    Entry(EntryReply),
    Verify(EntryReply),
}

#[derive(Clone, Debug)]
enum EntryReply {
    MissingTerminal,
    EarlyVerdict,
    EarlyFailure,
    CountProofs(Arc<AtomicUsize>),
    Terminal(Option<entry_result::Outcome>, EntryTail),
}

#[derive(Clone, Copy, Debug)]
enum EntryTail {
    Clean,
    ExtraTerminal,
    LostTrailers,
}

#[derive(Clone, Copy)]
struct ScriptedStream;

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
    type GetEntryStream = Pin<Box<dyn Stream<Item = Result<EntryFrame, Status>> + Send>>;
    type VerifyEntrySignatureStream = Self::GetEntryStream;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: PRODUCER.to_vec(),
            get_entry: matches!(self, Self::Entry(_)),
            verify_entry_signature: matches!(self, Self::Verify(_)),
        }))
    }

    async fn read(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<Self::ReadStream>, Status> {
        use read_frame::Frame;
        if let Self::EntryDisabled(calls) = self {
            calls.fetch_add(1, Ordering::Relaxed);
            return Err(Status::unimplemented("unexpected Read call"));
        }
        let script = self.clone();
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
        response.extensions_mut().insert(ScriptedStream);
        Ok(response)
    }

    async fn get_entry(
        &self,
        request: Request<Streaming<EntryInput>>,
    ) -> Result<Response<Self::GetEntryStream>, Status> {
        self.point(EntryOp::GetEntry, request.into_inner())
    }

    async fn verify_entry_signature(
        &self,
        request: Request<Streaming<EntryInput>>,
    ) -> Result<Response<Self::VerifyEntrySignatureStream>, Status> {
        self.point(EntryOp::VerifyEntrySignature, request.into_inner())
    }
}

impl Script {
    fn point(
        &self,
        op: EntryOp,
        mut input: Streaming<EntryInput>,
    ) -> Result<Response<<Self as reads_server::Reads>::GetEntryStream>, Status> {
        use entry_frame::Frame;
        let reply = match (op, self) {
            (EntryOp::GetEntry, Self::Entry(reply))
            | (EntryOp::VerifyEntrySignature, Self::Verify(reply)) => reply.clone(),
            (_, Self::EntryDisabled(calls)) => {
                calls.fetch_add(1, Ordering::Relaxed);
                return Err(Status::unimplemented("unexpected point read"));
            }
            _ => return Err(Status::unimplemented("point operation disabled")),
        };
        let stream: <Self as reads_server::Reads>::GetEntryStream = Box::pin(
            async_stream::try_stream! {
                let frame = |frame| EntryFrame { frame: Some(frame) };
                let Some(entry_input::Frame::Query(query)) = input.message().await?.and_then(|m| m.frame) else {
                    Err(Status::invalid_argument("expected entry query"))?;
                    return;
                };
                let early_outcome = match reply {
                    EntryReply::EarlyVerdict => Some(entry_result::Outcome::SignatureValid(false)),
                    EntryReply::EarlyFailure => Some(entry_result::Outcome::Failure(Outcome::Denied.into())),
                    _ => None,
                };
                if let Some(outcome) = early_outcome {
                    yield frame(Frame::Result(EntryResult { outcome: Some(outcome) }));
                    let tail = input.message().await?;
                    assert!(tail.is_none());
                    return;
                }
                let (plan, id) = Plan::entry(query).unwrap();
                let challenge = Challenge {
                    producer: PRODUCER.to_vec(),
                    nonce: (16..48).collect(),
                };
                yield frame(Frame::Challenge(challenge.clone()));
                let Some(entry_input::Frame::Signature(proof)) = input.message().await?.and_then(|m| m.frame) else {
                    Err(Status::invalid_argument("expected entry proof"))?;
                    return;
                };
                if let EntryReply::CountProofs(calls) = &reply {
                    calls.fetch_add(1, Ordering::Relaxed);
                }
                plan.key.verify(&plan.entry_transcript(&challenge, op, &id), &proof).unwrap();
                let tail = input.message().await?;
                assert!(tail.is_none());
                let (outcome, tail) = match reply {
                    EntryReply::Terminal(outcome, tail) => (outcome, tail),
                    EntryReply::CountProofs(_) => {
                        let outcome = match op {
                            EntryOp::GetEntry => entry_result::Outcome::Miss(EntryMiss {}),
                            EntryOp::VerifyEntrySignature => entry_result::Outcome::SignatureValid(false),
                        };
                        (Some(outcome), EntryTail::Clean)
                    }
                    _ => return,
                };
                yield frame(Frame::Result(EntryResult { outcome }));
                match tail {
                    EntryTail::Clean => {}
                    EntryTail::ExtraTerminal => {
                        yield frame(Frame::Result(EntryResult {
                            outcome: Some(entry_result::Outcome::Miss(EntryMiss {})),
                        }));
                    }
                    EntryTail::LostTrailers => {
                        // Flush the hit before injecting a non-OK final status.
                        tokio::task::yield_now().await;
                        Err(Status::unavailable("injected loss after entry result"))?;
                    }
                }
            },
        );
        let mut response = Response::new(stream);
        response.extensions_mut().insert(ScriptedStream);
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
    let db = ID::parse(FIXTURE_DB).unwrap();
    scripted_response(script, initial, completion, framing, async |client| {
        client.capture(&key, &db).await
    })
    .await
}

async fn scripted<T>(script: Script, call: impl AsyncFnOnce(&ReadClient) -> T) -> T {
    scripted_response(
        script,
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
        call,
    )
    .await
}

async fn scripted_response<T>(
    script: Script,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
    call: impl AsyncFnOnce(&ReadClient) -> T,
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
                    if response.extensions().get::<ScriptedStream>().is_some() {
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
    let result = timeout(Duration::from_secs(5), call(&client))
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

async fn scripted_entry(
    script: Script,
    database: &ID,
    id: &ID,
) -> Result<Option<Entry>, ReadError> {
    let key = key();
    scripted(script, async |client| {
        client.get_entry(&key, database, id).await
    })
    .await
}

async fn entry_fixture() -> (ID, Vec<u8>) {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-entry-admin"),
    )
    .await
    .unwrap();
    let db = Database::create(&instance, key(), Doc::new())
        .await
        .unwrap();
    let root = db.root_id().clone();
    let entry = db.get_entry(&root).await.unwrap();
    (root, entry.canonical_bytes().unwrap())
}

#[test]
fn entry_proof_is_specific_to_operation_target_and_challenge() {
    use EntryOp::*;
    let key = key();
    let root = ID::parse(FIXTURE_DB).unwrap();
    let id = ID::from_dagcbor_bytes(b"entry");
    let plan = Plan::parse(query(&key, &root)).unwrap();
    let challenge = Challenge {
        producer: PRODUCER.to_vec(),
        nonce: (16..48).collect(),
    };
    let transcript = plan.entry_transcript(&challenge, GetEntry, &id);
    assert_ne!(transcript, plan.transcript(&challenge));
    assert_ne!(
        transcript,
        plan.entry_transcript(&challenge, VerifyEntrySignature, &id)
    );
    assert_ne!(
        transcript,
        plan.entry_transcript(&challenge, GetEntry, &root)
    );
    let other = Plan::parse(query(&key, &id)).unwrap();
    assert_ne!(
        transcript,
        other.entry_transcript(&challenge, GetEntry, &id)
    );
    let mut changed = challenge.clone();
    changed.producer[0] ^= 1;
    assert_ne!(transcript, plan.entry_transcript(&changed, GetEntry, &id));
    let mut changed = challenge;
    changed.nonce[0] ^= 1;
    assert_ne!(transcript, plan.entry_transcript(&changed, GetEntry, &id));
}

#[tokio::test]
async fn point_operations_negotiate_independently_without_fallback() {
    let calls = Arc::new(AtomicUsize::new(0));
    let id = ID::parse(FIXTURE_DB).unwrap();
    let key = key();
    for script in [
        Script::EntryDisabled(calls.clone()),
        Script::Entry(EntryReply::Terminal(
            Some(entry_result::Outcome::Miss(EntryMiss {})),
            EntryTail::Clean,
        )),
        Script::Verify(verdict(false, EntryTail::Clean)),
    ] {
        let lookup = matches!(script, Script::Entry(_));
        let verify = matches!(script, Script::Verify(_));
        scripted(script, async |client| {
            let result = client.get_entry(&key, &id, &id).await;
            if lookup {
                assert!(matches!(result, Ok(None)), "{result:?}");
            } else {
                assert!(matches!(result, Err(ReadError::Unsupported)), "{result:?}");
            }
            let result = client.verify_entry_signature(&key, &id, &id).await;
            if verify {
                assert!(matches!(result, Ok(false)), "{result:?}");
            } else {
                assert!(matches!(result, Err(ReadError::Unsupported)), "{result:?}");
            }
        })
        .await;
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn point_signing_failure_is_incomplete_and_sends_no_proof() {
    let id = ID::parse(FIXTURE_DB).unwrap();
    let key = key();
    for op in [EntryOp::GetEntry, EntryOp::VerifyEntrySignature] {
        let proofs = Arc::new(AtomicUsize::new(0));
        let reply = EntryReply::CountProofs(proofs.clone());
        let script = match op {
            EntryOp::GetEntry => Script::Entry(reply),
            EntryOp::VerifyEntrySignature => Script::Verify(reply),
        };
        scripted(script, async |client| {
            let mut attempted = false;
            let result = client
                .point_with_signer(op, &key, &id, &id, |_| {
                    attempted = true;
                    Err(AuthError::SigningFailed)
                })
                .await;
            assert!(attempted, "the queried endpoint must supply a challenge");
            assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}");

            // Validate recording, and confirm the next normal RPC still works.
            match op {
                EntryOp::GetEntry => {
                    assert!(client.get_entry(&key, &id, &id).await.unwrap().is_none())
                }
                EntryOp::VerifyEntrySignature => {
                    assert!(!client.verify_entry_signature(&key, &id, &id).await.unwrap())
                }
            }
        })
        .await;
        assert_eq!(
            proofs.load(Ordering::Relaxed),
            1,
            "only the successful call sends a proof"
        );
    }
}

#[tokio::test]
async fn point_calls_bound_native_delegation_before_wire_projection() {
    let id = ID::parse(FIXTURE_DB).unwrap();
    let signer = key();
    let at_limit = DelegationStep {
        tree: id.clone(),
        tips: vec![id.clone(); MAX_DELEGATION_TIPS],
    };
    let bounded = vec![at_limit.clone(); MAX_DELEGATION_STEPS];
    let mut excess_steps = bounded.clone();
    excess_steps.push(at_limit);
    let mut excess_tips = bounded.clone();
    excess_tips.last_mut().unwrap().tips.push(id.clone());

    for (path, allowed) in [(bounded, true), (excess_tips, false), (excess_steps, false)] {
        let key = DatabaseKey::with_identity(
            signer.signing_key().clone(),
            SigKey::Delegation {
                hint: KeyHint::from_pubkey(&signer.public_key()),
                path,
            },
        );
        let lookup = scripted(
            Script::Entry(EntryReply::Terminal(
                Some(entry_result::Outcome::Miss(EntryMiss {})),
                EntryTail::Clean,
            )),
            async |client| client.get_entry(&key, &id, &id).await,
        )
        .await;
        let verify = scripted(
            Script::Verify(verdict(false, EntryTail::Clean)),
            async |client| client.verify_entry_signature(&key, &id, &id).await,
        )
        .await;
        if allowed {
            assert!(matches!(lookup, Ok(None)), "lookup: {lookup:?}");
            assert!(matches!(verify, Ok(false)), "verify: {verify:?}");
        } else {
            assert!(
                matches!(lookup, Err(ReadError::LocalLimit)),
                "lookup: {lookup:?}"
            );
            assert!(
                matches!(verify, Err(ReadError::LocalLimit)),
                "verify: {verify:?}"
            );
        }
    }
}

#[tokio::test]
async fn entry_lookup_rejects_initial_ok_without_trailers() {
    let (id, data) = entry_fixture().await;
    let key = key();
    let script = Script::Entry(EntryReply::Terminal(
        Some(entry_result::Outcome::Data(data)),
        EntryTail::Clean,
    ));
    let result = scripted_response(
        script,
        ResponseStatus::SingleOk,
        ResponseStatus::MissingTrailers,
        ResponseFraming::Original,
        async |client| client.get_entry(&key, &id, &id).await,
    )
    .await;
    assert!(matches!(result, Err(ReadError::Incomplete)));
}

#[tokio::test]
async fn signature_verdict_rejects_initial_ok_with_failed_trailers() {
    let id = ID::parse(FIXTURE_DB).unwrap();
    let key = key();
    let script = Script::Verify(verdict(false, EntryTail::LostTrailers));
    let result = scripted_response(
        script,
        ResponseStatus::SingleOk,
        ResponseStatus::Original,
        ResponseFraming::Original,
        async |client| client.verify_entry_signature(&key, &id, &id).await,
    )
    .await;
    assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}");
}

fn verdict(valid: bool, tail: EntryTail) -> EntryReply {
    EntryReply::Terminal(Some(entry_result::Outcome::SignatureValid(valid)), tail)
}

async fn point_framing_mismatches(framing: ResponseFraming) -> Vec<String> {
    use entry_result::Outcome as Reply;

    let (id, bytes) = entry_fixture().await;
    let key = key();
    let terminal = |outcome| EntryReply::Terminal(Some(outcome), EntryTail::Clean);
    let denied = || terminal(Reply::Failure(Outcome::Denied.into()));
    let mut mismatches = Vec::new();
    for (case, script, expected) in [
        (
            "lookup hit",
            Script::Entry(terminal(Reply::Data(bytes.clone()))),
            Ok("hit"),
        ),
        (
            "lookup miss",
            Script::Entry(terminal(Reply::Miss(EntryMiss {}))),
            Ok("miss"),
        ),
        ("lookup denied", Script::Entry(denied()), Err("denied")),
        (
            "lookup early denied",
            Script::Entry(EntryReply::EarlyFailure),
            Err("denied"),
        ),
        (
            "signature valid",
            Script::Verify(verdict(true, EntryTail::Clean)),
            Ok("valid"),
        ),
        (
            "signature invalid",
            Script::Verify(verdict(false, EntryTail::Clean)),
            Ok("invalid"),
        ),
        ("signature denied", Script::Verify(denied()), Err("denied")),
        (
            "signature early denied",
            Script::Verify(EntryReply::EarlyFailure),
            Err("denied"),
        ),
    ] {
        let lookup = matches!(script, Script::Entry(_));
        let result = scripted_response(
            script,
            ResponseStatus::Original,
            ResponseStatus::Original,
            framing,
            async |client| {
                if lookup {
                    client
                        .get_entry(&key, &id, &id)
                        .await
                        .map(|entry| match entry {
                            Some(entry) if entry.canonical_bytes().unwrap() == bytes => "hit",
                            Some(_) => "wrong entry",
                            None => "miss",
                        })
                } else {
                    client
                        .verify_entry_signature(&key, &id, &id)
                        .await
                        .map(|valid| if valid { "valid" } else { "invalid" })
                }
            },
        )
        .await;
        let expected = if matches!(framing, ResponseFraming::Chunked) {
            expected
        } else {
            Err("incomplete")
        };
        let observed = result.as_ref().copied().map_err(|error| match error {
            ReadError::Denied => "denied",
            ReadError::Incomplete => "incomplete",
            _ => "unexpected error",
        });
        if observed != expected {
            mismatches.push(format!(
                "{framing:?}, {case}: expected {expected:?}, got {result:?}"
            ));
        }
    }
    mismatches
}

#[tokio::test]
async fn point_reads_accept_complete_chunked_responses() {
    let mismatches = point_framing_mismatches(ResponseFraming::Chunked).await;
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn point_reads_reject_incomplete_framing_with_ok_trailers() {
    let mut mismatches = point_framing_mismatches(ResponseFraming::PartialHeader).await;
    mismatches.extend(point_framing_mismatches(ResponseFraming::PartialPayload).await);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn signature_verdict_requires_proof_one_explicit_outcome_and_clean_trailers() {
    let id = ID::parse(FIXTURE_DB).unwrap();
    let key = key();
    let call = async |reply| {
        scripted(Script::Verify(reply), async |client| {
            client.verify_entry_signature(&key, &id, &id).await
        })
        .await
    };
    for valid in [false, true] {
        assert_eq!(call(verdict(valid, EntryTail::Clean)).await.unwrap(), valid);
        assert!(matches!(
            call(verdict(valid, EntryTail::ExtraTerminal)).await,
            Err(ReadError::InvalidData(_))
        ));
        assert!(matches!(
            call(verdict(valid, EntryTail::LostTrailers)).await,
            Err(ReadError::Incomplete)
        ));
    }
    assert!(matches!(
        call(EntryReply::MissingTerminal).await,
        Err(ReadError::Incomplete)
    ));
    for reply in [
        EntryReply::EarlyVerdict,
        EntryReply::Terminal(None, EntryTail::Clean),
        EntryReply::Terminal(Some(entry_result::Outcome::Data(vec![1])), EntryTail::Clean),
    ] {
        let result = call(reply).await;
        assert!(
            matches!(result, Err(ReadError::InvalidData(_))),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn get_entry_requires_one_terminal_and_clean_trailers() {
    let (root, bytes) = entry_fixture().await;
    let hit = async |tail| {
        scripted_entry(
            Script::Entry(EntryReply::Terminal(
                Some(entry_result::Outcome::Data(bytes.clone())),
                tail,
            )),
            &root,
            &root,
        )
        .await
    };
    let entry = hit(EntryTail::Clean).await.unwrap().unwrap();
    assert_eq!(entry.canonical_bytes().unwrap(), bytes);

    let result = hit(EntryTail::ExtraTerminal).await;
    assert!(
        matches!(result, Err(ReadError::InvalidData(_))),
        "{result:?}"
    );

    let result = hit(EntryTail::LostTrailers).await;
    assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}");

    let result = scripted_entry(Script::Entry(EntryReply::MissingTerminal), &root, &root).await;
    assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}");
}

#[tokio::test]
async fn get_entry_rejects_invalid_payloads() {
    let (root, bytes) = entry_fixture().await;
    let other = ID::parse(FIXTURE_DB).unwrap();
    assert_ne!(root, other);
    for (case, database, id, bytes) in [
        ("malformed bytes", &root, &root, vec![0xff]),
        ("wrong ID", &root, &other, bytes.clone()),
        ("wrong owner", &other, &root, bytes),
    ] {
        let result = scripted_entry(
            Script::Entry(EntryReply::Terminal(
                Some(entry_result::Outcome::Data(bytes)),
                EntryTail::Clean,
            )),
            database,
            id,
        )
        .await;
        assert!(
            matches!(result, Err(ReadError::InvalidData(_))),
            "{case}: {result:?}"
        );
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
            script.clone(),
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
            script.clone(),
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
                script.clone(),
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
async fn capture_only_bind_rejects_raw_point_rpcs_without_a_challenge() {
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
    let caps = rpc
        .get_capabilities(CapabilityRequest {})
        .await
        .unwrap()
        .into_inner();
    let query = query(&key, db.root_id());
    let request = || {
        let mut request = Request::new(tokio_stream::iter([EntryInput {
            frame: Some(entry_input::Frame::Query(EntryQuery {
                revision: query.revision,
                database: query.database.clone(),
                public_key: query.public_key.clone(),
                identity: query.identity.clone(),
                id: query.database.clone(),
            })),
        }]));
        request.set_timeout(Duration::from_secs(5));
        request
    };
    // Bypass SDK negotiation. A disabled operation must return a gRPC error,
    // not open a response stream or solicit a signer proof.
    let lookup = rpc.get_entry(request()).await.err().map(|err| err.code());
    let verify = rpc
        .verify_entry_signature(request())
        .await
        .err()
        .map(|err| err.code());
    let disabled = Some(tonic::Code::Unimplemented);
    assert_eq!(
        (caps.get_entry, caps.verify_entry_signature, lookup, verify),
        (false, false, disabled, disabled)
    );
    drop((rpc, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn replay_and_cross_operation_proofs_are_denied_before_admission() {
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
        .with_point_reads()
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

    let entry = EntryQuery {
        revision: query.revision,
        database: query.database.clone(),
        public_key: query.public_key,
        identity: query.identity,
        id: query.database,
    };
    let (plan, id) = Plan::entry(entry.clone()).unwrap();
    for op in [EntryOp::GetEntry, EntryOp::VerifyEntrySignature] {
        let (send, recv) = mpsc::channel(1);
        send.try_send(EntryInput {
            frame: Some(entry_input::Frame::Query(entry.clone())),
        })
        .unwrap();
        let mut request = Request::new(ReceiverStream::new(recv));
        request.set_timeout(Duration::from_secs(5));
        let mut response = client
            .verify_entry_signature(request)
            .await
            .unwrap()
            .into_inner();
        let Some(entry_frame::Frame::Challenge(challenge)) =
            response.message().await.unwrap().unwrap().frame
        else {
            panic!("expected signature verdict challenge");
        };
        let signature = key
            .signing_key()
            .sign(&plan.entry_transcript(&challenge, op, &id));
        send.send(EntryInput {
            frame: Some(entry_input::Frame::Signature(signature)),
        })
        .await
        .unwrap();
        drop(send);
        let Some(entry_frame::Frame::Result(result)) =
            response.message().await.unwrap().unwrap().frame
        else {
            panic!("expected signature verdict terminal");
        };
        let expected = match op {
            EntryOp::GetEntry => entry_result::Outcome::Failure(Outcome::Denied.into()),
            EntryOp::VerifyEntrySignature => entry_result::Outcome::SignatureValid(true),
        };
        assert_eq!(result.outcome, Some(expected));
        assert!(response.message().await.unwrap().is_none());
    }
    assert_eq!(admitted.load(Ordering::Relaxed), 2);
    drop((client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
