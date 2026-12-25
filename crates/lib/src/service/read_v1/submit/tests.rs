use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use futures_util::StreamExt;
use hyper_util::rt::TokioIo;
use prost::{Message, bytes::Buf};
use tokio::{
    io::{AsyncReadExt, copy_bidirectional},
    net::{UnixListener, UnixStream},
    sync::{Notify, mpsc, oneshot, watch},
    time::{advance, pause, resume},
};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::{
    Code,
    codec::Codec,
    codegen::http,
    transport::{Channel, Endpoint, Server},
};

use crate::{
    Database, DatabaseKey, Error, NewAccount,
    auth::crypto::verify_entry_signature,
    backend::{BackendImpl, VerificationStatus, database::InMemory},
    crdt::Doc,
    instance::WriteSource,
    service::{
        ServiceServer,
        read_v1::{ReadClient, ReadServer, server::ReadService},
    },
    store::DocStore,
    transaction::TransactionError,
};

use super::{
    super::tests::{RequestBody, grpc_data},
    writes_server::Writes,
    *,
};

const PRODUCER: [u8; 16] = [7; 16];
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

type Rpc = writes_client::WritesClient<Channel>;

async fn database_fixture(backend: Box<dyn BackendImpl>) -> (Instance, Database, PrivateKey) {
    let (instance, _) = Instance::create_backend(backend, NewAccount::passwordless("test-admin"))
        .await
        .unwrap();
    let key = PrivateKey::generate();
    let db = Database::create(&instance, DatabaseKey::new(key.clone()), Doc::new())
        .await
        .unwrap();
    (instance, db, key)
}

async fn fixture() -> (Instance, Database, PrivateKey, Entry) {
    fixture_with_backend(Box::new(InMemory::new())).await
}

async fn fixture_with_backend(
    backend: Box<dyn BackendImpl>,
) -> (Instance, Database, PrivateKey, Entry) {
    let (instance, db, key) = database_fixture(backend).await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("notes")
        .await
        .unwrap()
        .set("key", "value")
        .await
        .unwrap();
    let entry = tx.prepare_entry().await.unwrap();
    (instance, db, key, entry)
}

struct Capability(Capabilities);

#[tonic::async_trait]
impl reads_server::Reads for Capability {
    type ReadStream = Pin<Box<dyn Stream<Item = Result<ReadFrame, Status>> + Send>>;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(self.0.clone()))
    }

    async fn read(
        &self,
        _: Request<Streaming<ReadInput>>,
    ) -> Result<Response<Self::ReadStream>, Status> {
        Err(Status::unimplemented(
            "test fixture only serves capabilities and writes",
        ))
    }
}

struct CountedWrites<W> {
    service: W,
    attempts: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl<W: Writes> Writes for CountedWrites<W> {
    type SubmitStream = W::SubmitStream;

    async fn submit(
        &self,
        req: Request<Streaming<SubmitInput>>,
    ) -> Result<Response<Self::SubmitStream>, Status> {
        self.attempts.fetch_add(1, Relaxed);
        self.service.submit(req).await
    }
}

struct Fault {
    service: SubmitService,
    delay_receipt: Option<Arc<(Notify, Notify)>>,
}

impl Fault {
    fn lost_ack(service: SubmitService) -> Self {
        Self {
            service,
            delay_receipt: None,
        }
    }
}

#[tonic::async_trait]
impl Writes for Fault {
    type SubmitStream = Frames;

    async fn submit(
        &self,
        req: Request<Streaming<SubmitInput>>,
    ) -> Result<Response<Frames>, Status> {
        let mut body = self.service.submit(req).await?.into_inner();
        let delay = self.delay_receipt.clone();
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            while let Some(frame) = body.next().await {
                let frame = frame?;
                let verified = matches!(&frame.frame, Some(Output::End(end)) if end.outcome == i32::from(SubmitOutcome::SubmitVerified));
                if let Some((ready, release)) = delay.as_deref().filter(|_| verified) {
                    ready.notify_one();
                    release.notified().await;
                }
                yield frame;
                if verified && delay.is_none() {
                    // Commit and its matching receipt are real, but the RPC
                    // loses its success status before reaching the SDK.
                    tokio::task::yield_now().await;
                    Err(Status::unavailable("test: verified reply lost its OK trailers"))?;
                }
            }
        })))
    }
}

#[derive(Default)]
struct FinishGate {
    queued: Notify,
    release: Notify,
    attempts: AtomicUsize,
}

tokio::task_local! {
    static FINISH_GATE: Arc<FinishGate>;
}

// Capture the gate on the SDK task; tonic polls the body on the transport task.
pub(super) fn gate_finish(stream: ReceiverStream<SubmitInput>) -> impl Stream<Item = SubmitInput> {
    let gate = FINISH_GATE.try_with(Arc::clone).ok();
    stream.then(move |message| {
        let gate = gate.clone();
        async move {
            if let Some(gate) = gate
                && matches!(message.frame, Some(Input::Finish(_)))
            {
                // The queue accepted Finish, but the encoder cannot see it yet.
                gate.queued.notify_one();
                gate.release.notified().await;
            }
            message
        }
    })
}

struct CompletedNotVerified(mpsc::UnboundedSender<Entry>);

#[tonic::async_trait]
impl Writes for CompletedNotVerified {
    type SubmitStream = Frames;

    async fn submit(
        &self,
        req: Request<Streaming<SubmitInput>>,
    ) -> Result<Response<Frames>, Status> {
        let mut input = req.into_inner();
        let Some(Input::Header(header)) = input.message().await?.and_then(|m| m.frame) else {
            return Err(Status::invalid_argument("expected header"));
        };
        let (database, id, key) = parse(&header).expect("valid Submit header");
        let uploaded = self.0.clone();
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            let challenge = Challenge {
                producer: PRODUCER.to_vec(),
                nonce: generate_challenge(),
            };
            yield frame(Output::Challenge(challenge.clone()));
            let proof = match input.message().await?.and_then(|m| m.frame) {
                Some(Input::Signature(proof)) => Ok(proof),
                _ => Err(Status::invalid_argument("expected signed proof")),
            }?;
            key.verify(&transcript(&header, &challenge), &proof).unwrap();
            // The real decoder requires Finish and EOF before it returns the Entry.
            let entry = receive_entry(&mut input, header.entry_bytes as usize, &database, &id, None)
                .await?
                .expect("complete valid upload");
            verify_entry_signature(&entry, &key).unwrap();
            uploaded.send(entry).unwrap();
            // Simulate the receipt only; this peer never enters storage admission.
            yield rejected(SubmitOutcome::NotVerified);
        })))
    }
}

struct EarlyTerminal {
    outcome: SubmitOutcome,
    input_hold: mpsc::Sender<Streaming<SubmitInput>>,
    finish: Option<(Arc<FinishGate>, bool)>,
}

#[tonic::async_trait]
impl Writes for EarlyTerminal {
    type SubmitStream = Frames;

    async fn submit(
        &self,
        req: Request<Streaming<SubmitInput>>,
    ) -> Result<Response<Frames>, Status> {
        let finish = self.finish.clone();
        if let Some((gate, _)) = &finish {
            gate.attempts.fetch_add(1, Relaxed);
        }
        let mut input = req.into_inner();
        let Some(Input::Header(header)) = input.message().await?.and_then(|m| m.frame) else {
            return Err(Status::invalid_argument("expected header"));
        };
        let outcome = self.outcome;
        let input_hold = self.input_hold.clone();
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            yield frame(Output::Challenge(Challenge {
                producer: PRODUCER.to_vec(),
                nonce: generate_challenge(),
            }));
            let proof = input.message().await?;
            assert!(matches!(proof.and_then(|m| m.frame), Some(Input::Signature(_))));
            let data = input.message().await?;
            assert!(matches!(data.and_then(|m| m.frame), Some(Input::Data(_))));
            if let Some((gate, release)) = finish {
                gate.queued.notified().await;
                if release {
                    gate.release.notify_one();
                    let finish = input.message().await?;
                    assert!(matches!(finish.and_then(|m| m.frame), Some(Input::Finish(_))));
                    let end = input.message().await?;
                    assert!(end.is_none());
                }
            }
            // Without a gate the large request exceeds the stream window,
            // so the SDK cannot enqueue Finish before receiving this terminal.
            // Keep input alive until the verdict so a send error cannot mask
            // the SDK's classification of the terminal with clean trailers.
            assert!(input_hold.try_send(input).is_ok());
            yield frame(Output::End(SubmitEnd {
                outcome: outcome.into(),
                receipt: (outcome == SubmitOutcome::SubmitVerified).then(|| receipt(PRODUCER, header)),
            }));
        })))
    }
}

async fn expect_uncertain_early_terminal(outcome: SubmitOutcome) {
    let (instance, db, key, _) = fixture().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("notes")
        .await
        .unwrap()
        .set("key", "x".repeat(256 * 1024))
        .await
        .unwrap();
    let entry = tx.prepare_entry().await.unwrap();
    let id = entry.id();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("submit.sock");
    let listener = UnixListenerStream::new(UnixListener::bind(&socket).unwrap());
    let (stop, shutdown) = oneshot::channel::<()>();
    let (input_hold, held_input) = mpsc::channel(1);
    let task = tokio::spawn(
        Server::builder()
            .http2_adaptive_window(Some(false))
            .initial_stream_window_size(16 * 1024)
            .add_service(ReadService::new(instance, PRODUCER, true).rpc())
            .add_service(writes_server::WritesServer::new(EarlyTerminal {
                outcome,
                input_hold,
                finish: None,
            }))
            .serve_with_incoming_shutdown(listener, async {
                let _ = shutdown.await;
            }),
    );
    let result = timeout(TEST_TIMEOUT, async {
        let client = ReadClient::connect(&socket).await.unwrap();
        client.submit_signed_entry(&key, db.root_id(), &entry).await
    })
    .await
    .unwrap();
    drop(held_input);
    drop(stop);
    timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
    assert!(
        matches!(&result, Err(CommitError::Uncertain { entry }) if entry == &id),
        "{result:?}"
    );
}

#[tokio::test]
async fn test_v1_submit_finish_transport_progress() {
    let (instance, db, key, entry) = fixture().await;
    let id = entry.id();
    let mut failures = Vec::new();
    for outcome in [
        SubmitOutcome::SubmitVerified,
        SubmitOutcome::NotVerified,
        SubmitOutcome::SubmitLookupUnavailable,
    ] {
        for release in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("submit.sock");
            let listener = UnixListenerStream::new(UnixListener::bind(&socket).unwrap());
            let (stop, shutdown) = oneshot::channel::<()>();
            let (input_hold, held_input) = mpsc::channel(1);
            let gate = Arc::new(FinishGate::default());
            let task = tokio::spawn(
                Server::builder()
                    .add_service(ReadService::new(instance.clone(), PRODUCER, true).rpc())
                    .add_service(writes_server::WritesServer::new(EarlyTerminal {
                        outcome,
                        input_hold,
                        finish: Some((gate.clone(), release)),
                    }))
                    .serve_with_incoming_shutdown(listener, async {
                        let _ = shutdown.await;
                    }),
            );
            let client = ReadClient::connect(&socket).await.unwrap();
            let result = timeout(
                TEST_TIMEOUT,
                FINISH_GATE.scope(
                    gate.clone(),
                    client.submit_signed_entry(&key, db.root_id(), &entry),
                ),
            )
            .await
            .unwrap();
            gate.release.notify_one();
            drop((client, held_input, stop));
            timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
            assert_eq!(gate.attempts.load(Relaxed), 1);
            eprintln!("{outcome:?} released={release} expected ID={id}: {result:?}");
            let expected = match (&result, release, outcome) {
                (Err(CommitError::Uncertain { entry }), false, _) => entry == &id,
                (Ok(entry), true, SubmitOutcome::SubmitVerified) => entry == &id,
                (Err(CommitError::NotVerified { entry }), true, SubmitOutcome::NotVerified) => {
                    entry == &id
                }
                (Err(CommitError::Refused), true, SubmitOutcome::SubmitLookupUnavailable) => true,
                _ => false,
            };
            if !expected {
                failures.push((outcome, release, result));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "unexpected Submit verdicts: {failures:?}"
    );
}

#[tokio::test]
async fn test_v1_submit_premature_verified_is_uncertain() {
    expect_uncertain_early_terminal(SubmitOutcome::SubmitVerified).await;
}

#[tokio::test]
async fn test_v1_submit_premature_not_verified_is_uncertain() {
    expect_uncertain_early_terminal(SubmitOutcome::NotVerified).await;
}

#[tokio::test]
async fn test_v1_submit_premature_lookup_unavailable_is_uncertain() {
    expect_uncertain_early_terminal(SubmitOutcome::SubmitLookupUnavailable).await;
}

#[tokio::test]
async fn test_v1_submit_upload_propagates_failed_finish_send() {
    let (send, mut recv) = mpsc::channel(1);
    let upload = upload(send, vec![0], vec![1], 1);
    tokio::pin!(upload);
    assert!(futures_util::poll!(&mut upload).is_pending());
    assert!(matches!(
        recv.try_recv().unwrap().frame,
        Some(Input::Signature(_))
    ));
    assert!(futures_util::poll!(&mut upload).is_pending());
    assert!(matches!(
        recv.try_recv().unwrap().frame,
        Some(Input::Data(_))
    ));
    drop(recv);
    assert!(matches!(
        upload.await.unwrap_err().0.frame,
        Some(Input::Finish(_))
    ));
}

#[test]
fn test_v1_submit_capability_tags() {
    let entry = Capabilities {
        submit_entry_bytes: 1,
        ..Default::default()
    };
    let chunk = Capabilities {
        submit_chunk_bytes: 1,
        ..Default::default()
    };
    assert_eq!(entry.encode_to_vec(), [0x98, 0x01, 0x01]); // 19, varint
    assert_eq!(chunk.encode_to_vec(), [0xa0, 0x01, 0x01]); // 20, varint
}

#[tokio::test]
async fn test_v1_submit_requires_both_current_capabilities_before_writes() {
    let (instance, db, key, entry) = fixture().await;
    let no_limits = Capabilities {
        revision: REVISION,
        producer: PRODUCER.to_vec(),
        ..Default::default()
    };
    let disabled = reads_server::Reads::get_capabilities(
        &ReadService::new(instance.clone(), PRODUCER, false),
        Request::new(CapabilityRequest {}),
    )
    .await
    .unwrap()
    .into_inner();
    assert_eq!(disabled, no_limits);

    #[derive(Message)]
    struct RetiredLimits {
        #[prost(uint32, tag = "7")]
        entry: u32,
        #[prost(uint32, tag = "8")]
        chunk: u32,
    }
    let mut retired = no_limits.encode_to_vec();
    retired.extend(
        RetiredLimits {
            entry: SUBMIT_ENTRY_BYTES as u32,
            chunk: SUBMIT_CHUNK_BYTES as u32,
        }
        .encode_to_vec(),
    );
    // Run the old peer's wire bytes through the same generated decoder used by
    // the client before serving the resulting capability via the fixture.
    let retired = Capabilities::decode(retired.as_slice()).unwrap();

    let dir = tempfile::tempdir().unwrap();
    for (peer, capabilities) in [
        ("absent", no_limits.clone()),
        (
            "entry-only",
            Capabilities {
                submit_entry_bytes: SUBMIT_ENTRY_BYTES as u32,
                ..no_limits.clone()
            },
        ),
        (
            "chunk-only",
            Capabilities {
                submit_chunk_bytes: SUBMIT_CHUNK_BYTES as u32,
                ..no_limits
            },
        ),
        ("retired", retired),
    ] {
        let socket = dir.path().join(format!("{peer}.sock"));
        let listener = UnixListenerStream::new(UnixListener::bind(&socket).unwrap());
        let attempts = Arc::new(AtomicUsize::new(0));
        let (stop, shutdown) = oneshot::channel::<()>();
        let task = tokio::spawn(
            Server::builder()
                .add_service(reads_server::ReadsServer::new(Capability(capabilities)))
                .add_service(writes_server::WritesServer::new(CountedWrites {
                    service: Fault::lost_ack(SubmitService::new(instance.clone(), PRODUCER)),
                    attempts: attempts.clone(),
                }))
                .serve_with_incoming_shutdown(listener, async {
                    let _ = shutdown.await;
                }),
        );
        let result = timeout(TEST_TIMEOUT, async {
            let client = ReadClient::connect(&socket).await.unwrap();
            client.submit_signed_entry(&key, db.root_id(), &entry).await
        })
        .await
        .unwrap();
        assert!(
            matches!(result, Err(CommitError::Unsupported)),
            "{peer}: {result:?}"
        );
        assert_eq!(attempts.load(Relaxed), 0, "{peer} attempted Writes");
        drop(stop);
        timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test]
async fn test_v1_submit_lost_ack_is_uncertain_and_not_replayed() {
    let (instance, db, key, entry) = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("submit.sock");
    let listener = UnixListenerStream::new(UnixListener::bind(&socket).unwrap());
    let attempts = Arc::new(AtomicUsize::new(0));
    let (stop, shutdown) = oneshot::channel::<()>();
    let task = tokio::spawn(
        Server::builder()
            .add_service(ReadService::new(instance.clone(), PRODUCER, true).rpc())
            .add_service(writes_server::WritesServer::new(CountedWrites {
                service: Fault::lost_ack(SubmitService::new(instance.clone(), PRODUCER)),
                attempts: attempts.clone(),
            }))
            .serve_with_incoming_shutdown(listener, async {
                let _ = shutdown.await;
            }),
    );
    let client = ReadClient::connect(&socket).await.unwrap();
    let id = entry.id();
    assert!(
        matches!(client.submit_signed_entry(&key, db.root_id(), &entry).await,
        Err(CommitError::Uncertain { entry }) if entry == id)
    );
    assert_eq!(attempts.load(Relaxed), 1);
    assert_eq!(
        instance
            .require_local_engine()
            .unwrap()
            .get_verification_status(&id)
            .await
            .unwrap(),
        VerificationStatus::Verified
    );
    assert_eq!(db.get_entry(&id).await.unwrap(), entry);
    drop(client);
    drop(stop);
    timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_v1_submit_lookup_timeout_and_error_refuse_before_storage() {
    use crate::backend::database::Sqlite;

    let backend = Sqlite::in_memory().await.unwrap();
    let pool = backend.pool().clone();
    let (instance, db, key, entry) = fixture_with_backend(Box::new(backend)).await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("submit.sock");
    let listener = UnixListenerStream::new(UnixListener::bind(&socket).unwrap());
    let mut service = SubmitService::new(instance.clone(), PRODUCER);
    service.lookup_timeout = Duration::from_millis(50);
    let attempts = Arc::new(AtomicUsize::new(0));
    let (stop, shutdown) = oneshot::channel::<()>();
    let task = tokio::spawn(
        Server::builder()
            .add_service(ReadService::new(instance.clone(), PRODUCER, true).rpc())
            .add_service(writes_server::WritesServer::new(CountedWrites {
                service: Fault::lost_ack(service),
                attempts: attempts.clone(),
            }))
            .serve_with_incoming_shutdown(listener, async {
                let _ = shutdown.await;
            }),
    );
    let client = ReadClient::connect(&socket).await.unwrap();

    // SQLite in-memory has a one-connection pool. Holding the connection
    // makes the real status query exceed the endpoint's lookup budget.
    let conn = pool.acquire().await.unwrap();
    let submit = || {
        timeout(
            TEST_TIMEOUT,
            client.submit_signed_entry(&key, db.root_id(), &entry),
        )
    };
    let result = submit().await.unwrap();
    assert!(matches!(result, Err(CommitError::Refused)), "{result:?}");
    assert_eq!(attempts.load(Relaxed), 1);
    drop(conn);
    assert!(
        db.get_entry(entry.id_ref())
            .await
            .unwrap_err()
            .is_not_found()
    );

    // Closing the pool instead makes the status query fail immediately.
    pool.close().await;
    let result = submit().await.unwrap();
    assert!(matches!(result, Err(CommitError::Refused)), "{result:?}");
    assert_eq!(attempts.load(Relaxed), 2);

    drop(client);
    drop(stop);
    timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn test_v1_submit_requires_an_existing_verified_root() {
    let (instance, db, key, entry) = fixture().await;
    let engine = instance.require_local_engine().unwrap();
    let (_other, foreign, foreign_key, foreign_entry) = fixture().await;
    let root = foreign.root_id();
    let genesis = foreign.get_entry(root).await.unwrap();
    assert!(genesis.is_root());
    engine.put(genesis).await.unwrap();

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("submit.sock");
    let server = ReadServer::bind(instance, &socket)
        .await
        .unwrap()
        .with_signed_submission();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let client = ReadClient::connect(&socket).await.unwrap();
    timeout(TEST_TIMEOUT, async {
        let before = db.verified_frontier().await.unwrap();
        for status in [VerificationStatus::Unverified, VerificationStatus::Failed] {
            engine
                .update_verification_status(root, status)
                .await
                .unwrap();
            let result = client
                .submit_signed_entry(&foreign_key, root, &foreign_entry)
                .await;
            assert!(
                matches!(result, Err(CommitError::Denied)),
                "{status:?}: {result:?}"
            );
            assert!(
                engine
                    .get(foreign_entry.id_ref())
                    .await
                    .unwrap_err()
                    .is_not_found()
            );
            assert_eq!(engine.get_verification_status(root).await.unwrap(), status);
            assert!(
                engine
                    .verified_snapshot(root)
                    .await
                    .unwrap()
                    .into_tips()
                    .is_empty()
            );
            assert_eq!(db.verified_frontier().await.unwrap(), before);
        }

        assert_eq!(
            engine.get_verification_status(db.root_id()).await.unwrap(),
            VerificationStatus::Verified
        );
        let child = client
            .submit_signed_entry(&key, db.root_id(), &entry)
            .await
            .unwrap();
        assert_eq!(&child, entry.id_ref());
        assert_eq!(db.verified_frontier().await.unwrap(), vec![child.clone()]);
        assert!(!entry.is_root());
        let candidate = Entry::builder(child.clone())
            .set_parents(vec![child.clone()])
            .set_auth(crate::auth::AuthInfo::from_pubkey(&key.public_key()))
            .build()
            .unwrap()
            .sign(&key)
            .unwrap();
        let result = client.submit_signed_entry(&key, &child, &candidate).await;
        assert!(matches!(result, Err(CommitError::Denied)), "{result:?}");
        assert!(
            engine
                .get(candidate.id_ref())
                .await
                .unwrap_err()
                .is_not_found()
        );
        assert_eq!(
            engine.get_verification_status(&child).await.unwrap(),
            VerificationStatus::Verified
        );
        assert_eq!(db.verified_frontier().await.unwrap(), vec![child]);
    })
    .await
    .expect("Submit root eligibility checks timed out");
    drop(client);
    drop(stop);
    timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
}

async fn elapse(duration: Duration) {
    // Pause only for the jump; don't auto-advance through socket I/O waits.
    pause();
    advance(duration).await;
    resume();
}

#[tokio::test]
async fn test_v1_submit_sdk_waits_past_old_deadline_for_reply() {
    let (instance, db, key, entry) = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("submit.sock");
    let listener = UnixListenerStream::new(UnixListener::bind(&socket).unwrap());
    let delay = Arc::new((Notify::new(), Notify::new()));
    let attempts = Arc::new(AtomicUsize::new(0));
    let (stop, shutdown) = oneshot::channel::<()>();
    let task = tokio::spawn(
        Server::builder()
            .add_service(ReadService::new(instance.clone(), PRODUCER, true).rpc())
            .add_service(writes_server::WritesServer::new(CountedWrites {
                service: Fault {
                    service: SubmitService::new(instance, PRODUCER),
                    delay_receipt: Some(delay.clone()),
                },
                attempts: attempts.clone(),
            }))
            .serve_with_incoming_shutdown(listener, async {
                let _ = shutdown.await;
            }),
    );
    let client = ReadClient::connect(&socket).await.unwrap();
    let id = entry.id();
    let submit =
        tokio::spawn(async move { client.submit_signed_entry(&key, db.root_id(), &entry).await });
    timeout(TEST_TIMEOUT, delay.0.notified()).await.unwrap();
    elapse(Duration::from_secs(66)).await;
    delay.1.notify_one();
    assert_eq!(
        timeout(TEST_TIMEOUT, submit)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        id
    );
    assert_eq!(attempts.load(Relaxed), 1);
    drop(stop);
    timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn test_v1_connection_age_drains_inflight_capture_in_both_modes() {
    for (submit, retire_at) in [(true, 205), (false, 259)] {
        // Setup is real time: the fixture, listener and one pinned connection
        // must not spend the retirement sequence's bounded protocol budget.
        let (instance, db, key, _) = fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("read.sock");
        let mut server = ReadServer::bind(instance, &socket).await.unwrap();
        if submit {
            server = server.with_signed_submission();
        }
        let (stop, shutdown) = watch::channel(());
        let task = tokio::spawn(server.run(shutdown));

        // Pin the generated client to one socket, as the SDK does.
        let mut socket = Some(UnixStream::connect(socket).await.unwrap());
        let channel = Endpoint::from_static("http://[::]")
            .connect_with_connector(tower::service_fn(move |_| {
                std::future::ready(
                    socket
                        .take()
                        .map(TokioIo::new)
                        .ok_or_else(|| std::io::Error::other("connection retired")),
                )
            }))
            .await
            .unwrap();
        let mut rpc = reads_client::ReadsClient::new(channel);
        rpc.get_capabilities(CapabilityRequest {}).await.unwrap();
        timeout(Duration::from_secs(retire_at + 1) + TEST_TIMEOUT, async {
            elapse(Duration::from_secs(retire_at - 1)).await;

            let db_key = DatabaseKey::new(key.clone());
            let public = db_key.public_key();
            let query = Query {
                revision: REVISION,
                database: db.root_id().to_string(),
                public_key: public.to_prefixed_string(),
                identity: Some(wire::identity(db_key.identity(), &public).unwrap()),
                require: Vec::new(),
                operation: Some(query::Operation::Capture(Capture {})),
            };
            let plan = Plan::parse(query.clone()).unwrap();
            let (send, recv) = mpsc::channel(1);
            send.send(ReadInput {
                frame: Some(read_input::Frame::Query(query)),
            })
            .await
            .unwrap();
            let mut body = rpc
                .read(ReceiverStream::new(recv))
                .await
                .unwrap()
                .into_inner();
            let Some(read_frame::Frame::Challenge(challenge)) =
                body.message().await.unwrap().unwrap().frame
            else {
                panic!("expected a Capture challenge just before retirement");
            };

            // Cross the retirement boundary while waiting on proof, without
            // crossing the proof deadline or the independent hard stop.
            elapse(Duration::from_secs(2)).await;
            send.send(ReadInput {
                frame: Some(read_input::Frame::Signature(
                    key.sign(&plan.transcript(&challenge)),
                )),
            })
            .await
            .unwrap();
            drop(send);
            assert!(matches!(
                body.message().await.unwrap().unwrap().frame,
                Some(read_frame::Frame::Start(_))
            ));
            let Some(read_frame::Frame::End(end)) = body.message().await.unwrap().unwrap().frame
            else {
                panic!("expected clean Capture completion during drain");
            };
            assert_eq!(end.outcome, i32::from(Outcome::Complete));
            assert!(body.message().await.unwrap().is_none());
            assert!(
                rpc.get_capabilities(CapabilityRequest {}).await.is_err(),
                "new RPC on retired connection (Submit enabled: {submit})"
            );
            drop(stop);
            task.await.unwrap().unwrap();
        })
        .await
        .expect("Capture retirement sequence timed out");
    }
}

#[tokio::test]
async fn test_v1_connection_hard_stop_closes_stalled_handshake_in_both_modes() {
    for submit in [true, false] {
        timeout(Duration::from_secs(304) + TEST_TIMEOUT, async {
            let (instance, _, _, _) = fixture().await;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("read.sock");
            let mut server = ReadServer::bind(instance, &path).await.unwrap();
            if submit {
                server = server.with_signed_submission();
            }
            let (stop, shutdown) = watch::channel(());
            let task = tokio::spawn(server.run(shutdown));
            let mut socket = UnixStream::connect(path).await.unwrap();

            // Wait for server SETTINGS (which proves accept) but never send
            // the client preface. GOAWAY cannot finish a stalled handshake.
            socket.read_u8().await.unwrap();
            let mut rest = Vec::new();
            let mut eof = std::pin::pin!(socket.read_to_end(&mut rest));
            elapse(Duration::from_secs(302)).await;
            assert!(
                timeout(Duration::from_millis(25), eof.as_mut())
                    .await
                    .is_err(),
                "socket closed before 303s (Submit enabled: {submit})"
            );
            elapse(Duration::from_secs(2)).await;
            timeout(Duration::from_millis(250), eof)
                .await
                .unwrap_or_else(|_| panic!("socket survived 303s (Submit enabled: {submit})"))
                .unwrap();
            drop(stop);
            task.await.unwrap().unwrap();
        })
        .await
        .expect("hard connection expiry sequence timed out");
    }
}

#[tokio::test]
async fn test_v1_submit_connection_age_drains_inflight_admission() {
    let (instance, db, key, entry) = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("submit.sock");
    let server = ReadServer::bind(instance.clone(), &socket)
        .await
        .unwrap()
        .with_signed_submission();
    let (stop, shutdown) = watch::channel(());
    let permits = server.submissions.as_ref().unwrap().slots();
    let task = tokio::spawn(server.run(shutdown));
    let ready = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (hook_ready, hook_release) = (ready.clone(), release.clone());
    instance.register_global_write_callback(move |_, _| {
        let (ready, release) = (hook_ready.clone(), hook_release.clone());
        async move {
            ready.notify_one();
            release.notified().await;
            Ok(())
        }
    });
    let client = ReadClient::connect(&socket).await.unwrap();
    elapse(Duration::from_secs(200)).await;
    let id = entry.id();
    let drain = async {
        timeout(TEST_TIMEOUT, ready.notified()).await.unwrap();
        // Let the connection timer observe its age, then pass the previous
        // three-second forced close while the real write hook is held.
        elapse(TEST_TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        elapse(TEST_TIMEOUT).await;
        // The expired proof timer must not release a live admission slot.
        assert_eq!(permits.available_permits(), ACTIVE_SUBMITS - 1);
        // The old stream may finish, but this pinned connection must not
        // start another Submit once it has received GOAWAY.
        let result = timeout(
            TEST_TIMEOUT,
            client.submit_signed_entry(&key, db.root_id(), &entry),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(CommitError::Incomplete)), "{result:?}");
        release.notify_one();
    };
    let (result, ()) = tokio::join!(
        client.submit_signed_entry(&key, db.root_id(), &entry),
        drain
    );
    assert_eq!(result.unwrap(), id);
    drop(client);
    drop(stop);
    timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
}

async fn with_connected_submit<T>(
    instance: &Instance,
    db: &Database,
    key: PrivateKey,
    writes: impl Writes<SubmitStream = Frames>,
    run: impl AsyncFnOnce(Database, ReadClient, Arc<AtomicUsize>) -> T,
) -> T {
    let dir = tempfile::tempdir().unwrap();
    let legacy_path = dir.path().join("legacy.sock");
    let legacy = ServiceServer::bind(instance.clone(), &legacy_path)
        .await
        .unwrap();
    let (stop_legacy, legacy_shutdown) = watch::channel(());
    let legacy_task = tokio::spawn(legacy.run(legacy_shutdown));
    let connected = Instance::connect(format!("unix://{}", legacy_path.display()))
        .await
        .unwrap();
    let conn = connected.remote_connection().unwrap();
    conn.authenticate_signer(&key).await.unwrap();
    let key = DatabaseKey::new(key);
    let remote = Database::open_remote(&connected, conn, db.root_id(), key.identity().clone())
        .await
        .unwrap()
        .with_key(key);

    let path = dir.path().join("v1.sock");
    let listener = UnixListenerStream::new(UnixListener::bind(&path).unwrap());
    let attempts = Arc::new(AtomicUsize::new(0));
    let (stop, shutdown) = oneshot::channel::<()>();
    let task = tokio::spawn(
        Server::builder()
            .add_service(ReadService::new(instance.clone(), PRODUCER, true).rpc())
            .add_service(writes_server::WritesServer::new(CountedWrites {
                service: writes,
                attempts: attempts.clone(),
            }))
            .serve_with_incoming_shutdown(listener, async {
                let _ = shutdown.await;
            }),
    );
    let client = ReadClient::connect(&path).await.unwrap();
    let result = run(remote, client, attempts).await;

    drop(stop);
    timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
    drop(stop_legacy);
    timeout(TEST_TIMEOUT, legacy_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result
}

async fn connected_submit_error(
    instance: &Instance,
    db: &Database,
    key: PrivateKey,
    writes: impl Writes<SubmitStream = Frames>,
) -> CommitError {
    with_connected_submit(
        instance,
        db,
        key,
        writes,
        async |remote, client, attempts| {
            let tx = remote.new_transaction_v1(&client).await.unwrap();
            tx.get_store::<DocStore>("notes")
                .await
                .unwrap()
                .set("key", "value")
                .await
                .unwrap();

            let err = timeout(TEST_TIMEOUT, tx.clone().commit())
                .await
                .unwrap()
                .unwrap_err();
            let Error::Transaction(tx_err) = err else {
                panic!("expected transaction error, got {err:?}")
            };
            let TransactionError::V1Submit(submit_err) = *tx_err else {
                panic!("expected v1 submit error, got {tx_err:?}");
            };
            assert!(
                timeout(TEST_TIMEOUT, tx.commit())
                    .await
                    .unwrap()
                    .unwrap_err()
                    .is_already_committed()
            );
            assert_eq!(attempts.load(Relaxed), 1);
            submit_err
        },
    )
    .await
}

#[tokio::test]
async fn test_connected_v1_transaction_rejects_entry_too_large_for_legacy_readback() {
    use crate::service::protocol::MAX_FRAME_SIZE;

    let (instance, db, key) = database_fixture(Box::new(InMemory::new())).await;
    let before = db.snapshot().await.unwrap();
    let writes = SubmitService::new(instance.clone(), PRODUCER);
    with_connected_submit(
        &instance,
        &db,
        key,
        writes,
        async |remote, client, attempts| {
            let tx = remote.new_transaction_v1(&client).await.unwrap();
            // Fits the canonical Submit limit, but each `x` is `120,` in the legacy
            // JSON byte array, so the GetEntry response is over the frame cap.
            tx.get_store::<DocStore>("notes")
                .await
                .unwrap()
                .set("large", "x".repeat((MAX_FRAME_SIZE as usize / 4) + 1))
                .await
                .unwrap();
            let result = timeout(Duration::from_secs(30), tx.clone().commit())
                .await
                .unwrap();
            if let Ok(id) = &result {
                let readback = timeout(Duration::from_secs(30), remote.get_entry(id))
                    .await
                    .unwrap();
                assert!(readback.is_err(), "fixture must exceed legacy GetEntry");
                panic!(
                    "Submit admitted {id}, but legacy GetEntry failed: {}",
                    readback.unwrap_err()
                );
            }
            assert!(
                matches!(result, Err(Error::Transaction(ref err))
            if matches!(**err, TransactionError::ConnectedEntryTooLarge { limit: MAX_FRAME_SIZE })),
                "expected local GetEntry limit, got {result:?}"
            );
            assert!(tx.commit().await.unwrap_err().is_already_committed());
            assert_eq!(attempts.load(Relaxed), 0);
            assert_eq!(db.snapshot().await.unwrap(), before);
            assert_eq!(db.get_all_entries().await.unwrap().len(), 1);
            assert_eq!(remote.snapshot().await.unwrap(), before);

            // The same connected handle can still commit and read a Verified Entry.
            let tx = remote.new_transaction_v1(&client).await.unwrap();
            tx.get_store::<DocStore>("notes")
                .await
                .unwrap()
                .set("small", "value")
                .await
                .unwrap();
            let id = tx.commit().await.unwrap();
            assert_eq!(attempts.load(Relaxed), 1);
            assert_eq!(remote.get_entry(&id).await.unwrap().id(), id);
            assert_eq!(remote.snapshot().await.unwrap().tips(), &[id]);
            let tx = remote.new_transaction_v1(&client).await.unwrap();
            let notes = tx.get_store::<DocStore>("notes").await.unwrap();
            assert_eq!(notes.get_string("small").await.unwrap(), "value");
            assert_eq!(notes.try_get("large").await.unwrap(), None);
        },
    )
    .await;
}

#[tokio::test]
async fn test_connected_v1_transaction_lost_ack_keeps_exact_stored_id() {
    let (instance, db, key) = database_fixture(Box::new(InMemory::new())).await;
    let writes = Fault::lost_ack(SubmitService::new(instance.clone(), PRODUCER));
    let err = connected_submit_error(&instance, &db, key, writes).await;
    let CommitError::Uncertain { entry } = err else {
        panic!("expected uncertain receipt, got {err:?}");
    };
    assert_eq!(
        db.snapshot().await.unwrap().tips(),
        std::slice::from_ref(&entry)
    );
    let stored = db.get_entry(&entry).await.unwrap();
    assert_eq!(stored.id(), entry);
    assert_eq!(stored.parents().unwrap(), vec![db.root_id().clone()]);
}

#[tokio::test]
async fn test_connected_v1_transaction_refused_at_submit_capacity() {
    let (instance, db, key) = database_fixture(Box::new(InMemory::new())).await;
    let before = db.snapshot().await.unwrap();
    let writes = SubmitService::new(instance.clone(), PRODUCER);
    let _permits = writes
        .active
        .clone()
        .try_acquire_many_owned(ACTIVE_SUBMITS as u32)
        .unwrap();

    let err = connected_submit_error(&instance, &db, key, writes).await;
    assert!(matches!(err, CommitError::Refused), "{err:?}");
    // The authenticated legacy service remained live for the commit attempt.
    assert_eq!(db.snapshot().await.unwrap(), before);
    assert_eq!(db.get_all_entries().await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_connected_v1_transaction_not_verified_after_complete_upload() {
    let (instance, db, key) = database_fixture(Box::new(InMemory::new())).await;
    let before = db.snapshot().await.unwrap();
    let (send, mut uploaded) = mpsc::unbounded_channel();
    let err = connected_submit_error(&instance, &db, key, CompletedNotVerified(send)).await;
    let CommitError::NotVerified { entry } = err else {
        panic!("expected completed NotVerified outcome, got {err:?}");
    };
    let uploaded = uploaded.try_recv().unwrap();
    assert_eq!(entry, uploaded.id());
    assert_eq!(uploaded.parents().unwrap(), before.tips());
    assert_eq!(db.snapshot().await.unwrap(), before);
    assert!(db.get_entry(&entry).await.unwrap_err().is_not_found());
}

#[tokio::test]
async fn test_v1_submit_shutdown_drains_timed_out_admission_and_hooks() {
    let (instance, db, key, entry) = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("submit.sock");
    let mut server = ReadServer::bind(instance.clone(), &socket)
        .await
        .unwrap()
        .with_signed_submission();
    let service = server.submissions.as_mut().unwrap();
    service.admission_timeout = Duration::from_millis(50);
    let permits = service.slots();
    let (stop, shutdown) = watch::channel(());
    let mut task = tokio::spawn(server.run(shutdown));
    let (hook, mut hooks) = mpsc::unbounded_channel();
    let finish_hook = Arc::new(Notify::new());
    let hook_gate = finish_hook.clone();
    instance.register_global_write_callback(move |source, db| {
        let (hook, db, hook_gate) = (hook.clone(), db.clone(), hook_gate.clone());
        async move {
            hook.send((source, db.verified_frontier().await?)).unwrap();
            hook_gate.notified().await;
            Ok(())
        }
    });

    let client = ReadClient::connect(&socket).await.unwrap();
    let id = entry.id();
    // Hold the real write lock until the SDK receives the admission timeout.
    let guard = instance.tree_lock(db.root_id()).lock_owned().await;
    let result = timeout(
        TEST_TIMEOUT,
        client.submit_signed_entry(&key, db.root_id(), &entry),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(CommitError::Uncertain { entry }) if entry == id));
    assert_eq!(permits.available_permits(), ACTIVE_SUBMITS - 1);
    assert!(db.get_entry(&id).await.unwrap_err().is_not_found());
    drop(client);
    drop(stop);
    timeout(TEST_TIMEOUT, async {
        // Drain reserves the other slots while it waits for this admission.
        while permits.available_permits() != 0 {
            tokio::select! {
                result = &mut task => panic!("listener returned before admission: {result:?}"),
                _ = tokio::task::yield_now() => {},
            }
        }
    })
    .await
    .expect("transport did not enter the submission drain");
    assert!(futures_util::poll!(&mut task).is_pending());
    drop(guard);

    let event = timeout(TEST_TIMEOUT, hooks.recv()).await.unwrap().unwrap();
    assert_eq!(event, (WriteSource::Local, vec![id.clone()]));
    assert_eq!(permits.available_permits(), 0);
    assert!(futures_util::poll!(&mut task).is_pending());
    finish_hook.notify_one();
    timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
    assert!(permits.is_closed());
    assert_eq!(
        instance
            .require_local_engine()
            .unwrap()
            .get_verification_status(&id)
            .await
            .unwrap(),
        VerificationStatus::Verified
    );
    assert_eq!(db.get_entry(&id).await.unwrap(), entry);
}

#[tokio::test(start_paused = true)]
async fn test_v1_submit_proof_lease_expires_without_response_polling() {
    let (instance, db, key, entry) = fixture().await;
    let bytes = entry.canonical_bytes().unwrap();
    let header = header(&db, &key, &entry, &bytes);
    let before = db.verified_frontier().await.unwrap();
    let service = SubmitService::new(instance, PRODUCER);
    let start = || async {
        let (send, recv) = mpsc::channel(4);
        send.try_send(Ok(http_body::Frame::data(grpc_data(input(Input::Header(
            header.clone(),
        ))))))
        .unwrap();
        let decoder = tonic_prost::ProstCodec::<SubmitFrame, SubmitInput>::default().decoder();
        let request = Streaming::new_request(decoder, RequestBody(recv), None, Some(MESSAGE_BYTES));
        let response = service
            .submit(Request::new(request))
            .await
            .unwrap()
            .into_inner();
        (send, response)
    };
    let (_unpolled_send, mut unpolled) = start().await;
    let (send, mut held) = start().await;
    assert_eq!(service.active.available_permits(), ACTIVE_SUBMITS - 2);
    tokio::time::sleep(PROOF_TIMEOUT / 2).await;
    let Some(Output::Challenge(nonce)) = held.next().await.unwrap().unwrap().frame else {
        panic!("expected challenge within the proof budget");
    };
    for frame in [
        Input::Signature(key.sign(&transcript(&header, &nonce))),
        Input::Data(bytes.into()),
        Input::Finish(SubmitFinish {}),
    ] {
        send.try_send(Ok(http_body::Frame::data(grpc_data(input(frame)))))
            .unwrap();
    }
    drop(send);

    // Hold both producers, one before its first poll and one at Challenge.
    tokio::time::sleep(PROOF_TIMEOUT / 2 + Duration::from_millis(1)).await;
    assert_eq!(service.active.available_permits(), ACTIVE_SUBMITS);
    let resumed = Instant::now();
    for response in [&mut unpolled, &mut held] {
        assert_eq!(
            response.next().await.unwrap().unwrap_err().code(),
            Code::DeadlineExceeded
        );
        assert!(response.next().await.is_none());
    }
    assert_eq!(resumed.elapsed(), Duration::ZERO);
    assert!(
        db.get_entry(entry.id_ref())
            .await
            .unwrap_err()
            .is_not_found()
    );
    assert_eq!(db.verified_frontier().await.unwrap(), before);
}

#[tokio::test(start_paused = true)]
async fn test_v1_submit_rejects_half_close_after_upload_deadline() {
    let (instance, db, key, entry) = fixture().await;
    let bytes = entry.canonical_bytes().unwrap();
    let header = header(&db, &key, &entry, &bytes);
    let before = db.verified_frontier().await.unwrap();
    let (finished, mut progress) = mpsc::unbounded_channel();
    let mut service = SubmitService::new(instance, PRODUCER);
    service.progress = Some(finished);
    let (send, recv) = mpsc::channel(4);
    let push = |frame| {
        send.try_send(Ok(http_body::Frame::data(grpc_data(input(frame)))))
            .unwrap();
    };
    push(Input::Header(header.clone()));
    let decoder = tonic_prost::ProstCodec::<SubmitFrame, SubmitInput>::default().decoder();
    let request = Streaming::new_request(decoder, RequestBody(recv), None, Some(MESSAGE_BYTES));
    let mut response = service
        .submit(Request::new(request))
        .await
        .unwrap()
        .into_inner();
    let Some(Output::Challenge(nonce)) = response.next().await.unwrap().unwrap().frame else {
        panic!("expected submission challenge");
    };
    push(Input::Signature(key.sign(&transcript(&header, &nonce))));
    push(Input::Data(bytes.into()));
    push(Input::Finish(SubmitFinish {}));
    assert!(futures_util::poll!(response.next()).is_pending());
    assert_eq!(progress.try_recv().unwrap(), Progress::Finish);
    assert_eq!(service.active.available_permits(), ACTIVE_SUBMITS - 1);

    // Finish was timely, but the half-close is ready only after the deadline.
    advance(UPLOAD_TIMEOUT + Duration::from_millis(1)).await;
    drop(send);
    assert_eq!(
        response.next().await.unwrap().unwrap_err().code(),
        Code::DeadlineExceeded
    );
    assert_eq!(service.active.available_permits(), ACTIVE_SUBMITS);
    assert!(response.next().await.is_none());
    assert!(
        db.get_entry(entry.id_ref())
            .await
            .unwrap_err()
            .is_not_found()
    );
    assert_eq!(db.verified_frontier().await.unwrap(), before);
}

fn header(db: &Database, key: &PrivateKey, entry: &Entry, bytes: &[u8]) -> SubmitHeader {
    SubmitHeader {
        revision: REVISION,
        database: db.root_id().to_string(),
        entry: entry.id().to_string(),
        entry_bytes: bytes.len() as u32,
        public_key: key.public_key().to_prefixed_string(),
        require: Vec::new(),
    }
}

async fn push(send: &mpsc::Sender<SubmitInput>, frame: Input) {
    send.send(SubmitInput { frame: Some(frame) }).await.unwrap();
}

async fn start(
    rpc: &mut Rpc,
    header: SubmitHeader,
) -> (mpsc::Sender<SubmitInput>, Streaming<SubmitFrame>) {
    let (send, recv) = mpsc::channel(1);
    push(&send, Input::Header(header)).await;
    let body = rpc
        .submit(ReceiverStream::new(recv))
        .await
        .unwrap()
        .into_inner();
    (send, body)
}

async fn challenge(body: &mut Streaming<SubmitFrame>) -> Challenge {
    let Some(Output::Challenge(value)) = body.message().await.unwrap().unwrap().frame else {
        panic!("expected a submission challenge");
    };
    value
}

async fn expect_rejected(mut body: Streaming<SubmitFrame>, expected: SubmitOutcome) {
    assert_eq!(body.message().await.unwrap(), Some(rejected(expected)));
    assert_eq!(body.message().await.unwrap(), None);
}

// Use h2 directly: dropping tonic handles is not evidence of RST_STREAM, and
// yielding a tonic Status still emits trailers.
fn send_split(send: &mut h2::SendStream<Bytes>, message: impl Message) {
    let frame = grpc_data(message);
    // Split inside both the five-byte envelope and the payload.
    for part in [frame.slice(..2), frame.slice(2..6), frame.slice(6..)] {
        send.send_data(part, false).unwrap();
    }
}

struct GrpcBody(h2::RecvStream, prost::bytes::BytesMut);

impl GrpcBody {
    fn new(body: h2::RecvStream) -> Self {
        Self(body, Default::default())
    }

    async fn message<M: Message + Default>(&mut self) -> Option<M> {
        loop {
            if self.1.len() >= 5 {
                assert_eq!(self.1[0], 0, "unexpected gRPC compression");
                let len = u32::from_be_bytes(self.1[1..5].try_into().unwrap()) as usize;
                if self.1.len() >= 5 + len {
                    self.1.advance(5);
                    return Some(M::decode(self.1.split_to(len)).unwrap());
                }
            }
            let Some(data) = self.0.data().await else {
                assert!(self.1.is_empty(), "truncated gRPC message");
                return None;
            };
            let data = data.unwrap();
            self.0.flow_control().release_capacity(data.len()).unwrap();
            self.1.extend_from_slice(&data);
        }
    }

    async fn expect_ok(&mut self) {
        assert!(self.0.data().await.is_none());
        assert!(self.1.is_empty());
        assert_eq!(
            self.0.trailers().await.unwrap().unwrap()["grpc-status"],
            "0"
        );
    }
}

const SUBMIT_PATH: &str = "/eidetica.service.v1.Writes/Submit";
const CAPTURE_PATH: &str = "/eidetica.service.v1.Reads/Read";

fn grpc_request(path: &str) -> http::Request<()> {
    http::Request::post(format!("http://localhost{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap()
}

#[tokio::test]
async fn test_v1_submit_requires_status_in_trailers_without_replay() {
    let (_instance, db, key, entry) = fixture().await;
    let id = entry.id();
    let bytes = entry.canonical_bytes().unwrap();
    let expected = header(&db, &key, &entry, &bytes);
    let dir = tempfile::tempdir().unwrap();
    for (case, initial_ok, incomplete, statuses) in [
        ("initial", true, false, &[][..]),
        ("missing", false, false, &[][..]),
        ("truncated", false, true, &["0"][..]),
        ("single-ok", false, false, &["0"][..]),
        ("duplicate-ok", false, false, &["0", "0"][..]),
        // OK first: a client that reads only the first value would accept the receipt.
        ("conflicting", false, false, &["0", "13"][..]),
    ] {
        let socket = dir.path().join(format!("status-{case}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        let expected = expected.clone();
        let key_for_peer = key.public_key();
        let bytes = bytes.clone();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(stream).await.unwrap();
            let mut calls = tokio::task::JoinSet::new();
            let mut submits = 0;
            while let Some(request) = conn.accept().await {
                let (req, mut reply) = request.unwrap();
                let response =
                    || http::Response::builder().header("content-type", "application/grpc");
                let trailers = |statuses: &[&'static str]| {
                    let mut trailers = http::HeaderMap::new();
                    for &status in statuses {
                        trailers.append("grpc-status", http::HeaderValue::from_static(status));
                    }
                    trailers
                };
                match req.uri().path() {
                    "/eidetica.service.v1.Reads/GetCapabilities" => {
                        let mut send = reply
                            .send_response(response().body(()).unwrap(), false)
                            .unwrap();
                        send.send_data(
                            grpc_data(Capabilities {
                                revision: REVISION,
                                producer: PRODUCER.to_vec(),
                                submit_entry_bytes: SUBMIT_ENTRY_BYTES as u32,
                                submit_chunk_bytes: SUBMIT_CHUNK_BYTES as u32,
                            }),
                            false,
                        )
                        .unwrap();
                        send.send_trailers(trailers(&["0"])).unwrap();
                    }
                    SUBMIT_PATH => {
                        submits += 1;
                        let expected = expected.clone();
                        let key = key_for_peer.clone();
                        let bytes = bytes.clone();
                        calls.spawn(async move {
                            let mut body = GrpcBody::new(req.into_body());
                            let first = body.message::<SubmitInput>().await.unwrap();
                            assert_eq!(first.frame, Some(Input::Header(expected.clone())));
                            let mut response = response();
                            if initial_ok {
                                response = response.header("grpc-status", "0");
                            }
                            let mut send = reply
                                .send_response(response.body(()).unwrap(), false)
                                .unwrap();
                            let nonce = Challenge {
                                producer: PRODUCER.to_vec(),
                                nonce: generate_challenge(),
                            };
                            send.send_data(
                                grpc_data(frame(Output::Challenge(nonce.clone()))),
                                initial_ok, // Malformed case ends after Challenge, without trailers.
                            )
                            .unwrap();
                            if initial_ok {
                                assert!(body.1.is_empty(), "unexpected upload after header");
                                // Either a clean request close or an h2 cancellation is fine.
                                while let Some(data) = body.0.data().await {
                                    match data {
                                        Ok(data) => {
                                            assert!(data.is_empty(), "unexpected upload")
                                        }
                                        Err(err) if err.reason() == Some(h2::Reason::CANCEL) => {
                                            break;
                                        }
                                        Err(err) => panic!("unexpected request error: {err}"),
                                    }
                                }
                                return;
                            }
                            let Some(Input::Signature(proof)) =
                                body.message::<SubmitInput>().await.unwrap().frame
                            else {
                                panic!("expected transport proof");
                            };
                            key.verify(&transcript(&expected, &nonce), &proof).unwrap();
                            assert_eq!(
                                body.message::<SubmitInput>().await.unwrap().frame,
                                Some(Input::Data(bytes.into()))
                            );
                            assert_eq!(
                                body.message::<SubmitInput>().await.unwrap().frame,
                                Some(Input::Finish(SubmitFinish {}))
                            );
                            assert!(body.message::<SubmitInput>().await.is_none());
                            let end = frame(Output::End(SubmitEnd {
                                outcome: SubmitOutcome::SubmitVerified.into(),
                                receipt: Some(receipt(PRODUCER, expected)),
                            }));
                            if statuses.is_empty() {
                                send.send_data(grpc_data(end), true).unwrap();
                            } else {
                                send_split(&mut send, end.clone());
                                if incomplete {
                                    let next = grpc_data(end);
                                    send.send_data(next.slice(..next.len() - 1), false).unwrap();
                                }
                                send.send_trailers(trailers(statuses)).unwrap();
                            }
                        });
                    }
                    path => panic!("unexpected RPC: {path}"),
                }
            }
            while let Some(result) = calls.join_next().await {
                result.unwrap();
            }
            submits
        });
        let client = ReadClient::connect(&socket).await.unwrap();

        // Each peer is an independent case: only its Submit exchange and the
        // peer's own completion share this bounded protocol wait.
        let (result, submits) = timeout(TEST_TIMEOUT, async {
            let result = client.submit_signed_entry(&key, db.root_id(), &entry).await;
            drop(client);
            (result, task.await.unwrap())
        })
        .await
        .unwrap_or_else(|_| panic!("{case}: Submit status transport sequence timed out"));
        assert_eq!(submits, 1, "{case}: expected exactly one Submit");
        if initial_ok {
            assert!(
                matches!(result, Err(CommitError::Incomplete)),
                "{case}: {result:?}"
            );
        } else if statuses == ["0"] && !incomplete {
            assert!(
                matches!(&result, Ok(entry) if entry == &id),
                "{case}: {result:?}"
            );
        } else {
            assert!(
                matches!(&result, Err(CommitError::Uncertain { entry }) if entry == &id),
                "{case}: {result:?}"
            );
        }
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum Progress {
    Finish,
    CleanEnd,
}

#[tokio::test]
async fn test_v1_submit_stream_reset_preserves_capture_and_needs_clean_half_close() {
    check_reset(h2::Reason::CANCEL).await;
}

#[tokio::test]
async fn test_v1_submit_no_error_reset_is_not_a_clean_half_close() {
    check_reset(h2::Reason::NO_ERROR).await;
}

async fn check_reset(reason: h2::Reason) {
    let (instance, db, key, entry) = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("submit.sock");
    let mut server = ReadServer::bind(instance, &socket)
        .await
        .unwrap()
        .with_signed_submission();
    let (tx, mut progress) = mpsc::unbounded_channel();
    server.submissions.as_mut().unwrap().progress = Some(tx);
    let permits = server.submissions.as_ref().unwrap().slots();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let (mut conn, mut driver) = h2::client::handshake(UnixStream::connect(&socket).await.unwrap())
        .await
        .unwrap();
    let mut ping = driver.ping_pong().unwrap();
    let driver = tokio::spawn(driver);
    let bytes = entry.canonical_bytes().unwrap();
    let header = header(&db, &key, &entry, &bytes);
    let id = entry.id();
    let snap = db.snapshot().await.unwrap();
    let db_key = DatabaseKey::new(key.clone());
    let public = db_key.public_key();
    let query = Query {
        revision: REVISION,
        database: db.root_id().to_string(),
        public_key: public.to_prefixed_string(),
        identity: Some(wire::identity(db_key.identity(), &public).unwrap()),
        require: Vec::new(),
        operation: Some(query::Operation::Capture(Capture {})),
    };
    let plan = Plan::parse(query.clone()).unwrap();

    timeout(TEST_TIMEOUT, async {
        for (finish, reset, incomplete) in [
            (false, true, false),
            (true, true, false),
            (true, false, true),
            (true, false, false),
        ] {
            conn = conn.ready().await.unwrap();
            let (reply, mut send) = conn.send_request(grpc_request(SUBMIT_PATH), false).unwrap();
            send.send_data(grpc_data(input(Input::Header(header.clone()))), false)
                .unwrap();
            let mut body = GrpcBody::new(reply.await.unwrap().into_body());
            let Some(Output::Challenge(nonce)) = body.message::<SubmitFrame>().await.unwrap().frame
            else {
                panic!("expected a submission challenge");
            };
            send.send_data(
                grpc_data(input(Input::Signature(
                    key.sign(&transcript(&header, &nonce)),
                ))),
                false,
            )
            .unwrap();
            let data = if finish {
                bytes.as_slice()
            } else {
                &bytes[..1]
            };
            send_split(&mut send, input(Input::Data(Bytes::copy_from_slice(data))));
            if finish {
                send.send_data(grpc_data(input(Input::Finish(SubmitFinish {}))), false)
                    .unwrap();
                assert_eq!(progress.recv().await, Some(Progress::Finish));
            }
            // A peer ACK confirms transport progress without sending END_STREAM.
            ping.ping(h2::Ping::opaque()).await.unwrap();
            assert_eq!(permits.available_permits(), ACTIVE_SUBMITS - 1);
            if reset {
                // Leave an authenticated Capture exchange in progress across
                // the stream reset, on this very same HTTP/2 connection.
                conn = conn.ready().await.unwrap();
                let (reply, mut capture) = conn
                    .send_request(grpc_request(CAPTURE_PATH), false)
                    .unwrap();
                capture
                    .send_data(
                        grpc_data(ReadInput {
                            frame: Some(read_input::Frame::Query(query.clone())),
                        }),
                        false,
                    )
                    .unwrap();
                let mut capture_body = GrpcBody::new(reply.await.unwrap().into_body());
                let Some(read_frame::Frame::Challenge(challenge)) =
                    capture_body.message::<ReadFrame>().await.unwrap().frame
                else {
                    panic!("expected a Capture challenge");
                };
                send.send_reset(reason);
                let all = permits.acquire_many(ACTIVE_SUBMITS as u32).await.unwrap();
                let observed = progress.try_recv();
                let absent = db.get_entry(&id).await.is_err_and(|e| e.is_not_found());
                let unchanged = db.snapshot().await.unwrap() == snap;
                drop(all);
                capture
                    .send_data(
                        grpc_data(ReadInput {
                            frame: Some(read_input::Frame::Signature(
                                key.sign(&plan.transcript(&challenge)),
                            )),
                        }),
                        true,
                    )
                    .unwrap();
                assert!(matches!(
                    capture_body.message::<ReadFrame>().await.unwrap().frame,
                    Some(read_frame::Frame::Start(_))
                ));
                let Some(read_frame::Frame::End(end)) =
                    capture_body.message::<ReadFrame>().await.unwrap().frame
                else {
                    panic!("expected a Capture terminal");
                };
                assert_eq!(end.outcome, i32::from(Outcome::Complete));
                capture_body.expect_ok().await;
                eprintln!("reset={reason:?} finish={finish} slots returned, Capture complete, end={observed:?} absent={absent} unchanged={unchanged}");
                assert!(matches!(observed, Err(mpsc::error::TryRecvError::Empty)));
                assert!(absent && unchanged);
            } else if incomplete {
                let next = grpc_data(input(Input::Finish(SubmitFinish {})));
                send.send_data(next.slice(..5), true).unwrap();
                assert!(body.message::<SubmitFrame>().await.is_none());
                let trailers = body.0.trailers().await.unwrap().unwrap();
                assert_ne!(trailers["grpc-status"], "0");
                assert!(db.get_entry(&id).await.unwrap_err().is_not_found());
                assert_eq!(db.snapshot().await.unwrap(), snap);
            } else {
                send.send_data(Bytes::new(), true).unwrap();
                let Some(Output::End(end)) = body.message::<SubmitFrame>().await.unwrap().frame
                else {
                    panic!("expected a submission terminal");
                };
                assert_eq!(end.outcome, i32::from(SubmitOutcome::SubmitVerified));
                assert_eq!(
                    end.receipt,
                    Some(receipt(nonce.producer.try_into().unwrap(), header.clone()))
                );
                body.expect_ok().await;
                assert_eq!(progress.recv().await, Some(Progress::CleanEnd));
                assert_eq!(db.get_entry(&id).await.unwrap(), entry);
            }
        }
        driver.abort();
        assert!(driver.await.unwrap_err().is_cancelled());
        drop(stop);
        task.await.unwrap().unwrap();
    })
    .await
    .expect("reset/half-close transport sequence timed out");
}

#[tokio::test]
async fn test_v1_submit_bounds_input_refuses_saturation_and_releases_cancelled_staging() {
    timeout(Duration::from_secs(15), async {
        let (instance, db, key, entry) = fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("submit.sock");
        let listener = UnixListenerStream::new(UnixListener::bind(&socket).unwrap());
        let service = SubmitService::new(instance.clone(), PRODUCER);
        let permits = service.active.clone();
        let (stop, shutdown) = oneshot::channel::<()>();
        let task = tokio::spawn(
            Server::builder()
                .add_service(ReadService::new(instance.clone(), PRODUCER, true).rpc())
                .add_service(service.rpc())
                .serve_with_incoming_shutdown(listener, async {
                    let _ = shutdown.await;
                }),
        );
        // Closing this relay severs the real UDS transport while both gRPC
        // halves remain open. Dropping just tonic's response body does not.
        let relay_path = dir.path().join("relay.sock");
        let relay_listener = UnixListener::bind(&relay_path).unwrap();
        let upstream = socket.clone();
        let relay = tokio::spawn(async move {
            let (mut client, _) = relay_listener.accept().await.unwrap();
            let mut server = UnixStream::connect(upstream).await.unwrap();
            copy_bidirectional(&mut client, &mut server).await.unwrap();
        });
        let channel = Endpoint::from_shared(format!("unix:{}", relay_path.display()))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut rpc = Rpc::new(channel.clone());
        let mut control = reads_client::ReadsClient::new(channel);
        let client = ReadClient::connect(&socket).await.unwrap();
        let bytes = entry.canonical_bytes().unwrap();
        let query = header(&db, &key, &entry, &bytes);
        let id = entry.id();
        let before = db.snapshot().await.unwrap();

        for (bad, expected) in [
            (
                SubmitHeader {
                    revision: REVISION + 1,
                    ..query.clone()
                },
                SubmitOutcome::SubmitUnsupported,
            ),
            (
                SubmitHeader {
                    require: vec!["unsupported".into()],
                    ..query.clone()
                },
                SubmitOutcome::SubmitUnsupported,
            ),
            (
                SubmitHeader {
                    entry_bytes: SUBMIT_ENTRY_BYTES as u32 + 1,
                    ..query.clone()
                },
                SubmitOutcome::SubmitLimit,
            ),
        ] {
            let (_send, body) = start(&mut rpc, bad).await;
            expect_rejected(body, expected).await;
        }

        let mut previous = None;
        for (data, expected) in [
            (bytes[..1].to_vec(), SubmitOutcome::InvalidEntry),
            (vec![0; bytes.len()], SubmitOutcome::InvalidEntry),
            (vec![0; bytes.len() + 1], SubmitOutcome::SubmitLimit),
            (vec![0; SUBMIT_CHUNK_BYTES + 1], SubmitOutcome::SubmitLimit),
            (bytes.clone(), SubmitOutcome::SubmitDenied),
        ] {
            let (send, mut body) = start(&mut rpc, query.clone()).await;
            let nonce = challenge(&mut body).await;
            let sig = key.sign(&transcript(&query, &nonce));
            if expected == SubmitOutcome::SubmitDenied {
                push(&send, Input::Signature(previous.unwrap())).await;
            } else {
                push(&send, Input::Signature(sig.clone())).await;
                push(&send, Input::Data(data.into())).await;
                if expected == SubmitOutcome::InvalidEntry {
                    push(&send, Input::Finish(SubmitFinish {})).await;
                }
            }
            drop(send);
            expect_rejected(body, expected).await;
            previous = Some(sig);
        }

        let foreign = SubmitHeader {
            database: ID::from_dagcbor_bytes(b"other database").to_string(),
            ..query.clone()
        };
        let (send, mut body) = start(&mut rpc, foreign.clone()).await;
        let nonce = challenge(&mut body).await;
        push(
            &send,
            Input::Signature(key.sign(&transcript(&foreign, &nonce))),
        )
        .await;
        push(&send, Input::Data(Bytes::copy_from_slice(&bytes))).await;
        push(&send, Input::Finish(SubmitFinish {})).await;
        drop(send);
        expect_rejected(body, SubmitOutcome::InvalidEntry).await;

        // Both Entries are valid on a different daemon. Neither a child of
        // an unknown root nor the root itself may seed storage here.
        let (_other, remote, signer, child) = fixture().await;
        let root = remote.root_id();
        let genesis = remote.get_entry(root).await.unwrap();
        for candidate in [&child, &genesis] {
            let result = client.submit_signed_entry(&signer, root, candidate).await;
            assert!(matches!(result, Err(CommitError::Denied)), "{result:?}");
            assert!(
                instance
                    .backend()
                    .get(candidate.id_ref())
                    .await
                    .unwrap_err()
                    .is_not_found()
            );
        }

        let mut stalled = Vec::new();
        for slot in 0..ACTIVE_SUBMITS {
            let (send, mut body) = start(&mut rpc, query.clone()).await;
            let nonce = challenge(&mut body).await;
            push(
                &send,
                Input::Signature(key.sign(&transcript(&query, &nonce))),
            )
            .await;
            // Even a complete body cannot be admitted without the half-close.
            let fragment = if slot == 0 {
                bytes.as_slice()
            } else {
                &bytes[..1]
            };
            push(&send, Input::Data(Bytes::copy_from_slice(fragment))).await;
            stalled.push((send, body));
        }
        assert_eq!(
            timeout(TEST_TIMEOUT, control.get_capabilities(CapabilityRequest {}))
                .await
                .unwrap()
                .unwrap()
                .into_inner()
                .revision,
            REVISION
        );
        assert!(matches!(
            client.submit_signed_entry(&key, db.root_id(), &entry).await,
            Err(CommitError::Refused)
        ));
        let captured = timeout(
            TEST_TIMEOUT,
            client.capture(&DatabaseKey::new(key.clone()), db.root_id()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(captured.at.snapshot(), &before);
        assert_eq!(permits.available_permits(), 0);
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        let all = timeout(TEST_TIMEOUT, permits.acquire_many(ACTIVE_SUBMITS as u32))
            .await
            .unwrap()
            .unwrap();
        drop(stalled);
        drop(all);
        assert_eq!(db.snapshot().await.unwrap(), before);
        assert!(db.get_entry(&id).await.unwrap_err().is_not_found());
        assert_eq!(
            client
                .submit_signed_entry(&key, db.root_id(), &entry)
                .await
                .unwrap(),
            id
        );
        drop((client, rpc, control));
        drop(stop);
        timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
    })
    .await
    .unwrap();
}
