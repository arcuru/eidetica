use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use futures_util::StreamExt;
use prost::Message;
use tokio::{
    io::copy_bidirectional,
    net::{UnixListener, UnixStream},
    sync::{Notify, mpsc, oneshot},
};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::transport::{Endpoint, Server};

use crate::{
    Database, DatabaseKey, NewAccount,
    backend::{VerificationStatus, database::InMemory},
    crdt::Doc,
    instance::WriteSource,
    service::read_v1::{ReadClient, server::ReadService},
    store::DocStore,
};

use super::{writes_server::Writes, *};

const PRODUCER: [u8; 16] = [7; 16];
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

type Rpc = writes_client::WritesClient<Channel>;

async fn fixture() -> (Instance, Database, PrivateKey, Entry) {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("test-admin"),
    )
    .await
    .unwrap();
    let key = PrivateKey::generate();
    let db = Database::create(&instance, DatabaseKey::new(key.clone()), Doc::new())
        .await
        .unwrap();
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

struct Fault {
    service: SubmitService,
    attempts: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl Writes for Fault {
    type SubmitStream = Frames;

    async fn submit(
        &self,
        req: Request<Streaming<SubmitInput>>,
    ) -> Result<Response<Frames>, Status> {
        self.attempts.fetch_add(1, Relaxed);
        let mut body = self.service.submit(req).await?.into_inner();
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            while let Some(frame) = body.next().await {
                let frame = frame?;
                let verified = matches!(&frame.frame, Some(Output::End(end)) if end.outcome == i32::from(SubmitOutcome::SubmitVerified));
                yield frame;
                if verified {
                    // Commit and its matching receipt are real, but the RPC
                    // loses its success status before reaching the SDK.
                    tokio::task::yield_now().await;
                    Err(Status::unavailable("test: verified reply lost its OK trailers"))?;
                }
            }
        })))
    }
}

struct EarlyTerminal(SubmitOutcome);

#[tonic::async_trait]
impl Writes for EarlyTerminal {
    type SubmitStream = Frames;

    async fn submit(
        &self,
        req: Request<Streaming<SubmitInput>>,
    ) -> Result<Response<Frames>, Status> {
        let mut input = req.into_inner();
        let Some(Input::Header(header)) = input.message().await?.and_then(|m| m.frame) else {
            return Err(Status::invalid_argument("expected header"));
        };
        let outcome = self.0;
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            yield frame(Output::Challenge(Challenge {
                producer: PRODUCER.to_vec(),
                nonce: generate_challenge(),
            }));
            let proof = input.message().await?;
            assert!(matches!(proof.and_then(|m| m.frame), Some(Input::Signature(_))));
            let data = input.message().await?;
            assert!(matches!(data.and_then(|m| m.frame), Some(Input::Data(_))));
            // Leave the rest unread. The request exceeds the stream window,
            // so the SDK cannot enqueue Finish before receiving this terminal.
            yield frame(Output::End(SubmitEnd {
                outcome: outcome.into(),
                receipt: (outcome == SubmitOutcome::SubmitVerified).then(|| receipt(PRODUCER, header)),
            }));
            drop(input);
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
    let task = tokio::spawn(
        Server::builder()
            .http2_adaptive_window(Some(false))
            .initial_stream_window_size(16 * 1024)
            .add_service(ReadService::new(instance, PRODUCER, true).rpc())
            .add_service(writes_server::WritesServer::new(EarlyTerminal(outcome)))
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
    drop(stop);
    timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
    assert!(
        matches!(&result, Err(CommitError::Uncertain { entry }) if entry == &id),
        "{result:?}"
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
                .add_service(writes_server::WritesServer::new(Fault {
                    service: SubmitService::new(instance.clone(), PRODUCER),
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
            .add_service(writes_server::WritesServer::new(Fault {
                service: SubmitService::new(instance.clone(), PRODUCER),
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

#[tokio::test]
async fn test_v1_submit_admission_timeout_detaches_without_releasing_slot() {
    let (instance, db, key, entry) = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("submit.sock");
    let listener = UnixListenerStream::new(UnixListener::bind(&socket).unwrap());
    let mut service = SubmitService::new(instance.clone(), PRODUCER);
    service.admission_timeout = Duration::from_millis(50);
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
    drop(guard);

    let event = timeout(TEST_TIMEOUT, hooks.recv()).await.unwrap().unwrap();
    assert_eq!(event, (WriteSource::Local, vec![id.clone()]));
    assert_eq!(permits.available_permits(), ACTIVE_SUBMITS - 1);
    finish_hook.notify_one();
    let _all = timeout(TEST_TIMEOUT, permits.acquire_many(ACTIVE_SUBMITS as u32))
        .await
        .unwrap()
        .unwrap();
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
