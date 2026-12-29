use tokio::sync::watch;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{
    Code,
    body::Body,
    codegen::http,
    transport::{Endpoint, Server},
};
use tower::util::MapResponseLayer;

use crate::{
    Database, NewAccount,
    auth::{AuthKey, Permission, SigningAlgorithm},
    backend::database::InMemory,
    crdt::Doc,
    store::Table,
    sync::Address,
};

use super::super::{
    ReadClient, ReadServer,
    tests::{duplicate_ok_trailers, pending_capabilities},
};
use super::*;

async fn channel(path: &std::path::Path) -> Channel {
    Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap()
}

struct Socket {
    sdk: ReadClient,
    raw: access_requests_client::AccessRequestsClient<Channel>,
    producer: Vec<u8>,
    stop: watch::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    _dir: tempfile::TempDir,
}

impl Socket {
    async fn start(instance: &Instance, enabled: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.sock");
        let mut server = ReadServer::bind(instance.clone(), &path).await.unwrap();
        if enabled {
            server = server.with_list_pending_access_requests();
        }
        let (stop, rx) = watch::channel(());
        let task = tokio::spawn(server.run(rx));
        let channel = channel(&path).await;
        let caps = reads_client::ReadsClient::new(channel.clone())
            .get_capabilities(CapabilityRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(caps.list_pending_access_requests, enabled);
        assert!(!caps.instance_metadata && !caps.list_local_accounts);
        Self {
            sdk: ReadClient::connect(&path).await.unwrap(),
            raw: access_requests_client::AccessRequestsClient::new(channel),
            producer: caps.producer,
            stop,
            task,
            _dir: dir,
        }
    }

    fn claim(&self, db: &Database, key: &PrivateKey) -> ListPendingRequest {
        ListPendingRequest {
            revision: REVISION,
            producer: self.producer.clone(),
            public_key: key.public_key().to_prefixed_string(),
            target: db.root_id().to_string(),
        }
    }

    async fn challenge(
        &mut self,
        claim: ListPendingRequest,
    ) -> (
        mpsc::Sender<ListPendingInput>,
        Streaming<ListPendingFrame>,
        Challenge,
    ) {
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(input(Input::Request(claim))).unwrap();
        let mut request = Request::new(ReceiverStream::new(rx));
        request.set_timeout(CALL_TIMEOUT);
        let mut body = self.raw.list_pending(request).await.unwrap().into_inner();
        let Some(Frame::Challenge(challenge)) = body.message().await.unwrap().unwrap().frame else {
            panic!("expected challenge");
        };
        assert_eq!(challenge.producer, self.producer);
        (tx, body, challenge)
    }

    async fn stop(self) {
        drop((self.sdk, self.raw, self.stop));
        timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

fn input(frame: Input) -> ListPendingInput {
    ListPendingInput { frame: Some(frame) }
}

async fn instance() -> Instance {
    Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("synthetic"),
    )
    .await
    .unwrap()
    .0
}

async fn database(instance: &Instance, key: &PrivateKey) -> Database {
    Database::create(instance, key.clone(), Doc::new())
        .await
        .unwrap()
}

fn record(target: &ID, status: RequestStatus) -> (String, BootstrapRequest) {
    (
        ID::from_dagcbor_bytes(generate_challenge()).to_string(),
        BootstrapRequest {
            tree_id: target.clone(),
            requesting_pubkey: PrivateKey::generate().public_key(),
            requesting_key_name: "synthetic requester".to_owned(),
            requested_permission: Permission::Write(7),
            require_direct_key: true,
            timestamp: "2026-01-01T00:00:00Z".to_owned(),
            status,
            peer_address: Address::http("synthetic.invalid"),
            metadata: Some(Doc::new()),
        },
    )
}

// Seed synthetic native records directly so the test needs no peer transport.
async fn seed(instance: &Instance, records: &[(String, BootstrapRequest)]) {
    let sync = instance.sync().unwrap();
    let tx = sync.sync_tree().new_transaction().await.unwrap();
    let table = tx
        .get_store::<Table<BootstrapRequest>>("bootstrap_requests")
        .await
        .unwrap();
    for (id, request) in records {
        table.set(id, request.clone()).await.unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn pending_access_lists_only_native_target_records_for_current_admins() {
    let instance = instance().await;
    instance.enable_sync().await.unwrap();
    let owner = PrivateKey::generate();
    let other_owner = PrivateKey::generate();
    let ml_admin = PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44).unwrap();
    let reader = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let other = database(&instance, &other_owner).await;
    crate::testing::add_auth_keys(
        &db,
        &[
            (
                &reader.public_key(),
                AuthKey::active(None, Permission::Read),
            ),
            (
                &ml_admin.public_key(),
                AuthKey::active(None, Permission::Admin(0)),
            ),
        ],
    )
    .await
    .unwrap();
    let pending = record(db.root_id(), RequestStatus::Pending);
    seed(
        &instance,
        &[
            pending.clone(),
            record(other.root_id(), RequestStatus::Pending),
            record(
                db.root_id(),
                RequestStatus::Rejected {
                    rejected_by: "synthetic".to_owned(),
                    rejection_time: "2026-01-01T00:00:00Z".to_owned(),
                },
            ),
        ],
    )
    .await;
    let native = instance
        .sync()
        .unwrap()
        .pending_access_requests_for(
            db.root_id(),
            &owner.public_key(),
            &SigKey::from_pubkey(&owner.public_key()),
        )
        .await
        .unwrap();
    assert_eq!(native, vec![pending]);
    let socket = Socket::start(&instance, true).await;
    for admin in [&owner, &ml_admin] {
        assert_eq!(
            socket
                .sdk
                .list_pending_access_requests(db.root_id(), admin)
                .await
                .unwrap(),
            native
        );
    }
    let revoked = ml_admin.public_key();
    db.with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&revoked).await })
        .await
        .unwrap();
    for denied in [&other_owner, &reader, &ml_admin] {
        assert!(matches!(
            socket
                .sdk
                .list_pending_access_requests(db.root_id(), denied)
                .await,
            Err(ReadError::Denied)
        ));
    }
    socket.stop().await;
}

#[tokio::test]
async fn pending_access_is_default_off_and_does_not_start_sync() {
    let instance = instance().await;
    let owner = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let mut disabled = Socket::start(&instance, false).await;
    assert!(matches!(
        disabled
            .sdk
            .list_pending_access_requests(db.root_id(), &owner)
            .await,
        Err(ReadError::Unsupported)
    ));
    let claim = disabled.claim(&db, &owner);
    assert_eq!(
        disabled
            .raw
            .list_pending(tokio_stream::iter([input(Input::Request(claim))]))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    disabled.stop().await;
    let enabled = Socket::start(&instance, true).await;
    assert!(matches!(
        enabled
            .sdk
            .list_pending_access_requests(db.root_id(), &owner)
            .await,
        Err(ReadError::SyncUnavailable)
    ));
    assert!(instance.sync().is_none());
    enabled.stop().await;
}

#[tokio::test]
async fn pending_access_proof_binds_target_key_producer_command_and_fresh_nonce() {
    let instance = instance().await;
    instance.enable_sync().await.unwrap();
    let owner = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let mut socket = Socket::start(&instance, true).await;
    let claim = socket.claim(&db, &owner);
    let mut stale = claim.clone();
    stale.producer[0] ^= 1;
    let mut old = claim.clone();
    old.revision = REVISION - 1;
    for (invalid, expected) in [(stale, Code::InvalidArgument), (old, Code::Unimplemented)] {
        let mut body = socket
            .raw
            .list_pending(tokio_stream::iter([input(Input::Request(invalid))]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(body.message().await.unwrap_err().code(), expected);
    }
    for case in 0..6 {
        let (tx, mut body, challenge) = socket.challenge(claim.clone()).await;
        if case < 5 {
            let mut signed_claim = claim.clone();
            let mut signed_challenge = challenge.clone();
            match case {
                0 => signed_claim.target = record(db.root_id(), RequestStatus::Pending).0,
                1 => {
                    signed_claim.public_key =
                        PrivateKey::generate().public_key().to_prefixed_string()
                }
                2 => signed_challenge.producer[0] ^= 1,
                3 => signed_challenge.nonce[0] ^= 1,
                _ => (),
            }
            let mut bytes = transcript(&signed_challenge, &signed_claim);
            if case == 4 {
                bytes[0] ^= 1;
            }
            tx.send(input(Input::Signature(owner.sign(&bytes))))
                .await
                .unwrap();
        }
        drop(tx);
        assert_eq!(
            body.message().await.unwrap_err().code(),
            Code::PermissionDenied
        );
    }
    // Same target, same connection, same key: fresh proof permits a clean empty result.
    assert!(
        socket
            .sdk
            .list_pending_access_requests(db.root_id(), &owner)
            .await
            .unwrap()
            .is_empty()
    );
    socket.stop().await;
}

#[tokio::test]
async fn pending_access_bounds_proof_slots_and_input_frames() {
    let instance = instance().await;
    let owner = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let mut socket = Socket::start(&instance, true).await;
    let claim = socket.claim(&db, &owner);
    let mut held = Vec::new();
    for _ in 0..ACTIVE_CALLS {
        held.push(socket.challenge(claim.clone()).await);
    }
    assert!(matches!(
        socket
            .sdk
            .list_pending_access_requests(db.root_id(), &owner)
            .await,
        Err(ReadError::Limit)
    ));
    for (_tx, mut body, _) in held {
        let err = timeout(CALL_TIMEOUT, body.message())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code(), Code::DeadlineExceeded);
    }
    let (tx, mut body, _) = socket.challenge(claim).await;
    tx.send(input(Input::Signature(vec![0; INPUT_BYTES])))
        .await
        .unwrap();
    drop(tx);
    assert_eq!(body.message().await.unwrap_err().code(), Code::OutOfRange);
    socket.stop().await;
}

#[tokio::test]
async fn pending_access_rejects_oversized_results_instead_of_returning_partial_data() {
    let instance = instance().await;
    instance.enable_sync().await.unwrap();
    let owner = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let mut oversized = record(db.root_id(), RequestStatus::Pending);
    oversized.1.requesting_key_name = "x".repeat(OUTPUT_BYTES);
    seed(&instance, &[oversized]).await;
    let socket = Socket::start(&instance, true).await;
    assert!(matches!(
        socket
            .sdk
            .list_pending_access_requests(db.root_id(), &owner)
            .await,
        Err(ReadError::Limit)
    ));
    let too_many = vec![record(db.root_id(), RequestStatus::Pending); MAX_RECORDS + 1];
    let err = encode(db.root_id().to_string(), &too_many).unwrap_err();
    assert_eq!(err.message(), "pending access list count limit reached");
    socket.stop().await;
}

#[derive(Clone, Copy)]
enum BadCompletion {
    Unadvertised,
    Missing,
    Extra,
    Error,
    DuplicateOk,
    WrongTarget,
    ForeignRecord,
}

#[derive(Clone, Copy)]
struct PendingResponse;

#[tonic::async_trait]
impl access_requests_server::AccessRequests for BadCompletion {
    type ListPendingStream = Frames;

    async fn list_pending(
        &self,
        request: Request<Streaming<ListPendingInput>>,
    ) -> Result<Response<Frames>, Status> {
        let script = *self;
        let mut input = request.into_inner();
        let frames: Frames = Box::pin(async_stream::try_stream! {
            let Some(Input::Request(claim)) = input.message().await?.and_then(|m| m.frame) else { panic!("expected claim") };
            yield ListPendingFrame { frame: Some(Frame::Challenge(Challenge { producer: claim.producer, nonce: vec![0; 32] })) };
            let proof = input.message().await?;
            assert!(matches!(proof.and_then(|m| m.frame), Some(Input::Signature(_))));
            let tail = input.message().await?;
            assert!(tail.is_none());
            if matches!(script, Self::Missing) { return; }
            let foreign = ID::from_dagcbor_bytes(generate_challenge());
            let complete = match script {
                Self::WrongTarget => encode(foreign.to_string(), &[])?,
                Self::ForeignRecord => encode(claim.target, &[record(&foreign, RequestStatus::Pending)])?,
                _ => encode(claim.target, &[])?,
            };
            yield complete.clone();
            match script {
                Self::Extra => yield complete,
                Self::Error => Err(Status::internal("injected error after completion"))?,
                _ => (),
            }
        });
        let mut response = Response::new(frames);
        response.extensions_mut().insert(PendingResponse);
        Ok(response)
    }
}

#[tokio::test]
async fn pending_access_sdk_requires_one_matching_complete_and_clean_trailers() {
    for script in [
        BadCompletion::Unadvertised,
        BadCompletion::Missing,
        BadCompletion::Extra,
        BadCompletion::Error,
        BadCompletion::DuplicateOk,
        BadCompletion::WrongTarget,
        BadCompletion::ForeignRecord,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scripted.sock");
        let incoming = UnixListenerStream::new(tokio::net::UnixListener::bind(&path).unwrap());
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(
            Server::builder()
                .layer(MapResponseLayer::new(
                    move |response: http::Response<Body>| {
                        if matches!(script, BadCompletion::DuplicateOk)
                            && response.extensions().get::<PendingResponse>().is_some()
                        {
                            duplicate_ok_trailers(response)
                        } else {
                            response
                        }
                    },
                ))
                .add_service(pending_capabilities(!matches!(
                    script,
                    BadCompletion::Unadvertised
                )))
                .add_service(access_requests_server::AccessRequestsServer::new(script))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = rx.await;
                }),
        );
        let sdk = ReadClient::connect(&path).await.unwrap();
        let result = sdk
            .list_pending_access_requests(
                &ID::from_dagcbor_bytes(generate_challenge()),
                &PrivateKey::generate(),
            )
            .await;
        match script {
            // The scripted endpoint would complete if called: missing negotiation
            // must stop this at the SDK, not rely on an unimplemented endpoint.
            BadCompletion::Unadvertised => assert!(matches!(result, Err(ReadError::Unsupported))),
            BadCompletion::Missing | BadCompletion::Error | BadCompletion::DuplicateOk => {
                assert!(matches!(result, Err(ReadError::Incomplete)))
            }
            _ => assert!(matches!(result, Err(ReadError::InvalidData(_)))),
        }
        drop((sdk, stop));
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
